//! Control-plane sync client for `segue-relay`.
//!
//! Fetches `/api/v1/relay/sync` over HTTPS (or loopback HTTP for tests),
//! validates the complete revocation snapshot and signed policy envelope
//! before touching disk, and atomically updates the local files watched by
//! [`crate::server::Relay`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_SYNC_PATH: &str = "/api/v1/relay/sync";
pub const DEFAULT_INTERVAL_SECS: u64 = 30;
pub const MIN_INTERVAL_SECS: u64 = 5;
pub const MAX_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 60;
const MAX_SYNC_BYTES: usize = 10 << 20;
const MAX_TOKEN_BYTES: usize = 512;

/// Sync endpoint configuration. `token` is redacted in `Debug` output and never
/// interpolated into error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct CloudSyncConfig {
    pub url: String,
    token: String,
    pub interval: Duration,
    pub timeout: Duration,
}

impl fmt::Debug for CloudSyncConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudSyncConfig")
            .field("url", &self.url)
            .field("token", &"<redacted>")
            .field("interval", &self.interval)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl CloudSyncConfig {
    pub fn new(
        url: impl AsRef<str>,
        token: impl AsRef<str>,
        interval: Duration,
        timeout: Duration,
    ) -> Result<Self, String> {
        let token = validate_token(token.as_ref())?;
        if interval < Duration::from_secs(MIN_INTERVAL_SECS)
            || interval > Duration::from_secs(MAX_INTERVAL_SECS)
        {
            return Err(format!(
                "cloud_sync.interval_secs must be between {MIN_INTERVAL_SECS} and {MAX_INTERVAL_SECS}"
            ));
        }
        if timeout < Duration::from_secs(MIN_TIMEOUT_SECS)
            || timeout > Duration::from_secs(MAX_TIMEOUT_SECS)
        {
            return Err(format!(
                "cloud_sync.timeout_secs must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS}"
            ));
        }
        let parsed = parse_sync_url(url.as_ref())?;
        Ok(Self {
            url: parsed.normalized_url,
            token,
            interval,
            timeout,
        })
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub seq: u64,
    pub synced_at: u64,
    pub revocation_written: bool,
    pub policy_version: Option<u64>,
    pub policy_written: bool,
    pub home_assignments: Option<Vec<(u64, String)>>,
    pub home_assignments_written: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    is_https: bool,
    connect_host: String,
    host_header: String,
    port: u16,
    path_and_query: String,
    normalized_url: String,
}

#[derive(Deserialize)]
struct SyncPayload {
    seq: u64,
    synced_at: u64,
    revocations_text: String,
    #[serde(default)]
    policy_envelope: Option<serde_json::Value>,
    #[serde(default)]
    home_assignments: Option<BTreeMap<String, String>>,
}

fn validate_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TOKEN_BYTES {
        return Err("cloud_sync token must be 1..=512 bytes".into());
    }
    if !trimmed
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    {
        return Err("cloud_sync token must be printable ASCII without whitespace or quotes".into());
    }
    Ok(trimmed.to_owned())
}

fn parse_sync_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err("cloud_sync.url must be a clean ASCII URL".into());
    }
    if trimmed.contains('#') {
        return Err("cloud_sync.url must not contain a fragment".into());
    }
    let (is_https, scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, "https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, "http", r)
    } else {
        return Err("cloud_sync.url must start with https:// or http://".into());
    };

    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];
    if authority.is_empty() || authority.contains('@') {
        return Err("cloud_sync.url authority is missing or contains userinfo".into());
    }

    let (raw_path, raw_query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let normalized_path = if raw_path.is_empty() || raw_path == "/" {
        DEFAULT_SYNC_PATH.to_owned()
    } else {
        raw_path.to_owned()
    };
    let path_and_query = match raw_query {
        Some(q) => format!("{normalized_path}?{q}"),
        None => normalized_path,
    };

    let (connect_host, port_opt) = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err("cloud_sync.url has malformed IPv6 host".into());
        };
        let host = &authority[1..end_bracket];
        let after = &authority[end_bracket + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            let p: u16 = p_str
                .parse()
                .map_err(|_| "cloud_sync.url has invalid port".to_string())?;
            if p == 0 {
                return Err("cloud_sync.url port must be non-zero".into());
            }
            Some(p)
        } else {
            return Err("cloud_sync.url has unexpected characters after IPv6 host".into());
        };
        (host.to_owned(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("cloud_sync.url IPv6 literal must be bracketed".into());
        }
        let p: u16 = p_str
            .parse()
            .map_err(|_| "cloud_sync.url has invalid port".to_string())?;
        if p == 0 {
            return Err("cloud_sync.url port must be non-zero".into());
        }
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    if connect_host.is_empty() {
        return Err("cloud_sync.url host is empty".into());
    }

    let is_loopback = connect_host.eq_ignore_ascii_case("localhost")
        || connect_host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_https && !is_loopback {
        return Err("cloud_sync.url must use https:// for non-loopback hosts".into());
    }

    let default_port = if is_https { 443 } else { 80 };
    let port = port_opt.unwrap_or(default_port);
    let host_part = if connect_host.contains(':') {
        format!("[{connect_host}]")
    } else {
        connect_host.clone()
    };
    let host_header = if port == default_port {
        host_part
    } else {
        format!("{host_part}:{port}")
    };
    let normalized_url = format!("{scheme}://{host_header}{path_and_query}");

    Ok(ParsedUrl {
        is_https,
        connect_host,
        host_header,
        port,
        path_and_query,
        normalized_url,
    })
}

async fn read_bounded<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("cloud_sync read failed: {e}"))?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > MAX_SYNC_BYTES {
            return Err("cloud_sync response exceeds 10 MiB cap".into());
        }
        out.extend_from_slice(&buf[..n]);
    }
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    parsed: &ParsedUrl,
    token: &str,
) -> Result<Vec<u8>, String> {
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, parsed.host_header, token
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("cloud_sync write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("cloud_sync flush failed: {e}"))?;
    let raw = read_bounded(&mut stream).await?;
    parse_http_response(&raw)
}

/// Returns the process-wide TLS client connector for the sync endpoint.
///
/// Building the root store and `rustls::ClientConfig` is relatively expensive
/// (webpki root parsing, cipher-suite setup), so it is done once on the first
/// HTTPS sync tick and reused for every later tick.
fn tls_connector() -> Result<&'static tokio_rustls::TlsConnector, String> {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    if let Some(connector) = CONNECTOR.get() {
        return Ok(connector);
    }
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("cloud_sync tls setup failed: {e}"))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let built = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    Ok(CONNECTOR.get_or_init(|| built))
}

/// Fetches the JSON payload from `/api/v1/relay/sync`.
pub async fn fetch_sync_json(cfg: &CloudSyncConfig) -> Result<Vec<u8>, String> {
    let parsed = parse_sync_url(&cfg.url)?;
    tokio::time::timeout(cfg.timeout, async {
        let tcp = TcpStream::connect((parsed.connect_host.as_str(), parsed.port))
            .await
            .map_err(|e| format!("cloud_sync connect failed: {e}"))?;
        if parsed.is_https {
            let server_name = rustls::pki_types::ServerName::try_from(parsed.connect_host.clone())
                .map_err(|_| "cloud_sync invalid TLS server name".to_string())?;
            let tls = tls_connector()?
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("cloud_sync tls handshake failed: {e}"))?;
            exchange_http(tls, &parsed, cfg.token()).await
        } else {
            exchange_http(tcp, &parsed, cfg.token()).await
        }
    })
    .await
    .map_err(|_| "cloud_sync request timed out".to_string())?
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, String> {
    let header_end = find_header_end(raw)
        .ok_or_else(|| "cloud_sync response missing HTTP header terminator".to_string())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "cloud_sync response headers are not valid UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "cloud_sync empty HTTP response".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    let code_str = status_parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err("cloud_sync invalid HTTP status line".into());
    }
    let status: u16 = code_str
        .parse()
        .map_err(|_| "cloud_sync invalid HTTP status code".to_string())?;
    if status != 200 {
        return Err(format!("cloud_sync server returned HTTP {status}"));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err("cloud_sync malformed HTTP header".into());
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let len: usize = value
                .parse()
                .map_err(|_| "cloud_sync invalid Content-Length".to_string())?;
            if let Some(prev) = content_length {
                if prev != len {
                    return Err("cloud_sync conflicting Content-Length headers".into());
                }
            } else {
                content_length = Some(len);
            }
        }
    }

    let body = &raw[header_end + 4..];
    if is_chunked {
        return decode_chunked(body);
    }
    if let Some(len) = content_length {
        if len > MAX_SYNC_BYTES {
            return Err("cloud_sync Content-Length exceeds 10 MiB cap".into());
        }
        if body.len() < len {
            return Err("cloud_sync truncated HTTP body".into());
        }
        return Ok(body[..len].to_vec());
    }
    Ok(body.to_vec())
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = &body[pos..];
        let Some(crlf_rel) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err("cloud_sync truncated chunk header".into());
        };
        let size_line = std::str::from_utf8(&rest[..crlf_rel])
            .map_err(|_| "cloud_sync non-UTF-8 chunk size".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        if hex_size.is_empty() {
            return Err("cloud_sync empty chunk size".into());
        }
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| "cloud_sync invalid chunk size".to_string())?;
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            let rem = &body[pos..];
            if rem == b"\r\n" || rem.ends_with(b"\r\n\r\n") {
                return Ok(out);
            }
            return Err("cloud_sync truncated terminating chunk".into());
        }
        if out.len().saturating_add(chunk_len) > MAX_SYNC_BYTES {
            return Err("cloud_sync chunked body exceeds 10 MiB cap".into());
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "cloud_sync chunk offset overflow".to_string())?;
        if end + 2 > body.len() {
            return Err("cloud_sync truncated chunk payload".into());
        }
        if &body[end..end + 2] != b"\r\n" {
            return Err("cloud_sync missing CRLF after chunk".into());
        }
        out.extend_from_slice(&body[pos..end]);
        pos = end + 2;
    }
}

/// Bytes last written to a synced path, together with the file metadata they
/// were written with.
struct SyncedFile {
    bytes: Vec<u8>,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

/// Last bytes successfully written (or verified) for each synced path.
///
/// Sync ticks are frequent (every 30s by default) and the payload usually has
/// not changed, so comparing against this cache avoids reading the file back
/// on every tick. A cheap `stat` guards the cache: if the on-disk length or
/// mtime differs (external edit, first tick), the file is read once and the
/// result replaces the cache entry. Nothing is ever served from a stale entry.
fn synced_cache() -> &'static Mutex<HashMap<PathBuf, SyncedFile>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, SyncedFile>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_cached(path: &Path) -> Option<Vec<u8>> {
    let cache = synced_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = cache.get(path)?;
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() != entry.len || meta.modified().ok() != entry.modified {
        return None;
    }
    Some(entry.bytes.clone())
}

fn cached_matches(path: &Path, bytes: &[u8]) -> bool {
    if let Some(cached) = read_cached(path) {
        return cached == bytes;
    }
    let matches = std::fs::read(path).is_ok_and(|cur| cur == bytes);
    if matches {
        record_synced(path, bytes);
    }
    matches
}

fn record_synced(path: &Path, bytes: &[u8]) {
    let Ok(meta) = std::fs::metadata(path) else {
        // Unknown metadata: drop any entry so the next tick re-reads the file.
        synced_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(path);
        return;
    };
    synced_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            path.to_path_buf(),
            SyncedFile {
                bytes: bytes.to_vec(),
                len: meta.len(),
                modified: meta.modified().ok(),
            },
        );
}

/// Fetches `/api/v1/relay/sync`, verifies revocations, optional policy bundle,
/// and optional home assignments before touching disk, then writes updated files
/// atomically.
pub async fn sync_once(
    sync_cfg: &CloudSyncConfig,
    revocation_file: Option<&Path>,
    policy_bundle: &Path,
    policy_keys: &BTreeMap<u32, Vec<u8>>,
    home_assignments_file: Option<&Path>,
) -> Result<SyncOutcome, String> {
    let body = fetch_sync_json(sync_cfg).await?;
    let payload: SyncPayload =
        serde_json::from_slice(&body).map_err(|e| format!("cloud_sync json: {e}"))?;

    let parsed_rev = crate::revoke::parse(&payload.revocations_text)?;
    if parsed_rev.seq != payload.seq || parsed_rev.synced_at != payload.synced_at {
        return Err(format!(
            "cloud_sync seq/synced_at mismatch between JSON ({}/{}) and snapshot ({}/{})",
            payload.seq, payload.synced_at, parsed_rev.seq, parsed_rev.synced_at
        ));
    }

    let verified_policy = if let Some(env_val) = &payload.policy_envelope {
        let bytes =
            serde_json::to_vec(env_val).map_err(|e| format!("cloud_sync policy json: {e}"))?;
        let opened = segue_policy::open(policy_keys, &bytes)
            .map_err(|e| format!("cloud_sync policy: {e}"))?;
        let view = segue_policy::AiView::parse(&opened)
            .map_err(|e| format!("cloud_sync policy body: {e}"))?;
        let _set = segue_policy::AiSet::from_view(&view)
            .map_err(|e| format!("cloud_sync policy ai set: {e}"))?;
        Some((view.version, bytes))
    } else {
        None
    };

    let verified_home = if let Some(map) = &payload.home_assignments {
        let mut parsed = Vec::with_capacity(map.len());
        let mut canonical = BTreeMap::new();
        for (raw_account, line_id) in map {
            let account = crate::home::HomePool::validate_assignment_entry(raw_account, line_id)?;
            if canonical
                .insert(account.to_string(), line_id.clone())
                .is_some()
            {
                return Err(format!(
                    "cloud_sync duplicate home_assignments account {account}"
                ));
            }
            parsed.push((account, line_id.clone()));
        }
        parsed.sort_by_key(|(account, _)| *account);
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|e| format!("cloud_sync home_assignments json: {e}"))?;
        Some((parsed, bytes))
    } else {
        None
    };

    let mut revocation_written = false;
    if let Some(rev_path) = revocation_file {
        let rev_bytes = payload.revocations_text.as_bytes();
        if !cached_matches(rev_path, rev_bytes) {
            crate::write_atomic(rev_path, rev_bytes)
                .map_err(|e| format!("cloud_sync write {}: {e}", rev_path.display()))?;
            record_synced(rev_path, rev_bytes);
            revocation_written = true;
        }
    }

    let mut policy_version = None;
    let mut policy_written = false;
    if let Some((version, bytes)) = verified_policy {
        policy_version = Some(version);
        if !cached_matches(policy_bundle, &bytes) {
            crate::write_atomic(policy_bundle, &bytes)
                .map_err(|e| format!("cloud_sync write {}: {e}", policy_bundle.display()))?;
            record_synced(policy_bundle, &bytes);
            policy_written = true;
        }
    }

    let mut home_assignments = None;
    let mut home_assignments_written = false;
    if let Some((parsed, bytes)) = verified_home {
        if let Some(home_path) = home_assignments_file {
            if !cached_matches(home_path, &bytes) {
                crate::write_atomic(home_path, &bytes)
                    .map_err(|e| format!("cloud_sync write {}: {e}", home_path.display()))?;
                record_synced(home_path, &bytes);
                home_assignments_written = true;
            }
        }
        home_assignments = Some(parsed);
    }

    Ok(SyncOutcome {
        seq: payload.seq,
        synced_at: payload.synced_at,
        revocation_written,
        policy_version,
        policy_written,
        home_assignments,
        home_assignments_written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tempdir(tag: &str) -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "segue-relay-sync-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    #[test]
    fn url_validation_and_token_redaction() {
        // Non-loopback http must fail.
        let err = CloudSyncConfig::new(
            "http://example.com/api/v1/relay/sync",
            "secret-tok",
            Duration::from_secs(30),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(err.contains("https://"), "{err}");

        // https and loopback http are accepted and normalized.
        let https_cfg = CloudSyncConfig::new(
            "https://cloud.segue.example",
            "secret-tok",
            Duration::from_secs(30),
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(
            https_cfg.url,
            "https://cloud.segue.example/api/v1/relay/sync"
        );
        let dbg = format!("{https_cfg:?}");
        assert!(!dbg.contains("secret-tok"), "token leaked in Debug: {dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");

        let loop_cfg = CloudSyncConfig::new(
            "http://127.0.0.1:8787/",
            "tok123",
            Duration::from_secs(5),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(loop_cfg.url, "http://127.0.0.1:8787/api/v1/relay/sync");
    }

    #[test]
    fn decodes_chunked_and_content_length_and_refuses_redirect() {
        let json =
            br#"{"seq":2,"synced_at":100,"revocations_text":"seq 2\nsynced_at 100\nend 0\n"}"#;
        let len_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            json.len(),
            std::str::from_utf8(json).unwrap()
        );
        assert_eq!(parse_http_response(len_resp.as_bytes()).unwrap(), json);

        let half = json.len() / 2;
        let chunked_resp = format!(
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            half,
            std::str::from_utf8(&json[..half]).unwrap(),
            json.len() - half,
            std::str::from_utf8(&json[half..]).unwrap(),
        );
        assert_eq!(parse_http_response(chunked_resp.as_bytes()).unwrap(), json);

        let redirect =
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n";
        let err = parse_http_response(redirect).unwrap_err();
        assert!(err.contains("302"), "{err}");
    }

    #[tokio::test]
    async fn sync_once_refuses_bad_snapshots_without_overwriting_and_applies_valid() {
        let dir = tempdir("bad-then-good");
        let rev_path = dir.0.join("revocations.txt");
        let pol_path = dir.0.join("policy.bundle");
        let initial_rev = "seq 1\nsynced_at 100\nend 0\n";
        std::fs::write(&rev_path, initial_rev).unwrap();

        let (priv_key, pub_b64) = segue_policy::generate_key();
        let pub_raw = segue_policy::parse_public_key(&pub_b64).unwrap();
        let mut policy_keys = BTreeMap::new();
        policy_keys.insert(1u32, pub_raw);

        let body_json = serde_json::json!({
            "version": 1,
            "expires_at": 2_000_000_000u64,
            "ai_domains": ["anthropic.com", "claude.ai"],
            "ai_cidrs": ["160.79.104.0/23"],
            "ai_processes": [],
            "rules": [
                {"ip_cidr": "10.0.0.0/8", "action": {"type": "direct"}},
                {"domain_suffix": "google.com", "action": {"type": "proxy", "outbound": "overseas"}}
            ],
            "default": {"type": "proxy", "outbound": "overseas"},
            "chnroute": ["1.0.1.0/24"]
        });
        let good_env_str =
            segue_policy::sign(&priv_key, 1, body_json.to_string().as_bytes()).unwrap();
        std::fs::write(&pol_path, &good_env_str).unwrap();

        let bad_rev_json = serde_json::json!({
            "seq": 2,
            "synced_at": 120,
            "revocations_text": "seq 2\nsynced_at 120\n1\n", // truncated, no end
            "revoked_device_ids": [1]
        })
        .to_string();

        let (other_priv, _) = segue_policy::generate_key();
        let bad_env_str =
            segue_policy::sign(&other_priv, 1, body_json.to_string().as_bytes()).unwrap();
        let bad_sig_json = serde_json::json!({
            "seq": 2,
            "synced_at": 120,
            "revocations_text": "seq 2\nsynced_at 120\n1\nend 1\n",
            "policy_envelope": serde_json::from_str::<serde_json::Value>(&bad_env_str).unwrap()
        })
        .to_string();

        let body_v2 = serde_json::json!({
            "version": 2,
            "expires_at": 2_000_000_000u64,
            "ai_domains": ["anthropic.com", "claude.ai"],
            "ai_cidrs": [],
            "default": {"type": "proxy", "outbound": "overseas"}
        });
        let good_v2_str = segue_policy::sign(&priv_key, 1, body_v2.to_string().as_bytes()).unwrap();
        let good_json = serde_json::json!({
            "seq": 2,
            "synced_at": 120,
            "revoked_device_ids": [1],
            "revocations_text": "seq 2\nsynced_at 120\n1\nend 1\n",
            "policy_version": 2,
            "policy_envelope": serde_json::from_str::<serde_json::Value>(&good_v2_str).unwrap(),
            "home_assignments": {"77": "line-a"},
            "ticket_public_keys": [{"key_id": 1, "public_key": pub_b64}]
        })
        .to_string();

        let payloads = vec![bad_rev_json, bad_sig_json, good_json];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "relay-super-secret-token";
        let srv = tokio::spawn(async move {
            for payload in payloads {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 2048];
                let n = s.read(&mut req_buf).await.unwrap();
                let req_str = std::str::from_utf8(&req_buf[..n]).unwrap();
                assert!(req_str.contains("GET /api/v1/relay/sync HTTP/1.1"));
                assert!(req_str.contains(&format!("Authorization: Bearer {token}")));
                let half = payload.len() / 2;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    half,
                    &payload[..half],
                    payload.len() - half,
                    &payload[half..],
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = CloudSyncConfig::new(
            format!("http://{addr}/api/v1/relay/sync"),
            token,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap();

        let home_path = dir.0.join("home_assignments.json");

        // 1. Truncated revocations_text refused, disk untouched.
        let err1 = sync_once(
            &cfg,
            Some(&rev_path),
            &pol_path,
            &policy_keys,
            Some(&home_path),
        )
        .await
        .unwrap_err();
        assert!(!err1.contains(token));
        assert_eq!(std::fs::read_to_string(&rev_path).unwrap(), initial_rev);

        // 2. Bad policy signature refused, neither revocation nor policy overwritten.
        let err2 = sync_once(
            &cfg,
            Some(&rev_path),
            &pol_path,
            &policy_keys,
            Some(&home_path),
        )
        .await
        .unwrap_err();
        assert!(!err2.contains(token));
        assert_eq!(std::fs::read_to_string(&rev_path).unwrap(), initial_rev);
        assert_eq!(std::fs::read_to_string(&pol_path).unwrap(), good_env_str);

        // 3. Valid payload writes all files atomically.
        let outcome = sync_once(
            &cfg,
            Some(&rev_path),
            &pol_path,
            &policy_keys,
            Some(&home_path),
        )
        .await
        .unwrap();
        assert_eq!(
            outcome,
            SyncOutcome {
                seq: 2,
                synced_at: 120,
                revocation_written: true,
                policy_version: Some(2),
                policy_written: true,
                home_assignments: Some(vec![(77, "line-a".to_string())]),
                home_assignments_written: true,
            }
        );
        assert_eq!(
            std::fs::read_to_string(&home_path).unwrap(),
            r#"{"77":"line-a"}"#
        );
        assert_eq!(
            std::fs::read_to_string(&rev_path).unwrap(),
            "seq 2\nsynced_at 120\n1\nend 1\n"
        );
        let opened = segue_policy::open(&policy_keys, &std::fs::read(&pol_path).unwrap()).unwrap();
        let view = segue_policy::AiView::parse(&opened).unwrap();
        assert_eq!(view.version, 2);

        srv.await.unwrap();
    }

    #[test]
    fn tls_connector_is_built_once() {
        let first = tls_connector().unwrap();
        let second = tls_connector().unwrap();
        assert!(std::ptr::eq(first, second));
    }

    #[test]
    fn synced_cache_reuses_cached_bytes() {
        let dir = tempdir("synced-cache");
        let path = dir.0.join("revocations.txt");
        let bytes = b"seq 1\nsynced_at 1\nend 0\n";

        // Not on disk and never synced: no match.
        assert!(!cached_matches(&path, bytes));

        // First match populates the cache from disk; later checks reuse it.
        std::fs::write(&path, bytes).unwrap();
        assert!(cached_matches(&path, bytes));
        assert!(cached_matches(&path, bytes));

        // A different payload never matches the cached bytes.
        let next = b"seq 2\nsynced_at 2\nend 1\n";
        assert!(!cached_matches(&path, next));

        // Recording a successful write replaces the cache entry, so the new
        // bytes match and the old ones no longer do.
        std::fs::write(&path, next).unwrap();
        record_synced(&path, next);
        assert!(cached_matches(&path, next));
        assert!(!cached_matches(&path, bytes));
    }

    #[tokio::test]
    async fn unchanged_sync_tick_does_not_rewrite_files() {
        let dir = tempdir("unchanged-tick");
        let rev_path = dir.0.join("revocations.txt");
        let pol_path = dir.0.join("policy.bundle");
        let payload = serde_json::json!({
            "seq": 3,
            "synced_at": 300,
            "revoked_device_ids": [7],
            "revocations_text": "seq 3\nsynced_at 300\n7\nend 1\n",
        })
        .to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = CloudSyncConfig::new(
            format!("http://{addr}/api/v1/relay/sync"),
            "tok-unchanged",
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap();
        let policy_keys = BTreeMap::new();

        let first = sync_once(&cfg, Some(&rev_path), &pol_path, &policy_keys, None)
            .await
            .unwrap();
        assert!(first.revocation_written);
        assert!(!first.policy_written);
        let mtime = std::fs::metadata(&rev_path).unwrap().modified().unwrap();

        let second = sync_once(&cfg, Some(&rev_path), &pol_path, &policy_keys, None)
            .await
            .unwrap();
        assert!(!second.revocation_written);
        assert!(!second.policy_written);
        assert_eq!(
            std::fs::metadata(&rev_path).unwrap().modified().unwrap(),
            mtime,
            "unchanged payload must not be rewritten"
        );
        srv.await.unwrap();
    }
}
