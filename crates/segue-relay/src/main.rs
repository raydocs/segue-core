//! `segue-relay` binary.
//!
//! ```text
//! segue-relay run <relay.json>
//! segue-relay keygen <private-key-file>           # prints the public key
//! segue-relay issue-ticket --key <file> --key-id N --device D
//!             [--plan P] [--classes overseas,ai] [--ttl SECS] [--anchor NODE]
//! ```
//! `keygen` / `issue-ticket` are dev tools standing in for the control plane.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use base64::Engine as _;
use segue_relay::config::Config;
use segue_relay::server::{serve_with_dgram, Relay};
use segue_relay::ticket::{generate_pkcs8, read_signer, Claims, ExitClass};
use segue_relay::{log, system_clock};

fn usage() -> ExitCode {
    eprintln!("usage: segue-relay run <relay.json> | sync <relay.json> [--once] | keygen <key-file> | issue-ticket --key F --key-id N --device D [--account A] [--plan P] [--classes overseas,ai] [--ttl SECS] [--anchor NODE]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") if args.len() == 2 => run(Path::new(&args[1])),
        Some("sync") if args.len() == 2 || (args.len() == 3 && args[2] == "--once") => {
            sync_cmd(Path::new(&args[1]), args.len() == 3)
        }
        Some("keygen") if args.len() == 2 => keygen(Path::new(&args[1])),
        Some("issue-ticket") => issue(&args[1..]),
        _ => usage(),
    }
}

fn sync_cmd(path: &Path, once: bool) -> ExitCode {
    let cfg = match Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            log!("error", "config", "error" = e);
            return ExitCode::FAILURE;
        }
    };
    let Some(sync_cfg) = cfg.cloud_sync.clone() else {
        log!("error", "sync", "error" = "cloud_sync is not configured");
        return ExitCode::FAILURE;
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        if once {
            match segue_relay::sync::sync_once(
                &sync_cfg,
                cfg.revocation_file.as_deref(),
                &cfg.policy_bundle,
                &cfg.policy_keys,
                cfg.home_assignments_file.as_deref(),
            )
            .await
            {
                Ok(out) => {
                    log!(
                        "info",
                        "cloud sync ok",
                        "seq" = out.seq,
                        "revocation_written" = out.revocation_written,
                        "policy_version" = out.policy_version,
                        "policy_written" = out.policy_written,
                        "home_assignments_written" = out.home_assignments_written
                    );
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    log!("error", "cloud sync failed", "error" = e);
                    return ExitCode::FAILURE;
                }
            }
        }
        let mut tick = tokio::time::interval(sync_cfg.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    match segue_relay::sync::sync_once(
                        &sync_cfg,
                        cfg.revocation_file.as_deref(),
                        &cfg.policy_bundle,
                        &cfg.policy_keys,
                        cfg.home_assignments_file.as_deref(),
                    ).await {
                        Ok(out) => {
                            if out.revocation_written || out.policy_written || out.home_assignments_written {
                                log!(
                                    "info",
                                    "cloud sync updated",
                                    "seq" = out.seq,
                                    "revocation_written" = out.revocation_written,
                                    "policy_version" = out.policy_version,
                                    "policy_written" = out.policy_written,
                                    "home_assignments_written" = out.home_assignments_written
                                );
                            }
                        }
                        Err(e) => log!("error", "cloud sync failed", "error" = e),
                    }
                }
                _ = wait_signal() => {
                    return ExitCode::SUCCESS;
                }
            }
        }
    })
}

fn keygen(path: &Path) -> ExitCode {
    if path.exists() {
        eprintln!("{} exists; refusing to overwrite", path.display());
        return ExitCode::FAILURE;
    }
    let der = generate_pkcs8();
    let text = base64::engine::general_purpose::STANDARD.encode(&der);
    if let Err(e) = write_private(path, &text) {
        eprintln!("write {}: {e}", path.display());
        return ExitCode::FAILURE;
    }
    let s = read_signer(0, &text).expect("fresh key");
    println!(
        "{}",
        base64::engine::general_purpose::STANDARD.encode(s.public_key())
    );
    ExitCode::SUCCESS
}

#[cfg(unix)]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(text.as_bytes())
}

#[cfg(not(unix))]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    std::fs::write(path, text)
}

fn issue(args: &[String]) -> ExitCode {
    let mut key = None;
    let mut key_id = None;
    let mut device = None;
    let mut account = 0u64;
    let mut plan = String::from("dev");
    let mut classes = vec![ExitClass::Overseas];
    let mut ttl: u64 = 24 * 3600;
    let mut anchor = 0u64;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let Some(v) = it.next() else { return usage() };
        match a.as_str() {
            "--key" => key = Some(v.clone()),
            "--key-id" => key_id = v.parse::<u32>().ok(),
            "--device" => device = v.parse::<u64>().ok(),
            "--account" => match v.parse() {
                Ok(a) => account = a,
                Err(_) => return usage(),
            },
            "--plan" => plan = v.clone(),
            "--ttl" => match v.parse() {
                Ok(t) => ttl = t,
                Err(_) => return usage(),
            },
            "--anchor" => match v.parse() {
                Ok(n) => anchor = n,
                Err(_) => return usage(),
            },
            "--classes" => {
                classes = Vec::new();
                for c in v.split(',') {
                    match c.trim() {
                        "overseas" => classes.push(ExitClass::Overseas),
                        "ai" => classes.push(ExitClass::Ai),
                        _ => return usage(),
                    }
                }
            }
            _ => return usage(),
        }
    }
    let (Some(key), Some(key_id), Some(device)) = (key, key_id, device) else {
        return usage();
    };
    let text = match std::fs::read_to_string(&key) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("read key: {e}");
            return ExitCode::FAILURE;
        }
    };
    let signer = match read_signer(key_id, &text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let now = system_clock()();
    let claims = Claims {
        v: 1,
        key_id,
        device_id: device,
        account_id: account,
        plan,
        exit_classes: classes,
        ai_anchor_node_id: anchor,
        not_before: now.saturating_sub(60),
        not_after: now + ttl,
    };
    println!("{}", String::from_utf8(signer.sign(&claims)).unwrap());
    ExitCode::SUCCESS
}

fn run(path: &Path) -> ExitCode {
    let cfg = match Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            log!("error", "config", "error" = e);
            return ExitCode::FAILURE;
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let listen = cfg.listen;
        if !cfg.dev_allow_cidrs.is_empty() {
            log!(
                "warn",
                "dev_allow_cidrs set: SSRF guard exceptions active (lab only)",
                "count" = cfg.dev_allow_cidrs.len()
            );
        }
        let relay = match Relay::new(cfg, system_clock(), None, None) {
            Ok(r) => Arc::new(r),
            Err(e) => {
                log!("error", "startup", "error" = e);
                return ExitCode::FAILURE;
            }
        };
        let listener = match tokio::net::TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => {
                log!(
                    "error",
                    "listen",
                    "addr" = listen.to_string(),
                    "error" = e.to_string()
                );
                return ExitCode::FAILURE;
            }
        };
        let dgram_sock = match relay.cfg.dgram_listen {
            Some(addr) => match tokio::net::UdpSocket::bind(addr).await {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    log!(
                        "error",
                        "dgram_listen",
                        "addr" = addr.to_string(),
                        "error" = e.to_string()
                    );
                    return ExitCode::FAILURE;
                }
            },
            None => None,
        };
        log!(
            "info",
            "relay listening",
            "addr" = listen.to_string(),
            "node_id" = relay.cfg.node_id,
            "home_lines" = relay.home.line_count(),
            "home_auto_failover" = relay.cfg.home_auto_failover
        );
        log_linux_tcp_tuning();
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            wait_signal().await;
            let _ = tx.send(true);
        });
        serve_with_dgram(relay, listener, dgram_sock, rx).await;
        ExitCode::SUCCESS
    })
}

async fn wait_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("sigterm");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Inspect Linux TCP congestion control and default qdisc settings for lossy-link
/// readiness (Hikyaku / WAN parity requires BBR + fair-queue pacing).
#[cfg(any(target_os = "linux", test))]
fn inspect_tcp_tuning(cc: &str, qdisc: &str) -> Vec<&'static str> {
    let mut warns = Vec::new();
    if cc.trim() != "bbr" {
        warns.push("enable tcp_congestion_control=bbr to prevent Cubic collapse on lossy paths");
    }
    if !matches!(qdisc.trim(), "fq" | "fq_codel") {
        warns.push("enable net.core.default_qdisc=fq (or fq_codel) for BBR pacing");
    }
    warns
}

fn log_linux_tcp_tuning() {
    #[cfg(target_os = "linux")]
    {
        let cc = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_default();
        let qdisc = std::fs::read_to_string("/proc/sys/net/core/default_qdisc").unwrap_or_default();
        if !cc.is_empty() && !qdisc.is_empty() {
            for rec in inspect_tcp_tuning(&cc, &qdisc) {
                log!(
                    "warn",
                    "suboptimal linux tcp tuning",
                    "cc" = cc.trim(),
                    "qdisc" = qdisc.trim(),
                    "recommendation" = rec
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::inspect_tcp_tuning;

    #[test]
    fn tcp_tuning_check_accepts_bbr_with_fq_and_warns_on_cubic() {
        assert!(inspect_tcp_tuning("bbr\n", "fq\n").is_empty());
        assert!(inspect_tcp_tuning("bbr", "fq_codel").is_empty());
        assert_eq!(inspect_tcp_tuning("cubic\n", "pfifo_fast\n").len(), 2);
        assert_eq!(inspect_tcp_tuning("bbr", "pfifo_fast").len(), 1);
    }
}
