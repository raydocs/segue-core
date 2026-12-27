//! Local SOCKS5 entry point (CONNECT and UDP ASSOCIATE, no authentication,
//! loopback only). UDP lives in `crate::udp`.
//!
//! Domain targets: the success reply is sent only after the outbound dial
//! succeeds, so a failed proxy route reaches the application as a SOCKS
//! error instead of a half-open connection.
//!
//! Fake-IP targets (handed out by the smart DNS): routed by the recorded
//! domain and dialled by name; an unknown or stale fake address is refused.
//!
//! Other bare-IP targets (KERNEL_SPEC §5.2a): when sniffing is on, the kernel
//! answers success first, waits a bounded time for the client's first bytes,
//! takes the TLS SNI or HTTP Host, and routes by both the IP and the domain
//! (Reject wins, then the sniffed domain's rule, D8). The sniffed bytes are
//! replayed to the upstream unchanged.
//! A flow refused after the early success is reset (RST), as in §5.2a.5.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use segue_routing::TargetAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::dial::{Dialer, Stream};
use crate::fakeip::FakeIpPool;
use crate::killswitch::{self, Admission, FlowPosture, HoldGuard};
use crate::policy::{Policy, PolicyStore};
use crate::rules::{Action, CidrTable, FlowQuery, RuleSet};
use crate::sniff::{sniff, Sniff};
use crate::udp::{associate, Udp};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

pub const REP_OK: u8 = 0x00;
pub const REP_GENERAL: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CMD_UNSUPPORTED: u8 = 0x07;
pub const REP_ATYP_UNSUPPORTED: u8 = 0x08;

const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;

pub struct Kernel {
    /// Rules in force (signed bundle, or inline in the lab). Each flow reads
    /// the current policy once.
    pub policy: Arc<PolicyStore>,
    pub dialer: Arc<dyn Dialer>,
    /// Present when the smart DNS is on; CONNECTs into its range are
    /// resolved through it.
    pub fake_ip: Option<Arc<FakeIpPool>>,
    /// None turns sniffing off: bare IPs are routed by IP rules only.
    pub sniff: Option<SniffSettings>,
    /// None: UDP ASSOCIATE is answered "command not supported".
    pub udp: Option<Arc<Udp>>,
    /// Hidden-name (real ECH) flows refused locally, shared by the SOCKS
    /// and TUN front ends.
    pub hidden: HiddenRefusals,
    /// Session kill switch. `None`: admission does not consult posture
    /// (a lab dialer, or an engine with no session routes).
    pub flows: Option<Arc<dyn FlowPosture>>,
}

impl Kernel {
    /// Rules + dialer only: no fake-IP, no sniffing.
    pub fn new(rules: RuleSet, dialer: Arc<dyn Dialer>) -> Self {
        Self {
            policy: PolicyStore::inline(Policy::inline(rules, CidrTable::default())),
            dialer,
            fake_ip: None,
            sniff: None,
            udp: None,
            hidden: Default::default(),
            flows: None,
        }
    }

    /// Kill-switch verdict for `action`. With no session kill switch wired,
    /// the answer is the one admission treats as proceed.
    pub(crate) fn verdict_of(&self, action: &Action) -> killswitch::Verdict {
        let Some(src) = self.flows.as_ref() else {
            return match action {
                Action::Reject => killswitch::Verdict::Refuse,
                Action::Direct => killswitch::Verdict::Direct,
                Action::Proxy(tag) => killswitch::Verdict::Proxy(tag.clone()),
            };
        };
        match action {
            Action::Proxy(tag) => match src.protection(tag) {
                Some(protection) => killswitch::decide(src.posture(), action, protection),
                // An engine outbound is not a session route. It is refused
                // only while the user has Segue off, matching the dialer.
                None => {
                    if src.posture() == killswitch::Posture::Disconnected {
                        killswitch::Verdict::Release
                    } else {
                        killswitch::Verdict::Proxy(tag.clone())
                    }
                }
            },
            other => killswitch::decide(src.posture(), other, killswitch::Protection::Wait),
        }
    }

    /// Admission for a new flow. No kill switch: always proceed, so lab
    /// kernels keep today's behaviour.
    pub(crate) fn preview(&self, action: &Action, udp: bool) -> Admission {
        if self.flows.is_none() {
            return Admission::Proceed;
        }
        killswitch::admission(self.verdict_of(action), action, udp)
    }

    pub(crate) fn try_hold(&self) -> Option<HoldGuard> {
        self.flows.as_ref().and_then(|src| src.try_hold())
    }

    pub(crate) fn try_pilot(&self) -> Option<killswitch::PilotGuard> {
        self.flows.as_ref().and_then(|src| src.try_pilot())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SniffSettings {
    /// Total time to wait for the client's first bytes (spec: 300 ms, TBD).
    pub timeout: Duration,
    /// Most bytes held back while looking for a host name.
    pub max_bytes: usize,
}

impl Default for SniffSettings {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(300),
            max_bytes: 16 * 1024,
        }
    }
}

/// Pause after a failed accept, which would fail again at once.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

pub async fn serve(listener: TcpListener, kernel: Arc<Kernel>) -> std::io::Result<()> {
    loop {
        let conn = match listener.accept().await {
            Ok((conn, _)) => conn,
            // Out of descriptors or an aborted handshake: keep serving.
            // Returning stops the kernel, and every flow with it.
            Err(_) => {
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let kernel = kernel.clone();
        tokio::spawn(async move {
            let _ = handle(conn, &kernel).await;
        });
    }
}

#[derive(Debug)]
enum Fail {
    Io(#[allow(dead_code)] std::io::Error),
    Reply(u8),
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail::Io(e)
    }
}

async fn handle(mut conn: TcpStream, kernel: &Kernel) -> Result<(), Fail> {
    let _ = conn.set_nodelay(true);
    let request = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut conn))
        .await
        .map_err(|_| Fail::Io(std::io::ErrorKind::TimedOut.into()))?;
    let (cmd, addr, port) = match request {
        Ok(target) => target,
        Err(Fail::Reply(code)) => {
            reply(&mut conn, code).await?;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let policy = kernel.policy.current();
    if policy.refuse_all {
        // No valid policy: fail closed (KERNEL_SPEC §5.4).
        reply(&mut conn, REP_NOT_ALLOWED).await?;
        return Ok(());
    }
    // The client's socket, not the destination. Absent on a peer that has
    // already gone: process matching is skipped and the destination rules
    // stand.
    let flow = conn.peer_addr().ok().map(|local| FlowQuery {
        proto: crate::owner::Proto::Tcp,
        local,
        resolver: crate::owner::system_owner(),
    });
    if cmd == CMD_UDP_ASSOCIATE {
        let Some(udp) = kernel.udp.as_ref() else {
            reply(&mut conn, REP_CMD_UNSUPPORTED).await?;
            return Ok(());
        };
        // DST.ADDR/PORT name where the client will send from; only the port
        // is used (the address must be the TCP peer's anyway).
        associate(conn, kernel, udp, port).await?;
        return Ok(());
    }
    if let TargetAddr::Ip(ip) = addr {
        if let Some(pool) = kernel.fake_ip.as_ref().filter(|p| p.contains(ip)) {
            // A fake address is never dialled as an IP.
            // The pool only remembers the name; the flow is authorized
            // against the policy in force now.
            let Some(entry) = pool.lookup(ip) else {
                reply(&mut conn, REP_NOT_ALLOWED).await?;
                return Ok(());
            };
            let domain = TargetAddr::Domain(entry.domain);
            let decided = policy.rules.explain(&domain, flow);
            // Unmatched fake-IP names use the foreign route, not the
            // default: that is the only reason the pool handed one out.
            let action = if decided.matched.is_none() {
                policy.foreign.clone()
            } else {
                decided.action.clone()
            };
            let ai_reason = decided.ai_reason.as_ref().map(|r| r.label());
            return connect_then_reply(conn, kernel, &action, domain, port, ai_reason).await;
        }
        if let Some(settings) = kernel.sniff {
            return sniffed(conn, kernel, &policy, ip, port, settings, flow).await;
        }
    }
    let decided = policy.rules.explain(&addr, flow);
    let action = decided.action.clone();
    let ai_reason = decided.ai_reason.as_ref().map(|r| r.label());
    drop(policy);
    connect_then_reply(conn, kernel, &action, addr, port, ai_reason).await
}

/// Dial first, then tell the client how it went.
async fn connect_then_reply(
    mut conn: TcpStream,
    kernel: &Kernel,
    action: &Action,
    addr: TargetAddr,
    port: u16,
    ai_reason: Option<String>,
) -> Result<(), Fail> {
    let tag = match action {
        Action::Reject => {
            reply(&mut conn, REP_NOT_ALLOWED).await?;
            return Ok(());
        }
        Action::Direct => None,
        Action::Proxy(tag) => Some(tag.as_str()),
    };
    // Held, not refused, while the kill switch says Wait. The SOCKS success
    // is still sent only after the dial, so a deadline is a normal refusal.
    let Some(pilot) = kill_switch_allows(kernel, action).await else {
        reply(&mut conn, REP_HOST_UNREACHABLE).await?;
        return Ok(());
    };
    let upstream = dial(kernel, tag, &addr, port, ai_reason.as_deref()).await;
    drop(pilot);
    let upstream = match upstream {
        Some(stream) => stream,
        None => {
            reply(&mut conn, REP_HOST_UNREACHABLE).await?;
            return Ok(());
        }
    };
    reply(&mut conn, REP_OK).await?;
    splice(conn, upstream).await
}

/// Relay both ways. An upstream that ends with an error (a session reset,
/// revoked, failed) is passed on as RST, never as FIN: the client must not
/// take a truncated response for a complete one.
async fn splice(mut conn: TcpStream, mut upstream: Stream) -> Result<(), Fail> {
    match tokio::io::copy_bidirectional(&mut conn, &mut upstream).await {
        Ok(_) => Ok(()),
        Err(e) => {
            drop(upstream);
            let _ = reset(conn);
            Err(e.into())
        }
    }
}

/// `None`: refuse the way a failed dial is refused. [`Admission::Hold`]
/// waits until the posture leaves Wait or the per-flow deadline passes,
/// then refuses if it is still not a dial. `Some(Some(_))`: this flow dials
/// as the pilot; keep the guard until the dial has an answer.
async fn kill_switch_allows(
    kernel: &Kernel,
    action: &Action,
) -> Option<Option<killswitch::PilotGuard>> {
    match kernel.preview(action, false) {
        Admission::Proceed => Some(None),
        Admission::Refuse => None,
        Admission::Hold => {
            let guard = kernel.try_hold()?;
            let notify = kernel.flows.as_ref().and_then(|f| f.posture_notify());
            let (verdict, pilot) = killswitch::wait_or_pilot(
                notify.as_deref(),
                action,
                || kernel.verdict_of(action),
                || kernel.try_pilot(),
            )
            .await;
            drop(guard);
            matches!(
                verdict,
                killswitch::Verdict::Proxy(_) | killswitch::Verdict::Direct
            )
            .then_some(pilot)
        }
    }
}

fn dial_via(tag: Option<&str>, ai_reason: Option<&str>) -> String {
    match ai_reason {
        Some(reason) => format!("{} (ai_reason: {reason})", tag.unwrap_or("direct")),
        None => tag.unwrap_or("direct").to_owned(),
    }
}

async fn dial(
    kernel: &Kernel,
    tag: Option<&str>,
    addr: &TargetAddr,
    port: u16,
    ai_reason: Option<&str>,
) -> Option<Stream> {
    // A proxy route that fails is refused, never retried as direct.
    match tokio::time::timeout(DIAL_TIMEOUT, kernel.dialer.dial(tag, addr, port)).await {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(e)) => {
            eprintln!(
                "segue-kernel: dial via {} failed: {e}",
                dial_via(tag, ai_reason)
            );
            None
        }
        Err(_) => {
            eprintln!(
                "segue-kernel: dial via {} timed out",
                dial_via(tag, ai_reason)
            );
            None
        }
    }
}

async fn dial_with_first_data(
    kernel: &Kernel,
    tag: Option<&str>,
    addr: &TargetAddr,
    port: u16,
    first_data: &[u8],
    ai_reason: Option<&str>,
) -> Option<(Stream, usize)> {
    match tokio::time::timeout(
        DIAL_TIMEOUT,
        kernel
            .dialer
            .dial_with_first_data(tag, addr, port, first_data),
    )
    .await
    {
        Ok(Ok(res)) => Some(res),
        Ok(Err(e)) => {
            eprintln!(
                "segue-kernel: dial via {} failed: {e}",
                dial_via(tag, ai_reason)
            );
            None
        }
        Err(_) => {
            eprintln!(
                "segue-kernel: dial via {} timed out",
                dial_via(tag, ai_reason)
            );
            None
        }
    }
}

/// Bare-IP CONNECT with sniffing (§5.2a.1).
async fn sniffed(
    mut conn: TcpStream,
    kernel: &Kernel,
    policy: &Policy,
    ip: IpAddr,
    port: u16,
    s: SniffSettings,
    flow: Option<FlowQuery<'_>>,
) -> Result<(), Fail> {
    if let Some((_, Action::Reject)) = policy.rules.lookup(&TargetAddr::Ip(ip)) {
        // Nothing a sniffed name could do changes this; refuse before the
        // early success so the client gets a proper SOCKS error.
        reply(&mut conn, REP_NOT_ALLOWED).await?;
        return Ok(());
    }
    reply(&mut conn, REP_OK).await?;
    let (first, found) = peek_host(&mut conn, s).await?;
    let dst = SocketAddr::new(ip, port);
    let Some(choice) = sniffed_choice(policy, dst, &found, &kernel.hidden, flow) else {
        return reset(conn);
    };
    let action = match &choice.tag {
        Some(t) => Action::Proxy(t.clone()),
        None => Action::Direct,
    };
    // The success reply is already out (the handshake had to complete to
    // sniff). A wait holds the flow; a refusal or a deadline resets it,
    // the same as a dial that fails after the early success.
    let Some(pilot) = kill_switch_allows(kernel, &action).await else {
        return reset(conn);
    };
    let tag = choice.tag.as_deref();
    let dialed = dial_with_first_data(
        kernel,
        tag,
        &choice.target,
        port,
        &first,
        choice.ai_reason.as_deref(),
    )
    .await;
    drop(pilot);
    let Some((mut upstream, consumed)) = dialed else {
        return reset(conn);
    };
    if consumed < first.len() && upstream.write_all(&first[consumed..]).await.is_err() {
        return reset(conn);
    }
    splice(conn, upstream).await
}

/// Combine the IP and the sniffed-domain verdicts (§5.2a.3/4, D8). Only
/// explicit rule matches have an opinion. Reject from either side wins.
/// Otherwise a matched sniffed domain decides the route (D8: an AI domain on
/// an IP that matched an ordinary proxy rule still goes to the AI exit), with
/// one exception: a domain saying Direct never downgrades an IP that matched a
/// proxy rule, so a forged or unrelated SNI cannot send AI/proxied IPs direct.
/// None: neither matched.
pub(crate) fn stricter<'a>(
    by_ip: Option<(usize, &'a Action)>,
    by_domain: Option<(usize, &'a Action)>,
) -> Option<&'a Action> {
    match (by_ip, by_domain) {
        (None, None) => None,
        (Some((_, x)), None) | (None, Some((_, x))) => Some(x),
        (Some((_, ip)), Some((_, dom))) => Some(match (ip, dom) {
            (Action::Reject, _) | (Action::Proxy(_), Action::Direct) => ip,
            _ => dom,
        }),
    }
}

/// Explicit block, as a value `sniffed_route` can return a reference to
/// when the AI tier matched and a user rule rejected the flow.
const AI_BLOCKED: Action = Action::Reject;

/// Route of a bare-IP TCP flow to `dst` once sniffing is over (§5.2a.1),
/// None to refuse. `found` is final: [`Sniff::NeedMore`] (timeout,
/// `max_bytes`) counts as no name.
///
/// - A name: the stricter of its rule and the IP's ([`stricter`]); the
///   relay connects by that name unless the route is direct.
/// - No name (not TLS/HTTP, no SNI, server speaks first, sniff timeout):
///   the IP rules alone (an accepted boundary: such a flow to an AI
///   service's IP outside the AI CIDRs is routed as that IP says).
/// - An ECH extension (astra r10 N2) whose SNI is not a known ECH public
///   name ([`Policy::is_ech_public_name`]): treated as GREASE (RFC 9849
///   §6.2), the SNI routed like a real name. A heuristic (r11 R1): real
///   ECH behind an unlisted public name is routed by its outer name too,
///   so an AI inner name can leave by the overseas route; a broad listed
///   suffix refuses ordinary GREASE under it (KERNEL_SPEC §5.2a.1).
/// - A hidden name: ECH with a known public name as SNI, or with no SNI.
///   Rejected IP: refused. IP in the bundle's AI ranges:
///   [`Policy::hidden_name`] (the AI route) to the IP. Any other IP:
///   refused here, counted in `hidden` ([`HiddenRefusals`]), never sent to
///   the relay. The outer SNI is never looked up: it names the
///   client-facing server, which fronts AI and non-AI names alike.
pub(crate) struct SniffChoice {
    pub tag: Option<String>,
    pub target: TargetAddr,
    /// `domain`, `cidr`, or `process:<name>` when the AI tier chose this.
    pub ai_reason: Option<String>,
}

#[cfg(test)]
pub(crate) fn sniffed_route(
    policy: &Policy,
    dst: SocketAddr,
    found: &Sniff,
    hidden: &HiddenRefusals,
) -> Option<(Option<String>, TargetAddr)> {
    sniffed_choice(policy, dst, found, hidden, None).map(|c| (c.tag, c.target))
}

pub(crate) fn sniffed_choice(
    policy: &Policy,
    dst: SocketAddr,
    found: &Sniff,
    hidden: &HiddenRefusals,
    owner: Option<FlowQuery<'_>>,
) -> Option<SniffChoice> {
    let ip = dst.ip();
    let rules = &policy.rules;
    let by_ip = rules.lookup(&TargetAddr::Ip(ip));
    let named = match found {
        Sniff::Domain(d) => Some(d),
        Sniff::Ech { outer: Some(d) } if !policy.is_ech_public_name(d) => Some(d),
        _ => None,
    };
    let (action, name, ai_reason) = match (found, named) {
        (_, Some(d)) => {
            let by_domain = rules.lookup(&TargetAddr::Domain(d.clone()));
            // An AI address or an AI SNI is the AI exit. A non-AI SNI must
            // not steer an AI CIDR onto another proxy (stricter would take
            // the domain when both sides are Proxy). An explicit Reject on
            // either side still blocks.
            let dest_domain = rules.is_ai(&TargetAddr::Domain(d.clone()));
            let dest_ip = rules.is_ai(&TargetAddr::Ip(ip));
            let ai = dest_domain || dest_ip;
            let blocked = matches!(by_ip, Some((_, Action::Reject)))
                || matches!(by_domain, Some((_, Action::Reject)));
            let (a, reason) = if ai && !blocked {
                let why = if dest_domain { "domain" } else { "cidr" };
                (
                    rules.ai_action().unwrap_or(&AI_BLOCKED),
                    Some(why.to_owned()),
                )
            } else if ai {
                (&AI_BLOCKED, None)
            } else if !blocked {
                if let Some(why) = rules.process_reason(owner) {
                    (rules.ai_action().unwrap_or(&AI_BLOCKED), Some(why.label()))
                } else {
                    (
                        stricter(by_ip, by_domain).unwrap_or_else(|| rules.default_action()),
                        None,
                    )
                }
            } else {
                (
                    stricter(by_ip, by_domain).unwrap_or_else(|| rules.default_action()),
                    None,
                )
            };
            (a, Some(d), reason)
        }
        (Sniff::Ech { .. }, None) => match by_ip {
            Some((_, Action::Reject)) => (&Action::Reject, None, None),
            _ if policy.ai_ips.contains(ip) => (&policy.hidden_name, None, None),
            _ => {
                hidden.refuse(dst, Instant::now());
                (&Action::Reject, None, None)
            }
        },
        _ => {
            let dest_ip = rules.is_ai(&TargetAddr::Ip(ip));
            let blocked = matches!(by_ip, Some((_, Action::Reject)));
            if dest_ip && !blocked {
                (
                    rules.ai_action().unwrap_or(&AI_BLOCKED),
                    None,
                    Some("cidr".to_owned()),
                )
            } else if !dest_ip && !blocked {
                if let Some(why) = rules.process_reason(owner) {
                    (
                        rules.ai_action().unwrap_or(&AI_BLOCKED),
                        None,
                        Some(why.label()),
                    )
                } else {
                    (by_ip.map_or(rules.default_action(), |(_, a)| a), None, None)
                }
            } else {
                (by_ip.map_or(rules.default_action(), |(_, a)| a), None, None)
            }
        }
    };
    match action {
        Action::Reject => None,
        // Direct goes to the address the client asked for, never to a
        // locally resolved sniffed name (that lookup would leak the name).
        Action::Direct => Some(SniffChoice {
            tag: None,
            target: TargetAddr::Ip(ip),
            ai_reason,
        }),
        // The relay connects by name when there is one, which sidesteps a
        // polluted or stale IP.
        Action::Proxy(tag) => Some(SniffChoice {
            tag: Some(tag.clone()),
            target: name.map_or(TargetAddr::Ip(ip), |d| TargetAddr::Domain(d.clone())),
            ai_reason,
        }),
    }
}

/// Hidden-name (real ECH) flows refused locally (astra r10 N2): a count,
/// and a token bucket per destination (IP, port) so that an app retrying
/// in a loop logs a few lines, not one per attempt. The refusal itself is
/// never rate limited: every such flow is refused, none reaches the relay.
/// Refusing new SYNs to a destination outright would also cut off the
/// GREASE and plain-TLS flows that share the IP (a CDN front), so the
/// limiter only decides what is reported.
#[derive(Debug, Default)]
pub struct HiddenRefusals {
    refused: AtomicU64,
    logged: AtomicU64,
    buckets: Mutex<HashMap<SocketAddr, (f64, Instant)>>,
}

impl HiddenRefusals {
    /// Reports per destination at once.
    pub const BURST: f64 = 3.0;
    /// Then one report per this long.
    pub const REFILL: Duration = Duration::from_secs(60);
    /// Most destinations tracked; beyond, new ones are not reported.
    pub const MAX_TRACKED: usize = 1024;

    /// Every hidden-name flow refused locally.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Of those, how many were reported (passed the per-destination bucket).
    pub fn logged(&self) -> u64 {
        self.logged.load(Ordering::Relaxed)
    }

    /// Count one refusal to `dst` at `now`; true if it is reported.
    pub fn refuse(&self, dst: SocketAddr, now: Instant) -> bool {
        self.refused.fetch_add(1, Ordering::Relaxed);
        let refill = |(tokens, at): (f64, Instant)| {
            let t = tokens
                + now.saturating_duration_since(at).as_secs_f64() / Self::REFILL.as_secs_f64();
            t.min(Self::BURST)
        };
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if b.len() >= Self::MAX_TRACKED && !b.contains_key(&dst) {
            // Forget destinations whose bucket has refilled.
            b.retain(|_, v| refill(*v) < Self::BURST);
            if b.len() >= Self::MAX_TRACKED {
                return false;
            }
        }
        let e = b.entry(dst).or_insert((Self::BURST, now));
        let tokens = refill(*e);
        let report = tokens >= 1.0;
        *e = (if report { tokens - 1.0 } else { tokens }, now);
        drop(b);
        if report {
            self.logged.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "segue-kernel: refused {dst}: ECH hides the server name and the address is not in the AI ranges ({} so far)",
                self.refused()
            );
        }
        report
    }
}

/// Read the client's first bytes until a host name is found (or found
/// hidden), the data is clearly not TLS/HTTP, `max_bytes` is reached or
/// the deadline passes. The bytes are returned for replay; nothing is
/// lost. The result is final: never [`Sniff::NeedMore`].
async fn peek_host(conn: &mut TcpStream, s: SniffSettings) -> std::io::Result<(Vec<u8>, Sniff)> {
    let deadline = tokio::time::Instant::now() + s.timeout;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = vec![0u8; 4096];
    loop {
        let want = (s.max_bytes - buf.len()).min(chunk.len());
        if want == 0 {
            return Ok((buf, Sniff::None));
        }
        let n = match tokio::time::timeout_at(deadline, conn.read(&mut chunk[..want])).await {
            Ok(r) => r?,
            Err(_) => return Ok((buf, Sniff::None)), // server-speaks-first or slow client
        };
        if n == 0 {
            return Ok((buf, Sniff::None));
        }
        buf.extend_from_slice(&chunk[..n]);
        match sniff(&buf) {
            Sniff::NeedMore => {}
            found => return Ok((buf, found)),
        }
    }
}

/// Refuse a flow that has already been told "success": RST, not FIN.
fn reset(conn: TcpStream) -> Result<(), Fail> {
    let _ = conn.set_zero_linger();
    drop(conn);
    Ok(())
}

async fn read_request(conn: &mut TcpStream) -> Result<(u8, TargetAddr, u16), Fail> {
    let mut head = [0u8; 2];
    conn.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(Fail::Io(std::io::ErrorKind::InvalidData.into()));
    }
    let mut methods = vec![0u8; head[1] as usize];
    conn.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        conn.write_all(&[5, 0xff]).await?;
        return Err(Fail::Io(std::io::ErrorKind::PermissionDenied.into()));
    }
    conn.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    conn.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(Fail::Io(std::io::ErrorKind::InvalidData.into()));
    }
    let addr = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            conn.read_exact(&mut b).await?;
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        4 => {
            let mut b = [0u8; 16];
            conn.read_exact(&mut b).await?;
            TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        3 => {
            let len = conn.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            conn.read_exact(&mut b).await?;
            let name = String::from_utf8(b).map_err(|_| Fail::Reply(REP_GENERAL))?;
            // A literal IP sent as a hostname is routed as an IP.
            match name.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(ip),
                Err(_) if !name.is_empty() => TargetAddr::Domain(name),
                Err(_) => return Err(Fail::Reply(REP_GENERAL)),
            }
        }
        _ => return Err(Fail::Reply(REP_ATYP_UNSUPPORTED)),
    };
    let port = conn.read_u16().await?;
    if req[1] != CMD_CONNECT && req[1] != CMD_UDP_ASSOCIATE {
        return Err(Fail::Reply(REP_CMD_UNSUPPORTED));
    }
    Ok((req[1], addr, port))
}

async fn reply(conn: &mut TcpStream, code: u8) -> std::io::Result<()> {
    conn.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use crate::policy::Policy;
    use crate::rules::{builtin_ai_list, Action, Cidr, CidrTable, Matcher, Rule, RuleSet};
    use crate::sniff::Sniff;

    fn policy() -> Policy {
        let (suffixes, cidrs) = builtin_ai_list();
        let extra = Cidr::parse("203.0.113.0/24").unwrap();
        let mut all = cidrs;
        all.push(extra);
        let rules = RuleSet::new(
            vec![
                Rule {
                    matcher: Matcher::Cidr(Cidr::parse("203.0.113.0/24").unwrap()),
                    action: Action::Direct,
                },
                Rule {
                    matcher: Matcher::DomainSuffix("cdn.example".into()),
                    action: Action::Proxy("overseas".into()),
                },
                Rule {
                    matcher: Matcher::DomainExact("blocked.openai.com".into()),
                    action: Action::Reject,
                },
            ],
            Action::Proxy("overseas".into()),
        )
        .with_ai(suffixes, &all, Action::Proxy("ai".into()));
        Policy::inline(rules, CidrTable::default())
    }

    fn dst(ip: &str) -> SocketAddr {
        format!("{ip}:443").parse().unwrap()
    }

    #[test]
    fn sniffed_ai_sni_and_ai_cidr_stay_on_the_ai_exit() {
        let p = policy();
        let hidden = HiddenRefusals::default();
        // DoH bypass: the IP is not special, the SNI is an AI name.
        let (tag, target) = sniffed_route(
            &p,
            dst("1.2.3.4"),
            &Sniff::Domain("api.anthropic.com".into()),
            &hidden,
        )
        .unwrap();
        assert_eq!(tag.as_deref(), Some("ai"));
        assert!(matches!(target, segue_routing::TargetAddr::Domain(d) if d == "api.anthropic.com"));
        // AI CIDR with a non-AI SNI that has its own overseas rule.
        let (tag, _) = sniffed_route(
            &p,
            dst("203.0.113.8"),
            &Sniff::Domain("static.cdn.example".into()),
            &hidden,
        )
        .unwrap();
        assert_eq!(tag.as_deref(), Some("ai"));
        // Explicit block still refuses.
        assert!(sniffed_route(
            &p,
            dst("203.0.113.8"),
            &Sniff::Domain("blocked.openai.com".into()),
            &hidden,
        )
        .is_none());
        // Non-AI SNI on a non-AI IP follows the domain rule.
        let (tag, _) = sniffed_route(
            &p,
            dst("8.8.8.8"),
            &Sniff::Domain("static.cdn.example".into()),
            &hidden,
        )
        .unwrap();
        assert_eq!(tag.as_deref(), Some("overseas"));
    }
}
