//! Session-layer routes (SESSION_PROTOCOL v0.4) behind the [`Dialer`] seam.
//!
//! A rule whose outbound tag names a `segue` route does not dial the target
//! through the engine. Instead it opens a resumable session to a node's
//! relay: every carrier is an engine stream (Reality / Hy2) to the relay's
//! loopback address on the node. A dropped carrier is replaced with RESUME,
//! so the app connection survives the outer tunnel dying.
//!
//! Which node: the configured exits (e.g. `la`, `ny`) each name a carrier
//! outbound and a relay. The exit choice is `Auto` (first exit in config
//! order whose carrier is up or not recently failed) or one named exit; a
//! session stays on the exit it was opened on (its state lives in that
//! relay), so a change applies to new sessions. An AI-class session
//! (`exit_class` [`EXIT_AI`]) does not follow that failover: under Auto it
//! pins one exit and may move only to another exit in the same
//! [`Exit::group`]. A named choice is the pin. If that exit (and its group)
//! is down the dial is refused, not sent to a different egress.
//!
//! Once an AI session is OPENED it dials one standby carrier to that same
//! exit, so a carrier loss promotes the spare with no new dial. The standby
//! is replaced after a backoff for the life of the session. A standby dial
//! failure or a standby death does not mark the exit failed and does not
//! count as a carrier loss. [`KernelDialer::with_standby_ai`] turns this
//! off (it is on by default). Other sessions do not dial a standby.
//!
//! The app gets success only after the relay answered OPENED, which it does
//! only once the site connect worked: a refused session (exit_denied,
//! home_unavailable, target_denied, ...) is a dial error, so SOCKS answers
//! with an error and nothing is ever retried direct.
//!
//! Kill switch (KILLSWITCH.md L1): carrier outcomes drive one [`KillSwitch`]
//! per exit, and a new flow asks [`KillSwitch::verdict`]. While that exit is
//! reconnecting or in error, a strict (AI) route is refused at once, except
//! the pinned fresh OPEN after UNKNOWN_SESSION and a route whose retry window
//! has elapsed with nothing backing off (that attempt is what brings the exit
//! back). Overseas is [`crate::killswitch::Protection::Wait`]: the SOCKS/TUN
//! front end holds TCP; a dial that is asked anyway still tries the OPEN.
//! A user disconnect (L5) refuses every proxied flow and ends the live sessions.
//!
//! Channel health (SESSION_PROTOCOL §3, §5.1): each exit that has sessions
//! keeps a control stream to its relay. A `STALL` from the relay (it sees
//! a session's downstream unacknowledged, B1) moves that session to a new
//! carrier with RESUME; a control stream that answers nothing for
//! `dead_after` (a blackhole that drops packets without closing anything)
//! moves every session of that exit. Without this a download-only session
//! has nothing unacknowledged upstream and would never notice the stall.
//!
//! UDP is never carried to a `home` role route or outbound, whatever the
//! UDP settings say (KERNEL_SPEC §5.4): [`KernelDialer::dial_udp`] is the
//! one place every UDP flow passes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use segue_routing::TargetAddr;
use segue_session::client::{
    ClientSession, CloseReason, DeviceTicket, Health as SessionHealth, OpenParams,
};
use segue_session::codec::{code, CtrlHello, Kind, SessionId, Target, VERSION};
use segue_session::dgram::DGRAM_MAX_BYTES;
use segue_session::driver::{
    run_client_ctl, run_client_standby, run_control_with, BoxCarrier, ClientCtl, Connector,
    ControlHint, ControlTiming, DgramCtl, DgramFlow, MoveHook, StandbyCtl, StandbyEvent,
};
use segue_session::pool::Pool;
use segue_session::quality::{Quality, QualityEvent, QualityTracker};
use segue_session::{MoveStats, RedundancyConfig};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;

mod choice;
pub use choice::AutoChoice;
mod ladder;
mod race;
mod warm;

use crate::dial::{Datagrams, DialError, Dialer};

mod stream;
use crate::killswitch::{
    protection_for_exit_class, Event, FlowPosture, HoldGuard, KillSwitch, Posture, Protection,
    Verdict, WAIT_CAP,
};
use crate::rules::Action;
pub use stream::SessionStream;

/// `exit_class` hints in OPEN (the relay classifies by itself).
pub const EXIT_OVERSEAS: u8 = 0;
pub const EXIT_AI: u8 = 1;

/// The process buffer budget (KERNEL_SPEC §6.3: one 8 MB pool of 4 KB
/// blocks for session receive/replay buffers, driver queues and the TUN
/// stack's TCP buffers).
pub const POOL_BYTES: usize = 8 << 20;

/// The pool every [`KernelDialer`] and the TUN stack
/// ([`crate::tun::TunStack::for_kernel`]) charge, so their buffers share
/// one bound instead of each having its own.
pub fn process_pool() -> Arc<Pool> {
    static POOL: std::sync::OnceLock<Arc<Pool>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| Pool::new(POOL_BYTES)).clone()
}
/// Maximum application bytes piggybacked into L5 `OPEN.first_data` (`0-RTT`).
/// Bounded so `Frame::Open` fits inside one `4 KiB` pool block alongside
/// headers/ticket while staying within `SendHalf`'s 4 KiB floor.
pub(crate) const MAX_OPEN_FIRST_DATA: usize = 3072;

/// Longest wait for OPENED (covers the session's own OPEN retries).
const OPEN_WAIT: Duration = Duration::from_secs(20);
/// Fresh sessions after an UNKNOWN_SESSION answer to an OPEN retry.
const FRESH_OPENS: u32 = 2;
/// After this long since the last failed carrier connect, a strict route
/// may try again (the next carrier attempt decides the posture), and Auto
/// may pick that exit again.
pub const STRICT_RETRY_AFTER: Duration = Duration::from_secs(3);
const CARRIER_TIMEOUT: Duration = Duration::from_secs(10);

/// One node the sessions can anchor at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    /// `la`, `ny`, ... (what the UI shows and `set_exit` takes).
    pub name: String,
    /// Engine outbound that carries the session.
    pub carrier: String,
    /// Optional separate engine outbound for background standby dials.
    pub redundant_carrier: Option<String>,
    /// Optional engine UDP outbound tags (`<= 2`) used for `S1–S4` datagram
    /// acceleration; when empty and `dgram_relay` is set, uses `carrier`.
    pub dgram_carriers: Vec<String>,
    /// Optional relay UDP accelerator endpoint (`dgram_listen`).
    pub dgram_relay: Option<SocketAddr>,
    /// Engine outbounds to the same node, in fallback order after
    /// `carrier` (the carrier ladder): every one reaches the same relay, so a
    /// session moves between them with RESUME.
    pub fallbacks: Vec<String>,
    /// Relay address as the carrier's server sees it.
    pub relay: SocketAddr,
    /// Node id sent as `anchor_node_id`.
    pub node_id: u64,
    /// Exits that share an egress identity. Empty means this exit is its
    /// own group ([`Exit::group`]): an AI flow pinned here never moves to
    /// another exit.
    pub egress_group: String,
}

impl Exit {
    /// `carrier` then `fallbacks`: the exit's carrier ladder, best first.
    pub fn rungs(&self) -> Vec<String> {
        std::iter::once(self.carrier.clone())
            .chain(self.fallbacks.iter().cloned())
            .collect()
    }

    /// The egress identity AI flows may move inside. Absent in config
    /// (empty here) means the exit's own name.
    pub fn group(&self) -> &str {
        if self.egress_group.is_empty() {
            &self.name
        } else {
            &self.egress_group
        }
    }
}

#[derive(Clone)]
pub struct SegueRoute {
    pub ticket: DeviceTicket,
    pub exit_class: u8,
}

/// One device credential per dialer. [`KernelDialer::renew_ticket`] swaps in
/// a renewed ticket for the same device; another device needs another dialer,
/// with its own control streams and revocation state.
///
/// Instead of a mutable map of `SegueRoute` values, pass `config.segue` from
/// `KernelConfig` directly, or construct the routes from one device ticket:
///
/// ```
/// use segue_kernel::session::{SegueRoutes, EXIT_AI, EXIT_OVERSEAS};
/// # let ticket = b"example".to_vec();
/// let routes = SegueRoutes::new(ticket, [
///     ("ai".into(), EXIT_AI), ("ov".into(), EXIT_OVERSEAS),
/// ]);
/// # assert!(routes["ai"].ticket.ptr_eq(&routes["ov"].ticket));
/// ```
/// Pass `routes` as the third argument to [`KernelDialer::new`]. For a dialer
/// without session routes use `SegueRoutes::default()`.
#[derive(Clone, Debug, Default)]
pub struct SegueRoutes(BTreeMap<String, SegueRoute>);

impl SegueRoutes {
    pub fn new(ticket: Vec<u8>, classes: impl IntoIterator<Item = (String, u8)>) -> Self {
        let ticket = DeviceTicket::from(ticket);
        Self(
            classes
                .into_iter()
                .map(|(tag, exit_class)| {
                    (
                        tag,
                        SegueRoute {
                            ticket: ticket.clone(),
                            exit_class,
                        },
                    )
                })
                .collect(),
        )
    }
}

impl std::ops::Deref for SegueRoutes {
    type Target = BTreeMap<String, SegueRoute>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Debug for SegueRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegueRoute")
            .field("ticket", &"<redacted>")
            .field("exit_class", &self.exit_class)
            .finish()
    }
}

/// The user's exit selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitChoice {
    Auto,
    Named(String),
}

impl ExitChoice {
    pub fn name(&self) -> &str {
        match self {
            Self::Auto => "auto",
            Self::Named(n) => n,
        }
    }
}

#[derive(Clone, Debug)]
struct Health {
    ks: KillSwitch,
    posture_notify: Arc<Notify>,
    /// Dials that started before the last rebind cannot report on this path.
    network: u64,
    last_fail: Option<Instant>,
    /// The exit was judged down on session evidence (r9 F5) and no
    /// session has had a valid answer since. A carrier connect alone does
    /// not clear it: the outer tunnel can come up while session frames
    /// are black-holed. Cleared by [`SessionHealth::Up`] (OPENED, or data
    /// moving end to end).
    unproven: bool,
    /// The last word on this exit was a refusal ([`refusal_fails_exit`]):
    /// the relay answers, but does not serve this device's sessions, so
    /// its answer to a CTRL_HELLO clears nothing. The refusal's code.
    refused: Option<u8>,
    /// Every live session on this exit, by reporter id: its own health,
    /// apart from its recovery budget (r10 N6).
    sessions: HashMap<u64, SessionMark>,
    /// Measured path quality (RTT, replay loss, stalls) for the exit
    /// choice (see [`crate::session::ExitChoice`] and [`Quality`]).
    quality: QualityTracker,
    /// Which of the exit's carriers new dials use ([`ladder`]).
    ladder: ladder::Ladder,
    /// Times [`mark_failed`] ran for this exit. Test-only: production
    /// posture cannot tell one failure from two once the exit is `Error`.
    #[cfg(test)]
    fail_marks: u32,
}

/// One session's latest health on its exit.
#[derive(Clone, Copy, Debug, Default)]
struct SessionMark {
    /// Its last report was a failure: it is redialling.
    failing: bool,
    /// When it last proved the path (OPENED, or data moving end to end).
    ok_at: Option<Instant>,
    /// When bytes from the relay last arrived on its carrier without
    /// moving data end to end ([`SessionHealth::Alive`], r11 R4): part of
    /// a large frame on a slow path, a keepalive ACK during an upload.
    alive_at: Option<Instant>,
}

/// A session's proof of the path counts this long for its exit (it is
/// refreshed every [`segue_session::client::HEALTH_REFRESH`] while data
/// moves): another session's failure within it does not take the exit
/// down (r10 N6).
pub const PROOF_FRESH: Duration = Duration::from_secs(5);

impl Health {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_notify(Arc::new(Notify::new()))
    }

    fn with_notify(posture_notify: Arc<Notify>) -> Self {
        Self {
            ks: KillSwitch::new(),
            posture_notify,
            network: 0,
            last_fail: None,
            unproven: false,
            refused: None,
            sessions: HashMap::new(),
            quality: QualityTracker::new(),
            ladder: ladder::Ladder::new(1),
            #[cfg(test)]
            fail_marks: 0,
        }
    }

    fn ks_event(&mut self, ev: Event) {
        self.ks.on_event(ev);
        self.posture_notify.notify_waiters();
    }

    fn recently_failed(&self) -> bool {
        self.last_fail
            .is_some_and(|t| t.elapsed() < STRICT_RETRY_AFTER)
    }

    /// Live sessions whose last report was a failure.
    fn failing(&self) -> usize {
        self.sessions.values().filter(|m| m.failing).count()
    }

    /// Unproven by sessions that are gone, not by a refusal: nothing left
    /// here will prove it (a live failing session redials and does).
    fn orphaned(&self) -> bool {
        self.unproven && self.refused.is_none() && self.failing() == 0
    }

    /// A live session, not failing, proved the path or showed it alive
    /// (bytes arriving, r11 R4) within [`PROOF_FRESH`].
    fn proven(&self, now: Instant) -> bool {
        let fresh = |t: Option<Instant>| t.is_some_and(|t| now.duration_since(t) < PROOF_FRESH);
        self.sessions
            .values()
            .any(|m| !m.failing && (fresh(m.ok_at) || fresh(m.alive_at)))
    }
}

struct State {
    user_off: bool,
    /// The relay revoked this device (REVOKED on a control stream, r5
    /// N10): the code. Every session was reset locally and new ones are
    /// refused until the user connects again.
    revoked: Option<u8>,
    /// None: Auto; Some(i): exits[i].
    choice: Option<usize>,
    /// Bumped whenever the user changes `choice` (r11 R5): a fresh
    /// session pinned to the exit of an earlier attempt keeps the pin
    /// only while this is unchanged. The AI pin is updated in the same
    /// assignment: a named exit becomes the pin, Auto clears it so the
    /// next AI flow pins whatever Auto selects then.
    choice_gen: u64,
    /// Exit index the AI class is stuck to under Auto. `None` until the
    /// first AI flow, and after the user switches back to Auto.
    ai_pin: Option<usize>,
    health: Vec<Health>,
    /// The quality-based `Auto` choice and its hysteresis (see
    /// [`crate::session::choice`]).
    auto: AutoChoice,
}

impl State {
    /// The watch version catches an off/on pair even when the final value
    /// is unchanged. Check under the state lock before publishing a dial.
    fn check_connection(&self, off: &watch::Receiver<bool>) -> std::io::Result<()> {
        if self.user_off || self.revoked.is_some() || off.has_changed().unwrap_or(true) {
            return Err(std::io::Error::other("connection ended"));
        }
        Ok(())
    }

    fn revoke(&mut self, c: u8, revoked: &watch::Sender<Option<u8>>, warm: &[Arc<warm::Warm>]) {
        self.revoked = Some(c);
        revoked.send_replace(Some(c));
        // A failed refill can leave a probe parked without a watcher.
        for w in warm {
            w.reset();
        }
    }

    /// Exit for a new session. A named choice is that exit. Under Auto,
    /// the quality-based choice ([`AutoChoice`]) decides among the exits
    /// that are up, preferring lower loss then lower RTT with hysteresis;
    /// when none is up, the old fallback order applies (first not
    /// recently failed, else the one that failed longest ago).
    fn pick(&mut self) -> usize {
        if let Some(i) = self.choice {
            return i;
        }
        let up: Vec<bool> = self
            .health
            .iter()
            .map(|h| h.ks.posture() == Posture::Connected)
            .collect();
        if up.iter().any(|&u| u) {
            let quality: Vec<Quality> = self.health.iter().map(|h| h.quality.snapshot()).collect();
            if let Some(i) = self.auto.observe(&up, &quality) {
                return i;
            }
        }
        if let Some(i) = self.health.iter().position(|h| !h.recently_failed()) {
            return i;
        }
        // All failed recently: the one that failed longest ago.
        (0..self.health.len())
            .min_by_key(|&i| self.health[i].last_fail)
            .unwrap_or(0)
    }

    /// Exit for an AI-class session.
    ///
    /// A named choice is that exit, even when it is down (the caller then
    /// refuses; this does not shop for another). Under Auto the first call
    /// pins [`Self::pick`]'s exit and later calls stay there. A down pin may
    /// move only to an exit whose [`Exit::group`] is the same and that is
    /// up. If none is, the pin is returned unchanged so the strict verdict
    /// refuses on it instead of opening on a different egress.
    fn pick_ai(&mut self, groups: &[String]) -> usize {
        if let Some(i) = self.choice {
            self.ai_pin = Some(i);
            return i;
        }
        if let Some(i) = self.ai_pin {
            if self.ai_up(i) {
                return i;
            }
            let group = groups.get(i).map(String::as_str).unwrap_or("");
            let moved = (0..self.health.len()).find(|&j| {
                j != i && groups.get(j).map(String::as_str) == Some(group) && self.ai_up(j)
            });
            if let Some(j) = moved {
                self.ai_pin = Some(j);
                return j;
            }
            return i;
        }
        let i = self.pick();
        self.ai_pin = Some(i);
        i
    }

    /// Connected, and not waiting on a session answer that never came.
    fn ai_up(&self, i: usize) -> bool {
        let h = &self.health[i];
        h.ks.posture() == Posture::Connected && !h.unproven
    }

    fn posture(&mut self) -> Posture {
        if self.user_off {
            return Posture::Disconnected;
        }
        if self.revoked.is_some() {
            return Posture::Error;
        }
        let i = self.pick();
        match self.health.get(i) {
            Some(h) => h.ks.posture(),
            None => Posture::Connecting,
        }
    }
}

/// One exit's control stream and the sessions it can hint.
#[derive(Default)]
struct Channel {
    /// Bumped when the channel is judged dead: every session reattaches.
    epoch: Arc<watch::Sender<u64>>,
    /// Live sessions on this exit, for `STALL` hints.
    sessions: Arc<Mutex<HashMap<SessionId, mpsc::UnboundedSender<u32>>>>,
    task: Mutex<Option<JoinHandle<()>>>,
    /// The relay refused this exit's CTRL_HELLO for good (r11 R3): the
    /// code. The control stream is not restarted until the user connects
    /// again (new credentials); sessions on the exit run without hints.
    rejected: Arc<Mutex<Option<u8>>>,
}

impl Channel {
    fn stop(&self) {
        if let Some(h) = self.task.lock().unwrap().take() {
            h.abort();
        }
    }
}

/// One exit's measured path quality, for the control API.
#[derive(Clone, Debug, PartialEq)]
pub struct ExitQuality {
    pub name: String,
    pub quality: Quality,
    /// The carrier new dials use: its index in [`Exit::rungs`].
    pub rung: usize,
    /// That carrier's kind ([`crate::config::carrier_kind`]): a fixed code.
    pub carrier_kind: &'static str,
    /// Times the exit moved down its carrier ladder.
    pub fallbacks: u64,
    /// Times it climbed back after probes.
    pub recoveries: u64,
}

/// Snapshot for the control API.
#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    pub posture: Posture,
    pub choice: ExitChoice,
    /// The exit new sessions use now (None: no exits configured).
    pub current_exit: Option<String>,
    pub exits: Vec<String>,
    /// Per exit, same order as `exits`: measured RTT, loss and stalls.
    pub quality: Vec<ExitQuality>,
    /// Set when the relay revoked this device: its code.
    pub revoked: Option<u8>,
    /// Exits whose relay refused the control stream for good, with the
    /// `REJECT` code (r11 R3: `version` after a mixed-version deploy,
    /// or refused credentials).
    pub control_refused: Vec<(String, u8)>,
}

/// Engine outbounds plus session routes.
pub struct KernelDialer {
    engine: Arc<dyn Dialer>,
    exits: Vec<Exit>,
    routes: SegueRoutes,
    /// Tags with the `home` role: never carry UDP.
    home: BTreeSet<String>,
    pool: Arc<Pool>,
    state: Arc<Mutex<State>>,
    /// true while the user has Segue off; live sessions watch it.
    off: watch::Sender<bool>,
    /// Some(code) once the relay revoked this device; live sessions reset
    /// with that code.
    revoked: Arc<watch::Sender<Option<u8>>>,
    /// Per exit, same order as `exits`.
    channels: Vec<Channel>,
    control: ControlTiming,
    /// Session timing and limits (validated: [`Self::with_session_config`]).
    session_cfg: segue_session::Config,
    /// TCP flows currently held in [`crate::killswitch::Verdict::Wait`].
    holds: Arc<AtomicUsize>,
    /// A held flow is dialling as the pilot ([`crate::killswitch::wait_or_pilot`]).
    pilot: Arc<AtomicBool>,
    /// Carrier races that started a second dial to the same exit.
    pub(crate) race_second_started: Arc<AtomicU64>,
    /// Carrier races whose second dial finished first.
    pub(crate) race_second_won: Arc<AtomicU64>,
    /// A finished spare carrier from a lost race. `None` drops it: a dial
    /// still in flight is cancelled, and a stream the dial already produced
    /// is dropped. A later change can install a sender to park that stream
    /// as a warm carrier.
    spare: Option<mpsc::Sender<BoxCarrier>>,
    /// Per exit, same order as `exits`: a carrier dialed ahead
    /// ([`warm`]). Used only when `warm_carrier` is on.
    warm: Vec<Arc<warm::Warm>>,
    warm_carrier: bool,
    /// Outbound tag -> carrier kind code, for the control API.
    carrier_kinds: BTreeMap<String, &'static str>,
    /// AI sessions keep a standby carrier. Default on.
    standby_ai: bool,
    /// Standby dials started (one per dial, not per raced attempt).
    pub(crate) standby_dials: Arc<AtomicU64>,
    /// Standby carriers that reached `REDUNDANT_OK`.
    pub(crate) standby_bound: Arc<AtomicU64>,
    /// Times a standby was promoted to the current carrier.
    pub(crate) standby_promotions: Arc<AtomicU64>,
    /// Stall swaps: the spare became current and the old carrier stayed bound.
    pub(crate) standby_swaps: Arc<AtomicU64>,
    /// Standby dials that failed, or spares that died without promotion.
    pub(crate) standby_lost: Arc<AtomicU64>,
    /// Test hook: standby dials fail before touching the engine.
    standby_fail: Arc<AtomicBool>,
    /// Sum of each session's [`MoveStats`], updated as the counters change.
    move_counters: Arc<MoveCounters>,
    posture_notify: Arc<Notify>,
}

/// Dialer-level sums of [`MoveStats`]. One session's snapshot is diffed
/// against the previous one that session reported, then added here.
struct MoveCounters {
    stall: AtomicU64,
    hold: AtomicU64,
    relay_stall: AtomicU64,
    closed: AtomicU64,
    io: AtomicU64,
    reject: AtomicU64,
    attach: AtomicU64,
    swaps: AtomicU64,
    promotions: AtomicU64,
    resumes: AtomicU64,
    bytes_replayed: AtomicU64,
    recovery_us_sum: AtomicU64,
    recovery_us_max: AtomicU64,
    recoveries: AtomicU64,
}

fn add_move(atom: &AtomicU64, now: u64, was: u64) {
    let d = now.saturating_sub(was);
    if d > 0 {
        atom.fetch_add(d, std::sync::atomic::Ordering::Relaxed);
    }
}

fn apply_move_delta(c: &MoveCounters, snap: &MoveStats, prev: &MoveStats) {
    add_move(&c.stall, snap.stall, prev.stall);
    add_move(&c.hold, snap.hold, prev.hold);
    add_move(&c.relay_stall, snap.relay_stall, prev.relay_stall);
    add_move(&c.closed, snap.closed, prev.closed);
    add_move(&c.io, snap.io, prev.io);
    add_move(&c.reject, snap.reject, prev.reject);
    add_move(&c.attach, snap.attach, prev.attach);
    add_move(&c.swaps, snap.swaps, prev.swaps);
    add_move(&c.promotions, snap.promotions, prev.promotions);
    add_move(&c.resumes, snap.resumes, prev.resumes);
    add_move(&c.bytes_replayed, snap.bytes_replayed, prev.bytes_replayed);
    add_move(
        &c.recovery_us_sum,
        snap.recovery_us_sum,
        prev.recovery_us_sum,
    );
    add_move(&c.recoveries, snap.recoveries, prev.recoveries);
    if snap.recovery_us_max > prev.recovery_us_max {
        let _ = c
            .recovery_us_max
            .fetch_max(snap.recovery_us_max, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for KernelDialer {
    fn drop(&mut self) {
        for c in &self.channels {
            c.stop();
        }
    }
}

impl KernelDialer {
    pub fn new(
        engine: Arc<dyn Dialer>,
        exits: Vec<Exit>,
        routes: SegueRoutes,
        home: BTreeSet<String>,
    ) -> Self {
        let exits_len = exits.len();
        let posture_notify = Arc::new(Notify::new());
        let health = exits
            .iter()
            .map(|e| {
                let mut h = Health::with_notify(posture_notify.clone());
                h.ladder = ladder::Ladder::new(e.rungs().len());
                h
            })
            .collect();
        Self {
            engine,
            exits,
            routes,
            home,
            pool: process_pool(),
            state: Arc::new(Mutex::new(State {
                user_off: false,
                revoked: None,
                choice: None,
                choice_gen: 0,
                ai_pin: None,
                health,
                auto: AutoChoice::default(),
            })),
            off: watch::channel(false).0,
            revoked: Arc::new(watch::channel(None).0),
            channels: (0..exits_len).map(|_| Channel::default()).collect(),
            control: ControlTiming::default(),
            session_cfg: segue_session::Config::default(),
            holds: Arc::new(AtomicUsize::new(0)),
            pilot: Arc::new(AtomicBool::new(false)),
            race_second_started: Arc::new(AtomicU64::new(0)),
            race_second_won: Arc::new(AtomicU64::new(0)),
            spare: None,
            warm: (0..exits_len).map(|_| Arc::default()).collect(),
            warm_carrier: false,
            carrier_kinds: BTreeMap::new(),
            standby_ai: true,
            standby_dials: Arc::new(AtomicU64::new(0)),
            standby_bound: Arc::new(AtomicU64::new(0)),
            standby_promotions: Arc::new(AtomicU64::new(0)),
            standby_swaps: Arc::new(AtomicU64::new(0)),
            standby_lost: Arc::new(AtomicU64::new(0)),
            standby_fail: Arc::new(AtomicBool::new(false)),
            move_counters: Arc::new(MoveCounters {
                stall: AtomicU64::new(0),
                hold: AtomicU64::new(0),
                relay_stall: AtomicU64::new(0),
                closed: AtomicU64::new(0),
                io: AtomicU64::new(0),
                reject: AtomicU64::new(0),
                attach: AtomicU64::new(0),
                swaps: AtomicU64::new(0),
                promotions: AtomicU64::new(0),
                resumes: AtomicU64::new(0),
                bytes_replayed: AtomicU64::new(0),
                recovery_us_sum: AtomicU64::new(0),
                recovery_us_max: AtomicU64::new(0),
                recoveries: AtomicU64::new(0),
            }),
            posture_notify,
        }
    }

    /// AI sessions (`exit_class` [`EXIT_AI`]) keep a standby carrier when
    /// `on`. Default is on. Other sessions never dial one.
    pub fn with_standby_ai(mut self, on: bool) -> Self {
        self.standby_ai = on;
        self
    }

    /// Keep one carrier dialed ahead per exit while it is in use, so a new
    /// session or RESUME skips the carrier's TCP and TLS handshakes. Off by
    /// default; the kernel binary turns it on.
    pub fn with_warm_carrier(mut self, on: bool) -> Self {
        self.warm_carrier = on;
        self
    }

    /// Outbound tag -> carrier kind code ([`crate::config::carrier_kind`]),
    /// reported per exit by [`Self::status`].
    pub fn with_carrier_kinds(mut self, kinds: BTreeMap<String, &'static str>) -> Self {
        self.carrier_kinds = kinds;
        self
    }

    /// Override Stage 2 small-frame redundancy configuration on new sessions.
    pub fn with_redundancy(mut self, redundancy: RedundancyConfig) -> Self {
        self.session_cfg.redundancy = redundancy;
        self
    }

    /// Standby dials started since this dialer was built. One per dial, not
    /// per raced attempt.
    pub fn standby_dials(&self) -> u64 {
        self.standby_dials
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Standby carriers that reached `REDUNDANT_OK`.
    pub fn standby_bound(&self) -> u64 {
        self.standby_bound
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Times a standby became the current carrier, including stall swaps.
    pub fn standby_promotions(&self) -> u64 {
        self.standby_promotions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Sum of move counters from sessions this dialer has run.
    /// Relay-only fields (`t_live`, `stall_hints`) stay zero: those are
    /// counted on the relay, not here.
    pub fn move_stats(&self) -> MoveStats {
        let c = &self.move_counters;
        let load = |a: &AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
        MoveStats {
            stall: load(&c.stall),
            hold: load(&c.hold),
            relay_stall: load(&c.relay_stall),
            closed: load(&c.closed),
            io: load(&c.io),
            reject: load(&c.reject),
            attach: load(&c.attach),
            swaps: load(&c.swaps),
            promotions: load(&c.promotions),
            resumes: load(&c.resumes),
            bytes_replayed: load(&c.bytes_replayed),
            recovery_us_sum: load(&c.recovery_us_sum),
            recovery_us_max: load(&c.recovery_us_max),
            recoveries: load(&c.recoveries),
            t_live: 0,
            stall_hints: 0,
        }
    }

    /// Hook passed to each session. Diffs that session's snapshots so two
    /// sessions on this dialer do not overwrite each other.
    fn move_hook(&self) -> MoveHook {
        let counters = Arc::clone(&self.move_counters);
        let last = Mutex::new(MoveStats::default());
        Arc::new(move |snap| {
            let mut prev = last.lock().unwrap_or_else(|e| e.into_inner());
            apply_move_delta(&counters, &snap, &prev);
            *prev = snap;
        })
    }

    /// Stall swaps. A hard loss that promotes the spare is a promotion and
    /// not a swap.
    pub fn standby_swaps(&self) -> u64 {
        self.standby_swaps
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_standby_ai(&mut self, on: bool) {
        self.standby_ai = on;
    }

    /// Test hook: standby dials fail immediately and report nothing.
    #[cfg(test)]
    pub(crate) fn fail_standby_dials(&self, on: bool) {
        self.standby_fail
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Use `cfg` for new sessions. Refused when the client timing is one
    /// the protocol cannot honour (r10 N3: a `t_stall` below
    /// [`segue_session::MIN_CLIENT_STALL`] would be floored by the relay
    /// and the client would take live carriers for stalled ones).
    pub fn with_session_config(mut self, cfg: segue_session::Config) -> Result<Self, DialError> {
        cfg.timing
            .validate_client()
            .map_err(|e| DialError(format!("session config: {e}")))?;
        self.session_cfg = cfg;
        Ok(self)
    }

    /// Charge sessions to `pool` instead of [`process_pool`].
    pub fn with_pool(mut self, pool: Arc<Pool>) -> Self {
        self.pool = pool;
        self
    }

    pub fn pool(&self) -> &Arc<Pool> {
        &self.pool
    }

    /// Control stream PING period and dead-channel threshold.
    pub fn with_control_timing(mut self, t: ControlTiming) -> Self {
        self.control = t;
        self
    }

    /// Start exit `i`'s control stream unless it is running.
    fn ensure_channel(
        &self,
        i: usize,
        ticket: &DeviceTicket,
        off: &watch::Receiver<bool>,
    ) -> Result<(), DialError> {
        let st = self.state.lock().unwrap();
        st.check_connection(off)
            .map_err(|e| DialError(e.to_string()))?;
        let ch = &self.channels[i];
        let mut task = ch.task.lock().unwrap();
        if task.as_ref().is_some_and(|h| !h.is_finished()) || ch.rejected.lock().unwrap().is_some()
        {
            return Ok(());
        }
        let ticket = ticket.clone();
        let node_id = self.exits[i].node_id;
        let hello = move || CtrlHello {
            version: VERSION,
            ticket: ticket.get().to_vec(),
            held_anchors: vec![node_id],
        };
        let connect = self.connector(i);
        let timing = self.control.clone();
        let network = st.health[i].network;
        let epoch = ch.epoch.clone();
        let sessions = ch.sessions.clone();
        let sessions_idle = ch.sessions.clone();
        let name = self.exits[i].name.clone();
        let state = self.state.clone();
        let revoked = self.revoked.clone();
        let mut cancelled = revoked.subscribe();
        let off = off.clone();
        let warm = self.warm.clone();
        let rejected = ch.rejected.clone();
        *task = Some(tokio::spawn(async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let hints = async move {
                while let Some(h) = rx.recv().await {
                    #[cfg(test)]
                    tests::BEFORE_HINT.with(|f| {
                        if let Some(run) = f.borrow_mut().as_mut() {
                            run(&h);
                        }
                    });
                    let mut st = state.lock().unwrap();
                    if st.check_connection(&off).is_err() {
                        return;
                    }
                    // A rebind aborts the task, but cannot interrupt a hint
                    // already waiting for the lock. Credentials outlive paths.
                    if st.health[i].network != network
                        && matches!(h, ControlHint::Rtt(_) | ControlHint::Dead)
                    {
                        continue;
                    }
                    match h {
                        ControlHint::Stall {
                            session_id,
                            attach_gen,
                        } => {
                            if let Some(s) = sessions.lock().unwrap().get(&session_id) {
                                let _ = s.send(attach_gen);
                            }
                        }
                        ControlHint::Dead => {
                            eprintln!("segue-kernel: exit {name}: channel dead, resuming sessions");
                            epoch.send_modify(|e| *e += 1);
                        }
                        // A control PING/PONG round trip: the exit's RTT
                        // sample for the quality-based exit choice.
                        ControlHint::Rtt(rtt) => {
                            st.health[i].quality.on_rtt(rtt);
                        }
                        // The relay resets the sessions too, but its RSTs
                        // ride the data carriers, which may be dead while
                        // this stream works: reset every session locally and
                        // refuse new ones (r5 N10).
                        ControlHint::Revoked(c) | ControlHint::Rejected(c) => {
                            if matches!(h, ControlHint::Rejected(_)) {
                                eprintln!("segue-kernel: exit {name}: control stream refused (code {c}), not retried");
                                *rejected.lock().unwrap() = Some(c);
                                if c != code::REVOKED {
                                    return;
                                }
                            }
                            eprintln!("segue-kernel: exit {name}: device revoked (code {c})");
                            st.revoke(c, &revoked, &warm);
                            return;
                        }
                    }
                }
            };
            let idle_check = timing.ping_every;
            let idle = {
                let sessions = sessions_idle;
                async move {
                    loop {
                        tokio::time::sleep(idle_check).await;
                        if sessions.lock().unwrap().is_empty() {
                            return;
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                _ = cancelled.changed() => {}
                _ = async { tokio::join!(run_control_with(connect, hello, timing, tx), hints) } => {}
                // No sessions on this exit: no control stream (no idle wake-ups).
                _ = idle => {}
            }
        }));
        Ok(())
    }

    pub fn posture(&self) -> Posture {
        self.state.lock().unwrap().posture()
    }

    pub fn status(&self) -> Status {
        let mut st = self.state.lock().unwrap();
        let choice = match st.choice {
            None => ExitChoice::Auto,
            Some(i) => ExitChoice::Named(self.exits[i].name.clone()),
        };
        let posture = st.posture();
        let current = (!self.exits.is_empty()).then(|| st.pick());
        let quality: Vec<ExitQuality> = self
            .exits
            .iter()
            .zip(&st.health)
            .map(|(e, h)| {
                let rung = h.ladder.current();
                ExitQuality {
                    name: e.name.clone(),
                    quality: h.quality.snapshot(),
                    rung,
                    carrier_kind: e
                        .rungs()
                        .get(rung)
                        .and_then(|t| self.carrier_kinds.get(t).copied())
                        .unwrap_or("other"),
                    fallbacks: h.ladder.fallbacks,
                    recoveries: h.ladder.recoveries,
                }
            })
            .collect();
        Status {
            posture,
            choice,
            current_exit: current.map(|i| self.exits[i].name.clone()),
            exits: self.exits.iter().map(|e| e.name.clone()).collect(),
            quality,
            revoked: st.revoked,
            control_refused: self
                .exits
                .iter()
                .zip(&self.channels)
                .filter_map(|(e, c)| Some((e.name.clone(), (*c.rejected.lock().unwrap())?)))
                .collect(),
        }
    }

    /// Select the exit for new sessions (`auto` or a configured name).
    pub fn set_exit(&self, name: &str) -> Result<(), DialError> {
        let choice = if name == "auto" {
            None
        } else {
            Some(
                self.exits
                    .iter()
                    .position(|e| e.name == name)
                    .ok_or_else(|| DialError(format!("unknown exit {name:?}")))?,
            )
        };
        let mut st = self.state.lock().unwrap();
        if st.choice != choice {
            st.choice = choice;
            st.choice_gen += 1;
            // The user changed exit. Named: AI follows that exit now.
            // Auto: drop the pin; the next AI flow pins the exit Auto
            // is on at that moment, and sticks to its egress group.
            st.ai_pin = choice;
        }
        Ok(())
    }

    /// Lab / tests: put `name` in `group` (AI may move to other exits in it).
    #[cfg(test)]
    pub(crate) fn set_egress_group(&mut self, name: &str, group: &str) -> Result<(), DialError> {
        let exit = self
            .exits
            .iter_mut()
            .find(|e| e.name == name)
            .ok_or_else(|| DialError(format!("unknown exit {name:?}")))?;
        exit.egress_group = group.to_string();
        Ok(())
    }

    /// User turned Segue on (L5).
    pub fn connect(&self) {
        let mut st = self.state.lock().unwrap();
        if !st.user_off {
            // Already on: keep what the kill switch knows.
            return;
        }
        st.user_off = false;
        // A new start (fresh credentials): the relay judges them again.
        st.revoked = None;
        self.revoked.send_replace(None);
        for c in &self.channels {
            *c.rejected.lock().unwrap() = None;
        }
        for h in &mut st.health {
            h.ks_event(Event::UserConnect);
            h.last_fail = None;
            h.unproven = false;
            h.refused = None;
        }
        self.off.send_replace(false);
    }

    /// Present `ticket` from now on, without closing anything: live sessions
    /// and control streams keep running and send it on their next RESUME or
    /// CTRL_HELLO. Refused unless both tickets name the same device, since a
    /// session belongs to the device that opened it.
    ///
    /// What the old ticket got refused for is forgotten, so the next probe
    /// can prove the exit again. A revoked device stays revoked.
    pub fn renew_ticket(&self, ticket: Vec<u8>) -> Result<(), DialError> {
        let Some(route) = self.routes.values().next() else {
            return Err(DialError("no session routes".into()));
        };
        let current = route.ticket.get();
        if *current == *ticket {
            return Ok(());
        }
        let same_device =
            ticket_device(&ticket).is_some_and(|d| ticket_device(&current) == Some(d));
        if !same_device {
            return Err(DialError("the ticket is not for this device".into()));
        }
        let mut st = self.state.lock().unwrap();
        route.ticket.set(ticket);
        for h in &mut st.health {
            if h.refused.is_some_and(ticket_refusal) {
                h.refused = None;
            }
        }
        for c in &self.channels {
            let mut rejected = c.rejected.lock().unwrap();
            if rejected.is_some_and(ticket_refusal) {
                *rejected = None;
            }
        }
        drop(st);
        self.reopen_channels(&self.off.subscribe());
        Ok(())
    }

    /// Start the control stream of every exit that has sessions and no
    /// running stream.
    fn reopen_channels(&self, off: &watch::Receiver<bool>) {
        let Some(route) = self.routes.values().next() else {
            return;
        };
        for (i, ch) in self.channels.iter().enumerate() {
            if ch.sessions.lock().unwrap().is_empty() {
                continue;
            }
            if self.ensure_channel(i, &route.ticket, off).is_err() {
                return;
            }
        }
    }

    /// User turned Segue off (L5): new proxied flows are refused and live
    /// sessions end.
    pub fn disconnect(&self) {
        let mut st = self.state.lock().unwrap();
        st.user_off = true;
        for h in &mut st.health {
            h.ks_event(Event::UserDisconnect);
            h.sessions.clear();
            h.ladder.probing = false;
            h.ladder.on_probe(None);
        }
        self.off.send_replace(true);
        for w in &self.warm {
            w.reset();
        }
        for c in &self.channels {
            c.stop();
            c.sessions.lock().unwrap().clear();
        }
    }

    /// Whether any exit currently has a live session attached or reattaching.
    pub fn has_live_sessions(&self) -> bool {
        self.channels
            .iter()
            .any(|c| !c.sessions.lock().unwrap().is_empty())
    }

    /// Whether the dialer wants a background recovery probe after an OS route
    /// change or wake from sleep.
    pub fn needs_recovery_probe(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        !st.user_off && st.revoked.is_none() && st.posture() != Posture::Connected
    }

    /// The OS physical route changed or the machine woke from sleep onto an
    /// active route. Rebinds UDP/QUIC/WireGuard carriers, clears failure
    /// markers recorded on the previous network, restarts exit control streams
    /// on the new interface, and moves every live session to a fresh carrier
    /// with `RESUME`. AI exit pinning (`ai_pin`) is preserved.
    pub fn on_network_change(&self) {
        let off = self.off.subscribe();
        self.engine.on_network_change();
        {
            let mut st = self.state.lock().unwrap();
            if st.check_connection(&off).is_err() {
                return;
            }
            // A carrier parked on the old path may not have noticed it is gone.
            for w in &self.warm {
                w.discard();
            }
            for ch in &self.channels {
                ch.stop();
                ch.epoch.send_modify(|e| *e = e.wrapping_add(1));
            }
            for h in &mut st.health {
                h.network = h.network.wrapping_add(1);
                // A recovery streak must be earned entirely on the new path.
                h.ladder.on_probe(None);
                h.last_fail = None;
                h.unproven = false;
                h.refused = None;
                for m in h.sessions.values_mut() {
                    m.failing = false;
                }
            }
        }
        self.reopen_channels(&off);
    }

    /// Try a carrier to the current exit now, so the posture reflects
    /// reality before any flow arrives (after connect / set_exit). Under
    /// Auto, a failed exit moves the pick on, so each exit is tried once.
    pub async fn probe(&self) -> Result<(), DialError> {
        let mut off = self.off.subscribe();
        let mut revoked = self.revoked.subscribe();
        let mut last = DialError("no exits configured".into());
        for _ in 0..self.exits.len() {
            let (i, auto) = {
                let mut st = self.state.lock().unwrap();
                if st.user_off {
                    return Err(DialError("disconnected".into()));
                }
                if let Some(c) = st.revoked {
                    return Err(DialError(format!("device revoked (code {c})")));
                }
                (st.pick(), st.choice.is_none())
            };
            let network = self.warm[i].network();
            let result = tokio::select! {
                biased;
                _ = off.changed() => return Err(DialError("disconnected".into())),
                _ = revoked.changed() => return Err(DialError("device revoked".into())),
                result = (self.connector(i))() => result,
            };
            match result {
                Ok(carrier) => {
                    let orphaned = {
                        let st = self.state.lock().unwrap();
                        if st.check_connection(&off).is_err() {
                            return Err(DialError("probe cancelled".into()));
                        }
                        st.health[i].orphaned()
                    };
                    if orphaned {
                        match self.prove(i, carrier, &off).await {
                            Ok(()) => return Ok(()),
                            Err(e) => last = e,
                        }
                        if !auto {
                            break;
                        }
                        continue;
                    }
                    let st = self.state.lock().unwrap();
                    if st.check_connection(&off).is_err() {
                        return Err(DialError("probe cancelled".into()));
                    }
                    if self.warm_carrier {
                        self.warm[i].park(carrier, network);
                        self.warm[i].fill(self.warm_dial(i), off, revoked);
                    }
                    return Ok(());
                }
                Err(e) => last = DialError(format!("probe {}: {e}", self.exits[i].name)),
            }
            if !auto {
                break;
            }
        }
        if self.exits.is_empty() {
            return Ok(());
        }
        Err(last)
    }

    /// Exit `i` is down because of sessions that have all ended since, so
    /// none of them can bring the proof. Waiting for a new one waits
    /// forever: the AI lock's guard keeps AI traffic away from a kernel that
    /// is not connected. Ask the relay itself, on the carrier just dialed:
    /// its CTRL_HELLO answer is a valid protocol answer end to end.
    async fn prove(
        &self,
        i: usize,
        carrier: BoxCarrier,
        off: &watch::Receiver<bool>,
    ) -> Result<(), DialError> {
        let Some(route) = self.routes.values().next() else {
            return Ok(());
        };
        let network = self.state.lock().unwrap().health[i].network;
        let hello = CtrlHello {
            version: VERSION,
            ticket: route.ticket.get().to_vec(),
            held_anchors: vec![self.exits[i].node_id],
        };
        let mut disconnect = off.clone();
        let answer = tokio::select! {
            biased;
            _ = disconnect.changed() => return Err(DialError("disconnected".into())),
            a = tokio::time::timeout(ladder::FALLBACK_AFTER, ladder::check_relay(carrier, &hello)) => {
                a.ok().flatten()
            }
        };
        let mut st = self.state.lock().unwrap();
        st.check_connection(off)
            .map_err(|e| DialError(e.to_string()))?;
        match answer {
            Some(Ok(())) => {
                let h = &mut st.health[i];
                if h.network == network && h.orphaned() {
                    h.unproven = false;
                    h.last_fail = None;
                    h.ks_event(Event::ChannelUp);
                }
                Ok(())
            }
            Some(Err(c)) => {
                *self.channels[i].rejected.lock().unwrap() = Some(c);
                if c == code::REVOKED {
                    st.revoke(c, &self.revoked, &self.warm);
                }
                Err(DialError(format!("relay refused (code {c})")))
            }
            None => Err(DialError("relay did not answer".into())),
        }
    }

    #[cfg(test)]
    fn fail_marks(&self, exit: usize) -> u32 {
        self.state.lock().unwrap().health[exit].fail_marks
    }

    /// Standby for an AI session when the switch is on. `None` for every
    /// other session, and when [`Self::with_standby_ai`] turned it off.
    fn standby_ctl(&self, i: usize, exit_class: u8) -> Option<StandbyCtl> {
        if !self.standby_ai || exit_class != EXIT_AI {
            return None;
        }
        let dials = Arc::clone(&self.standby_dials);
        let bound = Arc::clone(&self.standby_bound);
        let promotions = Arc::clone(&self.standby_promotions);
        let lost = Arc::clone(&self.standby_lost);
        let swaps = Arc::clone(&self.standby_swaps);
        let state = Arc::clone(&self.state);
        Some(StandbyCtl {
            connect: self.connector_for(i, false),
            allowed: Arc::new(move || {
                let st = state.lock().unwrap();
                !st.user_off && st.revoked.is_none()
            }),
            on_event: Arc::new(move |ev| {
                let counter = match ev {
                    StandbyEvent::DialStarted => &dials,
                    StandbyEvent::Bound => &bound,
                    StandbyEvent::Promoted => &promotions,
                    StandbyEvent::Lost => &lost,
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }),
            swaps: Some(swaps),
        })
    }

    /// Optional unreliable UDP datagram accelerator for AI sessions (`S4`)
    /// when `exits[i].dgram_relay` is configured.
    fn dgram_ctl(&self, i: usize, exit_class: u8) -> Option<DgramCtl> {
        if exit_class != EXIT_AI {
            return None;
        }
        let relay = self.exits[i].dgram_relay?;
        let carriers: Vec<String> = if self.exits[i].dgram_carriers.is_empty() {
            vec![self.exits[i].carrier.clone()]
        } else {
            self.exits[i].dgram_carriers.clone()
        };
        let flows = self.session_cfg.dgram.flows.clamp(1, 2);
        let engine = self.engine.clone();
        let state = self.state.clone();
        let off = self.off.subscribe();
        Some(DgramCtl {
            open: Arc::new(move |idx| {
                let engine = engine.clone();
                let state = state.clone();
                let off = off.clone();
                let tag = carriers[idx % carriers.len()].clone();
                Box::pin(async move {
                    state.lock().unwrap().check_connection(&off)?;
                    let target_addr = TargetAddr::Ip(relay.ip());
                    let port = relay.port();
                    let udp = engine
                        .dial_udp(Some(&tag), &target_addr, port)
                        .await
                        .map_err(|e| std::io::Error::other(e.0))?;
                    state.lock().unwrap().check_connection(&off)?;
                    if !udp.loses_datagrams() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "dgram carrier is stream-encapsulated",
                        ));
                    }
                    if udp.max_payload(&target_addr, port) == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "dgram carrier has zero payload",
                        ));
                    }
                    let udp: Arc<dyn crate::dial::UdpSession> = Arc::from(udp);
                    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
                    let udp_tx = udp.clone();
                    let taddr_tx = target_addr;
                    let task = tokio::spawn(async move {
                        struct AbortOnDrop(tokio::task::JoinHandle<()>);
                        impl Drop for AbortOnDrop {
                            fn drop(&mut self) {
                                self.0.abort();
                            }
                        }
                        let _writer = AbortOnDrop(tokio::spawn(async move {
                            while let Some(pkt) = out_rx.recv().await {
                                if pkt.len() > udp_tx.max_payload(&taddr_tx, port) {
                                    continue;
                                }
                                if udp_tx.send(&taddr_tx, port, &pkt).await.is_err() {
                                    break;
                                }
                            }
                        }));
                        let mut buf = Vec::with_capacity(DGRAM_MAX_BYTES + 128);
                        while udp.recv(&mut buf).await.is_ok() {
                            if !buf.is_empty() {
                                let _ = in_tx.try_send(buf.clone());
                            }
                        }
                    });
                    Ok(DgramFlow::from_parts(out_tx, in_rx, Some(task)))
                })
            }),
            flows,
        })
    }

    fn connector(&self, i: usize) -> Connector {
        self.connector_for(i, true)
    }

    /// `report` is false for a standby dial: a failure marks nothing (not
    /// the kill switch, not `fail_marks`). A success still reports
    /// channel-up, the same as a session dial.
    fn connector_for(&self, i: usize, report: bool) -> Connector {
        let engine = self.engine.clone();
        let state = self.state.clone();
        let rungs = Arc::new(self.exits[i].rungs());
        let redundant = self.exits[i].redundant_carrier.clone();
        let relay = self.exits[i].relay;
        let off = self.off.subscribe();
        let warm = (report && self.warm_carrier).then(|| {
            (
                self.warm[i].clone(),
                self.warm_dial(i),
                self.revoked.subscribe(),
            )
        });
        let prober = self.prober(i);
        let second_started = Arc::clone(&self.race_second_started);
        let second_won = Arc::clone(&self.race_second_won);
        let spare = self.spare.clone();
        let standby_fail = Arc::clone(&self.standby_fail);
        Arc::new(move || {
            let engine = engine.clone();
            let state = state.clone();
            let rungs = rungs.clone();
            let redundant = redundant.clone();
            let off = off.clone();
            let warm = warm.clone();
            let prober = prober.clone();
            let second_started = Arc::clone(&second_started);
            let second_won = Arc::clone(&second_won);
            let spare = spare.clone();
            let standby_fail = Arc::clone(&standby_fail);
            Box::pin(async move {
                // Background standby dials never run parallel carrier racing or
                // record exit health failures: one dial against `redundant_carrier`
                // (or the ladder's current carrier) keeps connections <= 2 per AI flow.
                if !report {
                    if standby_fail.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(std::io::Error::other("standby dial failed"));
                    }
                    let (carrier, network) = {
                        let st = state.lock().unwrap();
                        st.check_connection(&off)?;
                        let h = &st.health[i];
                        (
                            redundant.unwrap_or_else(|| rungs[h.ladder.current()].clone()),
                            h.network,
                        )
                    };
                    let timed = tokio::time::timeout(
                        CARRIER_TIMEOUT,
                        engine.dial(Some(&carrier), &TargetAddr::Ip(relay.ip()), relay.port()),
                    )
                    .await;
                    return match timed {
                        Ok(Ok(stream)) => {
                            let mut st = state.lock().unwrap();
                            st.check_connection(&off)?;
                            let h = &mut st.health[i];
                            if h.network == network && !h.unproven {
                                h.ks_event(Event::ChannelUp);
                                h.last_fail = None;
                            }
                            Ok(Box::new(stream) as BoxCarrier)
                        }
                        Ok(Err(e)) => Err(std::io::Error::other(e.0)),
                        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
                    };
                }
                if let Some((warm, dial, revoked)) = &warm {
                    let mut st = state.lock().unwrap();
                    st.check_connection(&off)?;
                    let ladder = &mut st.health[i].ladder;
                    if ladder.warm_stale() {
                        warm.discard();
                    }
                    if let Some(parked) = warm.take() {
                        // Parked since the last change: on the current rung.
                        let rung = ladder.current();
                        ladder.on_dialed(rung);
                        warm.fill(dial.clone(), off.clone(), revoked.clone());
                        return Ok(parked);
                    }
                }
                // Down the ladder from its current rung: a rung that fails
                // moves the ladder on and this dial tries the next one. Only
                // when every rung failed is the exit marked failed.
                let mut tried = 0;
                let result = loop {
                    // The exit's smoothed RTT, copied out so the race does not
                    // hold the state lock. Unknown until the first control PING.
                    let (rung, srtt, network) = {
                        let mut st = state.lock().unwrap();
                        st.check_connection(&off)?;
                        let h = &mut st.health[i];
                        h.ladder.used = Some(tokio::time::Instant::now());
                        (h.ladder.current(), h.quality.snapshot().srtt, h.network)
                    };
                    tried += 1;
                    let last = tried >= rungs.len();
                    let carrier = rungs[rung].clone();
                    let dial_carrier = carrier.clone();
                    let engine = engine.clone();
                    let attempt_off = off.clone();
                    let attempt_state = state.clone();
                    let raced = tokio::time::timeout(
                        if last {
                            CARRIER_TIMEOUT
                        } else {
                            ladder::FALLBACK_AFTER
                        },
                        race::race(
                            move || {
                                let engine = engine.clone();
                                let carrier = dial_carrier.clone();
                                let off = attempt_off.clone();
                                let state = attempt_state.clone();
                                async move {
                                    state
                                        .lock()
                                        .unwrap()
                                        .check_connection(&off)
                                        .map_err(|e| DialError(e.to_string()))?;
                                    engine
                                        .dial(
                                            Some(&carrier),
                                            &TargetAddr::Ip(relay.ip()),
                                            relay.port(),
                                        )
                                        .await
                                }
                            },
                            race::race_delay(srtt),
                        ),
                    )
                    .await;
                    let (result, loser) = {
                        let mut st = state.lock().unwrap();
                        st.check_connection(&off)?;
                        let h = &mut st.health[i];
                        if h.network != network {
                            // Leave the original caller its result, but don't start a
                            // fallback or change the health of the replacement path.
                            return match raced {
                                Ok(outcome) => outcome
                                    .value
                                    .map(|stream| Box::new(stream) as BoxCarrier)
                                    .map_err(|e| std::io::Error::other(e.0)),
                                Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
                            };
                        }
                        let failed = match raced {
                            Ok(outcome) => {
                                if outcome.second_started {
                                    second_started
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                if outcome.attempt == 2 {
                                    second_won.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                match outcome.value {
                                    Ok(stream) => {
                                        // While sessions are failing, the carrier
                                        // being up proves nothing (r9 F5): wait
                                        // for a valid answer. A losing attempt's
                                        // error is not a failure.
                                        if !h.unproven {
                                            h.ks_event(Event::ChannelUp);
                                            h.last_fail = None;
                                        }
                                        h.ladder.on_dialed(rung);
                                        Ok((Box::new(stream) as BoxCarrier, outcome.loser))
                                    }
                                    Err(e) => {
                                        eprintln!("segue-kernel: carrier {carrier} failed: {e}");
                                        Err((std::io::Error::other(e.0), outcome.loser))
                                    }
                                }
                            }
                            Err(_) => {
                                eprintln!("segue-kernel: carrier {carrier} timed out");
                                Err((std::io::ErrorKind::TimedOut.into(), None))
                            }
                        };
                        match failed {
                            Ok((stream, loser)) => (Some(Ok(stream)), loser),
                            Err((e, loser)) => {
                                if let Some(step) = h.ladder.on_fail(rung) {
                                    eprintln!(
                                        "segue-kernel: exit {i} carrier fallback {} -> {}",
                                        step.from, step.to
                                    );
                                }
                                if last {
                                    mark_failed(h);
                                    (Some(Err(e)), loser)
                                } else {
                                    (None, loser)
                                }
                            }
                        }
                    };
                    on_spare(&spare, loser);
                    if let Some(result) = result {
                        break result;
                    }
                };
                prober();
                if let (Ok(_), Some((warm, dial, revoked))) = (&result, &warm) {
                    warm.touch();
                    warm.fill(dial.clone(), off, revoked.clone());
                }
                result
            })
        })
    }

    /// Starts exit `i`'s probe loop when its ladder is below the top rung
    /// and no loop runs. Each round dials the better rungs best first and
    /// feeds [`ladder::Ladder::on_probe`]. The loop ends at the top rung,
    /// on disconnect, or [`ladder::PROBE_IDLE`] after the exit's last dial.
    fn prober(&self, i: usize) -> Arc<dyn Fn() + Send + Sync> {
        let Some(route) = self.routes.values().next() else {
            return Arc::new(|| {});
        };
        if self.exits[i].fallbacks.is_empty() || route.ticket.get().is_empty() {
            return Arc::new(|| {});
        }
        let ticket = route.ticket.clone();
        let node_id = self.exits[i].node_id;
        let warm = self.warm.clone();
        let rejected = self.channels[i].rejected.clone();
        let revoke = self.revoked.clone();
        let engine = self.engine.clone();
        let state = self.state.clone();
        let rungs = Arc::new(self.exits[i].rungs());
        let relay = self.exits[i].relay;
        let off = self.off.subscribe();
        let revoked = self.revoked.subscribe();
        Arc::new(move || {
            {
                let mut st = state.lock().unwrap();
                if st.check_connection(&off).is_err() {
                    return;
                }
                let l = &mut st.health[i].ladder;
                if l.current() == 0 || l.probing {
                    return;
                }
                l.probing = true;
            }
            let engine = engine.clone();
            let state = state.clone();
            let rungs = rungs.clone();
            let mut off = off.clone();
            let mut revoked = revoked.clone();
            let revoke = revoke.clone();
            let rejected = rejected.clone();
            let warm = warm.clone();
            let ticket = ticket.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = off.changed() => return,
                        _ = revoked.changed() => return,
                        _ = tokio::time::sleep(ladder::PROBE_EVERY) => {}
                    }
                    let (cur, network) = {
                        let mut st = state.lock().unwrap();
                        if st.check_connection(&off).is_err() {
                            return;
                        }
                        let l = &mut st.health[i].ladder;
                        let idle = l.used.is_none_or(|t| t.elapsed() > ladder::PROBE_IDLE);
                        if idle || l.current() == 0 || rejected.lock().unwrap().is_some() {
                            l.probing = false;
                            return;
                        }
                        (l.current(), st.health[i].network)
                    };
                    let hello = CtrlHello {
                        version: VERSION,
                        ticket: ticket.get().to_vec(),
                        held_anchors: vec![node_id],
                    };
                    let mut best = None;
                    let target = TargetAddr::Ip(relay.ip());
                    for (k, carrier) in rungs.iter().enumerate().take(cur) {
                        let dial = async {
                            let stream = engine
                                .dial(Some(carrier), &target, relay.port())
                                .await
                                .ok()?;
                            state.lock().unwrap().check_connection(&off).ok()?;
                            ladder::check_relay(stream, &hello).await
                        };
                        let mut disconnect = off.clone();
                        let result = tokio::select! {
                            biased;
                            _ = disconnect.changed() => return,
                            _ = revoked.changed() => return,
                            result = tokio::time::timeout(ladder::FALLBACK_AFTER, dial) => result,
                        };
                        match result {
                            Ok(Some(Ok(()))) => {
                                best = Some(k);
                                break;
                            }
                            Ok(Some(Err(c))) => {
                                let mut st = state.lock().unwrap();
                                if st.check_connection(&off).is_ok() {
                                    st.health[i].ladder.probing = false;
                                    *rejected.lock().unwrap() = Some(c);
                                    if c == code::REVOKED {
                                        st.revoke(c, &revoke, &warm);
                                    }
                                }
                                return;
                            }
                            _ => {}
                        }
                    }
                    let mut st = state.lock().unwrap();
                    if st.check_connection(&off).is_err() {
                        return;
                    }
                    let h = &mut st.health[i];
                    if h.network != network {
                        continue;
                    }
                    let step = h.ladder.on_probe(best);
                    if let Some(step) = step {
                        eprintln!(
                            "segue-kernel: exit {i} carrier recovered {} -> {}",
                            step.from, step.to
                        );
                    }
                }
            });
        })
    }

    /// A plain carrier dial for [`warm::Warm::fill`] on the ladder's current
    /// carrier: no race, and no effect on the exit's health.
    fn warm_dial(&self, i: usize) -> Connector {
        let engine = self.engine.clone();
        let state = self.state.clone();
        let rungs = Arc::new(self.exits[i].rungs());
        let relay = self.exits[i].relay;
        Arc::new(move || {
            let engine = engine.clone();
            let state = state.clone();
            let (carrier, epoch) = {
                let st = state.lock().unwrap();
                let l = &st.health[i].ladder;
                (rungs[l.current()].clone(), l.epoch())
            };
            Box::pin(async move {
                let target = TargetAddr::Ip(relay.ip());
                match tokio::time::timeout(
                    CARRIER_TIMEOUT,
                    engine.dial(Some(&carrier), &target, relay.port()),
                )
                .await
                {
                    // The ladder moved while this dialed: not worth parking.
                    Ok(Ok(_)) if state.lock().unwrap().health[i].ladder.epoch() != epoch => {
                        Err(std::io::Error::other("carrier ladder moved"))
                    }
                    Ok(Ok(stream)) => Ok(Box::new(stream) as BoxCarrier),
                    Ok(Err(e)) => Err(std::io::Error::other(e.0)),
                    Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
                }
            })
        })
    }

    /// Open a session. An OPEN retry the relay does not know (the first
    /// carrier stalled past T_attach, so its OPEN never arrived) is answered
    /// UNKNOWN_SESSION by design (A2): nothing was confirmed and no app byte
    /// was sent (SOCKS success waits for OPENED), so a fresh session is safe.
    async fn open(
        &self,
        r: &SegueRoute,
        addr: &TargetAddr,
        port: u16,
        first_data: &[u8],
    ) -> Result<(crate::dial::Stream, usize), DialError> {
        let start = Instant::now();
        let mut tries = 0;
        let mut pin = None;
        let off = self.off.subscribe();
        loop {
            match self
                .open_once(r, addr, port, &mut pin, &off, first_data)
                .await
            {
                Err((e, Some(c)))
                    if c == code::UNKNOWN_SESSION
                        && tries < FRESH_OPENS
                        && start.elapsed() < OPEN_WAIT =>
                {
                    tries += 1;
                    eprintln!("segue-kernel: {e}; opening a fresh session");
                    // UNKNOWN_SESSION is sent before the ticket is checked
                    // (A2), so it proves only that this exit's relay is
                    // reachable (r11 R5): not that the ticket is valid,
                    // the target reachable or the exit's failing sessions
                    // recovered. It changes nothing in the exit's health;
                    // it only lets the fresh session try the same exit
                    // once, even if the slow OPEN's failures took the exit
                    // down (r10 failover: re-picking would move it, under
                    // Auto, to an exit that has not failed lately only
                    // because nothing tried it). Its OPENED, or data
                    // moving, is what restores the exit. The pin holds only
                    // while the user's exit choice is unchanged.
                }
                res => return res.map_err(|(e, _)| e),
            }
        }
    }

    async fn open_once(
        &self,
        r: &SegueRoute,
        addr: &TargetAddr,
        port: u16,
        pin: &mut Option<(usize, u64)>,
        off: &watch::Receiver<bool>,
        first_data: &[u8],
    ) -> Result<(crate::dial::Stream, usize), (DialError, Option<u8>)> {
        let groups: Vec<String> = self.exits.iter().map(|e| e.group().to_string()).collect();
        let i = {
            let mut st = self.state.lock().unwrap();
            if st.user_off || off.has_changed().unwrap_or(true) {
                return Err((DialError("refused: disconnected".into()), None));
            }
            if let Some(c) = st.revoked {
                return Err((
                    DialError(format!("refused: device revoked (code {c})")),
                    Some(c),
                ));
            }
            if groups.is_empty() {
                return Err((DialError("refused: no exits configured".into()), None));
            }
            // A pin from an UNKNOWN_SESSION answer (see `open`) is void
            // once the user picked another exit.
            let pinned = pin.filter(|&(_, g)| g == st.choice_gen).map(|(i, _)| i);
            let i = if r.exit_class == EXIT_AI {
                if let Some(i) = pinned {
                    // The fresh OPEN stays on the exit that answered.
                    // Re-picking would move an AI flow to another egress.
                    st.ai_pin = Some(i);
                    i
                } else {
                    st.pick_ai(&groups)
                }
            } else {
                pinned.unwrap_or_else(|| st.pick())
            };
            *pin = Some((i, st.choice_gen));
            let h = &st.health[i];
            // Posture decides. Protection comes from the route's exit class,
            // not from a second AI check. A strict Refuse is immediate while
            // the exit's carrier connects are failing or its sessions are
            // backing off (r9 F5). Two attempts are still made, because they
            // are what restores the exit: the pinned fresh OPEN after
            // UNKNOWN_SESSION, and a route whose retry window has elapsed
            // with nothing backing off. Wait is not an error here — the
            // front end holds TCP; if a dial is asked anyway, the OPEN is tried.
            let protection = protection_for_exit_class(r.exit_class);
            let verdict = h.ks.verdict(&Action::Proxy(String::new()), protection);
            match verdict {
                Verdict::Release => {
                    return Err((DialError("refused: disconnected".into()), None));
                }
                Verdict::Refuse
                    if protection == Protection::Strict
                        && pinned.is_none()
                        && (h.recently_failed() || h.failing() > 0) =>
                {
                    return Err((
                        DialError("refused: tunnel reconnecting (strict route)".into()),
                        None,
                    ));
                }
                _ => {}
            }
            i
        };
        let target = match addr {
            TargetAddr::Ip(ip) => Target::Ip(SocketAddr::new(*ip, port)),
            TargetAddr::Domain(d) => Target::Domain(d.clone(), port),
        };
        let params = OpenParams {
            ticket: r.ticket.clone(),
            kind: Kind::Tcp,
            target,
            exit_class: r.exit_class,
            anchor_node_id: self.exits[i].node_id,
            instance_hint: 0,
        };
        let dgram_ctl = self.dgram_ctl(i, r.exit_class);
        let mut sess_cfg = self.session_cfg.clone();
        if dgram_ctl.is_some() {
            sess_cfg.dgram.enabled = true;
        }
        let mut s = ClientSession::new(sess_cfg, &self.pool, params, Instant::now())
            .ok_or_else(|| (DialError("refused: session memory exhausted".into()), None))?;
        let consumed = if !first_data.is_empty() {
            let want = first_data.len().min(MAX_OPEN_FIRST_DATA);
            let cap = s.write_capacity_for(want);
            if cap > 0 {
                s.write(&first_data[..cap])
            } else {
                0
            }
        } else {
            0
        };
        // Pool-charged and released when drained (tokio's duplex keeps a
        // burst's capacity for the life of the stream); its reserved blocks
        // are taken here, so a spent pool refuses instead of overcommitting.
        let (app, far) = segue_session::pipe::pipe(&self.pool, 64 << 10)
            .ok_or_else(|| (DialError("refused: session memory exhausted".into()), None))?;
        let ch = &self.channels[i];
        let sid = s.session_id();
        let (stall_tx, stall_rx) = mpsc::unbounded_channel();
        let rep = HealthReporter::new(self.state.clone(), i);
        {
            let st = self.state.lock().unwrap();
            st.check_connection(off)
                .map_err(|e| (DialError(e.to_string()), None))?;
            ch.sessions.lock().unwrap().insert(sid, stall_tx);
        }
        let sessions = ch.sessions.clone();
        let (open_tx, open_rx) = tokio::sync::oneshot::channel();
        let (closed_tx, mut closed_rx) = tokio::sync::oneshot::channel();
        let ctl = ClientCtl {
            reattach: Some(ch.epoch.subscribe()),
            stall: Some(stall_rx),
            closed: Some(closed_tx),
            opened: Some(open_tx),
            cancel: Some(self.revoked.subscribe()),
            health: Some(Arc::new(move |r| rep.report(r))),
            quality: Some({
                let state = self.state.clone();
                let off = off.clone();
                Arc::new(move |e: QualityEvent| {
                    let mut st = state.lock().unwrap();
                    if st.check_connection(&off).is_ok() {
                        st.health[i].quality.on_event(e);
                    }
                })
            }),
            standby: self.standby_ctl(i, r.exit_class),
            moves: Some(self.move_hook()),
            dgram: dgram_ctl,
        };
        // Two driver futures. Boxed so the spawn task has one type, and so
        // a non-AI session's driver is only the plain loop.
        let run: std::pin::Pin<Box<dyn std::future::Future<Output = CloseReason> + Send>> =
            if ctl.standby.is_some() || ctl.dgram.is_some() {
                Box::pin(run_client_standby(s, far, self.connector(i), ctl))
            } else {
                Box::pin(run_client_ctl(s, far, self.connector(i), ctl))
            };
        let mut disconnect = off.clone();
        tokio::spawn(async move {
            tokio::select! {
                // Even if the user turned Segue back on before this task ran,
                // a disconnect retires this session and its carriers.
                biased;
                _ = disconnect.changed() => {}
                _ = run => {}
            }
            sessions.lock().unwrap().remove(&sid);
        });
        tokio::select! {
            // OPENED first: a session reset right after it still counts as
            // opened (its stream then ends with that reset).
            biased;
            o = open_rx => match o {
                Ok(()) => {
                    // Only a working route gets (and keeps) a control stream.
                    self.ensure_channel(i, &r.ticket, off).map_err(|e| (e, None))?;
                    Ok((Box::new(SessionStream::new(app, closed_rx)), consumed))
                }
                Err(_) => Err(self.refused(i, (&mut closed_rx).await.ok(), off)),
            },
            c = &mut closed_rx => Err(self.refused(i, c.ok(), off)),
            _ = tokio::time::sleep(OPEN_WAIT) => Err((DialError("session open timed out".into()), None)),
        }
    }
}

impl KernelDialer {
    /// A session on exit `i` ended before OPENED with `reason`. A refusal
    /// that says the exit cannot serve this device's new sessions is a
    /// health failure (r11 R5), aggregated like a session's `Failed`;
    /// others (the target, the site, capacity) are not, and none of them
    /// proves the exit.
    fn refused(
        &self,
        i: usize,
        reason: Option<CloseReason>,
        off: &watch::Receiver<bool>,
    ) -> (DialError, Option<u8>) {
        let (e, c) = closed_err(reason);
        let mut st = self.state.lock().unwrap();
        if off.has_changed().unwrap_or(true) {
            return (DialError("refused: disconnected".into()), None);
        }
        if c.is_some_and(refusal_fails_exit) {
            let h = &mut st.health[i];
            if !h.proven(Instant::now()) {
                h.unproven = true;
                h.refused = c;
                mark_failed(h);
            }
        }
        (e, c)
    }
}

/// A REJECT / RST of an OPEN that says the exit cannot open sessions for
/// this device now: refused credentials, an exit class the ticket does
/// not grant, another wire version, or the Home exit being unavailable.
/// `TARGET_DENIED`, site errors and capacity are about the one flow.
fn refusal_fails_exit(c: u8) -> bool {
    matches!(
        c,
        code::VERSION
            | code::AUTH
            | code::EXPIRED
            | code::REVOKED
            | code::EXIT_DENIED
            | code::HOME_UNAVAILABLE
    )
}

/// A refusal the ticket itself caused, so a renewed one may lift it.
fn ticket_refusal(c: u8) -> bool {
    matches!(c, code::AUTH | code::EXPIRED | code::EXIT_DENIED)
}

/// The device a ticket names (`SGT1.` base64url(claims) `.` signature). Only
/// for comparing two tickets this machine holds: the relay verifies them.
fn ticket_device(ticket: &[u8]) -> Option<u64> {
    use base64::Engine as _;
    #[derive(serde::Deserialize)]
    struct Claims {
        device_id: u64,
    }
    let text = std::str::from_utf8(ticket).ok()?;
    let (payload, _) = text.strip_prefix("SGT1.")?.split_once('.')?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice::<Claims>(&payload)
        .ok()
        .map(|c| c.device_id)
}

/// A session's health report (r9 F5) into its exit's health (r10 N6).
/// The exit health aggregates its sessions, apart from their recovery
/// budgets:
///
/// - `Up` (a valid protocol answer) proves the exit: `Connected`.
/// - `Alive` (bytes arriving without data moving end to end: a large
///   frame on a slow path, keepalive ACKs during an upload; r11 R4) is
///   path liveness: it counts like proof below, restores nothing. It
///   counts from when those bytes arrived: a frame that is here and waits
///   for local memory (a full shared pool) renews nothing (r12 #1).
/// - `Failed` / `GaveUp` takes it down (`Reconnecting`, or `Error` if it
///   never worked) only when no other live, non-failing session proved
///   the path or showed it alive within [`PROOF_FRESH`]: one bad session
///   beside a working one blocks nothing. Sessions that were idle for
///   the whole window give no evidence either way, so a failure then
///   does take the exit down (until a valid answer).
/// - A failed carrier connect (the exit's probe) takes it down at once.
///
/// While down, new strict (AI) flows are refused at once while sessions
/// back off; only a valid protocol answer brings the exit back.
fn session_health(h: &mut Health, id: u64, r: SessionHealth, now: Instant) {
    match r {
        SessionHealth::Up => {
            let m = h.sessions.entry(id).or_default();
            m.failing = false;
            m.ok_at = Some(now);
            h.unproven = false;
            h.refused = None;
            h.last_fail = None;
            h.ks_event(Event::ChannelUp);
        }
        // Liveness keeps the session's path counted for the exit (another
        // session's failure does not take it down), but restores nothing:
        // bytes arriving are not a valid protocol answer. It does not clear
        // the session's own failing mark either (a failing session's next
        // carrier has to bring proof).
        // Stamped with when the bytes arrived, not with the report (r12
        // #1): a frame waiting for local memory adds nothing.
        SessionHealth::Alive(at) => {
            let m = h.sessions.entry(id).or_default();
            m.alive_at = m.alive_at.max(Some(at.min(now)));
        }
        SessionHealth::Failed | SessionHealth::GaveUp => {
            if r == SessionHealth::GaveUp {
                // It is ending: nothing of it counts any more.
                h.sessions.remove(&id);
            } else {
                let m = h.sessions.entry(id).or_default();
                m.failing = true;
                m.ok_at = None;
                m.alive_at = None;
            }
            if !h.proven(now) {
                h.unproven = true;
                mark_failed(h);
                // A carrier that dials but carries nothing (Hysteria 2 on
                // a QUIC connection the path no longer passes) fails here.
                if let Some(step) = h.ladder.on_session_fail() {
                    eprintln!(
                        "segue-kernel: carrier fallback {} -> {} (sessions failing)",
                        step.from, step.to
                    );
                }
            }
        }
    }
}

/// One session's [`ClientCtl::health`] hook: reports into exit `i`, and
/// when the session ends (the driver drops the hook) it leaves the exit's
/// health.
struct HealthReporter {
    state: Arc<Mutex<State>>,
    i: usize,
    id: u64,
}

static NEXT_REPORTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl HealthReporter {
    fn new(state: Arc<Mutex<State>>, i: usize) -> Self {
        let id = NEXT_REPORTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.lock().unwrap().health[i]
            .sessions
            .insert(id, SessionMark::default());
        Self { state, i, id }
    }

    fn report(&self, r: SessionHealth) {
        let mut st = self.state.lock().unwrap();
        if st.health[self.i].sessions.contains_key(&self.id) {
            session_health(&mut st.health[self.i], self.id, r, Instant::now());
        }
    }
}

impl Drop for HealthReporter {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.health[self.i].sessions.remove(&self.id);
        }
    }
}

/// Park a finished loser, or drop it.
///
/// `spare` is unset today. Dropping `loser` cancels a dial still in flight
/// and drops the stream if the dial has already produced one. A later change
/// sets `spare` to park that stream as a warm carrier.
fn on_spare(
    spare: &Option<mpsc::Sender<BoxCarrier>>,
    loser: Option<race::Attempt<crate::dial::Stream, DialError>>,
) {
    let Some(loser) = loser else {
        return;
    };
    let Some(tx) = spare.clone() else {
        drop(loser);
        return;
    };
    tokio::spawn(async move {
        if let Ok(stream) = loser.await {
            let _ = tx.try_send(Box::new(stream));
        }
    });
}

fn mark_failed(h: &mut Health) {
    #[cfg(test)]
    {
        h.fail_marks = h.fail_marks.saturating_add(1);
    }
    match h.ks.posture() {
        Posture::Connected => {
            h.ks_event(Event::ChannelLost);
        }
        // Never had a carrier on this exit: no channel can be established.
        Posture::Connecting => {
            h.ks_event(Event::Failed);
        }
        _ => {}
    }
    h.last_fail = Some(Instant::now());
}

fn closed_err(r: Option<CloseReason>) -> (DialError, Option<u8>) {
    let c = match r {
        Some(CloseReason::Refused(c) | CloseReason::Reset(c)) => Some(c),
        _ => None,
    };
    (DialError(closed_text(r)), c)
}

fn closed_text(r: Option<CloseReason>) -> String {
    match r {
        Some(CloseReason::Refused(c)) => format!("session refused (code {c})"),
        Some(CloseReason::Reset(c)) => format!("session reset (code {c})"),
        Some(CloseReason::Clean) => "session closed before open".into(),
        None => "session ended".into(),
    }
}

#[async_trait]
impl Dialer for KernelDialer {
    async fn dial(
        &self,
        tag: Option<&str>,
        addr: &TargetAddr,
        port: u16,
    ) -> Result<crate::dial::Stream, DialError> {
        if let Some(r) = tag.and_then(|t| self.routes.get(t)) {
            return self.open(r, addr, port, &[]).await.map(|(s, _)| s);
        }
        if tag.is_some() && *self.off.borrow() {
            return Err(DialError("refused: disconnected".into()));
        }
        self.engine.dial(tag, addr, port).await
    }

    async fn dial_with_first_data(
        &self,
        tag: Option<&str>,
        addr: &TargetAddr,
        port: u16,
        first_data: &[u8],
    ) -> Result<(crate::dial::Stream, usize), DialError> {
        if let Some(r) = tag.and_then(|t| self.routes.get(t)) {
            return self.open(r, addr, port, first_data).await;
        }
        if tag.is_some() && *self.off.borrow() {
            return Err(DialError("refused: disconnected".into()));
        }
        self.engine.dial(tag, addr, port).await.map(|s| (s, 0))
    }

    async fn dial_udp(
        &self,
        tag: Option<&str>,
        addr: &TargetAddr,
        port: u16,
    ) -> Result<Datagrams, DialError> {
        if let Some(t) = tag {
            if self.home.contains(t) {
                // Fixed property of the Home exit (§5.4), not a setting.
                return Err(DialError("udp refused: home exit never carries UDP".into()));
            }
            if self.routes.contains_key(t) {
                return Err(DialError("udp refused on session routes".into()));
            }
            if *self.off.borrow() {
                return Err(DialError("refused: disconnected".into()));
            }
        }
        self.engine.dial_udp(tag, addr, port).await
    }
}

impl FlowPosture for KernelDialer {
    fn posture(&self) -> Posture {
        // The trait method would recurse; this is the aggregate posture.
        KernelDialer::posture(self)
    }

    fn protection(&self, tag: &str) -> Option<Protection> {
        self.routes
            .get(tag)
            .map(|r| protection_for_exit_class(r.exit_class))
    }

    fn try_hold(&self) -> Option<HoldGuard> {
        HoldGuard::try_acquire(&self.holds, WAIT_CAP)
    }

    fn posture_notify(&self) -> Option<Arc<Notify>> {
        Some(self.posture_notify.clone())
    }

    fn try_pilot(&self) -> Option<crate::killswitch::PilotGuard> {
        crate::killswitch::PilotGuard::try_acquire(&self.pilot, Some(self.posture_notify.clone()))
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::device_ticket;
