//! Client session state machine (§5.1, §5.3).
//!
//! Sans-IO: the caller owns the carriers (byte streams) and hands frames in
//! with [`ClientSession::on_frame`], pulls frames out with
//! [`ClientSession::poll_transmit`], and drives time with
//! [`ClientSession::handle_timeout`]. Each carrier is named by a
//! caller-chosen [`CarrierId`].
//!
//! Generations (A1): at most one attach is in flight. Calling
//! [`ClientSession::attach`] with a new carrier supersedes the previous one;
//! the previous carrier is frozen (no DATA, no ACK) and every non-DATA event
//! from it is ignored. DATA from it is still deduplicated by offset.

use std::sync::Arc;
use std::time::Instant;

use rand::RngCore;

use crate::codec::{
    code, DgramBind, Frame, Kind, Open, RedundantAttach, Reject, Resume, Secret, SessionId, Target,
    MAX_PAYLOAD, STALL_MS_MAX, VERSION,
};
use crate::dgram::{DgramAccel, DgramStats, FLAG_BIND};
use crate::flow::{DupQueue, FramePacer, RecvHalf, SendHalf, SentFrame};
use crate::park::{ParkDecision, ParkTracker};
use crate::pool::{Pool, BLOCK, FRAME_MAX};
use crate::quality::QualityEvent;
use crate::{Config, MoveReason, MoveStats, ProtoError};

pub type CarrierId = u64;

/// What the client asks the relay to open.
#[derive(Clone)]
pub struct OpenParams {
    pub ticket: Vec<u8>,
    pub kind: Kind,
    pub target: Target,
    pub exit_class: u8,
    /// Node the session is anchored on (catalog id; 0 = unknown).
    pub anchor_node_id: u64,
    /// Relay instance from the carrier's CTRL_HELLO; used for OPEN retries
    /// before OPENED tells us the real one (§5.3). 0 = unknown.
    pub instance_hint: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// OPEN sent (or about to be), OPENED not yet received.
    Opening,
    Active,
    /// RESUME sent (or a new carrier is awaited).
    Attaching,
    Closed(CloseReason),
}

/// How the local connection must end (§8 local mapping).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// Both directions finished: local FIN.
    Clean,
    /// Local RST with the protocol code that caused it.
    Reset(u8),
    /// The flow is refused (e.g. `capacity`): never sent anywhere else.
    Refused(u8),
}

impl CloseReason {
    fn from_reject(r: &Reject, fin_sent: Option<u64>, peer_fin: bool) -> Self {
        match r.code {
            code::CAPACITY | code::HOME_UNAVAILABLE => CloseReason::Refused(r.code),
            code::CLOSED => match r.closed {
                // B6: the relay finished cleanly, our FIN reached it and we
                // already hold its FIN: the only thing lost was an ACK.
                Some(c)
                    if c.close_code == code::CLEAN
                        && fin_sent.is_some_and(|f| c.final_recv_offset == f + 1)
                        && peer_fin =>
                {
                    CloseReason::Clean
                }
                Some(c) if c.close_code != code::CLEAN => CloseReason::Reset(c.close_code),
                _ => CloseReason::Reset(code::CLOSED),
            },
            other => CloseReason::Reset(other),
        }
    }
}

impl std::fmt::Debug for OpenParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenParams")
            .field("ticket", &"<redacted>")
            .field("kind", &self.kind)
            .field("target", &self.target)
            .field("exit_class", &self.exit_class)
            .field("anchor_node_id", &self.anchor_node_id)
            .field("instance_hint", &self.instance_hint)
            .finish()
    }
}

/// Local code used when the client gives up re-attaching / retrying OPEN.
pub const LOCAL_GIVE_UP: u8 = code::CONNECT_TIMEOUT;

/// Carriers that may be lost in a row, each while something was expected
/// on it and nothing moved, before a non-AI session gives up (r8 N5, r9 F2):
/// the session ends when the `MAX_FRUITLESS`th is lost, so it dials at
/// most this many carriers after its last progress. With the backoff
/// below that is about 9 s of waiting between attempts (and `t_detached`
/// bounds the time detached in any case).
///
/// An AI session ([`crate::EXIT_CLASS_AI`]) keeps the count for backoff but
/// does not end on it. It ends only when [`crate::Timing::t_detached_ai`]
/// has elapsed since the session last had a carrier.
pub const MAX_FRUITLESS: u32 = 8;
/// Wait before redialling after the first such loss; doubles per loss.
pub const RECONNECT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(200);
pub const RECONNECT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// While data keeps moving, [`Health::Up`] is reported again at most
/// this often: the caller's evidence of recent success (r10 N6).
pub const HEALTH_REFRESH: std::time::Duration = std::time::Duration::from_secs(1);

/// Minimum unacked in-flight upload bytes before a carrier can be judged
/// QoS-throttled for slow-path escape (prevents false triggers on small
/// interactive pings or stalled origin reads).
const SLOW_ESCAPE_MIN_INFLIGHT: u64 = 4096;

/// Session-level health, for the caller's exit health (r9 F5): the
/// carrier dial succeeding says nothing about whether sessions work over
/// it, so these are reported from the protocol itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// A valid answer that proves the path: OPENED, or new data moved end
    /// to end (received DATA, or an ACK of new bytes), repeated every
    /// [`HEALTH_REFRESH`] while data keeps moving. A bare RESUMED does not
    /// count: a path that answers RESUME and then stalls is not up.
    Up,
    /// A carrier was given up with something expected on it (stall, STALL
    /// hint, hold timeout, unanswered attach, closed mid-frame), whether
    /// or not data moved on it earlier: the session is redialling. Only
    /// a carrier on which nothing moved counts against the recovery
    /// budget (r10 N6: budget and health are separate).
    Failed,
    /// The session gave up ([`LOCAL_GIVE_UP`]).
    GaveUp,
    /// Path liveness, not proof (r11 R4): on an established session, bytes
    /// from the relay arrived on the current carrier without moving data
    /// end to end: part of a frame still being decoded (a large frame over
    /// a slow path), or a whole frame that moves nothing (a keepalive ACK
    /// during an upload). Repeated every [`HEALTH_REFRESH`] while bytes
    /// keep arriving. It never touches the recovery budget (only business
    /// progress resets that) and never replaces a report not yet taken.
    ///
    /// Carries when those bytes were read off the carrier, which may be
    /// earlier than the report (r12 #1): a frame already here that waits
    /// for local memory (the shared pool) keeps the carrier from being
    /// taken for stalled but is no new evidence, so no report follows
    /// until a byte newer than the last reported evidence arrives.
    Alive(Instant),
}

/// Result of [`ClientSession::poll_transmit_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tx {
    /// Nothing to send now.
    Idle,
    /// One frame was appended.
    Wrote,
    /// The next frame (OPEN/RESUME) needs this many bytes of room.
    NeedRoom(usize),
}

enum TxNext {
    Hello,
    /// REDUNDANT_ATTACH, the only frame written before REDUNDANT_OK.
    RedundantHello,
    RedundantRst(u8),
    RedundantDup(u64, usize),
    Frame(Frame),
    Send,
}

/// A second live carrier (v0.6 draft). Not current until
/// [`ClientSession`] promotes it because the current carrier died.
struct RedundantCarrier {
    cid: CarrierId,
    /// `attach_gen` sent in REDUNDANT_ATTACH: the session generation then.
    gen: u32,
    bound: bool,
    started: Instant,
    /// REDUNDANT_ATTACH not yet written. Built at send time: storing a
    /// [`Frame`] here would keep every idle session above the fixed
    /// per-session heap budget.
    hello: bool,
    /// Set when this carrier was the current one and a stall demoted it.
    /// Cleared immediately when any valid frame arrives on this carrier once
    /// bound.
    demoted_at: Option<Instant>,
    /// Next periodic probe time while `demoted_at.is_some()`.
    next_probe: Option<Instant>,
    /// Last TX or RX timestamp on this carrier (for AI idle keepalive).
    last_activity: Instant,
    /// Last RX timestamp when this bound spare delivered end-to-end progress.
    progressed_at: Option<Instant>,
    /// Last `(recv_offset, max_offset)` transmitted as `ACK` on this spare.
    last_acked: (u64, u64),
    /// Mirrored `ACK` owed on this bound spare.
    ack_due: bool,
    /// Mirrored `FIN` offset owed on this bound spare.
    fin_due: Option<u64>,
    /// Mirrored `RST` code owed on this bound spare on local reset/fatal.
    rst_due: Option<u8>,
    /// Contiguous-prefix delayed duplicate queue for Stage 2 small `DATA`.
    dup: DupQueue,
}

/// Optional per-session unreliable UDP datagram accelerator (`S1–S4`).
struct ClientDgram {
    accel: DgramAccel,
    bind_due: bool,
    active_flows: u8,
    flow_confirmed: [bool; 2],
    bind_ping_attempts: [u8; 2],
    next_bind_ping: [Option<Instant>; 2],
}

impl ClientDgram {
    fn arm(&mut self, gen: u32, nonce: [u8; 16], rx_hw: u64, ack_hw: u64, now: Instant) {
        self.accel.rearm_gen(gen, nonce, rx_hw, ack_hw, now);
        self.bind_due = true;
        self.flow_confirmed = [false; 2];
        self.bind_ping_attempts = [0; 2];
        self.next_bind_ping = [None; 2];
    }

    fn flush_parked_fin(&mut self, recv: &mut RecvHalf, now: Instant) {
        if let Some(fin_off) = self.accel.parked_fin {
            if recv.recv_offset() == fin_off {
                self.accel.parked_fin = None;
                let _ = recv.on_fin(fin_off, now);
            }
        }
    }
}

pub struct ClientSession {
    cfg: Config,
    session_id: SessionId,
    secret: Secret,
    params: OpenParams,
    state: State,
    gen: u32,
    attached_once: bool,
    ever_opened: bool,
    instance_id: u64,
    carrier: Option<CarrierId>,
    /// Spare carrier (v0.6 draft). `None` unless the caller asked.
    /// Boxed so an idle session does not carry the spare state inline.
    redundant: Option<Box<RedundantCarrier>>,
    /// Optional UDP datagram accelerator (`S1–S4`), boxed so disabled sessions
    /// pay zero extra heap cost.
    dgram: Option<Box<ClientDgram>>,
    /// Caller-requested number of active UDP flows (`0..=2`), kept here so
    /// [`Self::set_dgram_flows`] works before or after `OPENED`.
    dgram_flows: u8,
    /// Latched by [`request_redundant`](Self::request_redundant) until a
    /// spare is attached or the dial fails. Off by default.
    want_redundant: bool,
    /// The current carrier was replaced by promoting a bound spare, and the
    /// generation did not change. A `STALL` hint that arrives while this
    /// carrier is still receiving is about the carrier already left.
    promoted_in_gen: bool,
    /// The current carrier's OPEN/RESUME has been answered.
    confirmed: bool,
    hello: Option<Box<Frame>>,
    rst: Option<u8>,
    need_attach: bool,
    abandoned: Vec<CarrierId>,
    first_len: usize,
    /// `first_data` of the pending OPEN: `[0, hello_first)` of the replay
    /// buffer, attached when the OPEN is encoded (no copy held meanwhile).
    hello_first: usize,
    open_started: Option<Instant>,
    attach_started: Option<Instant>,
    detached_since: Option<Instant>,
    backoff_until: Option<Instant>,
    backoff: std::time::Duration,
    last_rx: Instant,
    /// The current carrier acknowledged new data or delivered new data
    /// since it was attached.
    progressed: bool,
    /// Carriers lost in a row, each while something was expected on it
    /// and nothing moved (r8 N5, r9 F2): they back off, and too many end
    /// the session.
    fruitless: u32,
    /// Bytes of a frame are arriving on the current carrier and the frame
    /// is not complete: a carrier lost now was delivering something.
    rx_partial: bool,
    /// Latest health report not yet taken (see [`Health`]).
    health: Option<Health>,
    /// Path-quality evidence not yet taken (see [`QualityEvent`]).
    quality: Option<QualityEvent>,
    /// Bytes this session has reported as sent to its exit's quality
    /// tracker, so each [`QualityEvent::Replay`] carries a delta.
    quality_sent: u64,
    /// When [`Health::Up`] was last reported (see [`HEALTH_REFRESH`]).
    up_reported: Option<Instant>,
    /// When [`Health::Up`] or [`Health::Alive`] was last reported.
    alive_reported: Option<Instant>,
    /// The latest evidence reported: when the bytes behind the last
    /// [`Health::Up`] or [`Health::Alive`] arrived (r12 #1).
    evidence_at: Option<Instant>,
    /// When the current carrier's attach was answered.
    confirmed_at: Option<Instant>,
    /// When a frame last went out, and a keepalive ACK is owed (see
    /// [`on_carrier_progress`](Self::on_carrier_progress)).
    last_sent: Instant,
    ka_due: bool,
    send: SendHalf,
    pacer: FramePacer,
    recv: RecvHalf,
    park: ParkTracker,
    /// Why carriers were given up, and what a move cost (boxed lazily so an
    /// idle steady-state session allocates nothing).
    moves: Option<Box<MoveStats>>,
    /// When the current loss started, until the next byte of progress.
    /// The first loss wins if another happens before progress.
    loss_at: Option<Instant>,
    /// A relay `STALL` is waiting out [`Self::stall_limit`] on the current
    /// carrier. Set for an AI session that has not been quiet that long,
    /// and after a promotion while the new carrier is still receiving.
    /// Cleared by any byte received on the current carrier.
    stall_hint: bool,
    /// The spare was dropped because the session moved (RESUME), not because
    /// the spare failed. The driver redials it with no backoff.
    spare_dropped_for_move: bool,
    /// `(window_started, acked_at_start)` while `in_flight_bytes >= SLOW_ESCAPE_MIN_INFLIGHT`.
    slow_window_start: Option<(Instant, u64)>,
    last_slow_escape: Option<Instant>,
}

// Manual so the resume secret and ticket never reach a log.
impl std::fmt::Debug for ClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSession")
            .field("session_id", &self.session_id)
            .field("params", &self.params)
            .field("state", &self.state)
            .field("gen", &self.gen)
            .field("instance_id", &self.instance_id)
            .field("carrier", &self.carrier)
            .field("redundant", &self.redundant.as_ref().map(|r| r.cid))
            .field("confirmed", &self.confirmed)
            .field("rst", &self.rst)
            .finish_non_exhaustive()
    }
}

impl ClientSession {
    /// `None` when the pool cannot give the initial credit: the local flow
    /// is refused (§4 rule 8).
    pub fn new(cfg: Config, pool: &Arc<Pool>, params: OpenParams, now: Instant) -> Option<Self> {
        let mut rng = rand::thread_rng();
        let mut session_id = [0u8; 16];
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut session_id);
        rng.fill_bytes(&mut secret);
        Self::with_ids(cfg, pool, params, session_id, secret, now)
    }

    pub fn with_ids(
        cfg: Config,
        pool: &Arc<Pool>,
        params: OpenParams,
        session_id: SessionId,
        secret: Secret,
        now: Instant,
    ) -> Option<Self> {
        let idle = cfg.timing.idle_after_for(params.exit_class);
        let recv = RecvHalf::new_with_idle(pool, &cfg.limits, &cfg.timing, idle, now)?;
        let send = SendHalf::new(pool, &cfg.limits)?;
        let pacer = FramePacer::new(cfg.adaptive_frame_sizing);
        Some(Self {
            backoff: std::time::Duration::from_millis(200),
            cfg,
            session_id,
            secret,
            params,
            state: State::Opening,
            gen: 0,
            attached_once: false,
            ever_opened: false,
            instance_id: 0,
            carrier: None,
            redundant: None,
            dgram: None,
            dgram_flows: 0,
            want_redundant: false,
            promoted_in_gen: false,
            confirmed: false,
            hello: None,
            rst: None,
            need_attach: true,
            abandoned: Vec::new(),
            first_len: 0,
            hello_first: 0,
            open_started: None,
            attach_started: None,
            detached_since: None,
            backoff_until: None,
            last_rx: now,
            progressed: false,
            fruitless: 0,
            rx_partial: false,
            health: None,
            quality: None,
            quality_sent: 0,
            up_reported: None,
            alive_reported: None,
            evidence_at: None,
            confirmed_at: None,
            last_sent: now,
            ka_due: false,
            send,
            pacer,
            recv,
            park: ParkTracker::default(),
            moves: None,
            loss_at: None,
            stall_hint: false,
            spare_dropped_for_move: false,
            slow_window_start: None,
            last_slow_escape: None,
        })
    }

    /// The pool this session's buffers are charged to.
    pub fn pool(&self) -> &Arc<Pool> {
        self.recv.pool()
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn gen(&self) -> u32 {
        self.gen
    }
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }
    pub fn carrier(&self) -> Option<CarrierId> {
        self.carrier
    }

    /// Spare carrier, bound or still waiting for `REDUNDANT_OK`.
    pub fn redundant_carrier(&self) -> Option<CarrierId> {
        self.redundant.as_ref().map(|r| r.cid)
    }

    /// `true` after `REDUNDANT_OK` with the generation we sent.
    pub fn redundant_bound(&self) -> bool {
        self.redundant.as_ref().is_some_and(|r| r.bound)
    }

    /// Ask for a second carrier. Does nothing if one already exists or the
    /// session is closed. The caller dials when [`wants_redundant`](Self::wants_redundant)
    /// is set (only once the session is established). Off unless this is called.
    pub fn request_redundant(&mut self) {
        if self.is_closed() || self.redundant.is_some() {
            return;
        }
        self.want_redundant = true;
    }

    /// The caller should open a carrier and pass it to
    /// [`attach_redundant`](Self::attach_redundant).
    pub fn wants_redundant(&self) -> bool {
        self.want_redundant
            && !self.is_closed()
            && self.redundant.is_none()
            && self.state == State::Active
    }

    /// The spare dial failed. One request is one attempt.
    pub fn redundant_dial_failed(&mut self) {
        self.want_redundant = false;
    }

    /// Queue `REDUNDANT_ATTACH` on `cid`. Nothing else is written there
    /// until `REDUNDANT_OK` with the same `attach_gen`.
    pub fn attach_redundant(&mut self, cid: CarrierId, now: Instant) {
        if !self.wants_redundant() || self.carrier == Some(cid) {
            self.abandoned.push(cid);
            return;
        }
        self.want_redundant = false;
        let acked = self.send.acked();
        self.redundant = Some(Box::new(RedundantCarrier {
            cid,
            gen: self.gen,
            bound: false,
            started: now,
            hello: true,
            demoted_at: None,
            next_probe: None,
            last_activity: now,
            progressed_at: None,
            last_acked: (u64::MAX, u64::MAX),
            ack_due: false,
            fin_due: None,
            rst_due: None,
            dup: DupQueue::new(acked),
        }));
    }

    fn redundant_attach_frame(&self, gen: u32) -> Frame {
        Frame::RedundantAttach(RedundantAttach {
            session_id: self.session_id,
            resume_secret: self.secret,
            attach_gen: gen,
            recv_offset: self.recv.recv_offset(),
            max_offset: self.recv.max_offset(),
        })
    }

    fn drop_redundant(&mut self) {
        if let Some(r) = self.redundant.take() {
            if self.carrier != Some(r.cid) {
                self.abandoned.push(r.cid);
            }
        }
    }

    /// The session is moving onto another carrier, so the spare cannot stay:
    /// it was authenticated at this generation. Not a spare failure.
    fn drop_spare_for_move(&mut self) {
        if self.redundant.is_some() {
            self.spare_dropped_for_move = true;
        }
        self.drop_redundant();
    }

    /// `true` once, after a move dropped a spare that had not failed.
    /// The driver uses it to redial with no backoff.
    pub fn take_spare_dropped_for_move(&mut self) -> bool {
        std::mem::take(&mut self.spare_dropped_for_move)
    }

    /// How long unacked silence, a blackholed downlink with spare progress,
    /// and a relay `STALL` wait before this carrier is given up. An AI
    /// session uses `t_stall_ai` whether or not a spare is bound; every other
    /// session uses `t_stall`.
    fn stall_limit(&self) -> std::time::Duration {
        if self.params.exit_class == crate::EXIT_CLASS_AI {
            self.cfg.timing.t_stall_ai
        } else {
            self.cfg.timing.t_stall
        }
    }

    /// The current carrier was lost and a spare is already bound: keep the
    /// session, make the spare current at the same generation, and replay
    /// unacked uplink from the last acknowledged offset. Not a RESUME, so
    /// it does not count against [`MAX_FRUITLESS`] and reports no failure.
    ///
    /// `demote_old` is a stall (client `t_stall`, a `STALL` hint). The carrier
    /// left stays open and becomes the spare: once it receives a frame it
    /// becomes a live standby again and can swap back with no dial. A hard
    /// loss (close, I/O error, or transport hold) passes `false` and closes the
    /// carrier left. Returns false when no spare is bound, or when
    /// `demote_old` and that spare was itself demoted and has received
    /// nothing since.
    fn promote_redundant(&mut self, now: Instant, demote_old: bool) -> bool {
        if !self.redundant_bound() {
            return false;
        }
        if demote_old
            && self
                .redundant
                .as_ref()
                .is_some_and(|r| r.demoted_at.is_some())
        {
            return false;
        }
        let Some(r) = self.redundant.take() else {
            return false;
        };
        let acked = self.send.acked();
        if let Some(old) = self.carrier {
            if old != r.cid {
                if demote_old {
                    self.redundant = Some(Box::new(RedundantCarrier {
                        cid: old,
                        gen: self.gen,
                        bound: true,
                        started: now,
                        hello: false,
                        demoted_at: Some(now),
                        next_probe: self.cfg.timing.demoted_probe_interval().map(|d| now + d),
                        last_activity: now,
                        progressed_at: None,
                        last_acked: (u64::MAX, u64::MAX),
                        ack_due: false,
                        fin_due: None,
                        rst_due: None,
                        dup: DupQueue::new(acked),
                    }));
                } else {
                    self.abandoned.push(old);
                }
            }
        }
        self.carrier = Some(r.cid);
        self.confirmed = true;
        self.confirmed_at = Some(now);
        self.state = State::Active;
        self.need_attach = false;
        self.hello = None;
        self.attach_started = None;
        self.detached_since = None;
        self.rx_partial = false;
        self.ka_due = false;
        self.stall_hint = false;
        self.slow_window_start = None;
        self.last_rx = now;
        self.promoted_in_gen = true;
        // This carrier has not moved data yet. The one that died is not
        // charged: a live spare means the path did not fail.
        self.progressed = false;
        let replayed = self.send.sent_hw().saturating_sub(acked);
        let max = self.send.peer_max();
        let _ = self.send.rewind(acked, max);
        self.pacer.on_loss();
        self.note_promotion(demote_old, replayed);
        true
    }
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed(_))
    }
    pub fn close_reason(&self) -> Option<CloseReason> {
        match self.state {
            State::Closed(r) => Some(r),
            _ => None,
        }
    }
    pub fn send_half(&self) -> &SendHalf {
        &self.send
    }
    pub fn recv_half(&self) -> &RecvHalf {
        &self.recv
    }

    /// Whether the S1–S4 UDP datagram accelerator is enabled for this session.
    pub fn dgram_enabled(&self) -> bool {
        self.cfg.dgram.enabled_for(self.params.exit_class)
    }

    /// Whether `DGRAM_BIND_OK` has bound UDP acceleration for the current
    /// generation.
    pub fn dgram_bound(&self) -> bool {
        self.dgram.as_ref().is_some_and(|d| d.accel.bound)
    }

    /// Snapshot of this session's UDP datagram accelerator counters.
    pub fn dgram_stats(&self) -> DgramStats {
        self.dgram
            .as_ref()
            .map_or_else(DgramStats::default, |d| d.accel.stats)
    }

    /// Inform the session how many independent UDP accelerator flows (`0..=2`)
    /// are currently ready. Safe to call before or after session open.
    pub fn set_dgram_flows(&mut self, flows: u8, now: Instant) {
        let cap = if self.dgram_enabled() {
            (self.cfg.dgram.max_flows() as u8).min(flows)
        } else {
            0
        };
        self.dgram_flows = cap;
        let Some(d) = self.dgram.as_mut() else {
            return;
        };
        let prev = d.active_flows;
        d.active_flows = cap;
        if cap < prev {
            for f in usize::from(cap)..usize::from(prev) {
                d.flow_confirmed[f] = false;
                d.bind_ping_attempts[f] = 0;
                d.next_bind_ping[f] = None;
            }
        }
        if d.accel.bound && cap > prev {
            for f in usize::from(prev)..usize::from(cap) {
                if !d.flow_confirmed[f] {
                    d.accel.queue_ack_flag(f, FLAG_BIND);
                    d.bind_ping_attempts[f] = d.bind_ping_attempts[f].max(1);
                    d.next_bind_ping[f] = Some(now + d.accel.retx_after());
                }
            }
        }
    }

    /// Rebind logical UDP accelerator flow `flow` after a socket reconnect or
    /// logical-to-physical flow slot shift.
    pub fn rebind_dgram_flow(&mut self, flow: usize, now: Instant) {
        if flow >= 2 {
            return;
        }
        let Some(d) = self.dgram.as_mut() else {
            return;
        };
        d.flow_confirmed[flow] = false;
        d.bind_ping_attempts[flow] = 0;
        d.next_bind_ping[flow] = None;
        if d.accel.bound && flow < usize::from(d.active_flows) {
            d.accel.queue_ack_flag(flow, FLAG_BIND);
            d.bind_ping_attempts[flow] = 1;
            d.next_bind_ping[flow] = Some(now + d.accel.retx_after());
        }
    }

    /// Whether [`poll_dgram_transmit`](Self::poll_dgram_transmit) currently has
    /// a datagram queued on UDP flow `flow`.
    pub fn has_dgram_transmit(&self, flow: usize, _now: Instant) -> bool {
        !self.is_closed()
            && self.confirmed
            && self
                .dgram
                .as_ref()
                .is_some_and(|d| d.accel.has_transmit(flow, usize::from(d.active_flows)))
    }

    /// Encode the next datagram for UDP flow `flow` into `out`, returning
    /// `true` when a packet was written.
    pub fn poll_dgram_transmit(&mut self, flow: usize, now: Instant, out: &mut Vec<u8>) -> bool {
        if self.is_closed() || !self.confirmed {
            return false;
        }
        let Some(d) = self.dgram.as_mut() else {
            return false;
        };
        d.accel.poll_transmit(
            flow,
            &self.send,
            &self.recv,
            usize::from(d.active_flows),
            now,
            out,
        )
    }

    /// Feed an inbound datagram from UDP flow `flow`. Malformed, unauthenticated,
    /// stale-generation, or out-of-window packets are dropped silently and never
    /// reset the session or count toward [`Self::fruitless_carriers`].
    pub fn on_dgram(&mut self, flow: usize, pkt: &[u8], now: Instant) -> bool {
        if self.is_closed() || !self.confirmed || flow >= 2 {
            return false;
        }
        let Some(d) = self.dgram.as_mut() else {
            return false;
        };
        let Some(decoded) = crate::dgram::decode_dgram_packet(pkt) else {
            d.accel.stats.rx_dropped_bad += 1;
            return false;
        };
        if !d.accel.bound
            || decoded.header.session_id != self.session_id
            || decoded.header.attach_gen != self.gen
            || !crate::ct_eq(&decoded.header.nonce, &d.accel.nonce)
        {
            d.accel.stats.rx_dropped_bad += 1;
            return false;
        }
        d.flow_confirmed[flow] = true;
        d.next_bind_ping[flow] = None;
        match decoded.body {
            crate::dgram::DgramBody::Data(entries) => {
                let n = d
                    .accel
                    .on_rx_data(&entries, pkt.len(), flow, &mut self.recv, None, now);
                if n > 0 {
                    d.flush_parked_fin(&mut self.recv, now);
                }
            }
            crate::dgram::DgramBody::Ack {
                recv_offset,
                max_offset,
                sacks,
                flags,
            } => {
                if d.accel.on_rx_ack(
                    recv_offset,
                    max_offset,
                    &sacks,
                    flags,
                    pkt.len(),
                    flow,
                    &mut self.send,
                    now,
                ) {
                    let acked = self.send.acked();
                    if let Some(r) = self.redundant.as_mut() {
                        r.dup.prune_acked(acked);
                    }
                }
            }
            crate::dgram::DgramBody::Fin { offset } => {
                d.accel.on_rx_fin(offset, pkt.len(), flow, now);
                d.flush_parked_fin(&mut self.recv, now);
            }
        }
        self.check_done();
        true
    }

    /// The caller should open a new carrier and call [`attach`](Self::attach).
    pub fn wants_attach(&self, now: Instant) -> bool {
        self.need_attach && !self.is_closed() && self.backoff_until.is_none_or(|t| now >= t)
    }

    /// Carriers the caller should close (superseded or timed out).
    pub fn take_abandoned(&mut self) -> Vec<CarrierId> {
        std::mem::take(&mut self.abandoned)
    }

    /// Whether `cid` is still the session's live carrier. Once false the
    /// caller flushes what [`poll_transmit`](Self::poll_transmit) returned
    /// and closes it.
    pub fn carrier_live(&self, cid: CarrierId) -> bool {
        !self.is_closed()
            && (self.carrier == Some(cid) || self.redundant.as_ref().is_some_and(|r| r.cid == cid))
    }

    /// Bind a new carrier and queue OPEN / OPEN retry / RESUME on it.
    pub fn attach(&mut self, cid: CarrierId, now: Instant) {
        if self.is_closed() {
            self.abandoned.push(cid);
            return;
        }
        // A new current carrier is a move. The spare was authenticated at
        // the old generation; keeping it would make that generation
        // ambiguous, so it is dropped (rule 6).
        self.promoted_in_gen = false;
        self.stall_hint = false;
        if self.carrier != Some(cid) {
            self.drop_spare_for_move();
        }
        if let Some(old) = self.carrier.replace(cid) {
            if old != cid {
                self.abandoned.push(old);
            }
        }
        if self.attached_once {
            self.gen += 1;
        }
        self.need_attach = false;
        self.backoff_until = None;
        self.confirmed = false;
        self.rst = None;
        self.sync_pacer();
        self.attach_started = Some(now);
        self.park.cancel();
        self.last_rx = now;
        self.progressed = false;
        self.rx_partial = false;
        self.ka_due = false;
        let hello = if !self.ever_opened {
            let retry = self.attached_once;
            if !retry {
                self.open_started = Some(now);
                let room = MAX_PAYLOAD.saturating_sub(self.open_header_len());
                let limit = room.min(self.pacer.peek_cap(now));
                self.first_len = self.send.take_first_len(limit);
                self.hello_first = self.first_len;
                self.state = State::Opening;
                Frame::Open(self.open_frame(false, Vec::new()))
            } else {
                self.hello_first = self.send.take_first_len(self.first_len);
                Frame::Open(self.open_frame(true, Vec::new()))
            }
        } else {
            self.state = State::Attaching;
            self.recv.new_path(now);
            self.recv.mark_acked();
            // Everything sent but not acknowledged goes out again on this
            // carrier: that is the path's replay cost (see
            // [`QualityEvent::Replay`]). Both figures are deltas since the
            // last report, so the exit's tracker sums them across sessions.
            let sent_hw = self.send.sent_hw();
            let sent = sent_hw.saturating_sub(self.quality_sent);
            let replayed = sent_hw.saturating_sub(self.send.acked());
            {
                let m = self.moves_mut();
                m.resumes = m.resumes.saturating_add(1);
                m.bytes_replayed = m.bytes_replayed.saturating_add(replayed);
            }
            if sent > 0 || replayed > 0 {
                self.quality = Some(QualityEvent::Replay { sent, replayed });
                self.quality_sent = sent_hw;
            }
            Frame::Resume(Resume {
                version: VERSION,
                ticket: self.params.ticket.clone(),
                anchor_node_id: self.params.anchor_node_id,
                anchor_instance_id: self.instance_id,
                session_id: self.session_id,
                resume_secret: self.secret,
                attach_gen: self.gen,
                recv_offset: self.recv.recv_offset(),
                max_offset: self.recv.max_offset(),
                t_stall_ms: Some(self.stall_ms()),
            })
        };
        self.attached_once = true;
        self.hello = Some(Box::new(hello));
    }

    fn open_frame(&self, retry: bool, first_data: Vec<u8>) -> Open {
        Open {
            version: VERSION,
            ticket: self.params.ticket.clone(),
            session_id: self.session_id,
            resume_secret: self.secret,
            attach_gen: self.gen,
            retry,
            anchor_instance_id: if retry { self.params.instance_hint } else { 0 },
            kind: self.params.kind,
            target: self.params.target.clone(),
            exit_class: self.params.exit_class,
            t_stall_ms: Some(self.stall_ms()),
            first_data,
        }
    }

    /// This side's stall bound, told to the relay so its keepalive comes
    /// often enough for it (r9). An AI session announces [`crate::Timing::t_stall_ai`]
    /// (5 s): that is the silence it actually waits, spare or not, and the
    /// relay's keepalive is half of the shorter of its own `t_stall` and
    /// this announcement (never below [`crate::MIN_CLIENT_STALL`]).
    /// Announcing the old 1 s bound would tell the relay the client gives
    /// the carrier up inside normal TCP recovery. In the wire range
    /// ([`STALL_MS_MAX`]); a validated configuration
    /// ([`crate::Timing::validate_client`]) is never below the floor, so
    /// the relay serves it as announced.
    fn stall_ms(&self) -> u64 {
        self.stall_limit()
            .as_millis()
            .clamp(1, u128::from(STALL_MS_MAX)) as u64
    }

    fn open_header_len(&self) -> usize {
        // Worst case: retry with an 8-byte instance varint.
        let mut f = self.open_frame(true, Vec::new());
        f.anchor_instance_id = u64::MAX >> 2;
        let mut v = Vec::new();
        Frame::Open(f).encode(&mut v);
        v.len() - 2
    }

    /// Network change or a dead control stream: move to a new carrier.
    /// The carrier left counts against [`MAX_FRUITLESS`] when something
    /// of ours was outstanding or a frame was arriving on it.
    pub fn reattach(&mut self, now: Instant) {
        if self.is_closed() || self.need_attach {
            return;
        }
        self.carrier_lost(now, false);
        self.move_carrier(now);
    }

    fn move_carrier(&mut self, now: Instant) {
        if self.is_closed() || self.need_attach {
            return;
        }
        // Same as [`attach`](Self::attach): a move drops the spare.
        self.promoted_in_gen = false;
        self.stall_hint = false;
        self.drop_spare_for_move();
        if let Some(old) = self.carrier.take() {
            self.abandoned.push(old);
        }
        self.confirmed = false;
        self.need_attach = true;
        self.slow_window_start = None;
        if self.state == State::Active {
            self.state = State::Attaching;
        }
        self.detached_since.get_or_insert(now);
    }

    /// `STALL{session_id, attach_gen}` from the control stream (B1).
    ///
    /// A bound spare is promoted instead of dialing: the relay emits this
    /// when it gives the current carrier up, and promotes the same spare on
    /// its side. A hint that arrives after that promotion, while this
    /// carrier is still receiving, is about the carrier already left and is
    /// remembered. If this one then goes quiet, the hint is a real loss,
    /// including a download that has nothing unacked upstream: the relay has
    /// stopped sending. A byte on this carrier clears it.
    pub fn on_stall(&mut self, gen: u32, now: Instant) {
        if gen != self.gen || self.state != State::Active {
            return;
        }
        // Silence is enough. Requiring unacked uplink dropped every hint
        // after a promotion during a token stream: nothing was unacked, so
        // the hint was forgotten, and a relay that had gone DETACHED (the
        // demoted spare never moved, so it would not promote) sent no more
        // downlink.
        if self.promoted_in_gen && now < self.last_rx + self.stall_limit() {
            self.stall_hint = true;
            return;
        }
        self.promoted_in_gen = false;
        // An AI session waits out `t_stall_ai` with or without a spare. A
        // byte received clears the hint. A non-AI session acts now: its
        // relay already waited `t_live`. A hard loss does not come through
        // here.
        if self.params.exit_class == crate::EXIT_CLASS_AI && now < self.last_rx + self.stall_limit()
        {
            self.stall_hint = true;
            return;
        }
        self.act_on_stall(now);
    }

    /// When a remembered `STALL` is acted on: one stall limit after the
    /// last byte on this carrier.
    fn stall_hint_at(&self) -> Option<Instant> {
        if !self.stall_hint {
            return None;
        }
        Some(self.last_rx + self.stall_limit())
    }

    fn act_on_stall(&mut self, now: Instant) {
        self.stall_hint = false;
        self.note_move(MoveReason::RelayStall, now);
        if self.promote_redundant(now, true) {
            return;
        }
        // The relay holds unacknowledged data for us: something was
        // expected, whether or not we have anything to send (r9 F2).
        self.carrier_lost(now, true);
        self.move_carrier(now);
    }

    /// Bytes of a frame not yet complete arrived on carrier `cid` (the
    /// driver's reader reports it, rate-limited), the last of them read at
    /// `rx_at`; or such a frame is here and waits for local memory: the
    /// relay and the path are alive, only slow, so the carrier is not
    /// stalled (r8 N5).
    pub fn on_carrier_progress(&mut self, cid: CarrierId, rx_at: Instant, now: Instant) {
        if self.carrier != Some(cid) || self.is_closed() {
            return;
        }
        self.last_rx = self.last_rx.max(now);
        self.stall_hint = false;
        self.rx_partial = true;
        if self.confirmed && now >= self.last_sent + self.keepalive() {
            self.ka_due = true;
        }
        self.alive(rx_at.min(now), now);
    }

    /// The carrier's writer moved bytes at `at`. Before the attach is
    /// answered those are the hello's: [`crate::Timing::t_attach`] counts from
    /// the last of them, so a hello that takes long to cross a slow
    /// carrier is not given up while it is still moving (r8 N5).
    pub fn on_carrier_sent(&mut self, cid: CarrierId, at: Instant) {
        if let Some(r) = self.redundant.as_mut() {
            if r.cid == cid && !r.bound {
                r.started = r.started.max(at);
            }
        }
        if self.carrier != Some(cid) || self.confirmed || self.is_closed() {
            return;
        }
        if let Some(s) = self.attach_started.as_mut() {
            *s = (*s).max(at);
        }
    }

    fn sync_pacer(&mut self) {
        self.pacer.observe_srtt(self.recv.srtt());
    }

    fn keepalive(&self) -> std::time::Duration {
        (self.stall_limit() / 2).max(std::time::Duration::from_millis(10))
    }

    /// Why this session has given carriers up, and what the moves cost.
    /// A copy; nothing is cleared.
    pub fn move_stats(&self) -> MoveStats {
        self.moves.as_deref().copied().unwrap_or_default()
    }

    fn moves_mut(&mut self) -> &mut MoveStats {
        self.moves
            .get_or_insert_with(|| Box::new(MoveStats::default()))
    }

    fn bump(&mut self, reason: MoveReason) {
        let m = self.moves_mut();
        let slot = match reason {
            MoveReason::Stall => &mut m.stall,
            MoveReason::Hold => &mut m.hold,
            MoveReason::RelayStall => &mut m.relay_stall,
            MoveReason::Closed => &mut m.closed,
            MoveReason::Io => &mut m.io,
            MoveReason::Reject => &mut m.reject,
            MoveReason::Attach => &mut m.attach,
            MoveReason::SlowPath => &mut m.slow_path,
        };
        *slot = slot.saturating_add(1);
    }

    fn note_move(&mut self, reason: MoveReason, now: Instant) {
        if self.is_closed() {
            return;
        }
        self.bump(reason);
        if self.loss_at.is_none() {
            self.loss_at = Some(now);
        }
    }

    fn note_promotion(&mut self, swapped: bool, replayed: u64) {
        let m = self.moves_mut();
        m.promotions = m.promotions.saturating_add(1);
        if swapped {
            m.swaps = m.swaps.saturating_add(1);
        }
        m.bytes_replayed = m.bytes_replayed.saturating_add(replayed);
    }

    fn note_recovery(&mut self, now: Instant) {
        let Some(at) = self.loss_at.take() else {
            return;
        };
        let us = u64::try_from(now.saturating_duration_since(at).as_micros()).unwrap_or(u64::MAX);
        let m = self.moves_mut();
        m.recovery_us_sum = m.recovery_us_sum.saturating_add(us);
        if us > m.recovery_us_max {
            m.recovery_us_max = us;
        }
        m.recoveries = m.recoveries.saturating_add(1);
    }

    /// Carriers lost in a row with something expected on them and nothing
    /// moved (see [`MAX_FRUITLESS`]).
    pub fn fruitless_carriers(&self) -> u32 {
        self.fruitless
    }

    /// The latest [`Health`] report since the last call.
    pub fn take_health(&mut self) -> Option<Health> {
        self.health.take()
    }

    /// The latest [`QualityEvent`] since the last call.
    pub fn take_quality(&mut self) -> Option<QualityEvent> {
        self.quality.take()
    }

    /// The current carrier is being given up (closed, stalled, or held a
    /// frame too long). Losing one that moved nothing while something was
    /// expected on it backs off the next attempt, exponentially, and the
    /// [`MAX_FRUITLESS`]th in a row ends a non-AI session: a path that cannot
    /// move data is not redialled without bound (r8 N5). An AI session keeps
    /// backing off but ends only at [`crate::Timing::t_detached_ai`]. A
    /// carrier that made progress is replaced at once.
    ///
    /// "Expected" does not depend on the upload (r9 F2): `expected` is set
    /// by the callers that know the carrier owed us something (a stall
    /// timer, a STALL hint, a hold timeout, an unanswered attach); besides
    /// that, anything of ours outstanding, or a frame that was arriving
    /// and never completed (its header or its body), counts. End-to-end
    /// progress (new data received, or new bytes acknowledged) resets the
    /// count, and so does the session's one OPENED; an answered RESUME
    /// does not.
    fn carrier_lost(&mut self, now: Instant, expected: bool) {
        if self.is_closed() || self.carrier.is_none() {
            return;
        }
        // Anything outstanding, sent or not: bytes that arrived after the
        // last carrier that took data died are never sent before an
        // attach is answered, and must still count.
        // A carrier answered and lost again before `t_live` without moving
        // anything counts too: otherwise a path that accepts RESUME and
        // drops the carrier at once is redialled in a tight loop. A carrier
        // that served an idle session for longer and then closed does not.
        let brief = !self.progressed
            && self
                .confirmed_at
                .is_some_and(|c| now < c + self.cfg.timing.t_live);
        let failed = expected || !self.confirmed || brief || self.send.pending() || self.rx_partial;
        if failed && (expected || !self.progressed) {
            // Health: this carrier failed. A stall, a hold timeout or an
            // unanswered attach is a failure even if data moved on it
            // before (r10 N6); a carrier that moved data and was then
            // closed or left for a network change proves nothing either
            // way (the next one shows).
            self.health = Some(Health::Failed);
            self.up_reported = None;
            self.alive_reported = None;
            self.quality = Some(QualityEvent::CarrierLost);
        }
        if self.progressed {
            // Budget: a carrier that moved data resets it.
            self.fruitless = 0;
            return;
        }
        if !failed {
            return;
        }
        self.fruitless += 1;
        // AI sessions do not end on the count. The caller is still waiting
        // on a stream it cannot resume; [`crate::Timing::t_detached_ai`] is
        // the give-up. The count still backs off the next dial.
        if self.fruitless >= MAX_FRUITLESS && self.params.exit_class != crate::EXIT_CLASS_AI {
            self.close(CloseReason::Reset(LOCAL_GIVE_UP));
            return;
        }
        let d = (RECONNECT_BACKOFF * (1 << (self.fruitless - 1).min(8))).min(RECONNECT_BACKOFF_MAX);
        let until = now + d;
        self.backoff_until = Some(self.backoff_until.map_or(until, |b| b.max(until)));
    }

    pub fn on_carrier_closed(&mut self, cid: CarrierId, now: Instant) {
        self.carrier_gone(cid, now, MoveReason::Closed);
    }

    /// The driver gave carrier `cid` up because a frame on it stopped
    /// moving for the transport hold, or outlived the hold cap (either
    /// direction): it owed us bytes, whatever else is outstanding (r9 F2).
    pub fn on_carrier_stuck(&mut self, cid: CarrierId, now: Instant) {
        self.carrier_gone(cid, now, MoveReason::Hold);
    }

    /// A write on carrier `cid` failed. A hard loss, counted apart from EOF
    /// so a stall can be told from a broken write.
    pub fn on_carrier_io(&mut self, cid: CarrierId, now: Instant) {
        self.carrier_gone(cid, now, MoveReason::Io);
    }

    fn carrier_gone(&mut self, cid: CarrierId, now: Instant, reason: MoveReason) {
        let stuck = reason == MoveReason::Hold;
        // Any hard failure on the spare (close, I/O error, transport hold)
        // drops only that carrier, even if it was previously demoted by a
        // stall: keeping a hung writer/hold carrier leaves tx_slot stuck.
        if self.redundant.as_ref().is_some_and(|r| r.cid == cid) {
            self.drop_redundant();
            return;
        }
        if self.carrier != Some(cid) {
            return;
        }
        // The peer holds everything it needs: our whole upload is
        // acknowledged and its FIN is acknowledged by us, so no new
        // carrier can ever move a byte for this session.
        if self.send.done() && self.recv.fin_acked() {
            self.carrier = None;
            self.drop_redundant();
            return;
        }
        // A bound spare becomes the current carrier. Hard losses (close,
        // I/O error, or transport hold) close the carrier left rather than
        // demoting it; only stalls (`t_stall`/`STALL`) demote.
        self.note_move(reason, now);
        if self.promote_redundant(now, false) {
            return;
        }
        self.drop_spare_for_move();
        self.carrier_lost(now, stuck);
        self.carrier = None;
        if self.is_closed() {
            return;
        }
        self.confirmed = false;
        self.need_attach = true;
        self.slow_window_start = None;
        if self.state == State::Active {
            self.state = State::Attaching;
        }
        self.detached_since.get_or_insert(now);
    }

    fn close(&mut self, reason: CloseReason) {
        if !self.is_closed() {
            if reason == CloseReason::Reset(LOCAL_GIVE_UP) && self.rst.is_none() {
                self.health = Some(Health::GaveUp);
            }
            self.state = State::Closed(reason);
            self.need_attach = false;
            self.hello = None;
            self.want_redundant = false;
            self.slow_window_start = None;
            if let Some(d) = self.dgram.as_mut() {
                d.accel.bound = false;
                d.bind_due = false;
                d.next_bind_ping = [None; 2];
            }
            let rst = self.rst;
            let acked = self.send.acked();
            if let (Some(code), Some(r)) = (rst, self.redundant.as_mut().filter(|r| r.bound)) {
                r.hello = false;
                r.ack_due = false;
                r.fin_due = None;
                r.dup.drop_due(acked);
                r.rst_due = Some(code);
            } else {
                self.drop_redundant();
            }
        }
    }

    fn fatal(&mut self, e: ProtoError) -> Result<(), ProtoError> {
        self.rst = Some(code::PROTOCOL);
        self.close(CloseReason::Reset(code::PROTOCOL));
        Err(e)
    }

    /// A frame decoded from carrier `cid`, read off it just now (see
    /// [`Self::on_frame_at`]).
    pub fn on_frame(
        &mut self,
        cid: CarrierId,
        frame: Frame,
        now: Instant,
    ) -> Result<(), ProtoError> {
        self.on_frame_at(cid, frame, now, now)
    }

    /// A frame decoded from carrier `cid`, its last byte read off it at
    /// `rx_at`. An error means the carrier is broken; for the current
    /// carrier the session is closed as well. A frame that moves nothing
    /// (a duplicate keepalive ACK) is path liveness only at `rx_at`: one
    /// already buffered that waited for local memory and is handled now
    /// is no new evidence (r13).
    pub fn on_frame_at(
        &mut self,
        cid: CarrierId,
        frame: Frame,
        rx_at: Instant,
        now: Instant,
    ) -> Result<(), ProtoError> {
        self.sync_pacer();
        if self.redundant.as_ref().is_some_and(|r| r.cid == cid) {
            if self.is_closed() {
                return Ok(());
            }
            return self.on_redundant(frame, now);
        }
        if self.carrier != Some(cid) {
            // Superseded carrier: only DATA, deduplicated by offset.
            if let Frame::Data { offset, data, .. } = frame {
                if !self.is_closed() {
                    let _ = self.recv.on_data(offset, &data, now);
                }
            }
            return Ok(());
        }
        if self.is_closed() {
            return Ok(());
        }
        self.last_rx = now;
        self.stall_hint = false;
        self.rx_partial = false;
        let r = self.on_current(frame, now);
        if let Err(e) = r {
            return self.fatal(e);
        }
        // After the frame: OPENED / progress report Up instead.
        self.alive(rx_at.min(now), now);
        self.update_slow_window(now);
        self.check_done();
        Ok(())
    }

    /// Bytes on carrier `cid` could not be decoded.
    pub fn on_decode_error(&mut self, cid: CarrierId, e: ProtoError) {
        if self.redundant.as_ref().is_some_and(|r| r.cid == cid) {
            self.drop_redundant();
            return;
        }
        if self.carrier == Some(cid) && !self.is_closed() {
            self.bump(MoveReason::Io);
            let _ = self.fatal(e);
        }
    }

    /// A frame from the spare carrier. `REDUNDANT_OK` binds it. Session
    /// frames are applied like the current carrier once bound (duplicates
    /// are free). Anything that fails parsing of the stream, a REJECT, or
    /// a generation mismatch drops only this carrier.
    fn on_redundant(&mut self, frame: Frame, now: Instant) -> Result<(), ProtoError> {
        let gen = self.redundant.as_ref().map(|r| r.gen);
        if let Frame::RedundantOk(ok) = frame {
            let bound = self.redundant_bound();
            if gen == Some(ok.attach_gen) && !bound {
                if let Some(r) = self.redundant.as_mut() {
                    r.bound = true;
                    r.hello = false;
                    r.demoted_at = None;
                    r.next_probe = None;
                    r.last_activity = now;
                }
                // The relay's snapshot. Never fatal: the spare is optional.
                let prev_acked = self.send.acked();
                let _ = self.send.on_ack(ok.recv_offset, ok.max_offset);
                let acked = self.send.acked();
                self.pacer.on_ack(acked.saturating_sub(prev_acked), now);
                let cursor = self.send.cursor();
                let fin_in_flight = self
                    .send
                    .fin_offset()
                    .filter(|&f| self.send.sent_hw() > f && !self.send.done());
                let dup_delay = self.cfg.redundancy.dup_delay_for(self.params.exit_class);
                let max_dup = self.cfg.redundancy.max_frame_bytes;
                if let Some(r) = self.redundant.as_mut() {
                    r.dup.reset(acked);
                    if cursor > acked {
                        if let Some(delay) = dup_delay {
                            r.dup.seed_inflight(acked, cursor, max_dup, delay, now);
                        }
                    }
                    r.fin_due = fin_in_flight;
                }
            } else {
                self.drop_redundant();
            }
            return Ok(());
        }
        match &frame {
            Frame::Reject(_) => {
                self.drop_redundant();
                return Ok(());
            }
            Frame::Rst { code } => {
                self.close(CloseReason::Reset(*code));
                return Ok(());
            }
            _ => {}
        }
        let Some(r) = self.redundant.as_mut().filter(|r| r.bound) else {
            return Ok(());
        };
        r.demoted_at = None;
        r.next_probe = None;
        r.last_activity = now;
        match frame {
            Frame::Data { offset, data, .. } => {
                if let Ok(n) = self.recv.on_data_ooo(offset, &data, now) {
                    if n > 0 {
                        if let Some(r) = self.redundant.as_mut() {
                            r.progressed_at = Some(now);
                            r.ack_due = true;
                        }
                        if let Some(d) = self.dgram.as_mut() {
                            d.flush_parked_fin(&mut self.recv, now);
                        }
                        self.made_progress(now);
                    }
                }
                self.check_done();
            }
            Frame::Ack {
                recv_offset,
                max_offset,
            } => {
                let prev_acked = self.send.acked();
                if self.send.on_ack(recv_offset, max_offset).ok() == Some(true) {
                    let acked = self.send.acked();
                    self.pacer.on_ack(acked.saturating_sub(prev_acked), now);
                    if let Some(r) = self.redundant.as_mut() {
                        r.dup.prune_acked(acked);
                        r.progressed_at = Some(now);
                    }
                    if let Some(d) = self.dgram.as_mut() {
                        d.accel.prune_acked(acked);
                    }
                    self.made_progress(now);
                    self.check_done();
                }
            }
            Frame::Fin { offset } => {
                if offset > self.recv.recv_offset() {
                    return Ok(());
                }
                let was_fin = self.recv.fin_received();
                if self.recv.on_fin(offset, now).is_ok() {
                    if let Some(r) = self.redundant.as_mut() {
                        if !was_fin {
                            r.progressed_at = Some(now);
                        }
                        r.ack_due = true;
                    }
                    if !was_fin {
                        self.made_progress(now);
                    }
                    self.check_done();
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn on_current(&mut self, frame: Frame, now: Instant) -> Result<(), ProtoError> {
        match frame {
            Frame::Opened(o) => {
                if o.attach_gen != self.gen {
                    return Ok(());
                }
                if self.state != State::Opening || self.confirmed || self.ever_opened {
                    return Err(ProtoError::Violation("unexpected OPENED"));
                }
                let prev_acked = self.send.acked();
                self.send.on_ack(o.recv_offset, o.max_offset)?;
                self.pacer
                    .on_ack(self.send.acked().saturating_sub(prev_acked), now);
                self.instance_id = o.instance_id;
                self.established(now);
                // OPENED proves the path (the relay reached the site), so
                // OPEN retries lost before it no longer count (r10 N5).
                // It is not progress: the carrier that brought it still
                // counts if it is then lost with something expected, and
                // OPENED comes once per session, so it cannot reset the
                // budget in a loop (RESUMED never resets it).
                self.fruitless = 0;
                self.up_reported = Some(now);
                self.alive_reported = Some(now);
                self.health = Some(Health::Up);
            }
            Frame::Resumed(r) => {
                if r.attach_gen != self.gen {
                    return Ok(());
                }
                if self.confirmed || !matches!(self.state, State::Opening | State::Attaching) {
                    return Err(ProtoError::Violation("unexpected RESUMED"));
                }
                // R2-2b: an OPEN retry the relay treated as a resume is the
                // same as OPENED; replay from the relay's snapshot.
                let acked = self.send.acked();
                self.send.rewind(r.recv_offset, r.max_offset)?;
                self.pacer.on_loss();
                self.instance_id = r.instance_id;
                // A bare RESUMED is not progress (r9 F2): a path that
                // answers RESUME and then stalls keeps counting against
                // the bound. Bytes the relay got that we had not seen
                // acknowledged are progress.
                self.established(now);
                if self.send.acked() > acked {
                    self.made_progress(now);
                }
            }
            Frame::Reject(rj) => {
                // REJECT(version) carries generation 0 whatever we sent: a
                // peer of another wire version cannot read the rest of our
                // OPEN / RESUME (r10 N3). On the current carrier it answers
                // our latest frame, so it ends the session at once rather
                // than leaving a RESUME to time out and redial.
                if rj.attach_gen != self.gen && rj.code != code::VERSION {
                    return Ok(());
                }
                match rj.code {
                    code::STALE_GEN => {}
                    code::ANCHOR_UNREACHABLE => {
                        self.note_move(MoveReason::Reject, now);
                        // B2: retry with backoff until T_detached.
                        if let Some(old) = self.carrier.take() {
                            self.abandoned.push(old);
                        }
                        self.confirmed = false;
                        self.need_attach = true;
                        self.backoff_until = Some(now + self.backoff);
                        self.backoff = (self.backoff * 2).min(std::time::Duration::from_secs(5));
                        self.detached_since.get_or_insert(now);
                    }
                    _ => {
                        self.note_move(MoveReason::Reject, now);
                        let reason = CloseReason::from_reject(
                            &rj,
                            self.send.fin_offset(),
                            self.recv.fin_received(),
                        );
                        self.close(reason);
                    }
                }
            }
            Frame::Rst { code } => self.close(CloseReason::Reset(code)),
            // After the spare is promoted these can still be in flight.
            Frame::RedundantOk(_) | Frame::RedundantAttach(_) => {}
            Frame::DgramBindOk(ok) if self.confirmed => {
                if ok.attach_gen == self.gen {
                    if let Some(d) = self.dgram.as_mut() {
                        if !d.accel.bound && crate::ct_eq(&ok.nonce, &d.accel.nonce) {
                            d.accel.bound = true;
                            d.flow_confirmed = [false; 2];
                            d.bind_ping_attempts = [0; 2];
                            for f in 0..usize::from(d.active_flows) {
                                d.accel.queue_ack_flag(f, FLAG_BIND);
                                d.bind_ping_attempts[f] = 1;
                                d.next_bind_ping[f] = Some(now + d.accel.retx_after());
                            }
                        }
                    }
                }
            }
            Frame::DgramBind(_) | Frame::DgramBindOk(_) => {}
            Frame::Pad(_) | Frame::Dgram { .. } => {}
            Frame::Data { offset, data, .. } if self.confirmed => {
                let end = offset.saturating_add(data.len() as u64);
                let n = if self.promoted_in_gen {
                    self.recv.on_data_ooo(offset, &data, now)?
                } else {
                    self.recv.on_data(offset, &data, now)?
                };
                let mut reliable_new = n > 0;
                if let Some(d) = self.dgram.as_mut() {
                    if end > d.accel.reliable_rx_hw {
                        d.accel.reliable_rx_hw = end;
                        d.accel.on_reliable_progress(self.send.acked());
                        reliable_new = true;
                    }
                    d.flush_parked_fin(&mut self.recv, now);
                }
                if reliable_new {
                    self.made_progress(now);
                }
            }
            Frame::Ack {
                recv_offset,
                max_offset,
            } if self.confirmed => {
                let prev_acked = self.send.acked();
                let ack_moved = self.send.on_ack(recv_offset, max_offset)?;
                let acked = self.send.acked();
                if ack_moved {
                    self.pacer.on_ack(acked.saturating_sub(prev_acked), now);
                }
                if let Some(r) = self.redundant.as_mut() {
                    r.dup.prune_acked(acked);
                }
                let mut reliable_new = ack_moved;
                if let Some(d) = self.dgram.as_mut() {
                    if recv_offset > d.accel.reliable_ack_hw {
                        d.accel.reliable_ack_hw = recv_offset;
                        d.accel.on_reliable_progress(acked);
                        reliable_new = true;
                    } else if ack_moved {
                        d.accel.prune_acked(acked);
                    }
                }
                if reliable_new {
                    self.made_progress(now);
                }
            }
            Frame::Fin { offset } if self.confirmed => {
                if self.promoted_in_gen && offset > self.recv.recv_offset() {
                    return Ok(());
                }
                if let Some(d) = self.dgram.as_mut() {
                    if d.accel.parked_fin == Some(offset) {
                        d.accel.parked_fin = None;
                    }
                }
                self.recv.on_fin(offset, now)?;
            }
            _ => return Err(ProtoError::Violation("unexpected frame on session carrier")),
        }
        Ok(())
    }

    /// New data moved end to end on the current carrier.
    fn made_progress(&mut self, now: Instant) {
        self.note_recovery(now);
        if !self.progressed {
            self.progressed = true;
            self.fruitless = 0;
        }
        // Proof of the path, refreshed while data keeps moving so the
        // caller can tell recent success from old (r10 N6).
        if self.up_reported.is_none_or(|t| now >= t + HEALTH_REFRESH) {
            self.up_reported = Some(now);
            self.alive_reported = Some(now);
            self.evidence_at = Some(now);
            self.health = Some(Health::Up);
        }
    }

    /// Bytes from the relay arrived on the current carrier at `at` (see
    /// [`Health::Alive`]). Nothing is reported unless they are newer than
    /// the evidence already reported (r12 #1).
    fn alive(&mut self, at: Instant, now: Instant) {
        if !self.confirmed || self.is_closed() || self.health.is_some() {
            return;
        }
        if self.evidence_at.is_some_and(|e| at <= e) {
            return;
        }
        if self
            .alive_reported
            .is_none_or(|t| now >= t + HEALTH_REFRESH)
        {
            self.alive_reported = Some(now);
            self.evidence_at = Some(at);
            self.health = Some(Health::Alive(at));
        }
    }

    fn established(&mut self, now: Instant) {
        self.confirmed = true;
        self.confirmed_at = Some(now);
        self.ever_opened = true;
        self.state = State::Active;
        self.attach_started = None;
        self.detached_since = None;
        self.backoff = std::time::Duration::from_millis(200);
        self.update_slow_window(now);
        if self.dgram_enabled() {
            let mut nonce = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut nonce);
            let rx_hw = self.recv.recv_offset();
            let ack_hw = self.send.acked();
            let gen = self.gen;
            let active_flows = self.dgram_flows;
            let cfg = self.cfg.dgram;
            let sid = self.session_id;
            let d = self.dgram.get_or_insert_with(|| {
                Box::new(ClientDgram {
                    accel: DgramAccel::new(cfg, sid, gen, nonce, now),
                    bind_due: true,
                    active_flows,
                    flow_confirmed: [false; 2],
                    bind_ping_attempts: [0; 2],
                    next_bind_ping: [None; 2],
                })
            });
            d.active_flows = active_flows;
            d.arm(gen, nonce, rx_hw, ack_hw, now);
        }
    }

    fn check_done(&mut self) {
        if !self.is_closed() && self.send.done() && self.recv.fin_acked() && self.recv.eof() {
            self.close(CloseReason::Clean);
        }
    }

    fn mirror_primary_send(&mut self, meta: SentFrame, now: Instant) {
        if let Some(d) = self.dgram.as_mut() {
            let active = usize::from(d.active_flows);
            match meta {
                SentFrame::Fin(offset) => d.accel.on_primary_fin(offset, active, now),
                SentFrame::Data { offset, len } => {
                    d.accel
                        .on_primary_data(self.send.acked(), offset, len, active, now);
                }
            }
        }
        let Some(r) = self
            .redundant
            .as_mut()
            .filter(|r| r.bound && r.demoted_at.is_none())
        else {
            return;
        };
        match meta {
            SentFrame::Fin(offset) => r.fin_due = Some(offset),
            SentFrame::Data { offset, len } => {
                if let Some(delay) = self.cfg.redundancy.dup_delay_for(self.params.exit_class) {
                    r.dup.on_primary_data(
                        self.send.acked(),
                        offset,
                        len,
                        self.cfg.redundancy.max_frame_bytes,
                        delay,
                        now,
                    );
                }
            }
        }
    }

    fn redundant_next_tx(&mut self, now: Instant) -> Option<TxNext> {
        let closed = self.is_closed();
        let acked = self.send.acked();
        let recv_offset = self.recv.recv_offset();
        let max_offset = self.recv.max_offset();
        let r = self.redundant.as_mut()?;
        if r.hello {
            return Some(TxNext::RedundantHello);
        }
        if let Some(code) = r.rst_due {
            return Some(TxNext::RedundantRst(code));
        }
        if closed || !r.bound {
            return None;
        }
        if r.ack_due {
            r.ack_due = false;
            r.last_acked = (recv_offset, max_offset);
            return Some(TxNext::Frame(Frame::Ack {
                recv_offset,
                max_offset,
            }));
        }
        r.dup.prune_acked(acked);
        if let Some(offset) = r.fin_due {
            if acked > offset {
                r.fin_due = None;
            } else if acked == offset {
                r.fin_due = None;
                return Some(TxNext::Frame(Frame::Fin { offset }));
            }
        }
        r.dup
            .peek_due(now)
            .map(|(offset, len)| TxNext::RedundantDup(offset, len))
    }

    /// `true` while the spare carrier still needs to send `REDUNDANT_ATTACH`
    /// (never shed under elastic pressure).
    pub fn is_redundant_hello(&self) -> bool {
        self.redundant.as_ref().is_some_and(|r| r.hello)
    }

    /// Drop queued Stage 2 duplicates and mirrored control frames on the spare
    /// carrier when its writer queue or the elastic pool is busy. Preserves
    /// `REDUNDANT_ATTACH` and terminal `RST`.
    pub fn skip_redundant_tx(&mut self, now: Instant) {
        let acked = self.send.acked();
        if let Some(r) = self.redundant.as_mut() {
            r.dup.drop_due(acked);
            r.ack_due = false;
            r.fin_due = None;
            r.last_activity = now;
        }
    }

    /// What goes out next on carrier `cid`.
    fn next_tx(&mut self, cid: CarrierId, now: Instant) -> Option<TxNext> {
        if self.redundant.as_ref().is_some_and(|r| r.cid == cid) {
            return self.redundant_next_tx(now);
        }
        if self.carrier != Some(cid) {
            return None;
        }
        if self.hello.is_some() {
            return Some(TxNext::Hello);
        }
        if let Some(code) = self.rst.take() {
            return Some(TxNext::Frame(Frame::Rst { code }));
        }
        if self.is_closed() {
            return None;
        }
        // Before the answer only the first OPEN may carry optimistic DATA.
        let optimistic = self.state == State::Opening && self.gen == 0 && !self.confirmed;
        if !self.confirmed && !optimistic {
            return None;
        }
        if self.confirmed {
            if let Some(d) = self.dgram.as_mut() {
                if d.bind_due {
                    d.bind_due = false;
                    return Some(TxNext::Frame(Frame::DgramBind(DgramBind {
                        session_id: self.session_id,
                        attach_gen: self.gen,
                        nonce: d.accel.nonce,
                    })));
                }
            }
            let piggyback = self.send.has_sendable();
            if let Some(ack) = self.recv.poll_ack(now, piggyback) {
                self.ka_due = false;
                let cur = (self.recv.recv_offset(), self.recv.max_offset());
                if let Some(r) = self
                    .redundant
                    .as_mut()
                    .filter(|r| r.bound && r.demoted_at.is_none())
                {
                    if cur != r.last_acked {
                        r.ack_due = true;
                    }
                }
                self.check_done();
                return Some(TxNext::Frame(ack));
            }
            if self.ka_due && !self.send.has_sendable() {
                self.ka_due = false;
                return Some(TxNext::Frame(self.recv.force_ack()));
            }
        }
        Some(TxNext::Send)
    }

    /// Whether [`poll_transmit`](Self::poll_transmit) would return a
    /// frame now (so a driver only takes memory for one when it would).
    pub fn has_transmit(&self, cid: CarrierId, now: Instant) -> bool {
        if self.redundant.as_ref().is_some_and(|r| r.cid == cid) {
            let acked = self.send.acked();
            return self.redundant.as_ref().is_some_and(|r| {
                r.hello
                    || r.rst_due.is_some()
                    || (!self.is_closed()
                        && r.bound
                        && (r.ack_due
                            || r.fin_due.is_some_and(|off| acked == off)
                            || r.dup.has_due_unacked(acked, now)))
            });
        }
        if self.carrier != Some(cid) {
            return false;
        }
        if self.hello.is_some() || self.rst.is_some() {
            return true;
        }
        if self.is_closed() {
            return false;
        }
        let optimistic = self.state == State::Opening && self.gen == 0 && !self.confirmed;
        if !self.confirmed && !optimistic {
            return false;
        }
        (self.confirmed && self.dgram.as_ref().is_some_and(|d| d.bind_due))
            || self.send.has_sendable()
            || (self.confirmed
                && (self.ka_due || self.recv.ack_deadline().is_some_and(|d| d <= now)))
    }

    /// Conservative upper bound on the bytes needed to encode the next frame
    /// for carrier `cid` (so [`Pool`] only reserves 1 block for control/small TX).
    pub fn tx_size_hint(&mut self, cid: CarrierId, now: Instant) -> usize {
        self.sync_pacer();
        if let Some(r) = self.redundant.as_ref().filter(|r| r.cid == cid) {
            if r.hello {
                return FRAME_MAX;
            }
            if r.rst_due.is_some()
                || r.ack_due
                || r.fin_due.is_some_and(|off| self.send.acked() == off)
            {
                return BLOCK;
            }
            if let Some((_, len)) = r.dup.peek_due(now) {
                return len.saturating_add(18).clamp(BLOCK, FRAME_MAX);
            }
            return BLOCK;
        }
        if self.carrier != Some(cid) {
            return BLOCK;
        }
        if self.hello.is_some() {
            return FRAME_MAX;
        }
        if self.rst.is_some() || !self.confirmed || self.dgram.as_ref().is_some_and(|d| d.bind_due)
        {
            return BLOCK;
        }
        if self.recv.ack_deadline().is_some_and(|d| d <= now)
            || (self.ka_due && !self.send.has_sendable())
        {
            return BLOCK;
        }
        self.send.pending_send_hint().min(
            self.pacer
                .peek_cap(now)
                .saturating_add(18)
                .clamp(BLOCK, FRAME_MAX),
        )
    }

    /// Update the rolling slow-path escape window based on current state and
    /// unacked in-flight upload bytes.
    fn update_slow_window(&mut self, now: Instant) {
        let w = self.cfg.timing.slow_escape_window;
        if !self.confirmed
            || self.state != State::Active
            || w.is_zero()
            || self.send.in_flight_bytes() < SLOW_ESCAPE_MIN_INFLIGHT
        {
            self.slow_window_start = None;
            return;
        }
        if self.slow_window_start.is_none()
            && self
                .last_slow_escape
                .is_none_or(|t| now >= t + self.cfg.timing.slow_escape_cooldown)
        {
            self.slow_window_start = Some((now, self.send.acked()));
        }
    }

    /// Next frame for carrier `cid`, if any.
    pub fn poll_transmit(&mut self, cid: CarrierId, now: Instant) -> Option<Frame> {
        self.sync_pacer();
        let f = self.poll_transmit_inner(cid, now);
        if f.is_some() {
            if self.carrier == Some(cid) {
                self.last_sent = now;
                self.update_slow_window(now);
            } else if let Some(r) = self.redundant.as_mut().filter(|r| r.cid == cid) {
                r.last_activity = now;
            }
        }
        f
    }

    fn poll_transmit_inner(&mut self, cid: CarrierId, now: Instant) -> Option<Frame> {
        match self.next_tx(cid, now)? {
            TxNext::Hello => {
                let mut h = *self.hello.take().expect("checked");
                if let Frame::Open(o) = &mut h {
                    o.first_data = self.send.first_data(self.hello_first).concat();
                }
                Some(h)
            }
            TxNext::RedundantHello => {
                let gen = self.redundant.as_ref().filter(|r| r.hello).map(|r| r.gen)?;
                if let Some(r) = self.redundant.as_mut() {
                    r.hello = false;
                }
                Some(self.redundant_attach_frame(gen))
            }
            TxNext::RedundantRst(code) => {
                self.drop_redundant();
                Some(Frame::Rst { code })
            }
            TxNext::RedundantDup(offset, len) => {
                if let Some(r) = self.redundant.as_mut() {
                    r.dup.pop_due(now);
                }
                self.send.dup_frame(offset, len)
            }
            TxNext::Frame(f) => Some(f),
            TxNext::Send => {
                let cap = self.pacer.payload_cap(now);
                let (f, meta) = self.send.poll_frame_meta_capped(cap)?;
                self.mirror_primary_send(meta, now);
                Some(f)
            }
        }
    }

    /// [`poll_transmit`](Self::poll_transmit) encoded straight into `out`
    /// (reserved exactly, application bytes copied once from the replay
    /// buffer, r6 N13), using at most `room` bytes. DATA is cut to fit;
    /// an OPEN or RESUME that does not fit is kept and its size returned.
    pub fn poll_transmit_into(
        &mut self,
        cid: CarrierId,
        now: Instant,
        out: &mut Vec<u8>,
        room: usize,
    ) -> Tx {
        self.sync_pacer();
        let r = self.poll_transmit_into_inner(cid, now, out, room);
        if r == Tx::Wrote {
            if self.carrier == Some(cid) {
                self.last_sent = now;
                self.update_slow_window(now);
            } else if let Some(red) = self.redundant.as_mut().filter(|red| red.cid == cid) {
                red.last_activity = now;
            }
        }
        r
    }

    fn poll_transmit_into_inner(
        &mut self,
        cid: CarrierId,
        now: Instant,
        out: &mut Vec<u8>,
        room: usize,
    ) -> Tx {
        match self.next_tx(cid, now) {
            None => Tx::Idle,
            Some(TxNext::Hello) => {
                let h = self.hello.as_deref().expect("checked");
                let tail = match h {
                    Frame::Open(_) => self.send.first_data(self.hello_first),
                    _ => [&[][..], &[][..]],
                };
                // The header alone is small; its exact size bounds the
                // frame (the length varint grows by at most two bytes).
                let mut hdr = Vec::new();
                h.encode(&mut hdr);
                let need = hdr.len() + 2 + tail[0].len() + tail[1].len();
                if need > room {
                    return Tx::NeedRoom(need);
                }
                out.reserve_exact(need);
                h.encode_with(out, tail);
                self.hello = None;
                Tx::Wrote
            }
            Some(TxNext::RedundantHello) => {
                let Some(gen) = self.redundant.as_ref().filter(|r| r.hello).map(|r| r.gen) else {
                    return Tx::Idle;
                };
                let h = self.redundant_attach_frame(gen);
                let mut hdr = Vec::new();
                h.encode(&mut hdr);
                if hdr.len() > room {
                    return Tx::NeedRoom(hdr.len());
                }
                out.reserve_exact(hdr.len());
                h.encode(out);
                if let Some(r) = self.redundant.as_mut() {
                    r.hello = false;
                }
                Tx::Wrote
            }
            Some(TxNext::RedundantRst(code)) => {
                let f = Frame::Rst { code };
                let need = f.size_hint();
                if need > room {
                    return Tx::NeedRoom(need);
                }
                out.reserve_exact(need);
                f.encode(out);
                self.drop_redundant();
                Tx::Wrote
            }
            Some(TxNext::RedundantDup(offset, len)) => {
                let need = 18 + len;
                if need > room {
                    return Tx::NeedRoom(need);
                }
                if let Some(r) = self.redundant.as_mut() {
                    r.dup.pop_due(now);
                }
                if self.send.dup_frame_into(out, room, offset, len) {
                    Tx::Wrote
                } else {
                    Tx::Idle
                }
            }
            Some(TxNext::Frame(f)) => {
                out.reserve_exact(f.size_hint());
                f.encode(out);
                Tx::Wrote
            }
            Some(TxNext::Send) => {
                let paced_room = room.min(self.pacer.payload_cap(now).saturating_add(18));
                if let Some(meta) = self.send.poll_frame_into_meta(out, paced_room) {
                    self.mirror_primary_send(meta, now);
                    Tx::Wrote
                } else {
                    Tx::Idle
                }
            }
        }
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        self.poll_timeout_writable(true)
    }

    /// [`poll_timeout`](Self::poll_timeout) for a driver that knows
    /// whether it can send on the current carrier now: room in the
    /// writer queue and pool credit for a frame (r9 F3, r10 N4). The
    /// delayed ACK deadline is served only by sending, so it is left out
    /// while sending is blocked (the driver wakes when the writer drains
    /// or credit is released).
    pub fn poll_timeout_writable(&self, writable: bool) -> Option<Instant> {
        if self.is_closed() {
            return None;
        }
        let t = &self.cfg.timing;
        let mut d: Option<Instant> = None;
        let mut put = |x: Option<Instant>| {
            if let Some(x) = x {
                d = Some(d.map_or(x, |d| d.min(x)));
            }
        };
        if !self.ever_opened {
            put(self.open_started.map(|s| s + t.t_open_retry));
        }
        put(self
            .detached_since
            .map(|s| s + t.detach_for(self.params.exit_class)));
        if self.carrier.is_some() && !self.confirmed {
            put(self.attach_started.map(|s| s + t.t_attach));
        }
        let acked = self.send.acked();
        let ka_ai = t.keepalive_ai_for(self.params.exit_class);
        if let Some(r) = &self.redundant {
            if !r.bound {
                put(Some(r.started + t.t_attach));
            } else {
                if let Some(at) = r.demoted_at {
                    put(Some(at + t.t_detached_standby));
                    if writable
                        && self.confirmed
                        && self.state == State::Active
                        && !r.ack_due
                        && r.rst_due.is_none()
                    {
                        put(r.next_probe);
                    }
                }
                if self.confirmed && self.state == State::Active {
                    if r.demoted_at.is_none() && r.progressed_at.is_some_and(|p| p > self.last_rx) {
                        put(Some(self.last_rx + self.stall_limit()));
                    }
                    put(r.dup.next_due_unacked(acked));
                    if r.demoted_at.is_none() && !r.ack_due && r.rst_due.is_none() {
                        if let Some(ka) = ka_ai {
                            put(Some(r.last_activity + ka));
                        }
                    }
                }
            }
        }
        if self.need_attach {
            put(self.backoff_until);
        }
        if self.confirmed {
            if self.send.unacked() {
                put(Some(self.last_rx + self.stall_limit()));
            }
            if self.state == State::Active {
                put(self
                    .slow_window_start
                    .map(|(start, _)| start + t.slow_escape_window));
            }
            put(self.stall_hint_at());
            if writable {
                put(self.recv.ack_deadline());
                if self.state == State::Active && !self.ka_due {
                    if let Some(ka) = ka_ai {
                        put(Some(self.last_sent.max(self.last_rx) + ka));
                    }
                }
            }
        }
        put(self.recv.idle_deadline());
        if self.confirmed {
            if let Some(d) = &self.dgram {
                put(d.accel.next_deadline(acked, usize::from(d.active_flows)));
                if d.accel.bound {
                    for f in 0..usize::from(d.active_flows) {
                        if !d.flow_confirmed[f] {
                            put(d.next_bind_ping[f]);
                        }
                    }
                }
            }
        }
        d
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if self.is_closed() {
            return;
        }
        let t = self.cfg.timing.clone();
        if !self.ever_opened && self.open_started.is_some_and(|s| now >= s + t.t_open_retry) {
            self.rst = None;
            self.close(CloseReason::Reset(LOCAL_GIVE_UP));
            return;
        }
        let detach = t.detach_for(self.params.exit_class);
        if self.detached_since.is_some_and(|s| now >= s + detach) {
            self.close(CloseReason::Reset(LOCAL_GIVE_UP));
            return;
        }
        if self.carrier.is_some()
            && !self.confirmed
            && self.attach_started.is_some_and(|s| now >= s + t.t_attach)
        {
            // T_attach: abandon this attempt, retry on a new carrier (an
            // attempt that got no answer counts against the bound).
            self.note_move(MoveReason::Attach, now);
            self.carrier_lost(now, true);
            if self.is_closed() {
                return;
            }
            let old = self.carrier.take().unwrap();
            self.abandoned.push(old);
            self.need_attach = true;
            self.detached_since.get_or_insert(now);
        }
        // No REDUNDANT_OK within t_attach: drop the spare only. The session
        // stays on its current carrier (an old relay never answers).
        if self
            .redundant
            .as_ref()
            .is_some_and(|r| !r.bound && now >= r.started + t.t_attach)
        {
            self.drop_redundant();
        }
        if self.redundant.as_ref().is_some_and(|r| {
            r.demoted_at
                .is_some_and(|at| now >= at + t.t_detached_standby)
        }) {
            self.drop_redundant();
        }
        if self.stall_hint_at().is_some_and(|due| now >= due) {
            // The remembered hint is about this carrier now, not the one
            // the promotion already left.
            self.promoted_in_gen = false;
            self.act_on_stall(now);
        }
        let stall_limit = self.stall_limit();
        let spare_ahead = self.confirmed
            && self.state == State::Active
            && self.redundant.as_ref().is_some_and(|r| {
                r.bound
                    && r.demoted_at.is_none()
                    && r.progressed_at.is_some_and(|p| p > self.last_rx)
            });
        // A bound spare becomes current. A stall keeps the old carrier as the
        // spare. No RESUME, no failure report. A spare that was demoted and has
        // been silent is not promoted: neither side moved, so this
        // re-attaches. An AI session waits `t_stall_ai` (see [`Self::stall_limit`])
        // with or without a spare; a hard loss does not.
        if self.confirmed
            && (self.send.unacked() || spare_ahead)
            && now >= self.last_rx + stall_limit
        {
            self.note_move(MoveReason::Stall, now);
            if !self.promote_redundant(now, true) {
                self.carrier_lost(now, true);
                self.move_carrier(now);
            }
        }
        if !t.slow_escape_window.is_zero()
            && self.confirmed
            && self.state == State::Active
            && self.send.in_flight_bytes() >= SLOW_ESCAPE_MIN_INFLIGHT
        {
            if let Some((start, acked_at_start)) = self.slow_window_start {
                if now >= start + t.slow_escape_window {
                    let acked_delta = self.send.acked().saturating_sub(acked_at_start);
                    let window_ms =
                        u64::try_from(t.slow_escape_window.as_millis()).unwrap_or(u64::MAX);
                    let min_bytes = t.slow_escape_min_bps.saturating_mul(window_ms) / 1000;
                    if acked_delta < min_bytes {
                        self.slow_window_start = None;
                        self.last_slow_escape = Some(now);
                        self.note_move(MoveReason::SlowPath, now);
                        if !self.promote_redundant(now, true) {
                            self.carrier_lost(now, false);
                            self.move_carrier(now);
                        }
                    } else {
                        self.slow_window_start = Some((now, self.send.acked()));
                    }
                }
            }
        } else {
            self.slow_window_start = None;
        }
        if self.confirmed && self.state == State::Active {
            let ka_ai = t.keepalive_ai_for(self.params.exit_class);
            if let Some(ka_ai) = ka_ai {
                if now >= self.last_sent.max(self.last_rx) + ka_ai {
                    self.ka_due = true;
                }
            }
            if let Some(r) = self.redundant.as_mut() {
                if r.bound && r.rst_due.is_none() {
                    if r.demoted_at.is_some() {
                        if r.next_probe.is_some_and(|p| now >= p) {
                            r.ack_due = true;
                            r.next_probe = t.demoted_probe_interval().map(|d| now + d);
                        }
                    } else if let Some(ka_ai) = ka_ai {
                        if now >= r.last_activity + ka_ai {
                            r.ack_due = true;
                        }
                    }
                }
            }
        }
        if self.recv.idle_deadline().is_some_and(|d| now >= d) {
            self.recv.update_credit(now);
        }
        // A passed backoff is no longer a deadline: `wants_attach` already
        // allows the attempt, and keeping it would make `poll_timeout`
        // return the past while the connect is in flight (busy loop).
        if self.backoff_until.is_some_and(|b| now >= b) {
            self.backoff_until = None;
        }
        if self.confirmed {
            let acked = self.send.acked();
            if let Some(d) = self.dgram.as_mut() {
                d.accel
                    .handle_timeout(now, acked, usize::from(d.active_flows));
                if d.accel.bound {
                    let retx = d.accel.retx_after();
                    for f in 0..usize::from(d.active_flows) {
                        if !d.flow_confirmed[f] && d.next_bind_ping[f].is_some_and(|due| now >= due)
                        {
                            if d.bind_ping_attempts[f] < 3 {
                                d.bind_ping_attempts[f] += 1;
                                d.accel.queue_ack_flag(f, FLAG_BIND);
                                d.next_bind_ping[f] = Some(now + retx);
                            } else {
                                d.next_bind_ping[f] = None;
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- application side ----

    /// Bytes the app may write now.
    pub fn write_capacity(&mut self) -> usize {
        if self.is_closed() {
            0
        } else {
            self.send.write_capacity()
        }
    }

    /// Bytes the app may write now, at most `max`; holds no read-ahead
    /// beyond that (see [`SendHalf::write_capacity_for`]).
    pub fn write_capacity_for(&mut self, max: usize) -> usize {
        if self.is_closed() {
            0
        } else {
            self.send.write_capacity_for(max)
        }
    }

    pub fn write(&mut self, data: &[u8]) -> usize {
        if self.is_closed() {
            return 0;
        }
        let n = self.send.write(data);
        if n > 0 {
            self.park.cancel();
        }
        n
    }

    /// App closed its write side.
    pub fn close_write(&mut self) {
        if !self.is_closed() {
            self.send.close();
        }
    }

    /// App reset the connection.
    pub fn abort(&mut self) {
        self.reset(code::SITE_RESET);
    }

    /// Reset the session locally with `code` (RST to the relay), e.g. when
    /// the control stream reports the device revoked.
    pub fn reset(&mut self, code: u8) {
        if !self.is_closed() {
            self.rst = Some(code);
            self.close(CloseReason::Reset(code));
        }
    }

    pub fn read(&mut self, out: &mut [u8], now: Instant) -> usize {
        let n = self.recv.read(out, now);
        self.check_done();
        n
    }

    /// Received bytes ready for the application, without copying them
    /// out (see [`consume`](Self::consume)).
    pub fn readable(&self) -> &[u8] {
        self.recv.front()
    }

    /// `n` bytes of [`readable`](Self::readable) reached the application.
    pub fn consume(&mut self, n: usize, now: Instant) {
        self.recv.consume(n, now);
        self.check_done();
    }

    /// All data up to the relay's FIN has been read.
    pub fn read_eof(&self) -> bool {
        self.recv.eof()
    }

    // ---- PARK (M9+: matching rule only) ----

    /// Begin a PARK request; the caller sends it on the control stream.
    pub fn request_park(&mut self) -> Option<crate::codec::ParkEntry> {
        if self.state != State::Active || self.send.pending() || self.recv.buffered() > 0 {
            return None;
        }
        let req_id = self.park.request(self.gen);
        Some(crate::codec::ParkEntry {
            session_id: self.session_id,
            req_id,
            attach_gen: self.gen,
            c_recv_offset: self.recv.recv_offset(),
            c_sent_offset: self.send.sent_hw(),
        })
    }

    pub fn on_park_ack(&mut self, ack: &crate::codec::ParkAckEntry) -> ParkDecision {
        self.park.on_ack(ack, self.gen)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::codec::{Opened, VERSION};

    fn established_client(now: Instant) -> ClientSession {
        let pool = Pool::new(8 << 20);
        let mut cfg = Config::default();
        cfg.timing.slow_escape_window = Duration::from_secs(2);
        cfg.timing.slow_escape_min_bps = 16 * 1024;
        cfg.timing.slow_escape_cooldown = Duration::from_secs(10);
        cfg.limits.window_cap = 256 * 1024;
        let params = OpenParams {
            ticket: vec![1, 2, 3],
            kind: Kind::Tcp,
            target: Target::Domain("example.com".into(), 443),
            exit_class: 0,
            anchor_node_id: 1,
            instance_hint: 0,
        };
        let mut c = ClientSession::new(cfg, &pool, params, now).unwrap();
        c.attach(1, now);
        assert!(matches!(c.poll_transmit(1, now), Some(Frame::Open(_))));
        c.on_frame(
            1,
            Frame::Opened(Opened {
                instance_id: 9,
                attach_gen: 0,
                recv_offset: 0,
                max_offset: 256 * 1024,
                window_cap: 256 * 1024,
                ack_bytes: 0,
            }),
            now,
        )
        .unwrap();
        c
    }

    #[test]
    fn slow_path_escape_triggers_only_when_throttled_with_inflight_and_respects_cooldown() {
        let t0 = Instant::now();
        let mut c = established_client(t0);

        // < 4 KiB unacked never triggers slow escape even with sluggish partial ACKs.
        assert_eq!(c.write(&[b'x'; 2048]), 2048);
        assert!(matches!(c.poll_transmit(1, t0), Some(Frame::Data { .. })));
        let mut acked = 0u64;
        for step in 1..=5 {
            acked += 10;
            let at = t0 + Duration::from_millis(step * 500);
            c.on_frame(
                1,
                Frame::Ack {
                    recv_offset: acked,
                    max_offset: 256 * 1024,
                },
                at,
            )
            .unwrap();
            c.handle_timeout(at);
        }
        assert_eq!(c.move_stats().slow_path, 0);
        assert_eq!(c.carrier(), Some(1));

        // >= 4 KiB unacked with slow partial ACKs (< 16 KiB/s across 2 s) escapes.
        let t1 = t0 + Duration::from_secs(3);
        let payload = vec![b'y'; 16 * 1024];
        assert_eq!(c.write(&payload), payload.len());
        while c.poll_transmit(1, t1).is_some() {}
        assert!(c.send_half().in_flight_bytes() >= SLOW_ESCAPE_MIN_INFLIGHT);

        // Ack only 100 bytes per 500ms so t_stall (1s) never fires while throughput << 16 KiB/s.
        for step in 1..=4 {
            acked += 100;
            let at = t1 + Duration::from_millis(step * 500);
            c.on_frame(
                1,
                Frame::Ack {
                    recv_offset: acked,
                    max_offset: 256 * 1024,
                },
                at,
            )
            .unwrap();
            c.handle_timeout(at);
        }
        assert_eq!(c.move_stats().slow_path, 1);
        assert!(c.wants_attach(t1 + Duration::from_secs(2)));
        assert_eq!(c.carrier(), None);

        // Cooldown prevents an immediate second slow-path escape after re-attach.
        let t2 = t1 + Duration::from_secs(2);
        c.attach(2, t2);
        assert!(matches!(c.poll_transmit(2, t2), Some(Frame::Resume(_))));
        c.on_frame(
            2,
            Frame::Resumed(crate::codec::Resumed {
                instance_id: 9,
                attach_gen: 1,
                recv_offset: acked,
                max_offset: 256 * 1024,
            }),
            t2,
        )
        .unwrap();
        while c.poll_transmit(2, t2).is_some() {}
        for step in 1..=4 {
            acked += 100;
            c.on_frame(
                2,
                Frame::Ack {
                    recv_offset: acked,
                    max_offset: 256 * 1024,
                },
                t2 + Duration::from_millis(step * 500),
            )
            .unwrap();
            c.handle_timeout(t2 + Duration::from_millis(step * 500));
        }
        assert_eq!(c.move_stats().slow_path, 1, "cooldown must prevent thrash");
        assert_eq!(c.carrier(), Some(2));

        // Healthy throughput (>= 16 KiB/s) never triggers even well past cooldown + window.
        let t3 = t2 + Duration::from_secs(20);
        assert_eq!(c.write(&vec![b'z'; 64 * 1024]), 64 * 1024);
        while c.poll_transmit(2, t3).is_some() {}
        // Ack 40 KiB over 2s -> rolls window cleanly without moving.
        c.on_frame(
            2,
            Frame::Ack {
                recv_offset: acked + 40 * 1024,
                max_offset: 256 * 1024,
            },
            t3 + Duration::from_secs(2),
        )
        .unwrap();
        c.handle_timeout(t3 + Duration::from_secs(2));
        assert_eq!(c.move_stats().slow_path, 1);
        assert_eq!(c.carrier(), Some(2));
        let _ = VERSION;
    }
}
