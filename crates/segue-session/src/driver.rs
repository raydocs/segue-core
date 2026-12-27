//! Async glue: runs the sans-IO machines over any `AsyncRead + AsyncWrite`.
//!
//! Every carrier and site connection gets one reader task and one writer
//! task; the state machine itself lives in a single task. Writer channels
//! are small and frames are generated from state only when a channel has
//! room, so nothing queues without bound. Site reads are requested one at a
//! time and never larger than the session's replay capacity.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::client::{ClientSession, CloseReason, Health, State, Tx};
use crate::codec::{code, ty, CtrlHello, Frame, FrameDecoder, Kind, SessionId, Target};
use crate::dgram::DGRAM_MAX_BYTES;
use crate::pool::{Grant as PoolGrant, Pool, Ticket, Tier, FRAME_MAX};
use crate::quality::QualityEvent;
use crate::relay::{Grant, RelayEvent, RelayTable};
use crate::{MoveStats, ProtoError};

/// A spawned task owned by a driver: dropping it aborts the task, so a driver
/// future that is dropped or aborted (user disconnect, relay shutdown) takes
/// its dials, readers, writers and site sockets with it instead of leaving
/// them running detached (r5 N9).
struct Task(JoinHandle<()>);

impl Task {
    fn abort(&self) {
        self.0.abort();
    }

    fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn spawn<F: Future<Output = ()> + Send + 'static>(f: F) -> Task {
    Task(tokio::spawn(f))
}

pub trait Carrier: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Carrier for T {}

pub type BoxCarrier = Box<dyn Carrier>;
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
/// Opens a new carrier to the relay (client side).
pub type Connector = Arc<dyn Fn() -> BoxFuture<io::Result<BoxCarrier>> + Send + Sync>;
/// Connects to a site (relay side). An error carrying a [`SiteError`] is
/// answered with that code; any other error with `connect_refused`.
pub type SiteConnector =
    Arc<dyn Fn(Target, Kind) -> BoxFuture<io::Result<BoxCarrier>> + Send + Sync>;
/// Like [`SiteConnector`], also given the device the ticket authorized
/// and the client's (untrusted) exit class hint.
pub type DeviceSiteConnector =
    Arc<dyn Fn(SiteRequest) -> BoxFuture<io::Result<BoxCarrier>> + Send + Sync>;

/// One site connect request (relay side).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRequest {
    pub session_id: SessionId,
    /// What this session's own OPEN ticket authorized.
    pub grant: Grant,
    pub target: Target,
    pub kind: Kind,
    pub exit_class: u8,
}

/// A site connect failure with a specific §8 code (e.g. `exit_denied`,
/// `target_denied`, `home_unavailable`). Wrap it with `io::Error::other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiteError(pub u8);

impl std::fmt::Display for SiteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "site connect refused with code {}", self.0)
    }
}

impl std::error::Error for SiteError {}

impl SiteError {
    pub fn io(code: u8) -> io::Error {
        io::Error::other(SiteError(code))
    }

    /// The code an error from a [`SiteConnector`] maps to.
    pub fn code_of(e: &io::Error) -> u8 {
        e.get_ref()
            .and_then(|x| x.downcast_ref::<SiteError>())
            .map_or(code::CONNECT_REFUSED, |x| x.0)
    }
}

/// Commands into a running relay driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayCtrl {
    /// RST every session of `device` with `close_code` (revocation, admin).
    ResetDevice { device: u64, close_code: u8 },
}

/// Messages per writer channel.
const WRITE_QUEUE: usize = 8;
const CHUNK: usize = 16 * 1024;

/// What covers a buffer (client side): pool blocks, and when they came
/// from the transport region the session's (or reader's) single slot in
/// it, so one stuck carrier holds at most one frame there (r6 R5).
struct Charge {
    /// Dropped first: a task woken by the returned blocks finds the slot
    /// free.
    _slot: Option<Slot>,
    grant: PoolGrant,
}

struct Slot(Arc<AtomicBool>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A message for a writer task, with what covers it until it is written
/// (client side: bytes leave the session's grants when they are queued, so
/// the queue is charged on its own).
struct Out {
    data: Vec<u8>,
    _charge: Option<Charge>,
    /// Stamped by the writer when it starts writing this message.
    started: Option<Arc<Stamp>>,
}

impl From<Vec<u8>> for Out {
    fn from(data: Vec<u8>) -> Self {
        Self {
            data,
            _charge: None,
            started: None,
        }
    }
}

/// `data` charged with `c`, shrunk to what `data` holds.
fn charged(data: Vec<u8>, mut c: Charge) -> Out {
    c.grant.try_resize(data.capacity());
    Out {
        data,
        _charge: Some(c),
        started: None,
    }
}

/// A frame holding the transport slot (client side, r7 #1). It may hold
/// it while its carrier's writer keeps moving bytes (the frames queued
/// before it, then its own), for the pool's hold without progress, and
/// for the hold cap at most, counted from when the writer started on it
/// (r9: not from when it was queued, so frames waiting behind a slow one
/// do not use up their cap in the queue).
#[derive(Clone)]
struct TxHold {
    cid: u64,
    queued: tokio::time::Instant,
    started: Arc<Stamp>,
}

impl TxHold {
    fn deadline(&self, tx_at: Option<tokio::time::Instant>, pool: &Pool) -> tokio::time::Instant {
        let last = tx_at.map_or(self.queued, |m| m.max(self.queued));
        let idle = last + pool.transport_hold();
        match self.started.get() {
            Some(st) => idle.min(st + pool.transport_hold_max()),
            None => idle,
        }
    }
}

/// Room for one carrier frame of `min..=want` bytes: elastic blocks while
/// there are any, else the transport region, one frame per `slot` at a
/// time and in arrival order (`ticket` is the caller's place in line, kept
/// across attempts while it waits; r7 #1). `None`: wait for blocks.
fn take_charge(
    pool: &Arc<Pool>,
    slot: &Arc<AtomicBool>,
    ticket: &mut Option<Ticket>,
    min: usize,
    want: usize,
) -> Option<Charge> {
    if let Some(g) = PoolGrant::between(pool, min, want, Tier::Elastic) {
        *ticket = None;
        return Some(Charge {
            _slot: None,
            grant: g,
        });
    }
    if slot.swap(true, Ordering::AcqRel) {
        // This session already holds its frame there: it must not hold up
        // the line meanwhile.
        *ticket = None;
        return None;
    }
    let held = Slot(slot.clone());
    let t = ticket.get_or_insert_with(|| pool.ticket());
    // The ticket stays with the caller until the frame is built (a frame
    // that needs a larger charge keeps its place in line).
    let g = PoolGrant::transport(pool, min, want.min(min.max(TRANSPORT_FRAME)), t)?;
    Some(Charge {
        _slot: Some(held),
        grant: g,
    })
}

/// Largest frame a session builds from the transport region (DATA is cut
/// to it; OPEN may need more).
const TRANSPORT_FRAME: usize = 4 * crate::pool::BLOCK;

/// Write what `w` takes right now without waiting (`None`: it would
/// block; the caller then waits on a real write).
fn try_write<W: AsyncWrite + Unpin>(w: &mut W, buf: &[u8]) -> Option<io::Result<usize>> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match Pin::new(w).poll_write(&mut cx, buf) {
        std::task::Poll::Ready(r) => Some(r),
        std::task::Poll::Pending => None,
    }
}

fn now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// When bytes last moved through an I/O object: the time of the read or
/// write itself, not of when the driver happened to look (r8 N4/N5/N8).
#[derive(Debug)]
struct Stamp {
    base: tokio::time::Instant,
    /// Nanoseconds after `base`, plus one; 0 = never.
    at: AtomicU64,
}

impl Stamp {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            base: tokio::time::Instant::now(),
            at: AtomicU64::new(0),
        })
    }

    fn touch(&self) {
        let n = self.base.elapsed().as_nanos() as u64 + 1;
        self.at.fetch_max(n, Ordering::Relaxed);
    }

    fn get(&self) -> Option<tokio::time::Instant> {
        match self.at.load(Ordering::Relaxed) {
            0 => None,
            n => Some(self.base + std::time::Duration::from_nanos(n - 1)),
        }
    }
}

/// A writer that records in a [`Stamp`] each write that moved at least
/// one byte.
struct Touch<T> {
    inner: T,
    stamp: Arc<Stamp>,
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Touch<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let r = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, buf));
        if matches!(r, Ok(n) if n > 0) {
            self.stamp.touch();
        }
        std::task::Poll::Ready(r)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A reader that records in a [`Stamp`] each read that moved at least
/// one byte: when bytes really arrived, which a frame waiting for local
/// memory does not change (r12 #1).
struct TouchRead<T> {
    inner: T,
    stamp: Arc<Stamp>,
}

impl<T: AsyncRead + Unpin> AsyncRead for TouchRead<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        if r.is_ok() && buf.filled().len() > before {
            self.stamp.touch();
        }
        std::task::Poll::Ready(r)
    }
}

/// A carrier's reader and writer; the writer records when it last sent
/// bytes.
fn split_carrier(
    stream: BoxCarrier,
) -> (
    tokio::io::ReadHalf<BoxCarrier>,
    Touch<tokio::io::WriteHalf<BoxCarrier>>,
    Arc<Stamp>,
) {
    let (r, w) = tokio::io::split(stream);
    let ws = Stamp::new();
    (
        r,
        Touch {
            inner: w,
            stamp: ws.clone(),
        },
        ws,
    )
}

/// How often a reader reports bytes of a frame still arriving
/// ([`CarrierEv::Progress`]).
const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// Rate-limited [`CarrierEv::Progress`] reports of one reader, each with
/// when its carrier last delivered bytes (`rx`, stamped by the read
/// itself).
struct Progress {
    cid: u64,
    tx: mpsc::Sender<CarrierEv>,
    rx: Arc<Stamp>,
    last: Option<tokio::time::Instant>,
}

impl Progress {
    fn new(cid: u64, tx: mpsc::Sender<CarrierEv>, rx: Arc<Stamp>) -> Self {
        Self {
            cid,
            tx,
            rx,
            last: None,
        }
    }

    /// Bytes arrived (or wait, already here, for local memory): report it
    /// unless reported within [`PROGRESS_EVERY`]. Never blocks; a report
    /// that finds the channel full is dropped (the frames in it show the
    /// carrier moving anyway). The report carries the last read's time,
    /// not now: waiting for memory is not a byte arriving (r12 #1).
    fn report(&mut self) {
        let now = tokio::time::Instant::now();
        if self.last.is_some_and(|l| now < l + PROGRESS_EVERY) {
            return;
        }
        let Some(at) = self.rx.get() else {
            return;
        };
        self.last = Some(now);
        let _ = self
            .tx
            .try_send(CarrierEv::Progress(self.cid, at.into_std()));
    }

    /// A whole frame went out to the driver: the next partial one reports
    /// at once.
    fn reset(&mut self) {
        self.last = None;
    }
}

/// Compact decoded-frame carrier over the internal driver `mpsc` channel.
/// Keeps hot `DATA` and `ACK` frames inline (zero extra allocation) while
/// boxing rare handshake/control frames so the 32-slot Tokio channel block
/// does not reserve `size_of::<Frame::Open>()` per slot on every idle session.
enum CarrierFrame {
    Data {
        offset: u64,
        data: Vec<u8>,
        pad: usize,
    },
    Ack {
        recv_offset: u64,
        max_offset: u64,
    },
    Other(Box<Frame>),
}

impl CarrierFrame {
    fn from_frame(f: Frame) -> Self {
        match f {
            Frame::Data { offset, data, pad } => Self::Data { offset, data, pad },
            Frame::Ack {
                recv_offset,
                max_offset,
            } => Self::Ack {
                recv_offset,
                max_offset,
            },
            other => Self::Other(Box::new(other)),
        }
    }

    fn into_frame(self) -> Frame {
        match self {
            Self::Data { offset, data, pad } => Frame::Data { offset, data, pad },
            Self::Ack {
                recv_offset,
                max_offset,
            } => Frame::Ack {
                recv_offset,
                max_offset,
            },
            Self::Other(f) => *f,
        }
    }
}

enum CarrierEv {
    /// With what covers the decoded frame until it is handled.
    Frame(u64, Result<CarrierFrame, ProtoError>, Option<Charge>),
    /// Bytes of a frame not yet complete arrived on the carrier (or are
    /// there, waiting for memory): the peer and the path are alive though
    /// no frame came in (r8 N4/N5), the last byte read at the instant
    /// given. See [`Progress`].
    Progress(u64, std::time::Instant),
    Closed(u64),
    /// The carrier ended in the middle of a frame, or a frame on it
    /// stopped arriving for the transport hold or outlived the hold cap:
    /// it owed us bytes it never delivered (r9 F2).
    Stuck(u64),
    /// A write failed. Not an EOF: the session counts it apart from a close.
    Io(u64),
}

/// Reader task: decode frames until EOF or a decode error. With `pool`
/// (client side) frames are read header first and every frame body is
/// charged before it is allocated (r6 N13): elastic blocks while there are
/// any, else one frame at a time from the transport region, which the
/// driver frees as soon as it handled the frame. The only uncharged
/// memory is a [`SMALL_READ`] header buffer.
///
/// `rx` records when bytes last arrived on the carrier.
fn spawn_reader<R: AsyncRead + Unpin + Send + 'static>(
    cid: u64,
    r: R,
    tx: mpsc::Sender<CarrierEv>,
    pool: Option<Arc<Pool>>,
    rx: Arc<Stamp>,
) -> Task {
    match pool {
        Some(p) => spawn(read_charged(cid, r, tx, p, rx)),
        None => spawn(read_frames(cid, r, tx, rx)),
    }
}

async fn read_charged<R: AsyncRead + Unpin>(
    cid: u64,
    r: R,
    tx: mpsc::Sender<CarrierEv>,
    pool: Arc<Pool>,
    rx: Arc<Stamp>,
) {
    let r = TouchRead {
        inner: r,
        stamp: rx.clone(),
    };
    let mut r = tokio::io::BufReader::with_capacity(SMALL_READ, r);
    let slot = Arc::new(AtomicBool::new(false));
    let mut ticket = None;
    let mut progress = Progress::new(cid, tx.clone(), rx);
    loop {
        let mut hdr = [0u8; 10];
        let vlen = match read_header(&mut r, &mut hdr, &mut progress).await {
            Header::Read(vlen) => vlen,
            Header::Eof => break,
            // r10 N5: a carrier that ends inside a frame header owed us
            // the rest of the frame, as one that ends inside a body does.
            Header::Cut => {
                let _ = tx.send(CarrierEv::Stuck(cid)).await;
                return;
            }
        };
        let (len, _) = crate::codec::get_varint(&hdr[2..2 + vlen]).expect("complete varint");
        if len > crate::codec::MAX_PAYLOAD as u64 {
            let _ = tx
                .send(CarrierEv::Frame(cid, Err(ProtoError::FrameTooLong), None))
                .await;
            break;
        }
        let len = len as usize;
        let (ty, flags) = (hdr[0], hdr[1]);
        // DATA keeps the payload's allocation; anything else is decoded
        // into a copy while the payload is still held.
        let cover = if ty == ty::DATA { len } else { 2 * len };
        let (payload, charge) =
            match read_body(&mut r, &pool, &slot, &mut ticket, &mut progress, len, cover).await {
                Body::Read(p, c) => (p, c),
                Body::Ended | Body::Stuck => {
                    let _ = tx.send(CarrierEv::Stuck(cid)).await;
                    return;
                }
            };
        progress.reset();
        match Frame::decode_owned(ty, flags, payload) {
            Ok(Some(f)) => {
                if tx
                    .send(CarrierEv::Frame(
                        cid,
                        Ok(CarrierFrame::from_frame(f)),
                        charge,
                    ))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Ok(None) => {}
            Err(e) => {
                let _ = tx.send(CarrierEv::Frame(cid, Err(e), None)).await;
                break;
            }
        }
    }
    let _ = tx.send(CarrierEv::Closed(cid)).await;
}

enum Header {
    /// A whole header; the length varint takes this many bytes.
    Read(usize),
    /// The carrier ended (or failed) on a frame boundary.
    Eof,
    /// The carrier ended (or failed) after part of a header: the type
    /// byte, the flags, or part of the length varint.
    Cut,
}

/// Read `type:u8 flags:u8 length:varint` into `hdr`. Bytes of a header
/// still arriving are reported as [`Progress`] (the peer is alive), as a
/// body's are; a header already buffered whole reports nothing.
async fn read_header<R: AsyncRead + Unpin>(
    r: &mut tokio::io::BufReader<R>,
    hdr: &mut [u8; 10],
    progress: &mut Progress,
) -> Header {
    match r.read(&mut hdr[..1]).await {
        Ok(1) => {}
        _ => return Header::Eof,
    }
    if r.buffer().len() < 2 {
        progress.report();
    }
    if r.read_exact(&mut hdr[1..3]).await.is_err() {
        return Header::Cut;
    }
    let vlen = 1usize << (hdr[2] >> 6);
    if r.buffer().len() < vlen - 1 {
        progress.report();
    }
    if r.read_exact(&mut hdr[3..2 + vlen]).await.is_err() {
        return Header::Cut;
    }
    Header::Read(vlen)
}

/// Read a frame body of `len` bytes whose memory (with what decoding it
/// needs, `cover`) is charged before it is held: elastic blocks when there
/// are any, else the whole frame from the transport region (in line, see
/// [`take_charge`]), and only once its first byte has arrived, so a
/// carrier that delivers a header and stalls holds nothing there. A frame
/// charged to the transport region must then keep arriving: a carrier that
/// moves none of it for the pool's hold, or does not finish it within the
/// hold cap, is closed (the peer replays on the next one; r7 #1, r8 N5). Whole frames only: a reader never
/// holds part of a frame while waiting for more blocks, so readers cannot
/// wait on each other.
async fn read_body<R: AsyncRead + Unpin>(
    r: &mut tokio::io::BufReader<R>,
    pool: &Arc<Pool>,
    slot: &Arc<AtomicBool>,
    ticket: &mut Option<Ticket>,
    progress: &mut Progress,
    len: usize,
    cover: usize,
) -> Body {
    use tokio::io::AsyncBufReadExt;
    if len == 0 {
        return Body::Read(Vec::new(), None);
    }
    let mut charge = PoolGrant::between(pool, cover, cover, Tier::Elastic).map(|g| Charge {
        _slot: None,
        grant: g,
    });
    if charge.is_none() {
        // Nothing is charged while the body has not started.
        if r.fill_buf().await.map_or(true, |b| b.is_empty()) {
            return Body::Ended;
        }
        // The body is here and waits only for local memory: the carrier
        // is not stalled. The reports while it waits carry when its bytes
        // arrived, so they show no new path liveness (r12 #1).
        progress.report();
        let c = {
            let wait = wait_charge(pool, slot, ticket, cover);
            tokio::pin!(wait);
            let mut tick = tokio::time::interval(PROGRESS_EVERY);
            loop {
                tokio::select! {
                    c = &mut wait => break c,
                    _ = tick.tick() => progress.report(),
                }
            }
        };
        charge = Some(c);
        *ticket = None;
    }
    let mut payload = vec![0u8; len];
    let transport = charge
        .as_ref()
        .is_some_and(|c| c.grant.tier() == Tier::Transport);
    // A transport-region frame is held by progress (r8 N5): every read
    // that moves part of it restarts the hold; the cap bounds the whole
    // frame however it moves.
    let cap = transport.then(|| tokio::time::Instant::now() + pool.transport_hold_max());
    let mut got = 0;
    while got < len {
        let read = r.read(&mut payload[got..]);
        let n = match cap {
            Some(cap) => {
                let idle = (tokio::time::Instant::now() + pool.transport_hold()).min(cap);
                match tokio::time::timeout_at(idle, read).await {
                    Ok(r) => r,
                    Err(_) => return Body::Stuck,
                }
            }
            None => read.await,
        };
        match n {
            Ok(n) if n > 0 => got += n,
            _ => return Body::Ended,
        }
        if got < len {
            progress.report();
        }
    }
    Body::Read(payload, charge)
}

/// What [`read_body`] got.
enum Body {
    Read(Vec<u8>, Option<Charge>),
    /// The carrier ended (EOF or error).
    Ended,
    /// The transport hold or its cap ran out with the body incomplete.
    Stuck,
}

/// [`take_charge`] of `cover` bytes, waiting for blocks: listening before
/// the second try (nothing given in between is missed), and for its turn
/// when in line for the transport region.
async fn wait_charge(
    pool: &Arc<Pool>,
    slot: &Arc<AtomicBool>,
    ticket: &mut Option<Ticket>,
    cover: usize,
) -> Charge {
    loop {
        if let Some(c) = take_charge(pool, slot, ticket, cover, cover) {
            return c;
        }
        let freed = pool.armed();
        if let Some(c) = take_charge(pool, slot, ticket, cover, cover) {
            return c;
        }
        match ticket.as_ref() {
            Some(t) => {
                tokio::select! {
                    _ = t.ready() => {}
                    _ = freed.wait() => {}
                }
            }
            None => freed.wait().await,
        }
    }
}

/// Relay side: no pool, a [`FrameDecoder`] over adaptive reads.
async fn read_frames<R: AsyncRead + Unpin>(
    cid: u64,
    r: R,
    tx: mpsc::Sender<CarrierEv>,
    rx: Arc<Stamp>,
) {
    let mut r = TouchRead {
        inner: r,
        stamp: rx.clone(),
    };
    let mut progress = Progress::new(cid, tx.clone(), rx);
    let mut dec = FrameDecoder::new();
    let mut buf = ReadBuffer::new(None);
    loop {
        let room = buf.len();
        // A large buffer goes back once the stream has been quiet for
        // READ_IDLE (cancelling a pending read loses nothing).
        let idle = buf
            .idle_at()
            .or_else(|| (dec.held_bytes() > 0).then_some(buf.last + READ_IDLE));
        let read = match idle {
            Some(at) => match tokio::time::timeout_at(at, r.read(&mut buf.get()[..room])).await {
                Ok(r) => r,
                Err(_) => {
                    buf.shrink();
                    dec.release_idle();
                    if dec.held_bytes() > 0 {
                        // A partial frame: wait for the rest.
                        buf.last = tokio::time::Instant::now();
                    }
                    continue;
                }
            },
            None => r.read(&mut buf.get()[..room]).await,
        };
        match read {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                dec.push(&buf.get()[..n]);
                buf.adapt(n);
            }
        }
        loop {
            match dec.next_frame() {
                Ok(Some(f)) => {
                    if tx
                        .send(CarrierEv::Frame(cid, Ok(CarrierFrame::from_frame(f)), None))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(CarrierEv::Frame(cid, Err(e), None)).await;
                    let _ = tx.send(CarrierEv::Closed(cid)).await;
                    return;
                }
            }
        }
        if dec.held_bytes() > 0 {
            progress.report();
        } else {
            progress.reset();
        }
    }
    // Ended inside a frame (header or body): it owed us the rest (r10 N5).
    let ev = if dec.held_bytes() > 0 {
        CarrierEv::Stuck(cid)
    } else {
        CarrierEv::Closed(cid)
    };
    let _ = tx.send(ev).await;
}

/// A read buffer that is small while its stream is idle or slow and grows to
/// [`CHUNK`] while reads fill it, charged to `pool` when it has one (a
/// session's idle carrier or app stream then holds a few hundred bytes, not
/// 16 KiB). The decoder may still keep a partial frame.
struct ReadBuffer {
    buf: Vec<u8>,
    pool: Option<Arc<Pool>>,
    charge: Option<PoolGrant>,
    last: tokio::time::Instant,
}

const SMALL_READ: usize = 512;
/// Quiet time after which a large read buffer is released.
const READ_IDLE: std::time::Duration = std::time::Duration::from_secs(1);

impl ReadBuffer {
    fn new(pool: Option<Arc<Pool>>) -> Self {
        Self {
            buf: vec![0; SMALL_READ],
            pool,
            charge: None,
            last: tokio::time::Instant::now(),
        }
    }

    /// When a large buffer should be released if nothing is read.
    fn idle_at(&self) -> Option<tokio::time::Instant> {
        (self.buf.len() > SMALL_READ).then_some(self.last + READ_IDLE)
    }

    fn shrink(&mut self) {
        self.buf = vec![0; SMALL_READ];
        self.charge = None;
    }

    fn get(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    /// After a read of `n` bytes.
    fn adapt(&mut self, n: usize) {
        self.last = tokio::time::Instant::now();
        if n == self.buf.len() && self.buf.len() < CHUNK {
            let charge = match &self.pool {
                Some(p) => match PoolGrant::fixed(p, CHUNK) {
                    Some(g) => Some(g),
                    None => return,
                },
                None => None,
            };
            self.charge = charge;
            self.buf = vec![0; CHUNK];
        } else if self.buf.len() > SMALL_READ && n < SMALL_READ {
            self.shrink();
        }
    }
}

/// Writer task: write each message; an empty message shuts the write side.
/// Dropping the sender flushes what is queued and shuts down (the owner
/// bounds that with [`Tasks::drain`] or aborts the task). A write failure
/// closes the queue (later sends fail, nothing is silently swallowed) and
/// runs `on_err`, which reports it to the state machine.
fn spawn_writer<W, F>(w: W, writable: Arc<Notify>, on_err: F) -> (mpsc::Sender<Out>, Task)
where
    W: AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    spawn_writer_with(w, move || writable.notify_one(), on_err)
}

/// [`spawn_writer`] that calls `on_room` after each message it wrote.
fn spawn_writer_with<W, F, R>(mut w: W, on_room: R, on_err: F) -> (mpsc::Sender<Out>, Task)
where
    W: AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
    R: Fn() + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<Out>(WRITE_QUEUE);
    let h = spawn(async move {
        while let Some(m) = rx.recv().await {
            if let Some(st) = &m.started {
                st.touch();
            }
            let r = if m.data.is_empty() {
                w.shutdown().await
            } else {
                // A buffered carrier can accept the last frame while its
                // socket is blocked. Flush before waiting for more work.
                match w.write_all(&m.data).await {
                    Ok(()) if rx.is_empty() => w.flush().await,
                    result => result,
                }
            };
            drop(m);
            on_room();
            if r.is_err() {
                drop(rx);
                on_err.await;
                return;
            }
        }
        let _ = w.shutdown().await;
    });
    (tx, h)
}

/// How long a cleanly closed connection may take to flush what is queued.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(1);

/// Tasks a driver still owns after their connection left its tables:
/// writers flushing a clean close, each with a deadline after which it is
/// aborted. Everything left is aborted when the driver ends.
#[derive(Default)]
struct Tasks {
    draining: Vec<(tokio::time::Instant, Task)>,
}

impl Tasks {
    fn drain(&mut self, h: Task) {
        self.draining.push((tokio::time::Instant::now() + DRAIN, h));
    }

    /// Forget finished tasks and abort overdue ones.
    fn prune(&mut self) {
        let now = tokio::time::Instant::now();
        self.draining.retain(|(d, h)| {
            if h.is_finished() {
                false
            } else if *d <= now {
                h.abort();
                false
            } else {
                true
            }
        });
    }

    fn next_deadline(&self) -> Option<tokio::time::Instant> {
        self.draining.iter().map(|(d, _)| *d).min()
    }

    /// Wait for every draining task until its deadline, then abort it.
    async fn finish(mut self) {
        for (d, mut h) in std::mem::take(&mut self.draining) {
            if tokio::time::timeout_at(d, &mut h.0).await.is_err() {
                h.abort();
            }
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for (_, h) in &self.draining {
            h.abort();
        }
    }
}

struct CarrierIo {
    tx: mpsc::Sender<Out>,
    reader: Task,
    writer: Task,
    /// When the writer last sent a byte.
    tx_at: Arc<Stamp>,
    /// When the reader last read a byte off the carrier (r13): a frame
    /// handed over late (it waited for local memory) arrived no later.
    rx_at: Arc<Stamp>,
    /// The reader's buffer (client side).
    _charge: Option<PoolGrant>,
}

/// Run one client session over carriers from `connect`, bridging `app`.
/// Returns how the local connection ended.
pub async fn run_client<A>(s: ClientSession, app: A, connect: Connector) -> CloseReason
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_client_ctl(s, app, connect, ClientCtl::default()).await
}

/// Optional hooks for [`run_client_ctl`].
#[derive(Default)]
pub struct ClientCtl {
    /// Every change (a network-change epoch) moves the session to a new
    /// carrier with RESUME (KERNEL_SPEC §7.2 "网络变化").
    pub reattach: Option<tokio::sync::watch::Receiver<u64>>,
    /// `STALL` hints for this session from the control stream: the
    /// relay's `attach_gen` that it saw stall (B1).
    pub stall: Option<mpsc::UnboundedReceiver<u32>>,
    /// Receives how the session ended, before the app stream is cut, so
    /// the caller can tell a clean EOF from a reset (the app stream itself
    /// can only show EOF). A reset is sent as soon as it is known; `Clean`
    /// only once every received byte reached the app, which may be after
    /// the app saw EOF. Data the app did not take within the drain bound
    /// turns a clean close into a reset.
    pub closed: Option<tokio::sync::oneshot::Sender<CloseReason>>,
    /// Fires once, when the relay first answers OPENED, so the caller can
    /// report success to the app only after the relay accepted the flow.
    pub opened: Option<tokio::sync::oneshot::Sender<()>>,
    /// Becomes `Some(code)` to reset the session locally with that code
    /// (the control stream said REVOKED, r5 N10): the reason reaches
    /// `closed` before the app stream ends, so the app sees a reset.
    pub cancel: Option<tokio::sync::watch::Receiver<Option<u8>>>,
    /// Session-level health reports (r9 F5, see [`Health`]): called
    /// from the driver task whenever the session's health changes.
    pub health: Option<HealthHook>,
    /// Path-quality evidence (see [`QualityEvent`]): called from the
    /// driver task when the session loses a carrier or replays bytes.
    pub quality: Option<QualityHook>,
    /// Keep one standby carrier for the life of the session. `None` leaves
    /// the session single-carrier unless [`run_client_ctl_with_redundant`]
    /// is asked. The first dial waits until the session is active, so OPEN
    /// is not delayed. After a promotion, a spare death, a rejected spare,
    /// or a failed dial, another is requested on a backoff (1 s, doubling
    /// to 30 s; back to 1 s after a spare stayed bound for 10 s). At most
    /// one standby dial is in flight. A full pool skips the dial and uses
    /// the same backoff. The standby does not reserve pool blocks.
    pub standby: Option<StandbyCtl>,
    /// Called with the session's [`MoveStats`] whenever the counters change,
    /// and once more at the end if they changed again. Each call is the full
    /// snapshot, not a delta, so a caller that sums across sessions keeps the
    /// previous snapshot itself.
    pub moves: Option<MoveHook>,
    /// Optional unreliable UDP datagram accelerator flows (`S4`).
    pub dgram: Option<DgramCtl>,
}

/// One unreliable UDP datagram flow between client and relay (`S4`).
pub struct DgramFlow {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    _task: Option<Task>,
}

impl DgramFlow {
    /// Wrap a connected [`tokio::net::UdpSocket`] in a bounded bidirectional flow.
    pub fn from_udp_socket(socket: tokio::net::UdpSocket) -> Self {
        let sock = Arc::new(socket);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let sock_tx = sock.clone();
        let task = spawn(async move {
            let _writer = Task(tokio::spawn(async move {
                while let Some(pkt) = out_rx.recv().await {
                    let _ = sock_tx.send(&pkt).await;
                }
            }));
            let mut buf = vec![0u8; DGRAM_MAX_BYTES + 128];
            loop {
                match sock.recv(&mut buf).await {
                    Ok(n) if n > 0 => {
                        let _ = in_tx.try_send(buf[..n].to_vec());
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            tx: out_tx,
            rx: in_rx,
            _task: Some(task),
        }
    }

    /// Wrap custom outbound/inbound packet channels plus an optional worker task.
    pub fn from_parts(
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
        task: Option<JoinHandle<()>>,
    ) -> Self {
        Self {
            tx,
            rx,
            _task: task.map(Task),
        }
    }
}

/// Opens UDP accelerator flow `flow_idx` (`0` or `1`) towards the relay.
pub type DgramOpener = Arc<dyn Fn(usize) -> BoxFuture<io::Result<DgramFlow>> + Send + Sync>;

/// How [`run_client_standby`] opens optional [`DgramFlow`]s for an AI session.
#[derive(Clone)]
pub struct DgramCtl {
    pub open: DgramOpener,
    /// Target number of independent flows (`1` or `2`).
    pub flows: u8,
}

/// Receives a session's [`MoveStats`] snapshot.
pub type MoveHook = Arc<dyn Fn(MoveStats) + Send + Sync>;

/// Receives a session's [`Health`] reports.
pub type HealthHook = Arc<dyn Fn(Health) + Send + Sync>;

/// Receives a session's [`QualityEvent`]s.
pub type QualityHook = Arc<dyn Fn(QualityEvent) + Send + Sync>;

/// What the standby carrier did, for the caller's counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandbyEvent {
    /// A standby dial was started. One event per dial, not per raced attempt.
    DialStarted,
    /// `REDUNDANT_OK` bound the spare.
    Bound,
    /// The current carrier was lost and the spare became current.
    Promoted,
    /// The spare dial failed, was rejected, or died without a promotion.
    Lost,
}

/// How to dial and account for [`ClientCtl::standby`].
pub struct StandbyCtl {
    /// Dial the spare with this connector, not the session's. The caller
    /// uses that to keep a spare failure off the exit's health.
    pub connect: Connector,
    /// `false` skips a request (the user is disconnected, or the device
    /// was revoked). Checked when a dial would start.
    pub allowed: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Called on the driver task for each [`StandbyEvent`].
    pub on_event: Arc<dyn Fn(StandbyEvent) + Send + Sync>,
    /// Incremented once per stall swap (the spare becomes current and the
    /// old carrier stays bound). A hard-loss promotion is
    /// [`StandbyEvent::Promoted`] and is not counted here. `None` leaves
    /// swaps uncounted.
    pub swaps: Option<Arc<AtomicU64>>,
}

/// First wait after a standby is lost. Doubles up to [`STANDBY_BACKOFF_MAX`].
const STANDBY_BACKOFF_MIN: std::time::Duration = std::time::Duration::from_secs(1);
const STANDBY_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(30);
/// A spare that stayed bound this long resets the backoff to the minimum.
const STANDBY_RESET_AFTER: std::time::Duration = std::time::Duration::from_secs(10);

/// Backoff state for [`ClientCtl::standby`]. The clock is tokio's, so a
/// paused test clock sees the waits.
struct StandbyKeep {
    connect: Connector,
    allowed: Arc<dyn Fn() -> bool + Send + Sync>,
    on_event: Arc<dyn Fn(StandbyEvent) + Send + Sync>,
    swaps: Option<Arc<AtomicU64>>,
    backoff: std::time::Duration,
    next_at: Option<tokio::time::Instant>,
    cid: Option<u64>,
    /// Spare cid seen while `REDUNDANT_OK` had not arrived. A demoted
    /// carrier shows up already bound, so it does not match this.
    unbound: Option<u64>,
    bound_at: Option<tokio::time::Instant>,
}

impl StandbyKeep {
    fn new(ctl: StandbyCtl) -> Self {
        Self {
            connect: ctl.connect,
            allowed: ctl.allowed,
            on_event: ctl.on_event,
            swaps: ctl.swaps,
            backoff: STANDBY_BACKOFF_MIN,
            next_at: None,
            cid: None,
            unbound: None,
            bound_at: None,
        }
    }

    fn emit(&self, ev: StandbyEvent) {
        (self.on_event)(ev);
    }

    /// The spare appeared, bound, or went away since the last look.
    fn observe(&mut self, s: &mut ClientSession) {
        let now = tokio::time::Instant::now();
        let cid = s.redundant_carrier();
        // Bound only on the rising edge of one spare: seen unbound, then
        // `REDUNDANT_OK`. A stall swap installs the old carrier as the spare
        // already bound; that is not another bind.
        if let Some(id) = cid {
            if !s.redundant_bound() {
                self.unbound = Some(id);
            } else if self.bound_at.is_none() && self.unbound == Some(id) {
                self.bound_at = Some(now);
                self.unbound = None;
                self.emit(StandbyEvent::Bound);
            }
        }
        if self.cid.is_some() && cid != self.cid {
            let prev = self.cid.take().expect("cid was some");
            let promoted = s.carrier() == Some(prev);
            // A RESUME drops a spare that did not fail. Redial it now.
            // A spare that failed to dial or bind, or that died, waits.
            let dropped_for_move = s.take_spare_dropped_for_move();
            if promoted {
                self.emit(StandbyEvent::Promoted);
                // A swap leaves the old carrier bound as the spare; do not
                // treat a swap as a standby failure or apply failure backoff.
                if s.redundant_carrier().is_some() {
                    if let Some(counter) = &self.swaps {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    self.backoff = STANDBY_BACKOFF_MIN;
                    self.next_at = None;
                    self.bound_at = Some(now);
                } else {
                    self.schedule(now);
                }
            } else if dropped_for_move {
                self.rearm_now();
            } else {
                self.emit(StandbyEvent::Lost);
                self.schedule(now);
            }
        }
        if self.cid.is_none() {
            self.cid = cid;
        }
    }

    /// The spare was dropped by a move, not a failure: dial the next one
    /// on the next loop, and start the failure backoff over at the minimum.
    fn rearm_now(&mut self) {
        self.backoff = STANDBY_BACKOFF_MIN;
        self.next_at = None;
        self.bound_at = None;
    }

    /// Wait `backoff`, then double it. A spare that was bound for 10 s
    /// starts again at the minimum.
    fn schedule(&mut self, now: tokio::time::Instant) {
        let long = self
            .bound_at
            .is_some_and(|t| now.saturating_duration_since(t) >= STANDBY_RESET_AFTER);
        if long {
            self.backoff = STANDBY_BACKOFF_MIN;
        }
        self.next_at = Some(now + self.backoff);
        let doubled = self.backoff.saturating_mul(2);
        self.backoff = if doubled > STANDBY_BACKOFF_MAX {
            STANDBY_BACKOFF_MAX
        } else {
            doubled
        };
        self.bound_at = None;
    }

    fn due(&self, now: tokio::time::Instant) -> bool {
        self.next_at.is_none_or(|t| now >= t)
    }
}

/// Dial state for one optional spare carrier. Allocated only when the caller
/// asks for one, so the default driver task stays inside the idle-memory budget.
struct SpareCtl {
    notes: mpsc::UnboundedReceiver<()>,
    tx: Option<mpsc::Sender<(u64, io::Result<BoxCarrier>)>>,
    rx: Option<mpsc::Receiver<(u64, io::Result<BoxCarrier>)>>,
    dial: Option<Task>,
    bridge: Option<Task>,
    connecting: bool,
    /// Set when the session keeps a standby on its own. `None` only dials
    /// what `notes` asks for, with the session connector.
    keep: Option<StandbyKeep>,
}

struct DgramDriver {
    ctl: DgramCtl,
    dial_tx: mpsc::Sender<(usize, io::Result<DgramFlow>)>,
    dial_rx: mpsc::Receiver<(usize, io::Result<DgramFlow>)>,
    dialing: [bool; 2],
    dials: [Option<Task>; 2],
    flows: [Option<mpsc::Sender<Vec<u8>>>; 2],
    flow_gen: [u64; 2],
    prev_map: [Option<(usize, u64)>; 2],
    rx_tx: mpsc::Sender<(usize, Vec<u8>)>,
    rx_rx: mpsc::Receiver<(usize, Vec<u8>)>,
    readers: [Option<Task>; 2],
    retry_at: [Option<tokio::time::Instant>; 2],
    retry_backoff: [std::time::Duration; 2],
    scratch: Vec<u8>,
}

impl DgramDriver {
    fn new(ctl: DgramCtl) -> Self {
        let (dial_tx, dial_rx) = mpsc::channel(4);
        let (rx_tx, rx_rx) = mpsc::channel(128);
        let min_backoff = std::time::Duration::from_millis(250);
        Self {
            ctl,
            dial_tx,
            dial_rx,
            dialing: [false; 2],
            dials: [None, None],
            flows: [None, None],
            flow_gen: [0, 0],
            prev_map: [None, None],
            rx_tx,
            rx_rx,
            readers: [None, None],
            retry_at: [None, None],
            retry_backoff: [min_backoff, min_backoff],
            scratch: Vec::with_capacity(DGRAM_MAX_BYTES),
        }
    }

    fn target_flows(&self) -> usize {
        usize::from(self.ctl.flows.clamp(1, 2))
    }

    fn active_mapping(&self) -> ([Option<usize>; 2], usize) {
        let mut live = [None, None];
        let mut count = 0usize;
        for (i, slot) in self.flows.iter().enumerate() {
            if slot.is_some() {
                live[count] = Some(i);
                count += 1;
            }
        }
        (live, count)
    }

    fn poll_events(
        &mut self,
        s: &mut ClientSession,
        now_std: std::time::Instant,
        now_tk: tokio::time::Instant,
        wake: &Arc<Notify>,
    ) {
        while let Ok((idx, res)) = self.dial_rx.try_recv() {
            if idx >= 2 {
                continue;
            }
            self.dialing[idx] = false;
            self.dials[idx] = None;
            match res {
                Ok(flow) => {
                    let rx_tx = self.rx_tx.clone();
                    let wake = wake.clone();
                    let mut rx = flow.rx;
                    let task = flow._task;
                    let reader = spawn(async move {
                        let _keep = task;
                        while let Some(pkt) = rx.recv().await {
                            if rx_tx.try_send((idx, pkt)).is_ok() {
                                wake.notify_one();
                            }
                        }
                        wake.notify_one();
                    });
                    self.flow_gen[idx] = self.flow_gen[idx].wrapping_add(1);
                    self.flows[idx] = Some(flow.tx);
                    self.readers[idx] = Some(reader);
                    self.retry_at[idx] = None;
                    self.retry_backoff[idx] = std::time::Duration::from_millis(250);
                }
                Err(_) => {
                    self.retry_at[idx] = Some(now_tk + self.retry_backoff[idx]);
                    self.retry_backoff[idx] =
                        (self.retry_backoff[idx] * 2).min(std::time::Duration::from_secs(10));
                }
            }
        }
        for idx in 0..2 {
            if self.readers[idx].as_ref().is_some_and(Task::is_finished) {
                self.readers[idx] = None;
                self.flows[idx] = None;
                self.retry_at[idx] = Some(now_tk + self.retry_backoff[idx]);
                self.retry_backoff[idx] =
                    (self.retry_backoff[idx] * 2).min(std::time::Duration::from_secs(10));
            }
        }
        let (live, live_count) = self.active_mapping();
        s.set_dgram_flows(live_count as u8, now_std);
        let cur_map = [
            live[0].map(|p| (p, self.flow_gen[p])),
            live[1].map(|p| (p, self.flow_gen[p])),
        ];
        for (l, (&cur, &prev)) in cur_map[..live_count]
            .iter()
            .zip(self.prev_map[..live_count].iter())
            .enumerate()
        {
            if cur != prev {
                s.rebind_dgram_flow(l, now_std);
            }
        }
        self.prev_map = cur_map;

        while let Ok((phys, pkt)) = self.rx_rx.try_recv() {
            if let Some(logical) = (0..live_count).find(|&l| live[l] == Some(phys)) {
                s.on_dgram(logical, &pkt, now_std);
            }
        }

        if s.dgram_wanted() {
            for idx in 0..self.target_flows() {
                if !self.dialing[idx]
                    && self.flows[idx].is_none()
                    && self.retry_at[idx].is_none_or(|due| now_tk >= due)
                {
                    self.dialing[idx] = true;
                    let fut = (self.ctl.open)(idx);
                    let tx = self.dial_tx.clone();
                    let wake = wake.clone();
                    self.dials[idx] = Some(spawn(async move {
                        let _ = tx.send((idx, fut.await)).await;
                        wake.notify_one();
                    }));
                }
            }
        }
    }

    fn flush_tx(&mut self, s: &mut ClientSession, now_std: std::time::Instant) {
        if !s.dgram_bound() {
            return;
        }
        let (live, live_count) = self.active_mapping();
        for (logical, phys) in live.iter().copied().enumerate().take(live_count) {
            let Some(phys) = phys else {
                continue;
            };
            let Some(tx) = &self.flows[phys] else {
                continue;
            };
            while tx.capacity() > 0 && s.has_dgram_transmit(logical, now_std) {
                self.scratch.clear();
                if s.poll_dgram_transmit(logical, now_std, &mut self.scratch) {
                    if tx.try_send(std::mem::take(&mut self.scratch)).is_err() {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
    }

    fn reset(&mut self) {
        let min_backoff = std::time::Duration::from_millis(250);
        self.dialing = [false; 2];
        self.dials = [None, None];
        self.flows = [None, None];
        self.readers = [None, None];
        self.retry_at = [None, None];
        self.retry_backoff = [min_backoff; 2];
        while self.dial_rx.try_recv().is_ok() {}
        while self.rx_rx.try_recv().is_ok() {}
    }
}

/// [`run_client_ctl`] with an optional redundant-carrier request.
pub async fn run_client_ctl_with_redundant<A>(
    s: ClientSession,
    app: A,
    connect: Connector,
    ctl: ClientCtl,
    add_redundant: mpsc::UnboundedReceiver<()>,
) -> CloseReason
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_client_loop(s, app, connect, ctl, Some(add_redundant)).await
}

async fn run_client_loop<A>(
    mut s: ClientSession,
    app: A,
    connect: Connector,
    ctl: ClientCtl,
    mut add_redundant: Option<mpsc::UnboundedReceiver<()>>,
) -> CloseReason
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ClientCtl {
        mut reattach,
        mut stall,
        mut closed,
        mut opened,
        mut cancel,
        health,
        quality,
        standby,
        moves,
        dgram,
    } = ctl;
    let mut last_moves = moves.as_ref().map(|_| Box::new(MoveStats::default()));
    let mut report = |s: &mut ClientSession| {
        if let Some(h) = s.take_health() {
            if let Some(f) = &health {
                f(h);
            }
        }
        if let Some(q) = s.take_quality() {
            if let Some(f) = &quality {
                f(q);
            }
        }
        if let (Some(f), Some(last)) = (&moves, &mut last_moves) {
            let snap = s.move_stats();
            if snap != **last {
                f(snap);
                **last = snap;
            }
        }
    };
    let writable = Arc::new(Notify::new());
    let (mut app_r, mut app_w) = tokio::io::split(app);
    // One received byte whose write to the app is pending, and a pending
    // shutdown of the app's read side (the relay's FIN reached it).
    let mut probe = [0u8; 1];
    let mut probe_len = 0usize;
    let mut shut_pending = false;
    let mut app_failed = false;
    let (ev_tx, mut ev_rx) = mpsc::channel::<CarrierEv>(64);
    let (conn_tx, mut conn_rx) = mpsc::channel::<(u64, io::Result<BoxCarrier>)>(4);
    // Present only when the caller passed `add_redundant`. The bridge turns
    // that receiver into notes and wakes `writable`, so the loop can
    // `try_recv` without a select arm (an arm would bloat every session).
    let mut spare: Option<Box<SpareCtl>> = match (add_redundant.take(), standby) {
        (None, None) => None,
        (requests, standby) => {
            let (note_tx, notes) = mpsc::unbounded_channel();
            let wake = writable.clone();
            let bridge = requests.map(move |mut requests| {
                spawn(async move {
                    while requests.recv().await.is_some() {
                        let _ = note_tx.send(());
                        wake.notify_one();
                    }
                })
            });
            Some(Box::new(SpareCtl {
                notes,
                tx: None,
                rx: None,
                dial: None,
                bridge,
                connecting: false,
                keep: standby.map(StandbyKeep::new),
            }))
        }
    };
    let mut carriers: HashMap<u64, CarrierIo> = HashMap::new();
    let mut tasks = Tasks::default();
    let mut dial: Option<Task> = None;
    let mut next_cid = 0u64;
    let mut connecting = false;
    let mut connect_backoff: Option<tokio::time::Instant> = None;
    let mut app_eof = false;
    let mut app_shut = false;
    let pool = s.pool().clone();
    let tx_slot = Arc::new(AtomicBool::new(false));
    let mut tx_ticket: Option<Ticket> = None;
    // The queued frame that holds the transport slot (see [`TxHold`]).
    let mut tx_hold: Option<TxHold> = None;
    let mut abuf = ReadBuffer::new(Some(pool.clone()));
    // A queued message the pool could not cover is waiting for blocks.
    let mut pool_blocked;
    let mut dgram_drv = dgram.map(|d| Box::new(DgramDriver::new(d)));

    loop {
        let t = now();
        let tnow = tokio::time::Instant::now();
        if let Some(drv) = dgram_drv.as_mut() {
            drv.poll_events(&mut s, t, tnow, &writable);
        }
        // An attach's clock runs from the last byte of its hello the
        // carrier took: a slow carrier still taking a large OPEN is not
        // an unanswered one.
        for (&cid, io) in &carriers {
            if let Some(at) = io.tx_at.get() {
                s.on_carrier_sent(cid, at.into_std());
            }
        }
        s.handle_timeout(t);
        report(&mut s);
        let backoff_ok = connect_backoff.is_none_or(|b| tokio::time::Instant::now() >= b);
        if !connecting && backoff_ok && s.wants_attach(t) {
            connecting = true;
            next_cid += 1;
            let cid = next_cid;
            let fut = connect();
            let tx = conn_tx.clone();
            dial = Some(spawn(async move {
                let _ = tx.send((cid, fut.await)).await;
            }));
        }
        if let Some(spare) = spare.as_mut() {
            match spare.notes.try_recv() {
                Ok(()) => s.request_redundant(),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {}
            }
            if let Some(rx) = spare.rx.as_mut() {
                if let Ok((cid, res)) = rx.try_recv() {
                    spare.connecting = false;
                    spare.dial = None;
                    match res {
                        Ok(stream) => {
                            let (r, w, tx_at) = split_carrier(stream);
                            let rx_at = Stamp::new();
                            let reader = spawn_reader(
                                cid,
                                r,
                                ev_tx.clone(),
                                Some(pool.clone()),
                                rx_at.clone(),
                            );
                            let etx = ev_tx.clone();
                            let (tx, writer) = spawn_writer(w, writable.clone(), async move {
                                let _ = etx.send(CarrierEv::Io(cid)).await;
                            });
                            carriers.insert(
                                cid,
                                CarrierIo {
                                    tx,
                                    reader,
                                    writer,
                                    tx_at,
                                    rx_at,
                                    _charge: None,
                                },
                            );
                            s.attach_redundant(cid, now());
                        }
                        Err(_) => {
                            s.redundant_dial_failed();
                            if let Some(keep) = spare.keep.as_mut() {
                                keep.emit(StandbyEvent::Lost);
                                keep.schedule(tokio::time::Instant::now());
                            }
                        }
                    }
                }
            }
            if let Some(keep) = spare.keep.as_mut() {
                keep.observe(&mut s);
                let now_tk = tokio::time::Instant::now();
                let idle = !spare.connecting
                    && s.redundant_carrier().is_none()
                    && !s.wants_redundant()
                    && !s.is_closed()
                    && s.state() == State::Active
                    && keep.due(now_tk)
                    && (keep.allowed)();
                if idle {
                    // No pool reservation for a spare. Under pressure, skip
                    // and try again on the same backoff as a failed dial.
                    if pool.under_pressure() {
                        keep.schedule(now_tk);
                    } else {
                        s.request_redundant();
                    }
                }
            }
            if !spare.connecting && s.wants_redundant() {
                if spare.tx.is_none() {
                    let (tx, rx) = mpsc::channel(2);
                    spare.tx = Some(tx);
                    spare.rx = Some(rx);
                }
                spare.connecting = true;
                next_cid += 1;
                let cid = next_cid;
                let fut = match spare.keep.as_ref() {
                    Some(keep) => {
                        keep.emit(StandbyEvent::DialStarted);
                        (keep.connect)()
                    }
                    None => connect(),
                };
                let tx = spare.tx.clone().expect("just set");
                let wake = writable.clone();
                spare.dial = Some(spawn(async move {
                    let _ = tx.send((cid, fut.await)).await;
                    wake.notify_one();
                }));
            }
        }
        for old in s.take_abandoned() {
            if let Some(io) = carriers.remove(&old) {
                io.reader.abort();
                io.writer.abort();
            }
        }
        tasks.prune();
        pool_blocked = false;
        let mut freed = None;
        // Primary carrier output, generated only while the writer has room and
        // there is something to send. Each queued frame is charged to the
        // pool before it is built (elastic blocks, else the session's one
        // slot in the transport region), so the session progresses with a
        // full pool and no memory of its own outside it (r6 R5/R6).
        if let Some(cid) = s.carrier() {
            if let Some(io) = carriers.get(&cid) {
                let mut min = 1;
                while io.tx.capacity() > 0 && s.has_transmit(cid, t) {
                    let want = s.tx_size_hint(cid, t).max(min).min(FRAME_MAX);
                    let c = match take_charge(&pool, &tx_slot, &mut tx_ticket, min, want) {
                        Some(c) => Some(c),
                        None => {
                            // Listen before the second try, so blocks or a
                            // turn in line given in between wake the loop.
                            freed = Some(pool.armed());
                            take_charge(&pool, &tx_slot, &mut tx_ticket, min, want)
                        }
                    };
                    let Some(c) = c else {
                        pool_blocked = true;
                        break;
                    };
                    freed = None;
                    let transport = c.grant.tier() == Tier::Transport;
                    let mut v = Vec::new();
                    match s.poll_transmit_into(cid, t, &mut v, c.grant.bytes()) {
                        Tx::Wrote => {
                            let mut out = charged(v, c);
                            if transport {
                                let h = TxHold {
                                    cid,
                                    queued: tokio::time::Instant::now(),
                                    started: Stamp::new(),
                                };
                                out.started = Some(h.started.clone());
                                tx_hold = Some(h);
                            }
                            let _ = io.tx.try_send(out);
                            tx_ticket = None;
                            min = 1;
                        }
                        Tx::Idle => break,
                        Tx::NeedRoom(n) => min = n,
                    }
                }
            }
        }
        // Redundant TX stays strictly on Tier::Elastic and never acquires
        // tx_slot or sets pool_blocked: a congested spare never holds up the
        // primary carrier or consumes transport-region emergency blocks.
        if let Some(cid) = s.redundant_carrier() {
            if let Some(io) = carriers.get(&cid) {
                let mut min = 1;
                while io.tx.capacity() > 0 && s.has_transmit(cid, t) {
                    if !s.is_redundant_hello() && (pool.under_pressure() || io.tx.capacity() <= 1) {
                        s.skip_redundant_tx(t);
                        break;
                    }
                    let want = s.tx_size_hint(cid, t).max(min).min(FRAME_MAX);
                    let Some(grant) = PoolGrant::between(&pool, min, want, Tier::Elastic) else {
                        if !s.is_redundant_hello() {
                            s.skip_redundant_tx(t);
                        }
                        break;
                    };
                    let c = Charge { _slot: None, grant };
                    let mut v = Vec::new();
                    match s.poll_transmit_into(cid, t, &mut v, c.grant.bytes()) {
                        Tx::Wrote => {
                            let _ = io.tx.try_send(charged(v, c));
                            min = 1;
                        }
                        Tx::Idle => break,
                        Tx::NeedRoom(n) => min = n,
                    }
                }
            }
        }
        if !pool_blocked {
            // Not waiting for blocks: leave the line for the transport
            // region.
            tx_ticket = None;
        }
        if !tx_slot.load(Ordering::Acquire) {
            tx_hold = None;
        }
        if let Some(drv) = dgram_drv.as_mut() {
            drv.flush_tx(&mut s, t);
        }
        // Received bytes go from the receive buffer straight to the app,
        // with no buffer in between: when the app would block, one byte is
        // taken out and its write awaited below, which wakes the loop.
        if probe_len == 0 && !app_failed {
            loop {
                let data = s.readable();
                if data.is_empty() {
                    let _ = s.read(&mut [], t);
                    if s.read_eof() && !app_shut {
                        shut_pending = true;
                    }
                    break;
                }
                match try_write(&mut app_w, data) {
                    Some(Ok(n)) if n > 0 => s.consume(n, t),
                    Some(_) => {
                        // The app stopped taking data: the download cannot
                        // complete, reset.
                        app_failed = true;
                        s.abort();
                        break;
                    }
                    None => {
                        probe_len = s.read(&mut probe, t);
                        break;
                    }
                }
            }
        }
        if s.state() == State::Active {
            if let Some(tx) = opened.take() {
                let _ = tx.send(());
            }
        }
        if s.is_closed() {
            break;
        }
        let cap = if app_eof {
            0
        } else {
            // Promise (and hold) only what the next app read can fill: an
            // idle session's 512-byte read fits in its send floor, no
            // 16 KiB prefetch per connection (r7 #7).
            s.write_capacity_for(abuf.len().min(CHUNK))
        };
        // Sending can serve a deadline only with room in the writer queue
        // and pool credit for the frame (elastic blocks or the transport
        // slot). While either is missing, deadlines only sending can serve
        // (the delayed ACK) are left out: the loop wakes when the writer
        // drains or credit is given back (r10 N4).
        let room = s
            .carrier()
            .and_then(|cid| carriers.get(&cid))
            .is_none_or(|io| io.tx.capacity() > 0);
        let deadline = s
            .poll_timeout_writable(room && !pool_blocked)
            .map(tokio::time::Instant::from_std);
        let backoff = connect_backoff.filter(|_| !connecting);
        let abuf_idle = abuf.idle_at();
        let drain = tasks.next_deadline();
        let hold_at = tx_hold
            .as_ref()
            .map(|h| h.deadline(carriers.get(&h.cid).and_then(|io| io.tx_at.get()), &pool));
        // Wake when a standby backoff elapses. Absent while one is in
        // flight, bound, or the caller has asked us not to dial.
        let spare_due = spare.as_ref().and_then(|sp| {
            let keep = sp.keep.as_ref()?;
            if sp.connecting || s.redundant_carrier().is_some() || s.is_closed() {
                return None;
            }
            if s.state() != State::Active || !(keep.allowed)() {
                return None;
            }
            keep.next_at
        });
        let dgram_due = dgram_drv.as_ref().and_then(|drv| {
            if !s.dgram_wanted() {
                return None;
            }
            (0..drv.target_flows())
                .filter_map(|i| {
                    if !drv.dialing[i] && drv.flows[i].is_none() {
                        drv.retry_at[i]
                    } else {
                        None
                    }
                })
                .min()
        });
        let aux_due = [spare_due, dgram_due].into_iter().flatten().min();
        tokio::select! {
            ev = ev_rx.recv() => {
                let t = now();
                match ev {
                    // A frame is evidence of bytes read when they were
                    // read, not when it is handled (r13).
                    Some(CarrierEv::Frame(cid, Ok(f), _c)) => {
                        let at = carriers.get(&cid).and_then(|io| io.rx_at.get()).map_or(t, |a| a.into_std());
                        let _ = s.on_frame_at(cid, f.into_frame(), at, t);
                    }
                    Some(CarrierEv::Frame(cid, Err(e), _)) => s.on_decode_error(cid, e),
                    Some(CarrierEv::Progress(cid, at)) => s.on_carrier_progress(cid, at, t),
                    Some(CarrierEv::Closed(cid)) => {
                        s.on_carrier_closed(cid, t);
                        if let Some(io) = carriers.remove(&cid) {
                            io.reader.abort();
                            io.writer.abort();
                        }
                    }
                    Some(CarrierEv::Io(cid)) => {
                        s.on_carrier_io(cid, t);
                        if !s.carrier_live(cid) {
                            if let Some(io) = carriers.remove(&cid) {
                                io.reader.abort();
                                io.writer.abort();
                            }
                        }
                    }
                    Some(CarrierEv::Stuck(cid)) => {
                        s.on_carrier_stuck(cid, t);
                        if !s.carrier_live(cid) {
                            if let Some(io) = carriers.remove(&cid) {
                                io.reader.abort();
                                io.writer.abort();
                            }
                        }
                    }
                    None => {}
                }
            }
            c = conn_rx.recv() => {
                if let Some((cid, res)) = c {
                    if cid != next_cid {
                        continue;
                    }
                    connecting = false;
                    dial = None;
                    match res {
                        Ok(stream) => {
                            connect_backoff = None;
                            let (r, w, tx_at) = split_carrier(stream);
                            let rx_at = Stamp::new();
                            let reader = spawn_reader(
                                cid,
                                r,
                                ev_tx.clone(),
                                Some(pool.clone()),
                                rx_at.clone(),
                            );
                            let etx = ev_tx.clone();
                            let (tx, writer) = spawn_writer(w, writable.clone(), async move {
                                let _ = etx.send(CarrierEv::Io(cid)).await;
                            });
                            carriers.insert(cid, CarrierIo { tx, reader, writer, tx_at, rx_at, _charge: None });
                            s.attach(cid, now());
                        }
                        Err(_) => {
                            connect_backoff = Some(tokio::time::Instant::now() + std::time::Duration::from_millis(200));
                        }
                    }
                }
            }
            r = { let k = cap.min(abuf.len()).max(1); app_r.read(&mut abuf.get()[..k]) }, if cap > 0 => {
                match r {
                    Ok(0) => { app_eof = true; s.close_write(); }
                    // A read error is not a clean end of the upload: reset,
                    // never FIN (the site must not see a truncated stream as
                    // complete).
                    Err(_) => { app_eof = true; s.abort(); }
                    Ok(n) => {
                        let w = s.write(&abuf.get()[..n]);
                        debug_assert_eq!(w, n);
                        abuf.adapt(n);
                    }
                }
            }
            r = async { reattach.as_mut().expect("guarded").changed().await }, if reattach.is_some() => {
                match r {
                    Ok(()) => {
                        s.reattach(now());
                        dial = None;
                        connecting = false;
                        connect_backoff = None;
                        while conn_rx.try_recv().is_ok() {}
                        if let Some(sp) = spare.as_mut() {
                            sp.dial = None;
                            sp.connecting = false;
                            if let Some(keep) = sp.keep.as_mut() {
                                keep.rearm_now();
                            }
                        }
                        if let Some(drv) = dgram_drv.as_mut() {
                            drv.reset();
                        }
                    }
                    Err(_) => reattach = None,
                }
            }
            c = async {
                cancel.as_mut().expect("guarded").wait_for(Option::is_some).await.map(|c| c.unwrap_or(code::REVOKED))
            }, if cancel.is_some() => {
                match c {
                    Ok(c) => s.reset(c),
                    Err(_) => cancel = None,
                }
            }
            g = async { stall.as_mut().expect("guarded").recv().await }, if stall.is_some() => {
                match g {
                    Some(g) => s.on_stall(g, now()),
                    None => stall = None,
                }
            }
            r = async {
                if probe_len > 0 {
                    app_w.write_all(&probe[..probe_len]).await
                } else {
                    app_w.shutdown().await
                }
            }, if !app_failed && (probe_len > 0 || shut_pending) => {
                match r {
                    Ok(()) if probe_len > 0 => probe_len = 0,
                    Ok(()) => {
                        shut_pending = false;
                        app_shut = true;
                    }
                    Err(_) => {
                        app_failed = true;
                        s.abort();
                    }
                }
            }
            _ = writable.notified() => {}
            // Armed before the last failed charge, so nothing given back
            // since is missed; the timeout is a backstop.
            _ = async {
                let freed = freed.take();
                tokio::select! {
                    _ = async {
                        let freed = async {
                            match freed {
                                Some(f) => f.wait().await,
                                None => pool.freed().await,
                            }
                        };
                        match &tx_ticket {
                            // First in line: also woken for its turn.
                            Some(t) => tokio::select! {
                                _ = t.ready() => {}
                                _ = freed => {}
                            },
                            None => freed.await,
                        }
                    } => {}
                    _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                }
            }, if pool_blocked => {}
            _ = tokio::time::sleep_until(abuf_idle.unwrap_or_else(tokio::time::Instant::now)), if abuf_idle.is_some() => {
                abuf.shrink();
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {}
            _ = tokio::time::sleep_until(backoff.unwrap_or_else(tokio::time::Instant::now)), if backoff.is_some() => {}
            _ = tokio::time::sleep_until(aux_due.unwrap_or_else(tokio::time::Instant::now)), if aux_due.is_some() => {}
            _ = tokio::time::sleep_until(drain.unwrap_or_else(tokio::time::Instant::now)), if drain.is_some() => {}
            // A frame held the transport region past the hold: its carrier
            // stopped moving. Give the carrier up (the frame's blocks go
            // back with its writer); the session resumes on a new one and
            // replays what was not acknowledged (r7 #1).
            _ = tokio::time::sleep_until(hold_at.unwrap_or_else(tokio::time::Instant::now)), if hold_at.is_some() => {
                // Bytes may have moved while this slept: the loop computes
                // the hold again from them.
                let at = tx_hold
                    .as_ref()
                    .map(|h| h.deadline(carriers.get(&h.cid).and_then(|io| io.tx_at.get()), &pool));
                if at.is_some_and(|at| at > tokio::time::Instant::now()) {
                    continue;
                }
                if let Some(TxHold { cid, .. }) = tx_hold.take() {
                    if tx_slot.load(Ordering::Acquire) {
                        s.on_carrier_stuck(cid, now());
                        // A stall demotes the carrier to the spare instead of
                        // closing it. Abort only when the session let it go.
                        if !s.carrier_live(cid) {
                            if let Some(io) = carriers.remove(&cid) {
                                io.reader.abort();
                                io.writer.abort();
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(h) = dial.take() {
        h.abort();
    }
    if let Some(spare) = spare.as_mut() {
        if let Some(h) = spare.dial.take() {
            h.abort();
        }
        if let Some(h) = spare.bridge.take() {
            h.abort();
        }
    }
    if let Some(mut drv) = dgram_drv.take() {
        for h in drv.dials.iter_mut().flatten() {
            h.abort();
        }
        for h in drv.readers.iter_mut().flatten() {
            h.abort();
        }
    }
    report(&mut s);
    let mut reason = s
        .close_reason()
        .unwrap_or(CloseReason::Reset(code::INTERNAL));
    // Not clean: nothing more reaches the app. The reason goes out before
    // the app stream ends, so the caller turns that end into a reset.
    if reason != CloseReason::Clean {
        if let Some(tx) = closed.take() {
            let _ = tx.send(reason);
        }
        drop(app_w);
    } else {
        // A clean close can be learnt from a REJECT(closed) (B6) while
        // received data is still buffered: it belongs to the app.
        // Bounded: an app that stopped reading cannot hold the session
        // open. Clean is only reported once every byte reached the app
        // (r5 N8): a drain cut short by the deadline is a reset, never a
        // short clean EOF.
        let until = tokio::time::Instant::now() + DRAIN;
        let delivered = !app_failed
            && (app_shut
                || tokio::time::timeout_at(until, async {
                    if probe_len > 0 {
                        app_w.write_all(&probe[..probe_len]).await?;
                    }
                    loop {
                        let data = s.readable();
                        if data.is_empty() {
                            break;
                        }
                        let n = app_w.write(data).await?;
                        if n == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        s.consume(n, now());
                    }
                    if s.read_eof() {
                        app_w.shutdown().await?;
                    }
                    io::Result::Ok(())
                })
                .await
                .is_ok_and(|r| r.is_ok()));
        if !delivered {
            reason = CloseReason::Reset(code::INTERNAL);
        }
        if let Some(tx) = closed.take() {
            let _ = tx.send(reason);
        }
        drop(app_w);
    }
    // Flush a final RST / ACK on both the current and bound redundant
    // carriers, then close everything.
    for cid in [s.carrier(), s.redundant_carrier()].into_iter().flatten() {
        if let Some(io) = carriers.get(&cid) {
            while let Some(f) = s.poll_transmit(cid, now()) {
                if io.tx.try_send(f.to_bytes().into()).is_err() {
                    break;
                }
            }
        }
    }
    // The final RST / ACK gets a bounded flush; a dead carrier is not
    // waited for.
    for (_, io) in carriers.drain() {
        io.reader.abort();
        tasks.drain(io.writer);
    }
    tasks.finish().await;
    reason
}

/// [`run_client_ctl`] for a session that keeps a standby carrier
/// ([`ClientCtl::standby`]). Separate from [`run_client_ctl`] so a
/// session that does not ask for one does not carry this loop in its
/// driver future.
pub async fn run_client_standby<A>(
    s: ClientSession,
    app: A,
    connect: Connector,
    ctl: ClientCtl,
) -> CloseReason
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_client_loop(s, app, connect, ctl, None).await
}

/// [`run_client`] with hooks.
pub async fn run_client_ctl<A>(
    mut s: ClientSession,
    app: A,
    connect: Connector,
    ctl: ClientCtl,
) -> CloseReason
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ClientCtl {
        mut reattach,
        mut stall,
        mut closed,
        mut opened,
        mut cancel,
        health,
        quality,
        standby: _,
        moves,
        dgram: _,
    } = ctl;
    let mut last_moves = moves.as_ref().map(|_| Box::new(MoveStats::default()));
    let mut report = |s: &mut ClientSession| {
        if let Some(h) = s.take_health() {
            if let Some(f) = &health {
                f(h);
            }
        }
        if let Some(q) = s.take_quality() {
            if let Some(f) = &quality {
                f(q);
            }
        }
        if let (Some(f), Some(last)) = (&moves, &mut last_moves) {
            let snap = s.move_stats();
            if snap != **last {
                f(snap);
                **last = snap;
            }
        }
    };
    let writable = Arc::new(Notify::new());
    let (mut app_r, mut app_w) = tokio::io::split(app);
    // One received byte whose write to the app is pending, and a pending
    // shutdown of the app's read side (the relay's FIN reached it).
    let mut probe = [0u8; 1];
    let mut probe_len = 0usize;
    let mut shut_pending = false;
    let mut app_failed = false;
    let (ev_tx, mut ev_rx) = mpsc::channel::<CarrierEv>(64);
    let (conn_tx, mut conn_rx) = mpsc::channel::<(u64, io::Result<BoxCarrier>)>(4);
    let mut carriers: HashMap<u64, CarrierIo> = HashMap::new();
    let mut tasks = Tasks::default();
    let mut dial: Option<Task> = None;
    let mut next_cid = 0u64;
    let mut connecting = false;
    let mut connect_backoff: Option<tokio::time::Instant> = None;
    let mut app_eof = false;
    let mut app_shut = false;
    let pool = s.pool().clone();
    let tx_slot = Arc::new(AtomicBool::new(false));
    let mut tx_ticket: Option<Ticket> = None;
    // The queued frame that holds the transport slot (see [`TxHold`]).
    let mut tx_hold: Option<TxHold> = None;
    let mut abuf = ReadBuffer::new(Some(pool.clone()));
    // A queued message the pool could not cover is waiting for blocks.
    let mut pool_blocked;

    loop {
        let t = now();
        // An attach's clock runs from the last byte of its hello the
        // carrier took: a slow carrier still taking a large OPEN is not
        // an unanswered one.
        for (&cid, io) in &carriers {
            if let Some(at) = io.tx_at.get() {
                s.on_carrier_sent(cid, at.into_std());
            }
        }
        s.handle_timeout(t);
        report(&mut s);
        let backoff_ok = connect_backoff.is_none_or(|b| tokio::time::Instant::now() >= b);
        if !connecting && backoff_ok && s.wants_attach(t) {
            connecting = true;
            next_cid += 1;
            let cid = next_cid;
            let fut = connect();
            let tx = conn_tx.clone();
            dial = Some(spawn(async move {
                let _ = tx.send((cid, fut.await)).await;
            }));
        }
        for old in s.take_abandoned() {
            if let Some(io) = carriers.remove(&old) {
                io.reader.abort();
                io.writer.abort();
            }
        }
        tasks.prune();
        pool_blocked = false;
        let mut freed = None;
        // Carrier output, generated only while the writer has room and
        // there is something to send. Each queued frame is charged to the
        // pool before it is built (elastic blocks, else the session's one
        // slot in the transport region), so the session progresses with a
        // full pool and no memory of its own outside it (r6 R5/R6).
        if let Some(cid) = s.carrier() {
            if let Some(io) = carriers.get(&cid) {
                let mut min = 1;
                while io.tx.capacity() > 0 && s.has_transmit(cid, t) {
                    let want = s.tx_size_hint(cid, t).max(min).min(FRAME_MAX);
                    let c = match take_charge(&pool, &tx_slot, &mut tx_ticket, min, want) {
                        Some(c) => Some(c),
                        None => {
                            // Listen before the second try, so blocks or a
                            // turn in line given in between wake the loop.
                            freed = Some(pool.armed());
                            take_charge(&pool, &tx_slot, &mut tx_ticket, min, want)
                        }
                    };
                    let Some(c) = c else {
                        pool_blocked = true;
                        break;
                    };
                    freed = None;
                    let transport = c.grant.tier() == Tier::Transport;
                    let mut v = Vec::new();
                    match s.poll_transmit_into(cid, t, &mut v, c.grant.bytes()) {
                        Tx::Wrote => {
                            let mut out = charged(v, c);
                            if transport {
                                let h = TxHold {
                                    cid,
                                    queued: tokio::time::Instant::now(),
                                    started: Stamp::new(),
                                };
                                out.started = Some(h.started.clone());
                                tx_hold = Some(h);
                            }
                            let _ = io.tx.try_send(out);
                            tx_ticket = None;
                            min = 1;
                        }
                        Tx::Idle => break,
                        Tx::NeedRoom(n) => min = n,
                    }
                }
            }
        }
        if !pool_blocked {
            // Not waiting for blocks: leave the line for the transport
            // region.
            tx_ticket = None;
        }
        if !tx_slot.load(Ordering::Acquire) {
            tx_hold = None;
        }
        // Received bytes go from the receive buffer straight to the app,
        // with no buffer in between: when the app would block, one byte is
        // taken out and its write awaited below, which wakes the loop.
        if probe_len == 0 && !app_failed {
            loop {
                let data = s.readable();
                if data.is_empty() {
                    let _ = s.read(&mut [], t);
                    if s.read_eof() && !app_shut {
                        shut_pending = true;
                    }
                    break;
                }
                match try_write(&mut app_w, data) {
                    Some(Ok(n)) if n > 0 => s.consume(n, t),
                    Some(_) => {
                        // The app stopped taking data: the download cannot
                        // complete, reset.
                        app_failed = true;
                        s.abort();
                        break;
                    }
                    None => {
                        probe_len = s.read(&mut probe, t);
                        break;
                    }
                }
            }
        }
        if s.state() == State::Active {
            if let Some(tx) = opened.take() {
                let _ = tx.send(());
            }
        }
        if s.is_closed() {
            break;
        }
        let cap = if app_eof {
            0
        } else {
            // Promise (and hold) only what the next app read can fill: an
            // idle session's 512-byte read fits in its send floor, no
            // 16 KiB prefetch per connection (r7 #7).
            s.write_capacity_for(abuf.len().min(CHUNK))
        };
        // Sending can serve a deadline only with room in the writer queue
        // and pool credit for the frame (elastic blocks or the transport
        // slot). While either is missing, deadlines only sending can serve
        // (the delayed ACK) are left out: the loop wakes when the writer
        // drains or credit is given back (r10 N4).
        let room = s
            .carrier()
            .and_then(|cid| carriers.get(&cid))
            .is_none_or(|io| io.tx.capacity() > 0);
        let deadline = s
            .poll_timeout_writable(room && !pool_blocked)
            .map(tokio::time::Instant::from_std);
        let backoff = connect_backoff.filter(|_| !connecting);
        let abuf_idle = abuf.idle_at();
        let drain = tasks.next_deadline();
        let hold_at = tx_hold
            .as_ref()
            .map(|h| h.deadline(carriers.get(&h.cid).and_then(|io| io.tx_at.get()), &pool));
        tokio::select! {
            ev = ev_rx.recv() => {
                let t = now();
                match ev {
                    // A frame is evidence of bytes read when they were
                    // read, not when it is handled (r13).
                    Some(CarrierEv::Frame(cid, Ok(f), _c)) => {
                        let at = carriers.get(&cid).and_then(|io| io.rx_at.get()).map_or(t, |a| a.into_std());
                        let _ = s.on_frame_at(cid, f.into_frame(), at, t);
                    }
                    Some(CarrierEv::Frame(cid, Err(e), _)) => s.on_decode_error(cid, e),
                    Some(CarrierEv::Progress(cid, at)) => s.on_carrier_progress(cid, at, t),
                    Some(CarrierEv::Closed(cid)) => {
                        s.on_carrier_closed(cid, t);
                        if let Some(io) = carriers.remove(&cid) {
                            io.reader.abort();
                            io.writer.abort();
                        }
                    }
                    Some(CarrierEv::Io(cid)) => {
                        s.on_carrier_io(cid, t);
                        if !s.carrier_live(cid) {
                            if let Some(io) = carriers.remove(&cid) {
                                io.reader.abort();
                                io.writer.abort();
                            }
                        }
                    }
                    Some(CarrierEv::Stuck(cid)) => {
                        s.on_carrier_stuck(cid, t);
                        if !s.carrier_live(cid) {
                            if let Some(io) = carriers.remove(&cid) {
                                io.reader.abort();
                                io.writer.abort();
                            }
                        }
                    }
                    None => {}
                }
            }
            c = conn_rx.recv() => {
                if let Some((cid, res)) = c {
                    if cid != next_cid {
                        continue;
                    }
                    connecting = false;
                    dial = None;
                    match res {
                        Ok(stream) => {
                            connect_backoff = None;
                            let (r, w, tx_at) = split_carrier(stream);
                            let rx_at = Stamp::new();
                            let reader = spawn_reader(
                                cid,
                                r,
                                ev_tx.clone(),
                                Some(pool.clone()),
                                rx_at.clone(),
                            );
                            let etx = ev_tx.clone();
                            let (tx, writer) = spawn_writer(w, writable.clone(), async move {
                                let _ = etx.send(CarrierEv::Io(cid)).await;
                            });
                            carriers.insert(cid, CarrierIo { tx, reader, writer, tx_at, rx_at, _charge: None });
                            s.attach(cid, now());
                        }
                        Err(_) => {
                            connect_backoff = Some(tokio::time::Instant::now() + std::time::Duration::from_millis(200));
                        }
                    }
                }
            }
            r = { let k = cap.min(abuf.len()).max(1); app_r.read(&mut abuf.get()[..k]) }, if cap > 0 => {
                match r {
                    Ok(0) => { app_eof = true; s.close_write(); }
                    // A read error is not a clean end of the upload: reset,
                    // never FIN (the site must not see a truncated stream as
                    // complete).
                    Err(_) => { app_eof = true; s.abort(); }
                    Ok(n) => {
                        let w = s.write(&abuf.get()[..n]);
                        debug_assert_eq!(w, n);
                        abuf.adapt(n);
                    }
                }
            }
            r = async { reattach.as_mut().expect("guarded").changed().await }, if reattach.is_some() => {
                match r {
                    Ok(()) => {
                        s.reattach(now());
                        dial = None;
                        connecting = false;
                        connect_backoff = None;
                        while conn_rx.try_recv().is_ok() {}
                    }
                    Err(_) => reattach = None,
                }
            }
            c = async {
                cancel.as_mut().expect("guarded").wait_for(Option::is_some).await.map(|c| c.unwrap_or(code::REVOKED))
            }, if cancel.is_some() => {
                match c {
                    Ok(c) => s.reset(c),
                    Err(_) => cancel = None,
                }
            }
            g = async { stall.as_mut().expect("guarded").recv().await }, if stall.is_some() => {
                match g {
                    Some(g) => s.on_stall(g, now()),
                    None => stall = None,
                }
            }
            r = async {
                if probe_len > 0 {
                    app_w.write_all(&probe[..probe_len]).await
                } else {
                    app_w.shutdown().await
                }
            }, if !app_failed && (probe_len > 0 || shut_pending) => {
                match r {
                    Ok(()) if probe_len > 0 => probe_len = 0,
                    Ok(()) => {
                        shut_pending = false;
                        app_shut = true;
                    }
                    Err(_) => {
                        app_failed = true;
                        s.abort();
                    }
                }
            }
            _ = writable.notified() => {}
            // Armed before the last failed charge, so nothing given back
            // since is missed; the timeout is a backstop.
            _ = async {
                let freed = freed.take();
                tokio::select! {
                    _ = async {
                        let freed = async {
                            match freed {
                                Some(f) => f.wait().await,
                                None => pool.freed().await,
                            }
                        };
                        match &tx_ticket {
                            // First in line: also woken for its turn.
                            Some(t) => tokio::select! {
                                _ = t.ready() => {}
                                _ = freed => {}
                            },
                            None => freed.await,
                        }
                    } => {}
                    _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                }
            }, if pool_blocked => {}
            _ = tokio::time::sleep_until(abuf_idle.unwrap_or_else(tokio::time::Instant::now)), if abuf_idle.is_some() => {
                abuf.shrink();
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {}
            _ = tokio::time::sleep_until(backoff.unwrap_or_else(tokio::time::Instant::now)), if backoff.is_some() => {}
            _ = tokio::time::sleep_until(drain.unwrap_or_else(tokio::time::Instant::now)), if drain.is_some() => {}
            // A frame held the transport region past the hold: its carrier
            // stopped moving. Give the carrier up (the frame's blocks go
            // back with its writer); the session resumes on a new one and
            // replays what was not acknowledged (r7 #1).
            _ = tokio::time::sleep_until(hold_at.unwrap_or_else(tokio::time::Instant::now)), if hold_at.is_some() => {
                // Bytes may have moved while this slept: the loop computes
                // the hold again from them.
                let at = tx_hold
                    .as_ref()
                    .map(|h| h.deadline(carriers.get(&h.cid).and_then(|io| io.tx_at.get()), &pool));
                if at.is_some_and(|at| at > tokio::time::Instant::now()) {
                    continue;
                }
                if let Some(TxHold { cid, .. }) = tx_hold.take() {
                    if tx_slot.load(Ordering::Acquire) {
                        s.on_carrier_stuck(cid, now());
                        // A stall demotes the carrier to the spare instead of
                        // closing it. Abort only when the session let it go.
                        if !s.carrier_live(cid) {
                            if let Some(io) = carriers.remove(&cid) {
                                io.reader.abort();
                                io.writer.abort();
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(h) = dial.take() {
        h.abort();
    }
    report(&mut s);
    let mut reason = s
        .close_reason()
        .unwrap_or(CloseReason::Reset(code::INTERNAL));
    // Not clean: nothing more reaches the app. The reason goes out before
    // the app stream ends, so the caller turns that end into a reset.
    if reason != CloseReason::Clean {
        if let Some(tx) = closed.take() {
            let _ = tx.send(reason);
        }
        drop(app_w);
    } else {
        // A clean close can be learnt from a REJECT(closed) (B6) while
        // received data is still buffered: it belongs to the app.
        // Bounded: an app that stopped reading cannot hold the session
        // open. Clean is only reported once every byte reached the app
        // (r5 N8): a drain cut short by the deadline is a reset, never a
        // short clean EOF.
        let until = tokio::time::Instant::now() + DRAIN;
        let delivered = !app_failed
            && (app_shut
                || tokio::time::timeout_at(until, async {
                    if probe_len > 0 {
                        app_w.write_all(&probe[..probe_len]).await?;
                    }
                    loop {
                        let data = s.readable();
                        if data.is_empty() {
                            break;
                        }
                        let n = app_w.write(data).await?;
                        if n == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        s.consume(n, now());
                    }
                    if s.read_eof() {
                        app_w.shutdown().await?;
                    }
                    io::Result::Ok(())
                })
                .await
                .is_ok_and(|r| r.is_ok()));
        if !delivered {
            reason = CloseReason::Reset(code::INTERNAL);
        }
        if let Some(tx) = closed.take() {
            let _ = tx.send(reason);
        }
        drop(app_w);
    }
    // Flush a final RST / ACK on both the current and bound redundant
    // carriers, then close everything.
    for cid in [s.carrier(), s.redundant_carrier()].into_iter().flatten() {
        if let Some(io) = carriers.get(&cid) {
            while let Some(f) = s.poll_transmit(cid, now()) {
                if io.tx.try_send(f.to_bytes().into()).is_err() {
                    break;
                }
            }
        }
    }
    // The final RST / ACK gets a bounded flush; a dead carrier is not
    // waited for.
    for (_, io) in carriers.drain() {
        io.reader.abort();
        tasks.drain(io.writer);
    }
    tasks.finish().await;
    reason
}

enum SiteEv {
    Connected(SessionId, io::Result<BoxCarrier>),
    /// Empty = EOF.
    Data(SessionId, Vec<u8>),
    Error(SessionId),
}

struct SiteIo {
    tx: mpsc::Sender<Out>,
    req: mpsc::Sender<usize>,
    reader: Task,
    writer: Task,
    outstanding: bool,
    shut: bool,
    eof: bool,
    /// When the site last accepted upload bytes (see [`SiteWrite`]).
    wrote: Arc<Stamp>,
    /// The upload drain after the client's FIN (see [`Flush`]).
    flush: Flush,
}

/// The upload drain after the client's FIN: the site writer must hand the
/// rest of the upload to the site and shut its write side down; only then
/// is the FIN acknowledged and the session can end CLEAN (r6: a truncated
/// upload must never be reported clean). Bounded by progress (review r7
/// #9): reset when the site accepts nothing for `site_flush_idle`, or when
/// the whole drain exceeds `site_flush_max`. Both count from the moment
/// the FIN and every byte before it arrived ([`RelayTable::upload_complete`]),
/// not from when the shutdown got into the writer queue, so a full queue
/// does not hold the clock back.
enum Flush {
    /// The client's upload is still arriving.
    Waiting,
    /// Since when; the site writer's [`Stamp`] says when the site last
    /// took a byte.
    Draining { since: tokio::time::Instant },
    /// The site writer shut down: the FIN is acknowledged.
    Done,
}

impl Flush {
    /// The idle bound counts from the site's last actual write (its
    /// [`Stamp`]), not from when the driver noticed it (r8 N8): a write
    /// that went unnoticed for a while does not stretch the bound.
    fn deadline(&self, wrote: &Stamp, t: &crate::Timing) -> Option<tokio::time::Instant> {
        match self {
            Flush::Draining { since } => {
                let moved = wrote.get().map_or(*since, |w| w.max(*since));
                Some((moved + t.site_flush_idle).min(*since + t.site_flush_max))
            }
            _ => None,
        }
    }

    /// Start the drain clock; true when it ran out.
    fn check(
        &mut self,
        complete: bool,
        wrote: &Stamp,
        now: tokio::time::Instant,
        t: &crate::Timing,
    ) -> bool {
        if matches!(self, Flush::Waiting) && complete {
            *self = Flush::Draining { since: now };
        }
        self.deadline(wrote, t).is_some_and(|d| d <= now)
    }
}

/// The site's write half: reports once its shutdown completed, i.e. every
/// byte before it was written and the FIN went out.
struct SiteWrite<W> {
    inner: W,
    sid: SessionId,
    flushed: Option<mpsc::UnboundedSender<SessionId>>,
    /// When the site last accepted bytes: the drain's progress (see
    /// [`Flush`]).
    wrote: Arc<Stamp>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for SiteWrite<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let r = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, buf));
        if matches!(r, Ok(n) if n > 0) {
            self.wrote.touch();
        }
        std::task::Poll::Ready(r)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let r = std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx));
        if r.is_ok() {
            if let Some(tx) = self.flushed.take() {
                let _ = tx.send(self.sid);
            }
        }
        std::task::Poll::Ready(r)
    }
}

/// What the relay driver reports besides carrying data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayNotice {
    /// The table already queued `STALL` on the device's control stream(s)
    /// (B1); this is for metrics.
    Stall {
        device: u64,
        session_id: SessionId,
        attach_gen: u32,
    },
    Closed {
        session_id: SessionId,
        close_code: u8,
    },
}

/// Run a relay table over carriers from `accept` and sites from `site`.
/// Returns when `accept` is closed and no carriers or sessions remain.
pub async fn run_relay(
    table: RelayTable,
    accept: mpsc::Receiver<BoxCarrier>,
    site: SiteConnector,
    notices: Option<mpsc::UnboundedSender<RelayNotice>>,
) {
    let site: DeviceSiteConnector = Arc::new(move |r: SiteRequest| site(r.target, r.kind));
    run_relay_ctl(table, accept, site, notices, None).await
}

const RELAY_BATCH: usize = 64;

/// The relay loop looks only at sessions with news. This often, while there
/// is news at all, it looks at every one: some of what a session waits for
/// depends on the others (the pool's pressure shortens its idle time).
const RELAY_SWEEP: std::time::Duration = std::time::Duration::from_millis(100);

/// Whose writer took a message, or whose deadline passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum RelayKey {
    Carrier(u64),
    Session(SessionId),
}

/// The queues that got room since the relay loop last looked.
#[derive(Default)]
struct Room {
    keys: std::sync::Mutex<Vec<RelayKey>>,
    notify: Notify,
}

impl Room {
    fn add(&self, k: RelayKey) {
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(k);
        self.notify.notify_one();
    }

    fn take(&self) -> Vec<RelayKey> {
        std::mem::take(
            &mut *self
                .keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// The sessions and carriers the relay loop has to look at.
#[derive(Default)]
struct News {
    sessions: HashSet<SessionId>,
    carriers: HashSet<u64>,
    all: bool,
}

impl News {
    /// Carrier `cid` and the session it is bound to now. Called before and
    /// after a frame is applied, which can bind it or let it go.
    fn carrier(&mut self, cid: u64, table: &RelayTable) {
        self.carriers.insert(cid);
        self.sessions.extend(table.carrier_session(cid));
    }
}

/// The next deadline of each session and control stream.
#[derive(Default)]
struct Deadlines {
    order: BTreeSet<(std::time::Instant, RelayKey)>,
    at: HashMap<RelayKey, std::time::Instant>,
}

impl Deadlines {
    fn set(&mut self, k: RelayKey, at: Option<std::time::Instant>) {
        let old = match at {
            Some(at) => self.at.insert(k, at),
            None => self.at.remove(&k),
        };
        if old == at {
            return;
        }
        if let Some(old) = old {
            self.order.remove(&(old, k));
        }
        if let Some(at) = at {
            self.order.insert((at, k));
        }
    }

    fn next(&self) -> Option<std::time::Instant> {
        self.order.first().map(|&(at, _)| at)
    }

    fn pop_due(&mut self, now: std::time::Instant) -> Option<RelayKey> {
        let &(at, k) = self.order.first()?;
        if at > now {
            return None;
        }
        self.set(k, None);
        Some(k)
    }
}

fn apply_carrier_ev(
    ev: CarrierEv,
    t: std::time::Instant,
    table: &mut RelayTable,
    carriers: &mut HashMap<u64, CarrierIo>,
    news: &mut News,
) {
    let (CarrierEv::Frame(cid, ..)
    | CarrierEv::Progress(cid, _)
    | CarrierEv::Closed(cid)
    | CarrierEv::Stuck(cid)
    | CarrierEv::Io(cid)) = ev;
    news.carrier(cid, table);
    match ev {
        CarrierEv::Frame(cid, Ok(f), _) => table.on_frame(cid, f.into_frame(), t),
        CarrierEv::Frame(cid, Err(e), _) => table.on_decode_error(cid, e),
        CarrierEv::Progress(cid, _) => table.on_carrier_progress(cid, t),
        CarrierEv::Closed(cid) | CarrierEv::Stuck(cid) | CarrierEv::Io(cid) => {
            if let Some(io) = carriers.remove(&cid) {
                io.reader.abort();
                io.writer.abort();
            }
            table.on_carrier_closed(cid, t);
        }
    }
    news.carrier(cid, table);
}

#[allow(clippy::too_many_arguments)]
fn apply_site_ev(
    ev: SiteEv,
    t: std::time::Instant,
    table: &mut RelayTable,
    dials: &mut HashMap<SessionId, Task>,
    sites: &mut HashMap<SessionId, SiteIo>,
    site_tx: &mpsc::Sender<SiteEv>,
    flushed_tx: &mpsc::UnboundedSender<SessionId>,
    room: &Arc<Room>,
    news: &mut News,
) {
    let (SiteEv::Connected(sid, _) | SiteEv::Data(sid, _) | SiteEv::Error(sid)) = &ev;
    news.sessions.insert(*sid);
    match ev {
        SiteEv::Connected(sid, Ok(stream)) => {
            dials.remove(&sid);
            if table.state(&sid).is_none() {
                // Session ended while connecting (RST / timeout):
                // drop the site connection instead of leaking it.
                drop(stream);
                return;
            }
            let (mut r, w) = tokio::io::split(stream);
            let wrote = Stamp::new();
            let w = SiteWrite {
                inner: w,
                sid,
                flushed: Some(flushed_tx.clone()),
                wrote: wrote.clone(),
            };
            let etx = site_tx.clone();
            let room = room.clone();
            let on_room = move || room.add(RelayKey::Session(sid));
            let (tx, writer) = spawn_writer_with(w, on_room, async move {
                let _ = etx.send(SiteEv::Error(sid)).await;
            });
            let (req, mut req_rx) = mpsc::channel::<usize>(1);
            let stx = site_tx.clone();
            let reader = spawn(async move {
                let mut b = vec![0u8; CHUNK];
                while let Some(n) = req_rx.recv().await {
                    match r.read(&mut b[..n]).await {
                        Ok(0) => {
                            let _ = stx.send(SiteEv::Data(sid, Vec::new())).await;
                            return;
                        }
                        Ok(k) => {
                            if stx.send(SiteEv::Data(sid, b[..k].to_vec())).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => {
                            let _ = stx.send(SiteEv::Error(sid)).await;
                            return;
                        }
                    }
                }
            });
            sites.insert(
                sid,
                SiteIo {
                    tx,
                    req,
                    reader,
                    writer,
                    outstanding: false,
                    shut: false,
                    eof: false,
                    wrote,
                    flush: Flush::Waiting,
                },
            );
            table.connect_done(&sid, Ok(()), t);
        }
        SiteEv::Connected(sid, Err(e)) => {
            dials.remove(&sid);
            table.connect_done(&sid, Err(SiteError::code_of(&e)), t);
        }
        SiteEv::Data(sid, d) => {
            if let Some(io) = sites.get_mut(&sid) {
                io.outstanding = false;
                if d.is_empty() {
                    io.eof = true;
                    table.site_fin(&sid);
                } else {
                    let n = table.site_data(&sid, &d);
                    debug_assert_eq!(n, d.len());
                }
            }
        }
        SiteEv::Error(sid) => table.site_reset(&sid),
    }
}

/// [`run_relay`] with a command channel (revocation resets).
pub async fn run_relay_ctl(
    table: RelayTable,
    accept: mpsc::Receiver<BoxCarrier>,
    site: DeviceSiteConnector,
    notices: Option<mpsc::UnboundedSender<RelayNotice>>,
    ctrl: Option<mpsc::Receiver<RelayCtrl>>,
) {
    run_relay_inner(table, accept, site, notices, ctrl, None).await
}

/// [`run_relay_ctl`] with an optional shared UDP socket for the `S1–S4`
/// per-session datagram accelerator.
pub async fn run_relay_ctl_dgram(
    table: RelayTable,
    accept: mpsc::Receiver<BoxCarrier>,
    site: DeviceSiteConnector,
    notices: Option<mpsc::UnboundedSender<RelayNotice>>,
    ctrl: Option<mpsc::Receiver<RelayCtrl>>,
    dgram: Option<Arc<tokio::net::UdpSocket>>,
) {
    run_relay_inner(table, accept, site, notices, ctrl, dgram).await
}

/// The session a datagram names.
fn dgram_session(pkt: &[u8]) -> Option<SessionId> {
    crate::dgram::decode_dgram_header(pkt).map(|h| h.session_id)
}

async fn run_relay_inner(
    mut table: RelayTable,
    mut accept: mpsc::Receiver<BoxCarrier>,
    site: DeviceSiteConnector,
    notices: Option<mpsc::UnboundedSender<RelayNotice>>,
    mut ctrl: Option<mpsc::Receiver<RelayCtrl>>,
    dgram: Option<Arc<tokio::net::UdpSocket>>,
) {
    let room = Arc::new(Room::default());
    let (ev_tx, mut ev_rx) = mpsc::channel::<CarrierEv>(256);
    let (site_tx, mut site_rx) = mpsc::channel::<SiteEv>(256);
    let (flushed_tx, mut flushed_rx) = mpsc::unbounded_channel::<SessionId>();
    let mut dgram_state = dgram.as_ref().map(|sock| {
        let sock = sock.clone();
        let (tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
        let task = spawn(async move {
            let mut buf = vec![0u8; DGRAM_MAX_BYTES + 128];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, peer)) if n > 0 => {
                        let _ = tx.try_send((peer, buf[..n].to_vec()));
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        (task, rx, Vec::with_capacity(DGRAM_MAX_BYTES))
    });
    // The client's FIN is acknowledged only once the site writer flushed
    // (see `Flush`).
    table.confirm_site_flush(true);
    let mut carriers: HashMap<u64, CarrierIo> = HashMap::new();
    let mut sites: HashMap<SessionId, SiteIo> = HashMap::new();
    let mut draining_sites: HashSet<SessionId> = HashSet::new();
    // Site connects in flight, cancelled when their session ends.
    let mut dials: HashMap<SessionId, Task> = HashMap::new();
    let mut tasks = Tasks::default();
    let mut next_cid = 0u64;
    let mut accepting = true;
    let mut buf = vec![0u8; CHUNK];
    let mut news = News {
        all: true,
        ..News::default()
    };
    let mut deadlines = Deadlines::default();
    // Sessions that would read their site but for the pool: tried again on
    // every pass, since any session can give memory back.
    let mut starved: HashSet<SessionId> = HashSet::new();
    let mut sweep_at: Option<std::time::Instant> = None;

    loop {
        let t = now();
        for k in room.take() {
            match k {
                RelayKey::Carrier(cid) => news.carrier(cid, &table),
                RelayKey::Session(sid) => {
                    news.sessions.insert(sid);
                }
            }
        }
        if sweep_at.is_some_and(|at| t >= at) {
            news.all = true;
        }
        let (mut due, mut due_ctrl) = (Vec::new(), Vec::new());
        while let Some(k) = deadlines.pop_due(t) {
            match k {
                RelayKey::Carrier(cid) => due_ctrl.push(cid),
                RelayKey::Session(sid) => due.push(sid),
            }
        }
        if news.all {
            table.handle_timeout(t);
        } else if !due.is_empty()
            || !due_ctrl.is_empty()
            || table.tomb_deadline().is_some_and(|d| t >= d)
        {
            table.handle_timeout_for(&due, &due_ctrl, t);
        }
        news.sessions.extend(due);
        news.carriers.extend(due_ctrl);
        // Upload drains that stopped progressing or ran too long (`Flush`).
        let tnow = tokio::time::Instant::now();
        let stuck: Vec<SessionId> = draining_sites
            .iter()
            .copied()
            .filter(|sid| {
                sites.get_mut(sid).is_some_and(|io| {
                    let complete = table.upload_complete(sid);
                    io.flush.check(complete, &io.wrote, tnow, table.timing())
                })
            })
            .collect();
        for sid in stuck {
            draining_sites.remove(&sid);
            table.site_reset(&sid);
        }
        while let Some(ev) = table.take_event() {
            match ev {
                RelayEvent::Connect {
                    session_id,
                    grant,
                    target,
                    kind,
                    exit_class,
                } => {
                    let fut = site(SiteRequest {
                        session_id,
                        grant,
                        target,
                        kind,
                        exit_class,
                    });
                    let tx = site_tx.clone();
                    let h = spawn(async move {
                        let _ = tx.send(SiteEv::Connected(session_id, fut.await)).await;
                    });
                    if let Some(old) = dials.insert(session_id, h) {
                        old.abort();
                    }
                }
                RelayEvent::Stall {
                    device,
                    session_id,
                    attach_gen,
                } => {
                    // Queued on the device's control streams.
                    news.carriers.extend(table.ctrl_carriers());
                    if let Some(n) = &notices {
                        let _ = n.send(RelayNotice::Stall {
                            device,
                            session_id,
                            attach_gen,
                        });
                    }
                }
                RelayEvent::Closed {
                    session_id,
                    close_code,
                } => {
                    if let Some(h) = dials.remove(&session_id) {
                        h.abort();
                    }
                    draining_sites.remove(&session_id);
                    starved.remove(&session_id);
                    deadlines.set(RelayKey::Session(session_id), None);
                    if let Some(io) = sites.remove(&session_id) {
                        io.reader.abort();
                        if close_code == code::CLEAN {
                            // CLEAN needs the client's FIN acknowledged, which
                            // waits for the site writer to flush and shut down
                            // (`Flush`): it is done, only exiting.
                            drop(io.tx);
                            tasks.drain(io.writer);
                        } else {
                            // Reset / revoke: queued data must not reach the
                            // site and its socket must not outlive the session.
                            io.writer.abort();
                        }
                    }
                    if let Some(n) = &notices {
                        let _ = n.send(RelayNotice::Closed {
                            session_id,
                            close_code,
                        });
                    }
                }
            }
        }
        let all = std::mem::take(&mut news.all);
        if all {
            news.sessions.extend(table.session_ids());
            news.carriers.extend(carriers.keys().copied());
            sweep_at = None;
        } else if !news.sessions.is_empty() || !news.carriers.is_empty() {
            sweep_at.get_or_insert(t + RELAY_SWEEP);
        }
        for sid in &news.sessions {
            news.carriers.extend(table.current_carrier(sid));
            news.carriers.extend(table.redundant_carrier(sid));
        }
        for &cid in &news.carriers {
            let Some(io) = carriers.get(&cid) else {
                continue;
            };
            if io.tx.capacity() <= 1 {
                table.drop_redundant_dups_if_busy(cid, t);
            }
            while io.tx.capacity() > 0 {
                let mut frame = Vec::new();
                if table.poll_transmit_into(cid, t, &mut frame).is_some() {
                    let _ = io.tx.try_send(frame.into());
                } else {
                    break;
                }
            }
        }
        for cid in table.take_closed_carriers() {
            if let Some(io) = carriers.remove(&cid) {
                loop {
                    let mut frame = Vec::new();
                    if table.poll_transmit_into(cid, t, &mut frame).is_some() {
                        if io.tx.try_send(frame.into()).is_err() {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                io.reader.abort();
                // Flush the final RST / REJECT, bounded.
                drop(io.tx);
                tasks.drain(io.writer);
            }
            deadlines.set(RelayKey::Carrier(cid), None);
            news.sessions.extend(table.carrier_session(cid));
            table.on_carrier_closed(cid, t);
        }
        tasks.prune();
        news.sessions.extend(starved.drain());
        for sid in &news.sessions {
            let Some(io) = sites.get_mut(sid) else {
                continue;
            };
            while io.tx.capacity() > 0 && !io.shut && !io.tx.is_closed() {
                let n = table.read(sid, &mut buf, t);
                if n > 0 {
                    let _ = io.tx.try_send(buf[..n].to_vec().into());
                } else {
                    if table.read_eof(sid) && io.tx.try_send(Vec::new().into()).is_ok() {
                        io.shut = true;
                    }
                    break;
                }
            }
            if matches!(io.flush, Flush::Waiting) && table.upload_complete(sid) {
                io.flush = Flush::Draining { since: tnow };
                draining_sites.insert(*sid);
            }
            if !io.outstanding && !io.eof {
                let cap = table.site_read_capacity(sid).min(CHUNK);
                if cap > 0 && io.req.try_send(cap).is_ok() {
                    io.outstanding = true;
                } else if cap == 0 && table.site_read_starved(sid) {
                    starved.insert(*sid);
                }
            }
        }
        if !accepting && carriers.is_empty() && table.session_count() == 0 {
            drop(dgram_state);
            for (_, h) in dials.drain() {
                h.abort();
            }
            tasks.finish().await;
            return;
        }
        if let (Some(sock), Some((_, _, out))) = (&dgram, &mut dgram_state) {
            out.clear();
            for sid in &news.sessions {
                while let Some(peer) = table.poll_dgram_transmit_for(sid, t, out) {
                    let _ = sock.try_send_to(out, peer);
                    out.clear();
                }
            }
        }
        for sid in news.sessions.drain() {
            let at = table.session_deadline(&sid, |cid| {
                carriers.get(&cid).is_some_and(|io| io.tx.capacity() > 0)
            });
            deadlines.set(RelayKey::Session(sid), at);
        }
        for cid in news.carriers.drain() {
            deadlines.set(RelayKey::Carrier(cid), table.ctrl_deadline(cid));
        }
        let deadline = [deadlines.next(), table.tomb_deadline(), sweep_at]
            .into_iter()
            .flatten()
            .min()
            .map(tokio::time::Instant::from_std);
        let drain = tasks.next_deadline();
        let tm = table.timing();
        let flush = draining_sites
            .iter()
            .filter_map(|sid| {
                sites
                    .get(sid)
                    .and_then(|io| io.flush.deadline(&io.wrote, tm))
            })
            .min();
        tokio::select! {
            c = accept.recv(), if accepting => match c {
                Some(stream) => {
                    next_cid += 1;
                    let cid = next_cid;
                    let (r, w, tx_at) = split_carrier(stream);
                    let rx_at = Stamp::new();
                    let reader = spawn_reader(cid, r, ev_tx.clone(), None, rx_at.clone());
                    let etx = ev_tx.clone();
                    let on_room = {
                        let room = room.clone();
                        move || room.add(RelayKey::Carrier(cid))
                    };
                    let (tx, writer) = spawn_writer_with(w, on_room, async move {
                        let _ = etx.send(CarrierEv::Closed(cid)).await;
                    });
                    carriers.insert(cid, CarrierIo { tx, reader, writer, tx_at, rx_at, _charge: None });
                    table.add_carrier(cid);
                    news.carriers.insert(cid);
                }
                None => accepting = false,
            },
            ev = ev_rx.recv() => {
                let t = now();
                if let Some(ev) = ev {
                    apply_carrier_ev(ev, t, &mut table, &mut carriers, &mut news);
                    for _ in 1..RELAY_BATCH {
                        let Ok(ev) = ev_rx.try_recv() else { break };
                        apply_carrier_ev(ev, t, &mut table, &mut carriers, &mut news);
                    }
                }
            }
            ev = site_rx.recv() => {
                let t = now();
                if let Some(ev) = ev {
                    apply_site_ev(ev, t, &mut table, &mut dials, &mut sites, &site_tx, &flushed_tx, &room, &mut news);
                    for _ in 1..RELAY_BATCH {
                        let Ok(ev) = site_rx.try_recv() else { break };
                        apply_site_ev(ev, t, &mut table, &mut dials, &mut sites, &site_tx, &flushed_tx, &room, &mut news);
                    }
                }
            }
            Some(sid) = flushed_rx.recv() => {
                let mut mark_flushed = |sid: SessionId| {
                    news.sessions.insert(sid);
                    if let Some(io) = sites.get_mut(&sid) {
                        io.flush = Flush::Done;
                    }
                    draining_sites.remove(&sid);
                    table.site_flushed(&sid, now());
                };
                mark_flushed(sid);
                for _ in 1..RELAY_BATCH {
                    let Ok(sid) = flushed_rx.try_recv() else { break };
                    mark_flushed(sid);
                }
            }
            c = async { ctrl.as_mut().unwrap().recv().await }, if ctrl.is_some() => match c {
                Some(RelayCtrl::ResetDevice { device, close_code }) => {
                    table.reset_device(device, close_code);
                    news.all = true;
                }
                None => ctrl = None,
            },
            d = async { dgram_state.as_mut().unwrap().1.recv().await }, if dgram_state.is_some() => {
                let t = now();
                match d {
                    Some((peer, pkt)) => {
                        table.on_dgram(peer, &pkt, t);
                        news.sessions.extend(dgram_session(&pkt));
                        if let Some((_, rx, _)) = dgram_state.as_mut() {
                            for _ in 1..RELAY_BATCH {
                                let Ok((peer, pkt)) = rx.try_recv() else { break };
                                table.on_dgram(peer, &pkt, t);
                                news.sessions.extend(dgram_session(&pkt));
                            }
                        }
                    }
                    None => {
                        dgram_state = None;
                    }
                }
            },
            _ = room.notify.notified() => {}
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {}
            _ = tokio::time::sleep_until(drain.unwrap_or_else(tokio::time::Instant::now)), if drain.is_some() => {}
            _ = tokio::time::sleep_until(flush.unwrap_or_else(tokio::time::Instant::now)), if flush.is_some() => {}
        }
    }
}

/// Health timing of a control stream.
#[derive(Clone, Debug)]
pub struct ControlTiming {
    /// PING period.
    pub ping_every: std::time::Duration,
    /// No frame from the relay for this long: the channel is dead.
    pub dead_after: std::time::Duration,
    /// Wait after a failed control-stream connect.
    pub retry: std::time::Duration,
}

impl Default for ControlTiming {
    fn default() -> Self {
        Self {
            ping_every: std::time::Duration::from_secs(5),
            dead_after: std::time::Duration::from_secs(12),
            retry: std::time::Duration::from_secs(2),
        }
    }
}

/// What a control stream tells the sessions of its channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlHint {
    /// The relay saw this session stall (`STALL`, B1): RESUME it.
    Stall {
        session_id: SessionId,
        attach_gen: u32,
    },
    /// The control stream answered nothing for `dead_after`, or broke: the
    /// channel is dead, move every session to a new carrier (§5.1 "通道判死").
    Dead,
    /// `REVOKED` on the control stream (§6).
    Revoked(u8),
    /// The relay refused `CTRL_HELLO` for good (r11 R3): `REJECT` with
    /// this code (`version`, `auth`, `expired` or `revoked`). The control
    /// task has stopped; reconnecting would get the same answer. Never
    /// followed by [`ControlHint::Dead`]: the channel was never up.
    Rejected(u8),
    /// A control PING was answered: the round trip, for the exit's path
    /// quality (see [`crate::quality`]).
    Rtt(std::time::Duration),
}

/// A `REJECT` of `CTRL_HELLO` that a reconnect cannot change: another
/// wire version, or credentials the relay refuses (r11 R3). Anything else
/// (capacity, rate limits, internal errors) is retried after
/// [`ControlTiming::retry`].
pub fn control_reject_is_terminal(code: u8) -> bool {
    matches!(
        code,
        code::VERSION | code::AUTH | code::EXPIRED | code::REVOKED
    )
}

/// Keep a control stream to the relay (§3, KERNEL_SPEC §7.2): CTRL_HELLO,
/// then PING every `ping_every`. Runs until `hints` is closed, or until
/// the relay ends the device (`REVOKED`) or refuses the hello for good
/// ([`ControlHint::Rejected`]).
///
/// Only a valid CTRL_HELLO reply makes a stream accepted (r11 R3). An
/// accepted stream that then goes silent (a blackhole that drops packets
/// but never closes the socket) or breaks is reported as
/// [`ControlHint::Dead`]; one that never was accepted (refused, closed,
/// answered with anything else, or silent) is not. Every reconnect waits
/// [`ControlTiming::retry`] first, so no relay answer can make it spin.
pub async fn run_control(
    connect: Connector,
    hello: CtrlHello,
    timing: ControlTiming,
    hints: mpsc::UnboundedSender<ControlHint>,
) {
    run_control_with(connect, move || hello.clone(), timing, hints).await
}

/// [`run_control`], building the hello anew for every connection, so a
/// reconnect presents the ticket in force then.
pub async fn run_control_with(
    connect: Connector,
    hello: impl Fn() -> CtrlHello,
    timing: ControlTiming,
    hints: mpsc::UnboundedSender<ControlHint>,
) {
    use tokio::time::{sleep, Instant};
    let mut nonce = 0u64;
    let mut first = true;
    while !hints.is_closed() {
        if !first {
            tokio::select! {
                _ = sleep(timing.retry) => {}
                _ = hints.closed() => return,
            }
        }
        first = false;
        let c = tokio::select! {
            c = connect() => c,
            _ = hints.closed() => return,
        };
        let Ok(c) = c else { continue };
        let (mut r, mut w) = tokio::io::split(c);
        if !write_within(&mut w, hello().to_frame(), timing.dead_after).await {
            continue;
        }
        let mut dec = FrameDecoder::new();
        let mut buf = vec![0u8; 4096];
        let mut last_rx = Instant::now();
        // PINGs in flight, by nonce: a PONG measures the round trip.
        let mut pings: HashMap<u64, Instant> = HashMap::new();
        let mut ping = tokio::time::interval(timing.ping_every);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Set by the relay's CTRL_HELLO reply only: until then the stream
        // carries nothing a session can rely on, and losing it is not a
        // dead channel.
        let mut accepted = false;
        'stream: loop {
            tokio::select! {
                n = r.read(&mut buf) => {
                    let n = match n {
                        Ok(0) | Err(_) => break 'stream,
                        Ok(n) => n,
                    };
                    last_rx = Instant::now();
                    dec.push(&buf[..n]);
                    loop {
                        match dec.next_frame() {
                            Ok(Some(Frame::Control { ty: ty::REVOKED, payload })) => {
                                let _ = hints.send(ControlHint::Revoked(
                                    payload.first().copied().unwrap_or(code::REVOKED),
                                ));
                                return;
                            }
                            Ok(Some(Frame::Control { ty: ty::CTRL_HELLO, payload })) if !accepted => {
                                if crate::codec::CtrlHelloReply::parse(&payload).is_err() {
                                    break 'stream;
                                }
                                accepted = true;
                            }
                            Ok(Some(Frame::Reject(rj))) if !accepted => {
                                if control_reject_is_terminal(rj.code) {
                                    let _ = hints.send(ControlHint::Rejected(rj.code));
                                    return;
                                }
                                break 'stream;
                            }
                            // Anything else before the reply: not a relay
                            // that accepted us.
                            Ok(Some(_)) if !accepted => break 'stream,
                            Ok(Some(Frame::Stall(entries))) => {
                                for (session_id, attach_gen) in entries {
                                    let _ = hints.send(ControlHint::Stall { session_id, attach_gen });
                                }
                            }
                            Ok(Some(Frame::Pong { nonce, .. })) => {
                                if let Some(sent) = pings.remove(&nonce) {
                                    let _ = hints.send(ControlHint::Rtt(sent.elapsed()));
                                }
                            }
                            Ok(Some(_)) => {}
                            Ok(None) => break,
                            Err(_) => break 'stream,
                        }
                    }
                }
                _ = ping.tick() => {
                    if last_rx.elapsed() >= timing.dead_after {
                        break 'stream;
                    }
                    nonce += 1;
                    if !write_within(&mut w, Frame::Ping { nonce }, timing.dead_after).await {
                        break 'stream;
                    }
                    // Bound the in-flight table: a PONG that never comes
                    // (a lossy path) must not grow it without limit.
                    if pings.len() >= 8 {
                        pings.clear();
                    }
                    pings.insert(nonce, Instant::now());
                }
                _ = sleep_until_dead(last_rx, timing.dead_after) => break 'stream,
                _ = hints.closed() => return,
            }
        }
        if accepted {
            let _ = hints.send(ControlHint::Dead);
        }
    }
}

async fn write_within<W: AsyncWrite + Unpin>(w: &mut W, f: Frame, d: std::time::Duration) -> bool {
    matches!(
        tokio::time::timeout(d, w.write_all(&f.to_bytes())).await,
        Ok(Ok(()))
    )
}

async fn sleep_until_dead(last_rx: tokio::time::Instant, dead_after: std::time::Duration) {
    tokio::time::sleep_until(last_rx + dead_after).await
}

#[cfg(test)]
mod relay_loop_tests {
    use super::*;

    #[test]
    fn deadlines_come_due_in_order_and_once() {
        let t0 = std::time::Instant::now();
        let at = |ms| t0 + std::time::Duration::from_millis(ms);
        let (a, b) = (RelayKey::Session([1; 16]), RelayKey::Carrier(7));
        let mut d = Deadlines::default();
        d.set(a, Some(at(10)));
        d.set(b, Some(at(20)));
        // Moved later, then removed and set again: only the last one counts.
        d.set(a, Some(at(30)));
        d.set(b, None);
        assert_eq!(d.next(), Some(at(30)));
        d.set(b, Some(at(5)));
        assert_eq!(d.pop_due(at(4)), None);
        assert_eq!(d.pop_due(at(40)), Some(b));
        assert_eq!(d.pop_due(at(40)), Some(a));
        assert_eq!(d.pop_due(at(40)), None);
        assert!(d.next().is_none() && d.at.is_empty());
    }
}
