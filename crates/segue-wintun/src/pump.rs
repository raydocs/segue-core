//! Moves packets between a [`PacketRing`] and a [`TunEndpoint`].
//!
//! Receiving runs on its own thread: wintun signals new packets with a Win32
//! event, which a tokio task cannot await without a blocking wait anyway. The
//! thread drains the ring in batches, copying each packet before the ring
//! slot is released, and pushes the batch into the endpoint. When the ring is
//! empty it blocks in [`PacketRing::wait`] until the driver or
//! [`WintunPump::stop`] signals.
//!
//! Sending runs as a tokio task: it waits for a batch from the endpoint, then
//! places each packet in its own send slot. A full ring is backpressure, not
//! an error: the task sleeps briefly and retries the same packet, so packet
//! order holds. An invalid packet is dropped and counted; a closed session
//! ends the task.
//!
//! The counters are the ones the fd-backed pump records
//! (`record_tun_fd_*`), so status reads the same fields on every platform.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use bytes::Bytes;
use segue_tun::{TunEndpoint, TunError};
use tokio::sync::watch;

use crate::{PacketRing, SendError};

/// Packets taken from the ring before they are handed to the endpoint.
const RECEIVE_BATCH: usize = 64;
/// Packets taken from the endpoint per send batch.
const SEND_BATCH: usize = 128;
/// First and longest wait while the send ring is full.
const FULL_BACKOFF_MIN: Duration = Duration::from_micros(200);
const FULL_BACKOFF_MAX: Duration = Duration::from_millis(20);
/// Consecutive receive errors, other than a closed session, before the
/// reader gives up.
const MAX_RECEIVE_ERRORS: u32 = 16;

/// A running pump. [`WintunPump::stop`] ends both directions; dropping it
/// without stopping leaves the reader thread to end with the session.
pub struct WintunPump {
    stopping: Arc<AtomicBool>,
    ring: Arc<dyn PacketRing>,
    reader: Option<JoinHandle<()>>,
    shutdown: watch::Sender<bool>,
    writer: tokio::task::JoinHandle<()>,
    reader_done: watch::Receiver<bool>,
}

impl WintunPump {
    /// Starts both directions. Must run inside a tokio runtime.
    pub fn start<R: PacketRing>(ring: Arc<R>, tun: Arc<TunEndpoint>) -> io::Result<Self> {
        let stopping = Arc::new(AtomicBool::new(false));
        let (done_tx, reader_done) = watch::channel(false);
        let reader = {
            let ring = Arc::clone(&ring);
            let tun = Arc::clone(&tun);
            let stopping = Arc::clone(&stopping);
            std::thread::Builder::new()
                .name("wintun-receive".into())
                .spawn(move || {
                    read_loop(ring.as_ref(), &tun, &stopping);
                    let _ = done_tx.send(true);
                })?
        };
        let (shutdown, shutdown_rx) = watch::channel(false);
        let writer = tokio::spawn(write_loop(Arc::clone(&ring), tun, shutdown_rx));
        Ok(Self {
            stopping,
            ring,
            reader: Some(reader),
            shutdown,
            writer,
            reader_done,
        })
    }

    /// Resolves when the reader has stopped on its own: the session ended or
    /// kept failing. A tunnel whose reader stopped carries nothing inbound.
    pub async fn reader_stopped(&self) {
        let mut done = self.reader_done.clone();
        let _ = done.wait_for(|stopped| *stopped).await;
    }

    /// Stops the writer, wakes and joins the reader. The session itself stays
    /// open; its owner ends it afterwards.
    pub async fn stop(mut self) {
        self.stopping.store(true, Ordering::Release);
        self.ring.interrupt();
        let _ = self.shutdown.send(true);
        self.writer.abort();
        let _ = (&mut self.writer).await;
        if let Some(reader) = self.reader.take() {
            let _ = tokio::task::spawn_blocking(move || reader.join()).await;
        }
    }
}

fn read_loop(ring: &dyn PacketRing, tun: &TunEndpoint, stopping: &AtomicBool) {
    let mut packets: Vec<Bytes> = Vec::with_capacity(RECEIVE_BATCH);
    let mut errors = 0u32;
    while !stopping.load(Ordering::Acquire) {
        packets.clear();
        match ring.receive(&mut packets, RECEIVE_BATCH) {
            Ok(0) => {
                if let Err(err) = ring.wait() {
                    if !note_receive_error(tun, &err, &mut errors) {
                        break;
                    }
                }
            }
            Ok(_) => {
                errors = 0;
                if let Err(TunError::QueueClosed) = tun.push_inbound_batch(packets.drain(..)) {
                    return;
                }
            }
            Err(err) => {
                if !note_receive_error(tun, &err, &mut errors) {
                    break;
                }
            }
        }
    }
    if !stopping.load(Ordering::Acquire) {
        tun.record_tun_fd_read_loop_exit();
    }
}

/// Counts a receive failure. `false` when the reader must stop.
fn note_receive_error(tun: &TunEndpoint, err: &io::Error, errors: &mut u32) -> bool {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        return false;
    }
    tun.record_tun_fd_transient_io_error();
    *errors += 1;
    if *errors >= MAX_RECEIVE_ERRORS {
        eprintln!("segue-wintun: receive keeps failing, stopping: {err}");
        return false;
    }
    true
}

async fn write_loop<R: PacketRing>(
    ring: Arc<R>,
    tun: Arc<TunEndpoint>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut batch: Vec<Bytes> = Vec::with_capacity(SEND_BATCH);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            polled = tun.poll_outbound_batch_into(SEND_BATCH, &mut batch) => {
                if polled.is_err() {
                    return;
                }
                tun.record_tun_fd_write_batch(batch.len());
                for (sent, packet) in batch.iter().enumerate() {
                    if !send_one(ring.as_ref(), &tun, packet).await {
                        tun.record_tun_fd_outbound_drops(batch.len() - sent);
                        tun.record_tun_fd_write_loop_exit();
                        return;
                    }
                }
            }
        }
    }
}

/// Sends one packet, waiting out a full ring. `false` when the session closed.
async fn send_one<R: PacketRing>(ring: &R, tun: &TunEndpoint, packet: &[u8]) -> bool {
    let mut backoff = FULL_BACKOFF_MIN;
    loop {
        match ring.send(packet) {
            Ok(()) => return true,
            Err(SendError::Full) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(FULL_BACKOFF_MAX);
            }
            Err(SendError::Invalid) => {
                tun.record_tun_fd_outbound_drops(1);
                return true;
            }
            Err(SendError::Closed) => return false,
            Err(SendError::Other(err)) => {
                eprintln!("segue-wintun: send: {err}");
                tun.record_tun_fd_transient_io_error();
                tun.record_tun_fd_outbound_drops(1);
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    use segue_tun::TunConfig;

    use super::*;
    use crate::ring::{RingError, RingModel, MIN_RING_CAPACITY};

    /// A wintun session in memory. The receive side is a queue the test
    /// fills; the send side is a [`RingModel`] that only the test drains, as
    /// the driver would.
    struct FakeRing {
        rx: Mutex<RxState>,
        ready: Condvar,
        tx: Mutex<(RingModel, VecDeque<Vec<u8>>)>,
        tx_closed: AtomicBool,
    }

    #[derive(Default)]
    struct RxState {
        packets: VecDeque<Bytes>,
        interrupted: bool,
        ended: bool,
    }

    impl FakeRing {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                rx: Mutex::new(RxState::default()),
                ready: Condvar::new(),
                tx: Mutex::new((RingModel::new(MIN_RING_CAPACITY).unwrap(), VecDeque::new())),
                tx_closed: AtomicBool::new(false),
            })
        }

        fn deliver(&self, packet: &[u8]) {
            self.rx
                .lock()
                .unwrap()
                .packets
                .push_back(Bytes::copy_from_slice(packet));
            self.ready.notify_all();
        }

        fn end_session(&self) {
            self.rx.lock().unwrap().ended = true;
            self.ready.notify_all();
            self.tx_closed.store(true, Ordering::Release);
        }

        /// The driver consumes up to `n` sent packets.
        fn consume(&self, n: usize) -> Vec<Vec<u8>> {
            let mut tx = self.tx.lock().unwrap();
            let mut out = Vec::new();
            for _ in 0..n {
                if !tx.0.release_oldest() {
                    break;
                }
                out.push(tx.1.pop_front().unwrap());
            }
            out
        }

        fn in_flight(&self) -> usize {
            self.tx.lock().unwrap().1.len()
        }
    }

    impl PacketRing for FakeRing {
        fn receive(&self, out: &mut Vec<Bytes>, max: usize) -> io::Result<usize> {
            let mut rx = self.rx.lock().unwrap();
            let mut n = 0;
            while n < max {
                let Some(packet) = rx.packets.pop_front() else {
                    break;
                };
                out.push(packet);
                n += 1;
            }
            if n == 0 && rx.ended {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(n)
        }

        fn wait(&self) -> io::Result<()> {
            let rx = self.rx.lock().unwrap();
            let _rx = self
                .ready
                .wait_while(rx, |s| s.packets.is_empty() && !s.interrupted && !s.ended)
                .unwrap();
            Ok(())
        }

        fn interrupt(&self) {
            self.rx.lock().unwrap().interrupted = true;
            self.ready.notify_all();
        }

        fn send(&self, packet: &[u8]) -> Result<(), SendError> {
            if self.tx_closed.load(Ordering::Acquire) {
                return Err(SendError::Closed);
            }
            let mut tx = self.tx.lock().unwrap();
            match tx.0.allocate(packet.len()) {
                Ok(_) => {
                    tx.1.push_back(packet.to_vec());
                    Ok(())
                }
                Err(RingError::Full) => Err(SendError::Full),
                Err(RingError::Invalid(_)) => Err(SendError::Invalid),
            }
        }
    }

    fn endpoint() -> Arc<TunEndpoint> {
        Arc::new(TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 512,
        }))
    }

    fn packet(tag: u16, len: usize) -> Vec<u8> {
        let mut p = vec![0x45u8; len];
        p[..2].copy_from_slice(&tag.to_be_bytes());
        p
    }

    async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ok() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test]
    async fn received_packets_reach_the_stack_in_order() {
        let ring = FakeRing::new();
        let tun = endpoint();
        let pump = WintunPump::start(Arc::clone(&ring), Arc::clone(&tun)).unwrap();
        // More than one receive batch, delivered while the reader waits.
        for i in 0..200u16 {
            ring.deliver(&packet(i, 60 + usize::from(i % 7)));
        }
        for i in 0..200u16 {
            let got = tokio::time::timeout(Duration::from_secs(5), tun.poll_inbound())
                .await
                .expect("inbound packet")
                .unwrap();
            assert_eq!(got.as_ref(), packet(i, 60 + usize::from(i % 7)).as_slice());
        }
        pump.stop().await;
    }

    #[tokio::test]
    async fn a_full_send_ring_holds_packets_back_without_reordering_or_dropping() {
        let ring = FakeRing::new();
        let tun = endpoint();
        let pump = WintunPump::start(Arc::clone(&ring), Arc::clone(&tun)).unwrap();
        // 1500-byte packets take 1504-byte slots: 87 fit a 128 KiB ring.
        let fits = ((MIN_RING_CAPACITY - 4) / 1504) as usize;
        let total = fits + 40;
        for i in 0..total {
            tun.push_outbound(Bytes::from(packet(i as u16, 1500)))
                .await
                .unwrap();
        }
        eventually("the ring to fill", || ring.in_flight() == fits).await;
        // Nothing more gets in while the driver consumes nothing.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(ring.in_flight(), fits);

        let mut seen = ring.consume(fits);
        eventually("the rest to be sent", || ring.in_flight() == total - fits).await;
        seen.extend(ring.consume(total));
        assert_eq!(seen.len(), total);
        for (i, p) in seen.iter().enumerate() {
            assert_eq!(p, &packet(i as u16, 1500), "packet {i}");
        }
        assert_eq!(tun.stats_now().outbound_dropped_packets, 0);
        pump.stop().await;
    }

    #[tokio::test]
    async fn stop_wakes_a_reader_blocked_on_an_empty_ring() {
        let ring = FakeRing::new();
        let tun = endpoint();
        let pump = WintunPump::start(Arc::clone(&ring), Arc::clone(&tun)).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tokio::time::timeout(Duration::from_secs(5), pump.stop())
            .await
            .expect("stop returned");
        assert_eq!(tun.stats_now().tun_fd_read_loop_exits, 0);
    }

    #[tokio::test]
    async fn an_ended_session_stops_the_reader_and_is_reported() {
        let ring = FakeRing::new();
        let tun = endpoint();
        let pump = WintunPump::start(Arc::clone(&ring), Arc::clone(&tun)).unwrap();
        ring.deliver(&packet(1, 40));
        ring.end_session();
        tokio::time::timeout(Duration::from_secs(5), pump.reader_stopped())
            .await
            .expect("reader stopped");
        // The packet before the end still arrived.
        assert_eq!(tun.poll_inbound().await.unwrap().as_ref(), packet(1, 40));
        assert_eq!(tun.stats_now().tun_fd_read_loop_exits, 1);
        pump.stop().await;
    }

    #[tokio::test]
    async fn a_closed_send_ring_ends_the_writer_and_counts_what_it_held() {
        let ring = FakeRing::new();
        let tun = endpoint();
        let pump = WintunPump::start(Arc::clone(&ring), Arc::clone(&tun)).unwrap();
        ring.end_session();
        for i in 0..3u16 {
            tun.push_outbound(Bytes::from(packet(i, 100)))
                .await
                .unwrap();
        }
        eventually("the writer to exit", || {
            tun.stats_now().tun_fd_write_loop_exits == 1
        })
        .await;
        assert!(tun.stats_now().outbound_dropped_packets >= 1);
        assert_eq!(ring.in_flight(), 0);
        pump.stop().await;
    }
}
