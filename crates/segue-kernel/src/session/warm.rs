//! Per-exit warm carrier pool for zero-RTT-outer-handshake stream setup
//! and race-loser recycling.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use segue_session::driver::BoxCarrier;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Default warm carriers kept idle per exit.
pub const WARM_POOL_CAP: usize = 2;

/// Maximum age of a parked idle carrier before local eviction.
///
/// The relay's default `first_frame_timeout` is 10 s and starts at accept,
/// before the carrier is parked. 7 s leaves a 3 s margin for the first
/// session frame after a hit. Shorter than this and the pool expires between
/// ordinary back-to-back dials; the cross-crate test rejects that.
pub const WARM_POOL_TTL: Duration = Duration::from_secs(7);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmPoolStats {
    pub hits: u64,
    pub misses: u64,
    pub parked: u64,
    pub expired: u64,
    pub replenish_started: u64,
    pub replenish_ok: u64,
}

pub(crate) struct WarmPool {
    slots: Mutex<Vec<VecDeque<(BoxCarrier, Instant)>>>,
    /// Bumped under `slots` by [`WarmPool::clear`] / [`WarmPool::clear_all`].
    /// A replenish or race-loser parks only if this is still the generation
    /// it observed, so `set_exit`'s clear cannot be undone.
    gens: Vec<AtomicU64>,
    in_flight: Vec<AtomicUsize>,
    cap: usize,
    ttl: Duration,
    hits: AtomicU64,
    misses: AtomicU64,
    parked: AtomicU64,
    expired: AtomicU64,
    replenish_started: AtomicU64,
    replenish_ok: AtomicU64,
}

pub(crate) struct ReplenishGuard {
    pool: Arc<WarmPool>,
    exit_idx: usize,
}

impl Drop for ReplenishGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.pool.in_flight.get(self.exit_idx) {
            slot.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl WarmPool {
    pub fn new(exit_count: usize, cap: usize, ttl: Duration) -> Arc<Self> {
        let slots = (0..exit_count).map(|_| VecDeque::new()).collect();
        let gens = (0..exit_count).map(|_| AtomicU64::new(0)).collect();
        let in_flight = (0..exit_count).map(|_| AtomicUsize::new(0)).collect();
        Arc::new(Self {
            slots: Mutex::new(slots),
            gens,
            in_flight,
            cap,
            ttl,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            parked: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            replenish_started: AtomicU64::new(0),
            replenish_ok: AtomicU64::new(0),
        })
    }

    fn purge_expired(&self, q: &mut VecDeque<(BoxCarrier, Instant)>, now: Instant) {
        if self.ttl.is_zero() {
            let n = q.len() as u64;
            q.clear();
            if n > 0 {
                self.expired.fetch_add(n, Ordering::Relaxed);
            }
            return;
        }
        while let Some((_, ts)) = q.front() {
            if now.saturating_duration_since(*ts) >= self.ttl {
                q.pop_front();
                self.expired.fetch_add(1, Ordering::Relaxed);
            } else {
                break;
            }
        }
    }

    /// Generation observed by a replenish or race loser for `exit_idx`.
    pub(crate) fn generation(&self, exit_idx: usize) -> u64 {
        self.gens
            .get(exit_idx)
            .map(|g| g.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Pop the freshest non-expired warm carrier for `exit_idx` (LIFO).
    ///
    /// A carrier the peer has already closed is discarded and the next one
    /// is tried. When none are usable the caller dials fresh.
    pub fn pop(&self, exit_idx: usize, now: Instant) -> Option<BoxCarrier> {
        loop {
            let carrier = {
                let mut guard = self.slots.lock().unwrap();
                let q = guard.get_mut(exit_idx)?;
                self.purge_expired(q, now);
                let mut found = None;
                while let Some((carrier, ts)) = q.pop_back() {
                    if self.ttl.is_zero() || now.saturating_duration_since(ts) < self.ttl {
                        found = Some(carrier);
                        break;
                    }
                    self.expired.fetch_add(1, Ordering::Relaxed);
                }
                match found {
                    Some(carrier) => carrier,
                    None => {
                        self.misses.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                }
            };
            match probe_carrier(carrier) {
                Probe::Live(carrier) => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Some(carrier);
                }
                Probe::Dead => {
                    self.expired.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Park a connected idle carrier for `exit_idx` at the current generation.
    #[cfg(test)]
    pub fn put(&self, exit_idx: usize, carrier: BoxCarrier, now: Instant) -> bool {
        let generation = self.generation(exit_idx);
        self.put_for(exit_idx, carrier, now, generation)
    }

    /// Park `carrier` only when `generation` is still current.
    ///
    /// An in-flight replenish that started before [`Self::clear_all`] (exit
    /// change, revoke, disconnect) passes the old generation and is dropped.
    pub(crate) fn put_for(
        &self,
        exit_idx: usize,
        carrier: BoxCarrier,
        now: Instant,
        generation: u64,
    ) -> bool {
        if self.cap == 0 || self.ttl.is_zero() {
            return false;
        }
        let mut guard = self.slots.lock().unwrap();
        if self
            .gens
            .get(exit_idx)
            .is_none_or(|g| g.load(Ordering::Acquire) != generation)
        {
            return false;
        }
        let Some(q) = guard.get_mut(exit_idx) else {
            return false;
        };
        self.purge_expired(q, now);
        while q.len() >= self.cap {
            q.pop_front();
        }
        q.push_back((carrier, now));
        self.parked.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Drop all idle warm carriers for `exit_idx` and invalidate in-flight puts.
    pub fn clear(&self, exit_idx: usize) {
        let mut guard = self.slots.lock().unwrap();
        if let Some(g) = self.gens.get(exit_idx) {
            g.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(q) = guard.get_mut(exit_idx) {
            q.clear();
        }
    }

    /// Drop all idle warm carriers across all exits and invalidate in-flight puts.
    pub fn clear_all(&self) {
        let mut guard = self.slots.lock().unwrap();
        for (i, q) in guard.iter_mut().enumerate() {
            if let Some(g) = self.gens.get(i) {
                g.fetch_add(1, Ordering::AcqRel);
            }
            q.clear();
        }
    }

    /// Reserve one background replenish slot if `fresh + in_flight < cap`.
    ///
    /// The generation is the one observed under the pool lock. [`Self::put_for`]
    /// drops the carrier when a later clear has moved on.
    pub fn try_begin_replenish(
        self: &Arc<Self>,
        exit_idx: usize,
        now: Instant,
    ) -> Option<(ReplenishGuard, u64)> {
        if self.cap == 0 || self.ttl.is_zero() {
            return None;
        }
        let mut guard = self.slots.lock().unwrap();
        let q = guard.get_mut(exit_idx)?;
        self.purge_expired(q, now);
        let inflight = &self.in_flight[exit_idx];
        let cur = inflight.load(Ordering::Acquire);
        if q.len().saturating_add(cur) >= self.cap {
            return None;
        }
        let generation = self.gens[exit_idx].load(Ordering::Acquire);
        inflight.fetch_add(1, Ordering::AcqRel);
        self.replenish_started.fetch_add(1, Ordering::Relaxed);
        Some((
            ReplenishGuard {
                pool: Arc::clone(self),
                exit_idx,
            },
            generation,
        ))
    }

    pub fn record_replenish_ok(&self) {
        self.replenish_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> WarmPoolStats {
        WarmPoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            parked: self.parked.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
            replenish_started: self.replenish_started.load(Ordering::Relaxed),
            replenish_ok: self.replenish_ok.load(Ordering::Relaxed),
        }
    }
}

enum Probe {
    Live(BoxCarrier),
    Dead,
}

/// One byte already read off a warm carrier, put back in front of it.
struct Prefixed {
    prefix: Option<[u8; 1]>,
    inner: BoxCarrier,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(byte) = self.prefix.take() {
            if buf.remaining() == 0 {
                self.prefix = Some(byte);
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&byte);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// `Pending` means the peer is still there. EOF or an error means it is gone.
/// A byte that is already buffered is kept.
fn probe_carrier(mut carrier: BoxCarrier) -> Probe {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut tmp = [0u8; 1];
    let mut buf = ReadBuf::new(&mut tmp);
    match Pin::new(&mut *carrier).poll_read(&mut cx, &mut buf) {
        Poll::Pending => Probe::Live(carrier),
        Poll::Ready(Err(_)) => Probe::Dead,
        Poll::Ready(Ok(())) if buf.filled().is_empty() => Probe::Dead,
        Poll::Ready(Ok(())) => {
            let byte = [buf.filled()[0]];
            Probe::Live(Box::new(Prefixed {
                prefix: Some(byte),
                inner: carrier,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn lifo_ttl_eviction_clear_and_replenish_bounds() {
        let t0 = Instant::now();
        let pool = WarmPool::new(2, 2, Duration::from_secs(7));
        assert!(pool.pop(0, t0).is_none());
        assert_eq!(pool.stats().misses, 1);

        // Push 3 distinct tagged duplex streams to exit 0 (cap = 2).
        let (mut c1, mut p1) = tokio::io::duplex(64);
        p1.write_all(b"1").await.unwrap();
        let (c2, mut p2) = tokio::io::duplex(64);
        p2.write_all(b"2").await.unwrap();
        let (c3, mut p3) = tokio::io::duplex(64);
        p3.write_all(b"3").await.unwrap();
        let _keep = (c1.write_all(b"").await, p1, p2, p3);

        assert!(pool.put(0, Box::new(c1), t0));
        assert!(pool.put(0, Box::new(c2), t0 + Duration::from_secs(1)));
        assert!(pool.put(0, Box::new(c3), t0 + Duration::from_secs(2)));
        assert_eq!(pool.stats().parked, 3);

        // Oldest ("1") was evicted by capacity; LIFO pops "3" first.
        let mut popped = pool.pop(0, t0 + Duration::from_secs(3)).unwrap();
        let mut b = [0u8; 1];
        popped.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"3");
        assert_eq!(pool.stats().hits, 1);

        // Advance past "2"'s 7 s TTL (created at t0 + 1s): evicted as expired.
        assert!(pool.pop(0, t0 + Duration::from_secs(8)).is_none());
        assert_eq!(pool.stats().expired, 1);

        // Replenish budget caps concurrent guards to `cap - fresh_len` and restores on Drop.
        let (g1, gen) = pool.try_begin_replenish(1, t0).unwrap();
        assert_eq!(gen, pool.generation(1));
        let (g2, _) = pool.try_begin_replenish(1, t0).unwrap();
        assert!(pool.try_begin_replenish(1, t0).is_none());
        drop(g1);
        let (g3, _) = pool.try_begin_replenish(1, t0).unwrap();
        drop((g2, g3));

        // A dead peer is not handed out.
        let (dead, peer) = tokio::io::duplex(32);
        drop(peer);
        assert!(pool.put(0, Box::new(dead), t0));
        assert!(pool.pop(0, t0).is_none());
        assert!(pool.stats().expired >= 1);
        assert_eq!(pool.stats().hits, 1);

        // A put from before clear_all does not refill the pool.
        let stale = pool.generation(0);
        pool.clear_all();
        let (late, _keep_late) = tokio::io::duplex(32);
        assert!(!pool.put_for(0, Box::new(late), t0, stale));
        assert!(pool.pop(0, t0).is_none());
        let (fresh, _keep_fresh) = tokio::io::duplex(32);
        assert!(pool.put(0, Box::new(fresh), t0));
        assert!(pool.pop(0, t0).is_some());

        // Clear flushes exit without panic.
        let (_, keep) = tokio::io::duplex(64);
        assert!(pool.put(1, Box::new(keep), t0));
        pool.clear(1);
        assert!(pool.pop(1, t0).is_none());
    }
}
