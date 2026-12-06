//! Per-exit warm carrier pool for zero-RTT-outer-handshake stream setup
//! and race-loser recycling.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use segue_session::driver::BoxCarrier;

/// Default warm carriers kept idle per exit.
pub const WARM_POOL_CAP: usize = 2;

/// Maximum age of a parked idle carrier before local eviction (kept strictly
/// below upstream handshake timeouts and `segue-relay`'s 10 s `first_frame_timeout`).
pub const WARM_POOL_TTL: Duration = Duration::from_secs(3);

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
        let in_flight = (0..exit_count).map(|_| AtomicUsize::new(0)).collect();
        Arc::new(Self {
            slots: Mutex::new(slots),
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

    /// Pop the freshest non-expired warm carrier for `exit_idx` (LIFO).
    pub fn pop(&self, exit_idx: usize, now: Instant) -> Option<BoxCarrier> {
        let mut guard = self.slots.lock().unwrap();
        let q = guard.get_mut(exit_idx)?;
        self.purge_expired(q, now);
        // Drain from the back until a fresh entry (handles non-monotonic clocks safely).
        while let Some((carrier, ts)) = q.pop_back() {
            if now.saturating_duration_since(ts) < self.ttl {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(carrier);
            }
            self.expired.fetch_add(1, Ordering::Relaxed);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Park a connected idle carrier for `exit_idx`, evicting the oldest if at capacity.
    pub fn put(&self, exit_idx: usize, carrier: BoxCarrier, now: Instant) -> bool {
        if self.cap == 0 || self.ttl.is_zero() {
            return false;
        }
        let mut guard = self.slots.lock().unwrap();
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

    /// Drop all idle warm carriers for `exit_idx`.
    pub fn clear(&self, exit_idx: usize) {
        let mut guard = self.slots.lock().unwrap();
        if let Some(q) = guard.get_mut(exit_idx) {
            q.clear();
        }
    }

    /// Drop all idle warm carriers across all exits.
    pub fn clear_all(&self) {
        let mut guard = self.slots.lock().unwrap();
        for q in guard.iter_mut() {
            q.clear();
        }
    }

    /// Reserve one background replenish slot if `fresh + in_flight < cap`.
    pub fn try_begin_replenish(
        self: &Arc<Self>,
        exit_idx: usize,
        now: Instant,
    ) -> Option<ReplenishGuard> {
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
        inflight.fetch_add(1, Ordering::AcqRel);
        self.replenish_started.fetch_add(1, Ordering::Relaxed);
        Some(ReplenishGuard {
            pool: Arc::clone(self),
            exit_idx,
        })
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
        let g1 = pool.try_begin_replenish(1, t0).unwrap();
        let g2 = pool.try_begin_replenish(1, t0).unwrap();
        assert!(pool.try_begin_replenish(1, t0).is_none());
        drop(g1);
        let g3 = pool.try_begin_replenish(1, t0).unwrap();
        drop((g2, g3));

        // Clear flushes exit without panic.
        let (_, keep) = tokio::io::duplex(64);
        assert!(pool.put(1, Box::new(keep), t0));
        pool.clear(1);
        assert!(pool.pop(1, t0).is_none());
    }
}
