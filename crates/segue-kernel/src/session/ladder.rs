//! Per-exit carrier ladder: which of an exit's carriers new dials use.
//!
//! An exit names one `carrier` and optional `fallbacks`, best first (the
//! product's order is VLESS REALITY Vision, then Hysteria 2, then VLESS
//! XHTTP REALITY). Every rung reaches the same relay on the same node, so a
//! live session moves between rungs with RESUME and an AI flow pinned to
//! the exit never changes egress.
//!
//! - Down is immediate: a dial that fails on the current rung moves the
//!   ladder to the next one (after the last, back to the first), and the
//!   same dial goes on to that rung. A blocked protocol is not noise.
//! - A dial can succeed on a dead path: Hysteria 2 reuses its QUIC
//!   connection until the QUIC idle timeout, and a parked carrier may be
//!   blackholed. So the exit's sessions failing with no proof of the path
//!   (the evidence that takes the exit down) also moves the ladder down,
//!   once the current rung has handed out a carrier: before that, the
//!   failing sessions are still on the rung before.
//! - Up is hysteretic: while below the top, a probe round every
//!   [`PROBE_EVERY`] checks the better rungs best first with CTRL_HELLO.
//!   A bare dial does not prove the relay can answer. The ladder climbs
//!   to a rung only after it was the best working one for
//!   [`RECOVER_SAMPLES`] rounds in a row, so a path that lets REALITY
//!   through now and then does not flap the carrier.

use std::time::Duration;

use segue_session::codec::{code, ty, CtrlHello, CtrlHelloReply, Frame, FrameDecoder};
use segue_session::driver::control_reject_is_terminal;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// One bounded exchange on the candidate, without opening a site or
/// reconnecting. Only terminal refusals carry a code back to the dialer.
pub(super) async fn check_relay(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    hello: &CtrlHello,
) -> Option<Result<(), u8>> {
    stream.write_all(&hello.to_frame().to_bytes()).await.ok()?;
    let mut decoder = FrameDecoder::new();
    let mut reply = None;
    let mut buf = [0; 512];
    loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        decoder.push(&buf[..n]);
        while let Some(frame) = decoder.next_frame().ok()? {
            match frame {
                Frame::Control {
                    ty: ty::REVOKED, ..
                } => return Some(Err(code::REVOKED)),
                Frame::Reject(r) if reply.is_none() && control_reject_is_terminal(r.code) => {
                    return Some(Err(r.code));
                }
                Frame::Control {
                    ty: ty::CTRL_HELLO,
                    payload,
                } if reply.is_none() => {
                    reply = Some(CtrlHelloReply::parse(&payload).ok()?);
                }
                _ if reply.is_none() => return None,
                _ => {}
            }
        }
        // A trailing partial frame may revoke the device. Finish it within
        // the caller's dial deadline, without waiting for an unstarted frame.
        if decoder.buffered() != 0 {
            continue;
        }
        if let Some(answer) = reply {
            // The relay may omit its node ID (zero). A different named
            // anchor cannot prove that this exit recovered.
            return (!answer.ticket_expired
                && (answer.node_id == 0 || hello.held_anchors.contains(&answer.node_id)))
            .then_some(Ok(()));
        }
    }
}

/// Time between probe rounds while the ladder is below its top rung.
pub const PROBE_EVERY: Duration = Duration::from_secs(20);
/// Consecutive probe rounds a better rung must win before the ladder
/// climbs back to it.
pub const RECOVER_SAMPLES: u32 = 3;
/// Probing stops this long after the exit's last dial; the next dial
/// starts it again.
pub const PROBE_IDLE: Duration = Duration::from_secs(180);
/// A rung that has another below it gets this long to connect before the
/// dial moves on. The last rung gets the full carrier timeout.
pub const FALLBACK_AFTER: Duration = Duration::from_secs(5);

/// A change of rung, for counters and the control API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub from: usize,
    pub to: usize,
}

#[derive(Clone, Debug)]
pub struct Ladder {
    rungs: usize,
    current: usize,
    /// The better rung that won the last `n` probe rounds.
    streak: Option<(usize, u32)>,
    /// Times the ladder moved down (including the wrap to the top).
    pub fallbacks: u64,
    /// Times it climbed back after probes.
    pub recoveries: u64,
    /// A probe task is running for this exit.
    pub probing: bool,
    /// The exit's last session dial: probing stops [`PROBE_IDLE`] after.
    pub used: Option<Instant>,
    /// A dial handed out a carrier on the current rung since it became
    /// current.
    handed_out: bool,
    /// Bumped on every change of rung.
    epoch: u64,
    /// The epoch the exit's parked warm carrier was checked against.
    warm_epoch: u64,
}

impl Ladder {
    pub fn new(rungs: usize) -> Self {
        Self {
            rungs: rungs.max(1),
            current: 0,
            streak: None,
            fallbacks: 0,
            recoveries: 0,
            probing: false,
            used: None,
            handed_out: false,
            epoch: 0,
            warm_epoch: 0,
        }
    }

    pub fn current(&self) -> usize {
        self.current
    }

    /// A dial on `rung` failed. If that is the current rung, move down one
    /// (the last wraps to the top). A failure on a rung the ladder already
    /// left changes nothing.
    pub fn on_fail(&mut self, rung: usize) -> Option<Step> {
        if self.rungs < 2 || rung != self.current {
            return None;
        }
        let to = (rung + 1) % self.rungs;
        self.current = to;
        self.streak = None;
        self.fallbacks += 1;
        self.handed_out = false;
        self.epoch += 1;
        Some(Step { from: rung, to })
    }

    /// True once after each change of rung: the carrier parked ahead of
    /// time was dialed on the old rung, which may be the dead one, so the
    /// caller drops it.
    pub fn warm_stale(&mut self) -> bool {
        let stale = self.warm_epoch != self.epoch;
        self.warm_epoch = self.epoch;
        stale
    }

    /// The current rung's epoch, for a dial to check it did not change.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// A dial handed out a carrier on `rung`.
    pub fn on_dialed(&mut self, rung: usize) {
        if rung == self.current {
            self.handed_out = true;
        }
    }

    /// The exit's sessions failed with nothing proving the path: the
    /// current rung failed, once it has handed out a carrier.
    pub fn on_session_fail(&mut self) -> Option<Step> {
        if !self.handed_out {
            return None;
        }
        self.on_fail(self.current)
    }

    /// One probe round: `best` is the best rung above the current one that
    /// answered the handshake, or `None` if none did.
    pub fn on_probe(&mut self, best: Option<usize>) -> Option<Step> {
        let Some(k) = best.filter(|&k| k < self.current) else {
            self.streak = None;
            return None;
        };
        let n = match self.streak {
            Some((r, n)) if r == k => n + 1,
            _ => 1,
        };
        if n < RECOVER_SAMPLES {
            self.streak = Some((k, n));
            return None;
        }
        let step = Step {
            from: self.current,
            to: k,
        };
        self.current = k;
        self.streak = None;
        self.recoveries += 1;
        self.handed_out = false;
        self.epoch += 1;
        Some(step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_carrier_never_moves() {
        let mut l = Ladder::new(1);
        assert_eq!(l.on_fail(0), None);
        assert_eq!(l.current(), 0);
        assert_eq!(l.fallbacks, 0);
    }

    #[test]
    fn falls_down_in_order_and_wraps() {
        let mut l = Ladder::new(3);
        assert_eq!(l.on_fail(0), Some(Step { from: 0, to: 1 }));
        assert_eq!(l.on_fail(1), Some(Step { from: 1, to: 2 }));
        assert_eq!(l.on_fail(2), Some(Step { from: 2, to: 0 }));
        assert_eq!(l.fallbacks, 3);
    }

    #[test]
    fn a_late_failure_on_a_left_rung_is_ignored() {
        let mut l = Ladder::new(3);
        l.on_fail(0);
        // A second dial that started on rung 0 fails after the move.
        assert_eq!(l.on_fail(0), None);
        assert_eq!(l.current(), 1);
    }

    #[test]
    fn climbs_back_only_after_consecutive_wins() {
        let mut l = Ladder::new(3);
        l.on_fail(0);
        l.on_fail(1);
        assert_eq!(l.current(), 2);
        assert_eq!(l.on_probe(Some(0)), None);
        assert_eq!(l.on_probe(Some(0)), None);
        // A round where nothing better worked resets the streak.
        assert_eq!(l.on_probe(None), None);
        assert_eq!(l.on_probe(Some(0)), None);
        assert_eq!(l.on_probe(Some(0)), None);
        assert_eq!(l.on_probe(Some(0)), Some(Step { from: 2, to: 0 }));
        assert_eq!(l.recoveries, 1);
    }

    #[test]
    fn a_different_winner_restarts_the_streak() {
        let mut l = Ladder::new(3);
        l.on_fail(0);
        l.on_fail(1);
        assert_eq!(l.on_probe(Some(1)), None);
        assert_eq!(l.on_probe(Some(1)), None);
        // REALITY comes back: it has to win three rounds itself.
        assert_eq!(l.on_probe(Some(0)), None);
        assert_eq!(l.on_probe(Some(0)), None);
        assert_eq!(l.on_probe(Some(0)), Some(Step { from: 2, to: 0 }));
    }

    #[test]
    fn a_probe_win_below_or_at_the_current_rung_is_not_a_climb() {
        let mut l = Ladder::new(3);
        l.on_fail(0);
        assert_eq!(l.on_probe(Some(1)), None);
        assert_eq!(l.on_probe(Some(2)), None);
        for _ in 0..5 {
            assert_eq!(l.on_probe(Some(1)), None);
        }
        assert_eq!(l.current(), 1);
    }

    #[test]
    fn session_failures_count_once_the_rung_handed_out_a_carrier() {
        let mut l = Ladder::new(3);
        l.on_dialed(0);
        assert_eq!(l.on_session_fail(), Some(Step { from: 0, to: 1 }));
        // Left over from rung 0: nothing on rung 1 was handed out yet.
        assert_eq!(l.on_session_fail(), None);
        // A late carrier from rung 0 does not make rung 1 accountable.
        l.on_dialed(0);
        assert_eq!(l.on_session_fail(), None);
        l.on_dialed(1);
        assert_eq!(l.on_session_fail(), Some(Step { from: 1, to: 2 }));
    }

    #[test]
    fn a_fall_clears_a_climb_in_progress() {
        let mut l = Ladder::new(3);
        l.on_fail(0);
        l.on_fail(1);
        l.on_probe(Some(0));
        l.on_probe(Some(0));
        // XHTTP fails too: the ladder wraps to the top and the streak is gone.
        assert_eq!(l.on_fail(2), Some(Step { from: 2, to: 0 }));
        assert_eq!(l.current(), 0);
        l.on_fail(0);
        assert_eq!(l.on_probe(Some(0)), None, "a fresh streak");
    }
}
