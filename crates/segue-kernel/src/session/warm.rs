//! One carrier dialed ahead per exit, while the exit is in use.
//!
//! Every session has carriers of its own. When the carrier is one
//! connection per session, as VLESS+REALITY over TCP is, a new session pays
//! TCP and TLS round trips before its OPEN can leave: about 360 ms of a
//! 700 ms first byte at 180 ms RTT. A carrier dialed ahead and parked here
//! takes those off the path of the next session or RESUME. A multiplexed
//! carrier (XHTTP, Hysteria 2) costs a stream that is cheap to open anyway,
//! so parking one saves little and costs little.
//!
//! Dialing ahead starts when the exit is used and stops once it has not
//! been used for [`WINDOW`]. A parked carrier is replaced after [`TTL`],
//! below Xray-core's 60 s wait for the first VLESS request after the TLS
//! handshake, and one the server closed while parked is dropped when taken.
//! A network change drops it at once: it may still look open on the old path.
//! A dial that started before the change is dropped when it finishes.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use segue_session::driver::{BoxCarrier, Connector};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

/// How long a parked carrier is offered.
pub(crate) const TTL: Duration = Duration::from_secs(30);
/// How long after the exit's last use carriers are still dialed ahead.
/// An AI chat often waits minutes between prompts, and Node clients drop
/// idle keep-alive connections after seconds, so the next prompt is a new
/// session: with 3 minutes here, one sent 200 s after the last paid the
/// full REALITY handshake again (690 ms against 350 ms at 180 ms RTT).
/// Each parked carrier costs one TCP+TLS dial per [`TTL`].
pub(crate) const WINDOW: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(crate) struct Warm {
    inner: Mutex<Inner>,
    taken: Notify,
}

#[derive(Default)]
struct Inner {
    slot: Option<(BoxCarrier, Instant)>,
    used: Option<Instant>,
    filling: bool,
    /// Network changes so far; a carrier dialed under an older one is
    /// on a dead path.
    network: u64,
}

impl Warm {
    /// The parked carrier, if it is fresh and still open. Counts as a use.
    pub(crate) fn take(&self) -> Option<BoxCarrier> {
        let parked = {
            let mut g = self.inner.lock().unwrap();
            g.used = Some(Instant::now());
            g.slot.take()
        };
        let (mut carrier, at) = parked?;
        self.taken.notify_one();
        (at.elapsed() < TTL && !closed(&mut carrier)).then_some(carrier)
    }

    /// The network a dial starting now is on, for [`Warm::park`].
    pub(crate) fn network(&self) -> u64 {
        self.inner.lock().unwrap().network
    }

    /// Park `carrier` (from a connect probe dialed on `network`) unless one
    /// is parked already or the network changed since. Counts as a use.
    pub(crate) fn park(&self, carrier: BoxCarrier, network: u64) {
        let mut g = self.inner.lock().unwrap();
        g.used = Some(Instant::now());
        if g.slot.is_none() && g.network == network {
            g.slot = Some((carrier, Instant::now()));
        }
    }

    #[cfg(test)]
    pub(crate) fn parked(&self) -> bool {
        self.inner.lock().unwrap().slot.is_some()
    }

    /// Drop the parked carrier and any dial in flight (the network path
    /// changed). The fill task, if running, dials a new one on the new path.
    pub(crate) fn discard(&self) {
        let parked = {
            let mut g = self.inner.lock().unwrap();
            g.network = g.network.wrapping_add(1);
            g.slot.take()
        };
        if parked.is_some() {
            self.taken.notify_one();
        }
    }

    /// Mark a use without taking anything (a session dialed its own carrier).
    pub(crate) fn touch(&self) {
        self.inner.lock().unwrap().used = Some(Instant::now());
    }

    /// Disconnect invalidates the fill task even if the user reconnects
    /// before it runs. A fresh start can fill immediately.
    pub(crate) fn reset(&self) {
        let mut g = self.inner.lock().unwrap();
        g.slot = None;
        g.filling = false;
        g.used = None;
        g.network = g.network.wrapping_add(1);
    }

    /// Keep one carrier parked until the exit has been idle for [`WINDOW`]
    /// or the user disconnects. One task per exit; a failed dial ends it and
    /// the next use starts it again.
    pub(crate) fn fill(
        self: &Arc<Self>,
        dial: Connector,
        off: watch::Receiver<bool>,
        mut revoked: watch::Receiver<Option<u8>>,
    ) {
        {
            let mut g = self.inner.lock().unwrap();
            if g.filling
                || off.has_changed().unwrap_or(true)
                || *off.borrow()
                || revoked.borrow().is_some()
            {
                return;
            }
            g.filling = true;
        }
        let warm = Arc::clone(self);
        tokio::spawn(async move {
            let mut disconnect = off.clone();
            loop {
                let (expires, wanted, network) = {
                    let g = warm.inner.lock().unwrap();
                    (
                        g.slot.as_ref().map(|(_, at)| *at + TTL),
                        g.used.is_some_and(|u| u.elapsed() < WINDOW),
                        g.network,
                    )
                };
                let Some(expires) = expires else {
                    if !wanted {
                        break;
                    }
                    let result = tokio::select! {
                        biased;
                        _ = disconnect.changed() => return,
                        _ = revoked.changed() => break,
                        result = async { dial().await } => result,
                    };
                    match result {
                        Ok(carrier) => {
                            let mut g = warm.inner.lock().unwrap();
                            if g.slot.is_none() && g.network == network {
                                g.slot = Some((carrier, Instant::now()));
                            }
                        }
                        Err(_) => break,
                    }
                    continue;
                };
                tokio::select! {
                    biased;
                    _ = disconnect.changed() => return,
                    _ = revoked.changed() => break,
                    () = warm.taken.notified() => {}
                    () = tokio::time::sleep_until(expires) => {
                        let mut g = warm.inner.lock().unwrap();
                        if g.slot.as_ref().is_some_and(|(_, at)| at.elapsed() >= TTL) {
                            g.slot = None;
                        }
                    }
                }
            }
            let mut g = warm.inner.lock().unwrap();
            if off.has_changed().unwrap_or(true) {
                return;
            }
            g.filling = false;
            if revoked.borrow().is_some() {
                g.slot = None;
            }
        });
    }
}

/// Whether a parked carrier has ended or sent something. The server sends
/// nothing before the first request, so any readable state means it is
/// gone (or unusable: the byte read here would be lost).
fn closed(carrier: &mut BoxCarrier) -> bool {
    let mut byte = [0u8; 1];
    let mut buf = ReadBuf::new(&mut byte);
    let mut cx = Context::from_waker(Waker::noop());
    !matches!(
        Pin::new(carrier).poll_read(&mut cx, &mut buf),
        Poll::Pending
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A dial started on the old network and finishing after `discard` is
    /// dropped, and the fill task dials again on the new one.
    #[tokio::test(start_paused = true)]
    async fn a_dial_finishing_after_discard_is_not_parked() {
        let warm = Arc::new(Warm::default());
        warm.touch();
        let dials = Arc::new(AtomicUsize::new(0));
        let dial: Connector = {
            let dials = Arc::clone(&dials);
            Arc::new(move || {
                let n = dials.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 0 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    let (carrier, peer) = tokio::io::duplex(64);
                    std::mem::forget(peer);
                    Ok(Box::new(carrier) as BoxCarrier)
                })
            })
        };
        let (_off_tx, off) = watch::channel(false);
        let (_revoked_tx, revoked) = watch::channel(None);
        warm.fill(dial, off, revoked);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        warm.discard();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(warm.parked());
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "the carrier dialed before the network change was parked"
        );
    }
}
