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
pub(crate) const WINDOW: Duration = Duration::from_secs(180);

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

    /// Park `carrier` (from a connect probe) unless one is parked already.
    /// Counts as a use.
    pub(crate) fn park(&self, carrier: BoxCarrier) {
        let mut g = self.inner.lock().unwrap();
        g.used = Some(Instant::now());
        if g.slot.is_none() {
            g.slot = Some((carrier, Instant::now()));
        }
    }

    #[cfg(test)]
    pub(crate) fn parked(&self) -> bool {
        self.inner.lock().unwrap().slot.is_some()
    }

    /// Drop the parked carrier (the network path changed). The fill task,
    /// if running, dials a new one on the new path.
    pub(crate) fn discard(&self) {
        let parked = self.inner.lock().unwrap().slot.take();
        if parked.is_some() {
            self.taken.notify_one();
        }
    }

    /// Mark a use without taking anything (a session dialed its own carrier).
    pub(crate) fn touch(&self) {
        self.inner.lock().unwrap().used = Some(Instant::now());
    }

    /// Keep one carrier parked until the exit has been idle for [`WINDOW`]
    /// or the user disconnects. One task per exit; a failed dial ends it and
    /// the next use starts it again.
    pub(crate) fn fill(self: &Arc<Self>, dial: Connector, mut off: watch::Receiver<bool>) {
        {
            let mut g = self.inner.lock().unwrap();
            if g.filling {
                return;
            }
            g.filling = true;
        }
        let warm = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if *off.borrow() {
                    break;
                }
                let (expires, wanted) = {
                    let g = warm.inner.lock().unwrap();
                    (
                        g.slot.as_ref().map(|(_, at)| *at + TTL),
                        g.used.is_some_and(|u| u.elapsed() < WINDOW),
                    )
                };
                let Some(expires) = expires else {
                    if !wanted {
                        break;
                    }
                    match dial().await {
                        Ok(carrier) => {
                            let mut g = warm.inner.lock().unwrap();
                            if g.slot.is_none() {
                                g.slot = Some((carrier, Instant::now()));
                            }
                        }
                        Err(_) => break,
                    }
                    continue;
                };
                tokio::select! {
                    () = warm.taken.notified() => {}
                    () = tokio::time::sleep_until(expires) => {
                        let mut g = warm.inner.lock().unwrap();
                        if g.slot.as_ref().is_some_and(|(_, at)| at.elapsed() >= TTL) {
                            g.slot = None;
                        }
                    }
                    _ = off.changed() => {}
                }
            }
            let mut g = warm.inner.lock().unwrap();
            g.filling = false;
            if *off.borrow() {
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
