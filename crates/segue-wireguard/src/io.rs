use crate::client::{Stop, IP_PACKET_QUEUE};
use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams},
};
use segue_transport::{memory_class, MemoryClass, SocketProtector};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch, Notify},
};
/// A receive error that costs one datagram, not the socket. Windows reports
/// a datagram larger than the receive buffer as `WSAEMSGSIZE` and discards
/// its remainder (RUSTSEC-2026-0663). It also reports an ICMP error that an
/// earlier send drew, such as port unreachable while the server restarts,
/// on the next receive of an unconnected socket: `WSAECONNRESET`, or
/// `WSAENETRESET` for an expired TTL. Other systems truncate an oversized
/// datagram silently, and WireGuard's authentication drops it, and they do
/// not report ICMP errors on an unconnected socket.
fn dropped_datagram(error: &io::Error) -> bool {
    /// From winsock2.h.
    const WSAEMSGSIZE: i32 = 10040;
    const WSAENETRESET: i32 = 10052;
    const WSAECONNRESET: i32 = 10054;
    cfg!(windows)
        && matches!(
            error.raw_os_error(),
            Some(WSAEMSGSIZE | WSAENETRESET | WSAECONNRESET)
        )
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard closed")
}

#[derive(Clone)]
pub(crate) struct Factory {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
    pub(crate) protector: Option<Arc<dyn SocketProtector>>,
    pub(crate) protection_failed: Arc<AtomicBool>,
    pub(crate) stop: Stop,
    pub(crate) carrier: watch::Sender<Option<Arc<Sockets>>>,
    /// `finalmask.udp`, which takes one socket to the one peer.
    pub(crate) masks: Option<Masks>,
}
/// A published carrier: a socket per enabled family, or one socket under
/// `finalmask.udp` to the one peer.
pub(crate) enum Sockets {
    Plain([Option<Arc<UdpSocket>>; 2]),
    Masked(Arc<segue_transport::MaskedUdpSocket>),
}
/// `finalmask.udp` and the peer endpoint its socket is opened for.
#[derive(Clone)]
pub(crate) struct Masks {
    pub(crate) config: Arc<segue_transport::hysteria::HysteriaCarrierConfig>,
    pub(crate) peer: SocketAddr,
}

#[derive(Clone)]
pub(crate) struct Udp {
    carrier: watch::Receiver<Option<Arc<Sockets>>>,
    next: usize,
    // Populated only by the receive half; cloned send handles hold no retired sockets.
    receiving: Option<Arc<Sockets>>,
    previous: Option<(Arc<Sockets>, tokio::time::Instant)>,
    stop: Stop,
}
impl Factory {
    /// Publish a complete, protected socket set in one step. The engine and its
    /// sessions keep running; the receive half drains one retired set briefly.
    pub(crate) async fn rebind(&self) -> io::Result<()> {
        if self.stop.is_closed() {
            return Err(closed());
        }
        let sockets = match &self.masks {
            // Xray-core opens its masked socket anew, the masks' state with
            // it, whenever WireGuard binds again.
            Some(masks) => {
                let socket = self.socket(masks.peer.is_ipv6())?;
                let masked = tokio::select! { biased;
                    _ = self.stop.cancelled() => return Err(closed()),
                    result = segue_transport::MaskedUdpSocket::connect(
                        socket,
                        masks.peer,
                        &masks.config,
                        self.protector.clone(),
                    ) => result?,
                };
                Sockets::Masked(Arc::new(masked))
            }
            None => {
                // If the second protection fails, the first socket is also
                // dropped.
                let mut sockets = [None, None];
                for (index, enabled) in [self.ipv4, self.ipv6].into_iter().enumerate() {
                    if enabled {
                        sockets[index] =
                            Some(Arc::new(UdpSocket::from_std(self.socket(index == 1)?)?));
                    }
                }
                Sockets::Plain(sockets)
            }
        };
        if self.stop.is_closed() {
            return Err(closed());
        }
        self.carrier.send_replace(Some(Arc::new(sockets)));
        Ok(())
    }

    /// A protected, nonblocking socket of one family.
    fn socket(&self, ipv6: bool) -> io::Result<std::net::UdpSocket> {
        let bind = if ipv6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(bind),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if ipv6 {
            socket.set_only_v6(true)?;
        }
        // Concurrent inner TCP windows can arrive in one carrier burst.
        // A small system UDP queue loses those packets before the bounded
        // engine sees them, producing long TCP retransmission tails. This
        // matches both pinned wireguard-go socket-buffer requests. It is
        // kernel storage per enabled family, not part of process RSS;
        // the OS may clamp or reject the request under its own limits.
        let buffer_size = match memory_class() {
            MemoryClass::Standard => 7 * 1024 * 1024,
            MemoryClass::Constrained => 1024 * 1024,
        };
        let _ = socket.set_recv_buffer_size(buffer_size);
        let _ = socket.set_send_buffer_size(buffer_size);
        socket.bind(&bind.into())?;
        let socket: std::net::UdpSocket = socket.into();
        // Protect every socket before the factory publishes either half.
        segue_transport::protect_std_udp_socket(&socket, self.protector.as_deref()).map_err(
            |_| {
                self.protection_failed.store(true, Ordering::Release);
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WireGuard socket protection failed",
                )
            },
        )?;
        if self.stop.is_closed() {
            return Err(closed());
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}
impl UdpTransportFactory for Factory {
    type Send = Udp;
    type Recv = Udp;
    async fn bind(&mut self, _: &UdpTransportFactoryParams) -> io::Result<(Udp, Udp)> {
        self.rebind().await?;
        let udp = Udp {
            carrier: self.carrier.subscribe(),
            next: 0,
            receiving: None,
            previous: None,
            stop: self.stop.clone(),
        };
        Ok((udp.clone(), udp))
    }
}
struct DrainSent<'a> {
    packets: &'a mut Vec<(Packet, SocketAddr)>,
    sent: usize,
}

impl Drop for DrainSent<'_> {
    fn drop(&mut self) {
        if self.sent > 0 {
            self.packets.drain(..self.sent);
        }
    }
}

async fn send_packet_on_sockets(
    stop: &Stop,
    sockets: &Sockets,
    packet: &Packet,
    destination: SocketAddr,
) -> io::Result<()> {
    let socket = match sockets {
        Sockets::Plain(sockets) => sockets[usize::from(destination.is_ipv6())]
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard endpoint family unavailable",
                )
            })?,
        // The masks were opened for the one peer's endpoint, which the
        // masked socket reports every reply from.
        Sockets::Masked(socket) if socket.peer() == destination => {
            return tokio::select! { biased;
                _ = stop.cancelled() => Err(closed()),
                result = socket.send(packet) => result,
            };
        }
        Sockets::Masked(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard masks carry one peer",
            ));
        }
    };
    match socket.try_send_to(packet, destination) {
        Ok(n) if n == packet.len() => return Ok(()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short WireGuard datagram",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Err(error) => return Err(error),
    }
    tokio::select! { biased;
        _ = stop.cancelled() => Err(closed()),
        result = socket.send_to(packet, destination) => {
            if result? != packet.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short WireGuard datagram",
                ));
            }
            Ok(())
        }
    }
}

impl UdpSend for Udp {
    type SendManyBuf = ();
    // Reuse Gotatun's bounded send_many/recv_many paths to amortize channel selection
    // and carrier watch borrows while preserving per-packet family selection,
    // cancellation, protection, and roaming behavior.
    fn max_number_of_packets_to_send(&self) -> usize {
        16
    }
    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        // The ready path must retain Tokio's cooperative scheduling budget.
        // Register a cancellation waiter only when sending actually blocks.
        tokio::task::consume_budget().await;
        if self.stop.is_closed() {
            return Err(closed());
        }
        let sockets = self.carrier.borrow().as_ref().ok_or_else(closed)?.clone();
        send_packet_on_sockets(&self.stop, &sockets, &packet, destination).await
    }
    async fn send_many_to(
        &self,
        _send_buf: &mut Self::SendManyBuf,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        tokio::task::consume_budget().await;
        if self.stop.is_closed() {
            return Err(closed());
        }
        if packets.is_empty() {
            return Ok(());
        }
        let sockets = self.carrier.borrow().as_ref().ok_or_else(closed)?.clone();
        let mut guard = DrainSent { packets, sent: 0 };
        for index in 0..guard.packets.len() {
            let (packet, destination) = &guard.packets[index];
            send_packet_on_sockets(&self.stop, &sockets, packet, *destination).await?;
            guard.sent += 1;
        }
        Ok(())
    }
}
impl UdpRecv for Udp {
    type RecvManyBuf = ();
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let mut packet = pool.get();
        let expire_sleep = tokio::time::sleep(std::time::Duration::ZERO);
        tokio::pin!(expire_sleep);
        let mut armed_expires: Option<tokio::time::Instant> = None;

        let (n, source) = loop {
            // Observe each published socket set even if replacement raced with
            // the previous recv call. Keep at most one old set for a bounded
            // drain: an authenticated reply can still be in flight to its port.
            let sockets = self
                .carrier
                .borrow_and_update()
                .as_ref()
                .ok_or_else(closed)?
                .clone();
            if self
                .receiving
                .as_ref()
                .is_some_and(|old| !Arc::ptr_eq(old, &sockets))
            {
                self.previous = self.receiving.take().map(|old| {
                    (
                        old,
                        tokio::time::Instant::now() + std::time::Duration::from_secs(3),
                    )
                });
            }
            self.receiving = Some(sockets.clone());
            let expires = self.previous.as_ref().map(|(_, expires)| *expires);
            if expires.is_some_and(|expires| expires <= tokio::time::Instant::now()) {
                self.previous = None;
                armed_expires = None;
                continue;
            }
            if expires != armed_expires {
                if let Some(deadline) = expires {
                    expire_sleep.as_mut().reset(deadline);
                }
                armed_expires = expires;
            }
            tokio::select! { biased;
                _ = self.stop.cancelled() => return Err(closed()),
                result = self.carrier.changed() => { result.map_err(|_| closed())?; },
                _ = &mut expire_sleep, if expires.is_some() => {
                    self.previous = None;
                    armed_expires = None;
                },
                result = std::future::poll_fn(|cx| {
                    // Prefer the new carrier; alternate family priority. Old
                    // packets still pass the engine's authentication/replay checks.
                    for sockets in std::iter::once(&sockets).chain(self.previous.as_ref().map(|(sockets, _)| sockets)) {
                        let sockets = match &**sockets {
                            Sockets::Plain(sockets) => sockets,
                            Sockets::Masked(socket) => {
                                if let std::task::Poll::Ready(result) = socket.poll_recv(cx, &mut packet) {
                                    return std::task::Poll::Ready(result);
                                }
                                continue;
                            }
                        };
                        for offset in 0..2 {
                            let index = (self.next + offset) % 2;
                            if let Some(socket) = &sockets[index] {
                                let mut buf = tokio::io::ReadBuf::new(&mut packet);
                                if let std::task::Poll::Ready(result) = socket.poll_recv_from(cx, &mut buf) {
                                    self.next = 1 - index;
                                    return std::task::Poll::Ready(result.map(|source| (buf.filled().len(), source)));
                                }
                            }
                        }
                    }
                    std::task::Poll::Pending
                }) => match result {
                    Ok(received) => break received,
                    // One lost datagram, not a dead socket: returning the
                    // error would end the device's receive task for good.
                    Err(error) if dropped_datagram(&error) => {
                        tokio::task::yield_now().await;
                    }
                    Err(error) => return Err(error),
                },
            }
        };
        packet.truncate(n);
        Ok((packet, source))
    }

    async fn recv_many_from(
        &mut self,
        _recv_buf: &mut Self::RecvManyBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> io::Result<()> {
        const MAX_RECV_BATCH: usize = 16;
        let first = self.recv_from(pool).await?;
        packets.push(first);

        let Some(sockets) = self.receiving.as_ref() else {
            return Ok(());
        };
        let Sockets::Plain(sockets) = &**sockets else {
            return Ok(());
        };

        let mut spare = pool.get();
        while packets.len() < MAX_RECV_BATCH {
            let mut received = None;
            for offset in 0..2 {
                let index = (self.next + offset) % 2;
                if let Some(socket) = &sockets[index] {
                    if let Ok((n, source)) = socket.try_recv_from(&mut spare) {
                        let mut packet = std::mem::replace(&mut spare, pool.get());
                        packet.truncate(n);
                        self.next = 1 - index;
                        received = Some((packet, source));
                        break;
                    }
                }
            }
            let Some(item) = received else {
                break;
            };
            packets.push(item);
        }
        Ok(())
    }
}
pub(crate) struct IpTx {
    pub(crate) tx: mpsc::Sender<Packet<Ip>>,
    pub(crate) stop: Stop,
}
pub(crate) struct IpRx {
    pub(crate) batch: Vec<Packet<Ip>>,
    pub(crate) rx: mpsc::Receiver<Packet<Ip>>,
    pub(crate) mtu: u16,
    pub(crate) stop: Stop,
    pub(crate) wake: Arc<Notify>,
}
impl IpSend for IpTx {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(closed()),
            result = self.tx.send(packet) => result.map_err(|_| closed()),
        }
    }
}
impl IpRecv for IpRx {
    async fn recv<'a>(
        &'a mut self,
        _: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        // Drain only an already available bounded batch. recv_many waits for
        // one packet, never for a full batch, so sparse traffic gains no delay.
        self.batch.clear();
        let count = tokio::select! { biased;
            _ = self.stop.cancelled() => return Err(closed()),
            count = self.rx.recv_many(&mut self.batch, IP_PACKET_QUEUE) => count,
        };
        if count == 0 {
            return Err(closed());
        }
        // One notification exposes all newly freed channel slots to the stack.
        self.wake.notify_one();
        Ok(self.batch.drain(..))
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use std::time::Duration;

    fn packet(id: u8) -> Packet<Ip> {
        let mut bytes = bytes::BytesMut::zeroed(20);
        bytes[0] = 0x45;
        bytes[3] = 20;
        bytes[5] = id;
        Packet::from_bytes(bytes).try_into_ip().unwrap()
    }

    fn pair() -> (mpsc::Sender<Packet<Ip>>, IpRx) {
        let (tx, rx) = mpsc::channel(IP_PACKET_QUEUE * 2);
        (
            tx,
            IpRx {
                rx,
                batch: Vec::with_capacity(IP_PACKET_QUEUE),
                mtu: 1420,
                stop: Stop::new(),
                wake: Arc::new(Notify::new()),
            },
        )
    }

    #[tokio::test]
    async fn available_batch_is_bounded_ordered_and_notifies_capacity() {
        let (tx, mut rx) = pair();
        let mut pool = PacketBufPool::new(0);
        for id in 0..(IP_PACKET_QUEUE + 1) as u8 {
            tx.send(packet(id)).await.unwrap();
        }
        let batch: Vec<_> = rx
            .recv(&mut pool)
            .await
            .unwrap()
            .map(|p| p.into_bytes()[5])
            .collect();
        assert_eq!(batch, (0..IP_PACKET_QUEUE as u8).collect::<Vec<_>>());
        tokio::time::timeout(Duration::from_secs(1), rx.wake.notified())
            .await
            .unwrap();
        let batch: Vec<_> = tokio::time::timeout(Duration::from_secs(1), rx.recv(&mut pool))
            .await
            .unwrap()
            .unwrap()
            .map(|p| p.into_bytes()[5])
            .collect();
        assert_eq!(batch, [IP_PACKET_QUEUE as u8]);
        drop(tx);
        assert!(
            matches!(rx.recv(&mut pool).await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
    }

    #[tokio::test]
    async fn cancellation_wins_over_queued_packets_and_wakes_empty_reader() {
        let (tx, mut rx) = pair();
        let mut pool = PacketBufPool::new(0);
        tx.send(packet(1)).await.unwrap();
        rx.stop.close();
        assert!(
            matches!(rx.recv(&mut pool).await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert_eq!(rx.rx.len(), 1);

        let (_tx, mut rx) = pair();
        let stop = rx.stop.clone();
        let pending = async {
            assert!(
                matches!(rx.recv(&mut pool).await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
            );
        };
        let close = async {
            tokio::task::yield_now().await;
            stop.close();
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(pending, close);
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod udp_ready_send_tests {
    use super::*;
    use std::time::Duration;
    async fn sender() -> (watch::Sender<Option<Arc<Sockets>>>, Udp, Arc<UdpSocket>) {
        let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        local.writable().await.unwrap();
        let (carrier, receive) =
            watch::channel(Some(Arc::new(Sockets::Plain([Some(local.clone()), None]))));
        let udp = Udp {
            carrier: receive,
            next: 0,
            receiving: None,
            previous: None,
            stop: Stop::new(),
        };
        (carrier, udp, local)
    }
    fn packet(data: &[u8]) -> Packet {
        Packet::from_bytes(bytes::BytesMut::from(data))
    }
    #[tokio::test]
    async fn ready_send_preserves_stop_destination_and_rebind() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (carrier, udp, first) = sender().await;
            udp.send_to(packet(b"a"), a.local_addr().unwrap())
                .await
                .unwrap();
            let mut bytes = [0; 16];
            let (n, source) = a.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"a");
            assert_eq!(source, first.local_addr().unwrap());
            let second = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            second.writable().await.unwrap();
            carrier.send_replace(Some(Arc::new(Sockets::Plain([Some(second.clone()), None]))));
            udp.send_to(packet(b"b"), b.local_addr().unwrap())
                .await
                .unwrap();
            let (n, source) = b.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"b");
            assert_eq!(source, second.local_addr().unwrap());
            udp.stop.close();
            assert_eq!(
                udp.send_to(packet(b"cancelled"), a.local_addr().unwrap())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::BrokenPipe
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(20), a.recv_from(&mut bytes))
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn continuously_ready_send_yields_to_other_tasks() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_carrier, udp, _local) = sender().await;
        let ran = Arc::new(AtomicBool::new(false));
        let mark = ran.clone();
        let task = tokio::spawn(async move {
            mark.store(true, Ordering::Release);
        });
        for _ in 0..512 {
            udp.send_to(packet(b"x"), peer.local_addr().unwrap())
                .await
                .unwrap();
        }
        assert!(
            ran.load(Ordering::Acquire),
            "ready UDP sends must honor the cooperative budget"
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn send_many_to_and_recv_many_from_drain_ready_batches() {
        let (_tx_carrier, sender_udp, _) = sender().await;
        let (_rx_carrier, mut receiver_udp, recv_sock) = sender().await;
        let dst = recv_sock.local_addr().unwrap();

        let mut batch = vec![
            (packet(b"p0"), dst),
            (packet(b"p1"), dst),
            (packet(b"p2"), dst),
        ];
        sender_udp.send_many_to(&mut (), &mut batch).await.unwrap();
        assert!(batch.is_empty());

        let mut pool = PacketBufPool::new(16);
        let mut out = Vec::new();
        while out.len() < 3 {
            receiver_udp
                .recv_many_from(&mut (), &mut pool, &mut out)
                .await
                .unwrap();
        }
        let payloads: Vec<&[u8]> = out.iter().map(|(pkt, _)| &pkt[..]).collect();
        assert_eq!(payloads, vec![b"p0", b"p1", b"p2"]);
    }
}
