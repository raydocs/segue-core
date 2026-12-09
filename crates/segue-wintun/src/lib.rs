//! WinTun for segue-kernel's Windows tun mode.
//!
//! Three parts, so most of it is tested off Windows:
//!
//! - [`ring`]: the arithmetic of a wintun ring (capacity and packet bounds,
//!   slot sizes, when a ring reports full), as a model the tests can fill.
//! - [`pump`]: moves packets between a [`PacketRing`] and a
//!   [`segue_tun::TunEndpoint`]. A blocking thread waits on the ring's read
//!   event and copies each packet out before releasing it; a task drains the
//!   endpoint and allocates one send slot per packet, backing off while the
//!   ring is full. The tests drive it with a fake ring built on [`ring`].
//! - `session` (Windows only): wintun.dll loaded from the executable's own
//!   folder, an adapter with a fixed GUID, and a session that implements
//!   [`PacketRing`].
//!
//! The call set follows wintun.h 0.14 (WireGuard LLC). No code is taken from
//! another binding.

pub mod pump;
pub mod ring;
#[cfg(windows)]
mod session;

use std::io;

pub use pump::WintunPump;
#[cfg(windows)]
pub use session::{Adapter, Session, Wintun};

/// Adapter name, also the interface alias Windows shows.
pub const ADAPTER_NAME: &str = "Segue";
/// Tunnel type shown in the adapter's device description.
pub const TUNNEL_TYPE: &str = "Segue";
/// Fixed adapter GUID. A stable GUID keeps one network identity (NLA profile)
/// across launches; a random one makes Windows ask about a new network each
/// time. Generated for Segue; not shared with any other product.
///
/// Contract with the Windows service (`WINTUN_ADAPTER_GUID` in segue-app's
/// `apps/windows/service/src/paths.rs`): it converts this GUID to the live
/// adapter's LUID and renders the WFP tunnel permit only while that equals
/// the `tun_luid` the kernel reports. Change both together.
pub const ADAPTER_GUID: u128 = 0x6467_3d17_fba6_42f1_8e2a_306b_38a9_7233;

/// Why a send did not reach the ring.
#[derive(Debug)]
pub enum SendError {
    /// The ring has no room until the driver consumes packets.
    Full,
    /// The packet is empty or larger than a ring slot. Dropped.
    Invalid,
    /// The session ended.
    Closed,
    Other(io::Error),
}

/// One wintun session as the pump sees it. Receiving is single-consumer;
/// [`PacketRing::wait`] and [`PacketRing::receive`] run on the pump's reader
/// thread only.
pub trait PacketRing: Send + Sync + 'static {
    /// Copies up to `max` waiting packets into `out` without blocking and
    /// returns how many. `Ok(0)` means the ring is empty. An
    /// `UnexpectedEof` error means the session ended.
    fn receive(&self, out: &mut Vec<bytes::Bytes>, max: usize) -> io::Result<usize>;

    /// Blocks until packets may be waiting or [`PacketRing::interrupt`] runs.
    fn wait(&self) -> io::Result<()>;

    /// Wakes a blocked [`PacketRing::wait`]. Every later wait returns at once.
    fn interrupt(&self);

    /// Places one raw IP packet in the send ring.
    fn send(&self, packet: &[u8]) -> Result<(), SendError>;
}
