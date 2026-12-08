//! Wintun ring accounting, without the driver.
//!
//! wintun.dll hides its rings behind `WintunAllocateSendPacket` and
//! `WintunReceivePacket`, but what it accepts and when a ring reports full
//! follow from the documented layout: a power-of-two capacity from 128 KiB
//! to 64 MiB; each packet behind a 4-byte length and padded to 4 bytes; and
//! one alignment unit always left free, so a full ring differs from an empty
//! one. Positions wrap modulo the capacity. A packet never straddles the end,
//! because the driver maps trailing space past it.
//!
//! [`RingModel`] is that accounting. The pump tests use it to fill a fake
//! ring the way the driver would. The Windows session uses the bounds checks
//! before it calls into the DLL.

use std::collections::VecDeque;

/// Smallest session capacity wintun.dll accepts.
pub const MIN_RING_CAPACITY: u32 = 0x2_0000;
/// Largest session capacity wintun.dll accepts.
pub const MAX_RING_CAPACITY: u32 = 0x400_0000;
/// 8 MiB, the capacity WireGuard's and sing-tun's Windows tunnels start.
pub const DEFAULT_RING_CAPACITY: u32 = 0x80_0000;
/// Largest packet one ring slot carries.
pub const MAX_IP_PACKET_SIZE: u32 = 0xFFFF;
/// Slots start on this boundary.
pub const ALIGNMENT: u32 = 4;
/// Length prefix in front of every packet.
const HEADER: u32 = 4;

/// `capacity` if wintun.dll would start a session with it.
pub fn check_capacity(capacity: u32) -> Result<u32, String> {
    if !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity) || !capacity.is_power_of_two() {
        return Err(format!(
            "wintun ring capacity must be a power of two in {MIN_RING_CAPACITY:#x}..={MAX_RING_CAPACITY:#x}, got {capacity:#x}"
        ));
    }
    Ok(capacity)
}

/// `len` as the DWORD `WintunAllocateSendPacket` takes, if one slot holds it.
pub fn check_packet_len(len: usize) -> Result<u32, String> {
    match u32::try_from(len) {
        Ok(n) if (1..=MAX_IP_PACKET_SIZE).contains(&n) => Ok(n),
        _ => Err(format!(
            "packet of {len} bytes does not fit a wintun slot (1..={MAX_IP_PACKET_SIZE})"
        )),
    }
}

/// Bytes a packet of `len` takes in the ring: header plus payload, aligned.
pub fn slot_size(len: u32) -> u32 {
    (HEADER + len + (ALIGNMENT - 1)) & !(ALIGNMENT - 1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RingError {
    /// The packet is empty or larger than a slot.
    Invalid(String),
    /// Not enough free space until the consumer releases slots
    /// (`ERROR_BUFFER_OVERFLOW` from the driver).
    Full,
}

/// Producer and consumer positions of one ring.
#[derive(Clone, Debug)]
pub struct RingModel {
    capacity: u32,
    head: u32,
    tail: u32,
    slots: VecDeque<u32>,
}

impl RingModel {
    pub fn new(capacity: u32) -> Result<Self, String> {
        Ok(Self {
            capacity: check_capacity(capacity)?,
            head: 0,
            tail: 0,
            slots: VecDeque::new(),
        })
    }

    fn wrap(&self, position: u32) -> u32 {
        position & (self.capacity - 1)
    }

    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Bytes held by packets the consumer has not released.
    pub fn used(&self) -> u32 {
        self.wrap(self.tail.wrapping_sub(self.head))
    }

    /// Bytes the producer may still write. One alignment unit stays free.
    pub fn free(&self) -> u32 {
        self.wrap(self.head.wrapping_sub(self.tail).wrapping_sub(ALIGNMENT))
    }

    /// Reserves a slot for a packet of `len` bytes and returns its offset.
    pub fn allocate(&mut self, len: usize) -> Result<u32, RingError> {
        let len = check_packet_len(len).map_err(RingError::Invalid)?;
        let size = slot_size(len);
        if size > self.free() {
            return Err(RingError::Full);
        }
        let offset = self.tail;
        self.tail = self.wrap(self.tail.wrapping_add(size));
        self.slots.push_back(size);
        Ok(offset)
    }

    /// The consumer releases the oldest slot. `false` when the ring is empty.
    pub fn release_oldest(&mut self) -> bool {
        let Some(size) = self.slots.pop_front() else {
            return false;
        };
        self.head = self.wrap(self.head.wrapping_add(size));
        true
    }

    pub fn pending(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_is_a_power_of_two_in_range() {
        assert!(check_capacity(MIN_RING_CAPACITY).is_ok());
        assert!(check_capacity(MAX_RING_CAPACITY).is_ok());
        assert!(check_capacity(DEFAULT_RING_CAPACITY).is_ok());
        assert!(check_capacity(MIN_RING_CAPACITY - 1).is_err());
        assert!(check_capacity(MIN_RING_CAPACITY / 2).is_err());
        assert!(check_capacity(MAX_RING_CAPACITY * 2).is_err());
        // In range but not a power of two.
        assert!(check_capacity(0x3_0000).is_err());
        assert!(check_capacity(0).is_err());
    }

    #[test]
    fn packet_length_bounds() {
        assert!(check_packet_len(0).is_err());
        assert_eq!(check_packet_len(1), Ok(1));
        assert_eq!(check_packet_len(65_535), Ok(65_535));
        assert!(check_packet_len(65_536).is_err());
        assert!(check_packet_len(usize::MAX).is_err());
    }

    #[test]
    fn slots_carry_a_header_and_round_up_to_four() {
        assert_eq!(slot_size(1), 8);
        assert_eq!(slot_size(3), 8);
        assert_eq!(slot_size(4), 8);
        assert_eq!(slot_size(5), 12);
        assert_eq!(slot_size(1500), 1504);
        assert_eq!(slot_size(1501), 1508);
        assert_eq!(slot_size(MAX_IP_PACKET_SIZE), 65_540);
    }

    #[test]
    fn an_empty_ring_keeps_one_alignment_unit_free() {
        let ring = RingModel::new(MIN_RING_CAPACITY).unwrap();
        assert_eq!(ring.used(), 0);
        assert_eq!(ring.free(), MIN_RING_CAPACITY - ALIGNMENT);
    }

    #[test]
    fn exact_fit_fills_the_ring_and_one_byte_more_does_not() {
        let mut ring = RingModel::new(MIN_RING_CAPACITY).unwrap();
        // Slots of 65 536 and 65 532 bytes are exactly capacity - 4.
        assert_eq!(
            slot_size(65_532) + slot_size(65_528),
            MIN_RING_CAPACITY - ALIGNMENT
        );
        assert_eq!(ring.allocate(65_532), Ok(0));
        assert_eq!(ring.allocate(65_528), Ok(65_536));
        assert_eq!(ring.free(), 0);
        assert_eq!(ring.allocate(1), Err(RingError::Full));
        // Used is capacity - 4, never mistaken for empty.
        assert_eq!(ring.used(), MIN_RING_CAPACITY - ALIGNMENT);
    }

    #[test]
    fn a_full_ring_accepts_again_after_the_consumer_releases() {
        let mut ring = RingModel::new(MIN_RING_CAPACITY).unwrap();
        let per_slot = slot_size(1500);
        let fits = (MIN_RING_CAPACITY - ALIGNMENT) / per_slot;
        for _ in 0..fits {
            ring.allocate(1500).unwrap();
        }
        assert_eq!(ring.allocate(1500), Err(RingError::Full));
        // A smaller packet can still use the remainder.
        let rest = ring.free();
        assert!(rest < per_slot);
        assert!(ring.release_oldest());
        assert!(ring.allocate(1500).is_ok());
        assert_eq!(ring.pending(), fits as usize);
    }

    #[test]
    fn positions_wrap_and_accounting_stays_consistent() {
        let mut ring = RingModel::new(MIN_RING_CAPACITY).unwrap();
        let mut written: u64 = 0;
        // Odd sizes so the tail lands on many different offsets as it wraps.
        for i in 0..5_000usize {
            let len = 1 + (i * 7919) % 9_000;
            let offset = ring.allocate(len).unwrap();
            assert!(offset < MIN_RING_CAPACITY);
            assert_eq!(offset % ALIGNMENT, 0);
            written += u64::from(slot_size(len as u32));
            if ring.pending() > 8 {
                assert!(ring.release_oldest());
            }
            assert_eq!(ring.used() + ring.free() + ALIGNMENT, MIN_RING_CAPACITY);
        }
        assert!(written > u64::from(MIN_RING_CAPACITY) * 10, "never wrapped");
        while ring.release_oldest() {}
        assert_eq!(ring.used(), 0);
        assert!(!ring.release_oldest());
    }

    #[test]
    fn invalid_packets_are_not_full() {
        let mut ring = RingModel::new(MIN_RING_CAPACITY).unwrap();
        assert!(matches!(ring.allocate(0), Err(RingError::Invalid(_))));
        assert!(matches!(ring.allocate(65_536), Err(RingError::Invalid(_))));
        assert_eq!(ring.used(), 0);
    }
}
