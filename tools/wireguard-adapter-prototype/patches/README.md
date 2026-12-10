# GotaTun local patches

The vendored GotaTun 0.11.0 crates carry three local changes, kept as one
`XRAY-PATCH.diff` per crate: [gotatun](../../../vendor/gotatun/XRAY-PATCH.diff),
[gotatun-noise](../../../vendor/gotatun-noise/XRAY-PATCH.diff) and
[gotatun-packet](../../../vendor/gotatun-packet/XRAY-PATCH.diff). See
[vendor provenance](../../../vendor/gotatun/XRAY-PATCH.md) for archives and
checksums. License: MPL-2.0; source headers and upstream notices are kept.

## Bounded memory

First written for the isolated mobile adapter probe (2026-09-08) on 0.9.1.
It adds configurable packet admission, bounded pending queues and
rate-limiter source counters, receiver-index cleanup, immutable bounded device
configuration, suspend/stop reclamation, and 12 tests. Packet reservations
move across the existing encryption and decryption calls; those
implementations are unchanged.

0.11.0 moved packets and Noise into their own crates, so the budget types
(`DeviceLimits`, `MemorySnapshot`, the internal `MemoryBudget`) now live in
`gotatun_packet::memory` behind a `memory` feature and are re-exported as
`gotatun::device::memory`. `gotatun-noise`'s `memory` feature bounds its
pending queue and rate limiter; `gotatun`'s `device` feature enables both.
The cross-crate hooks are public but `#[doc(hidden)]`. When the bounded UDP
receive loop gets a socket error it now passes it on like the unbounded path,
so the device reports it as fatal (upstream 0.10.0) instead of stopping
silently. Upstream 0.10.0's `Device::force_handshake` registers its handshake
index through the same cleanup as the other three callers.

## Build gating

Privileged kernel-TUN integration tests require the `tun` feature; the module
is gated accordingly so `aws-lc-rs,device` library tests compile on Linux.
Upstream 0.10.0 already restricts the batched-send helper to the platforms
that call it, and 0.9.2 gates the Windows `wintun_bindings` check.

## Receive progress

A full inner IP receive queue must not hold the peer encryption lock: draining
that queue can require outgoing TCP ACKs through the same peer. The peer and
device locks are released after authentication and allowed-IP validation,
before awaiting delivery. Budgets are unchanged. The regression test saturates
the bounded receive path and checks that reverse traffic still arrives.

## Run the guard

From the core repository, with Go 1.27 on PATH, Rust 1.96.0 and the pinned
Xray-core checked out at `Xray-core/`:

```sh
bash scripts/check-wireguard-adapter-prototype.sh
```

The [adapter contract](../../../docs/v07-wireguard-adapter.md) explains the
limits and exclusions. Allocation counters describe packet storage
reservations, not process RSS.
