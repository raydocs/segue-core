# GotaTun provenance and local changes

Upstream: Mullvad GotaTun v0.11.0, commit
`5cd41ce414c4bfb805f58f29cebc8f2eac9e73ee`, as published on crates.io.
0.11.0 splits the engine into `gotatun`, `gotatun-noise`, `gotatun-packet`
and `gotatun-crypto`. Segue vendors the first three, each the published crate
with its own `XRAY-PATCH.diff` applied; `gotatun-crypto` 0.1.0 is used
unchanged from crates.io.

| Crate | Archive | SHA-256 |
| --- | --- | --- |
| gotatun 0.11.0 | `https://static.crates.io/crates/gotatun/gotatun-0.11.0.crate` | `c1d24dcf52b10064d1e4a2b6484bef201dd5fc1c8d7fab0759bfa212569694e5` |
| gotatun-noise 0.1.0 | `https://static.crates.io/crates/gotatun-noise/gotatun-noise-0.1.0.crate` | `9133fc92d58494ddcc53952b40be1020c46303414405260a10abd4196b5936ed` |
| gotatun-packet 0.1.0 | `https://static.crates.io/crates/gotatun-packet/gotatun-packet-0.1.0.crate` | `cf7921051f103446468150a29346d36d21cfd42fddcaf3f86febc9897abfebcf` |

The three diffs together carry three local changes, described in
[the patch notes](../../tools/wireguard-adapter-prototype/patches/README.md):

- **Bounded memory.** Opt-in packet admission, bounded pending queues and
  rate-limiter sources, receiver-index cleanup and suspend/stop reclamation.
  The budget types live in `gotatun-packet` behind a new `memory` feature,
  `gotatun-noise` gains a `memory` feature that bounds its pending queue and
  rate limiter, and `gotatun`'s `device` feature turns both on.
- **Build gating.** Privileged kernel-TUN integration tests require the `tun`
  feature they use.
- **Receive progress.** The peer and device locks are released after
  authenticated source validation and before waiting for inner IP receive
  capacity, so a stalled receiver cannot block outgoing encryption.

Upstream 0.10.0 to 0.11.0 replaced the earlier PSK zeroization, iOS build,
Windows `wintun_bindings` gate and Windows oversized-datagram
(RUSTSEC-2026-0663) patches. Cryptographic algorithms remain upstream's.

`scripts/check-wireguard-runtime.sh` downloads the three archives, verifies
their checksums, applies each diff with zero fuzz and compares the result with
`vendor/` (excluding this note, the diffs and the upstream LICENSE files that
the crates do not ship). It then builds the three crates as one test workspace
with `tools/wireguard-adapter-prototype/Cargo.lock`, upstream 0.11.0's lockfile
without gotatun-cli, runs their library tests, the IP adapter probe and TCP/UDP
interoperability against pinned Xray-core. `--verify-vendor-only` stops after
the provenance comparison; `GOTATUN_CRATES` names a directory of local
`.crate` files, still verified by checksum.

MPL-2.0 and upstream BSD notices are retained in LICENSE and LICENSE-CLOUDFLARE
in each vendored crate. Production selects `aws-lc-rs,device`, the backend
rustls already links; no kernel TUN, UAPI, PCAP or DAITA feature is enabled.
The runtime accepts one peer with optional PSK and rejects nonzero reserved bytes.
