Transport:
- Decode zstd with pure-Rust `ruzstd` instead of the C `zstd`/`libzstd` crate, in the TLS
  certificate decompressor and the BBR oracle fixture reader; desktop and mobile builds no
  longer compile or link libzstd.
