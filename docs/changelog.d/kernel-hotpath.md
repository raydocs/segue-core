Kernel:
- Use multi-threaded Tokio runtime (2-4 workers) on desktop builds while keeping single-thread runtime on iOS/Android.
- Index `AiTier` suffixes and user `RuleSet` matchers in `rules.rs` to eliminate O(N) linear rule scans and duplicate domain normalization allocations.
- Coalesce concurrent cold DNS cache misses via `watch`-based single-flight in `SmartDns` and reduce per-UDP-query buffer floor from 64 KiB to 4 KiB.
- Parse outbound JSON values directly via `segue_config::parse_xray_value` in `dial.rs`, eliminating redundant JSON string serialization on startup.
