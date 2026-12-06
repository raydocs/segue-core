Performance & resilience:
- Add adaptive `FramePacer` data chunk sizing (`2 KiB -> 16 KiB` ramp on clean ACKs, resetting on loss or `1 s` idle) across `segue-session` client and relay streams.
- Scale per-exit `t_stall` / `t_stall_ai` / `t_attach` against measured exit SRTT, add opt-in bounded slow-path escape (`MoveReason::SlowPath`, disabled by default via `Timing::slow_escape_window = Duration::ZERO`), and expose `moves` + `warm_pool` counters on `GET /v1/status`.
- Enable per-exit LIFO `WarmPool` (`WARM_POOL_TTL = 3 s`) with race-loser recycling and background replenishment in `KernelDialer`, plus multi-IPv4 `Route::Home` fallback and Linux BBR/`fq` startup checks in `segue-relay`.
