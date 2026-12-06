Performance & resilience:
- Add adaptive `FramePacer` data chunk sizing (`2 KiB -> 16 KiB` ramp on clean ACKs, resetting on loss or `1 s` idle) across `segue-session` client and relay streams.
- Scale per-exit `t_stall` / `t_stall_ai` / `t_attach` against measured exit SRTT and add bounded slow-path escape (`MoveReason::SlowPath`, opt-in via `Timing::slow_escape_window` and enabled in `segue-kernel`) for QoS-throttled carriers.
- Enable per-exit LIFO `WarmPool` with race-loser recycling and background replenishment in `KernelDialer`, plus multi-IPv4 `Route::Home` fallback and Linux BBR/`fq` startup checks in `segue-relay`.
