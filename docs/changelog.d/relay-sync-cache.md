**Relay**

- The cloud-sync poller now builds its rustls client config and TLS connector
  once (aws-lc-rs provider, webpki roots) instead of on every 30 s tick, and
  remembers the last synced bytes per target file so an unchanged payload costs
  no disk read or write. Revocations and the policy bundle are only reloaded
  when the sync actually rewrote them; `REVOCATION_POLL` still picks up manual
  external edits.
- The DNS cache keeps an O(log N) LRU index next to its entry map, so eviction
  at capacity no longer scans all 4,096 entries, and cache hits update LRU order
  in O(log N) as well.
