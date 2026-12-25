**Session**

- An AI session with a standby carrier no longer ends in a protocol error, or
  hangs, when the client and the relay switch to the standby at different
  moments.
- The optional UDP datagram accelerator (off by default) keeps carrying an AI
  stream while the TCP carrier is stalled or being replaced, repairs a burst of
  lost frames in one round, and no longer stops for a queued token backlog of up
  to 8 KiB. It sends nothing while TCP keeps up, and about half as much as
  before when TCP does not.

**Relay**

- `dgram.mirror` and `dgram.on_demand_secs` select how the accelerator sends.
