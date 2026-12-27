- **Desktop tunnel: a packet no longer costs more when more connections are
  open.** Every packet used to run every open TCP flow several times (smoltcp's
  socket set, the timeout and reaping scans, the relay pumps). Each flow now
  has its own socket set and timer, only flows with news are pumped, and
  packets the device already holds are taken in one round. One download through
  the stack on a 4-core Linux machine, in memory, no real device: with 150 idle
  flows open 352 → 4527 Mbit/s, with 1 open 2667 → 3936 Mbit/s; CPU per MB with
  300 open 44 → 2.9 ms. Idle and half-close timeouts are checked once a second.
