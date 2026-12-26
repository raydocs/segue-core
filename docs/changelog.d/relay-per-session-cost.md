- **Relay: forwarding no longer costs more when more sessions are open.** Every
  event used to walk every carrier, site and session of the relay, and every
  deadline. The loop now looks only at the sessions an event, a drained writer
  or a passed deadline names, keeps deadlines in order, and retries sessions
  that wait for pool memory on each pass; a full look follows at most every
  100 ms while there is traffic. One download on a 4-core Linux machine, in
  memory, no real node: with 300 idle sessions 642 → 8961 Mbit/s, with 1000
  171 → 8994, with 3000 36 → 8225. Takes effect when the relay is updated.
