- **Kernel DNS: bursts and lost datagrams no longer cost seconds.** The tunnel
  dropped every DNS query past 32 in flight, also those it could answer from the
  cache or with a known fake address; those are now always answered at once, and
  128 may wait for a resolver. A query to a domestic resolver is sent again after
  0.4 s and 1 s without an answer, instead of waiting out the 2 s timeout.
