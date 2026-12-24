**Session**

- The optional UDP datagram accelerator (off by default) keeps carrying an AI
  stream while the TCP carrier is stalled, repairs a burst of lost frames in
  one round instead of one frame at a time, and no longer stops for a queued
  token backlog of up to 8 KiB.
