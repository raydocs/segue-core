- **One connection is no longer held to 1 MiB per round trip.** The receive
  window grows to 4 MiB (2 MiB for uploads), the relay's replay buffer to 4 MiB.
  In-memory lab, 170 ms round trip, no loss, client pool unchanged at 8 MiB: one
  download 43 → 138 Mbit/s, one upload 43 → 87. Busy connections now share the
  growth budget evenly; before, once it was spent, a new one stayed at 16 KiB per
  round trip (about 1 Mbit/s). The relay buffers site data only up to twice the
  client's credit: 16 downloads hold 14 MiB of its pool instead of 32; downloads
  that are read slowly hold 9 MiB for 64 instead of 129. Downloads
  need both the new app and an updated relay for the full gain.
