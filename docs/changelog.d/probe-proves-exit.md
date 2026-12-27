- **Kernel recovers after a relay restart without waiting for an AI flow.**
  When a session failed and then ended (a relay that restarted answers its
  RESUME with UNKNOWN_SESSION), the exit stayed `reconnecting` until a new
  session proved it. On a protected desktop no new AI flow reaches a kernel
  that is not connected, so the 12 s watchdog stopped it and the user waited
  30 s or more. The probe the helper sends every second now asks the relay for
  a CTRL_HELLO answer when no session is left to prove the exit. A carrier that
  only connects, and a relay that refused this device or its Home line, still
  prove nothing.
