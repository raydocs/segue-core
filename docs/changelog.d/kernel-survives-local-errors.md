- **Kernel: one failed accept no longer stops the tunnel, and a broken UDP
  relay recovers.** The SOCKS listener returned on the first accept error (for
  example out of file descriptors), which ended the kernel and every flow; it
  now waits 50 ms and goes on, like the DNS and control listeners. The kernel
  raises its open-file limit at start (launchd gives 256). A UDP flow whose
  relay broke after it was open swallowed every datagram until the application
  was silent for 60 s; it is now routed and dialled again, at most once a second.
