**Kernel**

- On Windows, reading a UDP datagram larger than the buffer fails with
  `WSAEMSGSIZE` instead of cutting it short. One such datagram no longer ends
  a direct UDP flow or the DNS listener, nor receiving on an mKCP connection.
