- **A renewed device ticket no longer cuts connections.** The kernel read its
  ticket once at start, so a new one meant a restart and every connection
  dropped. `POST /v1/ticket` reads the ticket file again and presents that
  ticket on the next open, resume and control stream; live sessions stay open.
  An exit the relay refused because the ticket ran out is proved again. A
  ticket for another device is refused with 409 and still needs a restart.
