**Performance**

- `segue-kernel` keeps one carrier dialed ahead per exit while the exit is in use (`KernelDialer::with_warm_carrier`, on in the kernel binary). A new session or RESUME takes it instead of dialing, so on a carrier that is one connection per session, VLESS+REALITY over TCP, a new AI request no longer pays the TCP and TLS round trips: at 180 ms RTT its first SSE event comes after about 360 ms instead of 710 ms. The parked carrier is replaced every 30 s and dialing ahead stops 3 minutes after the exit's last use. A connect probe parks its carrier too.

**Testing**

- `lab/ai-stream`: time to the first SSE event (cold and warm) and token-stream stalls per carrier through `segue-kernel`, with a Lima VM node shaped by netem (`lima/lab.sh`) or against a real server (`bench.py`).
- `lab/e2e/fake_decodo.py` sets `TCP_NODELAY`, so the fake home line no longer holds an SSE event behind the headers for a delayed ACK.
