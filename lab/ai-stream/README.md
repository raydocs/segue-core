# AI streaming bench

Measures what an AI chat feels like through Segue, per carrier: how long a new
request waits for its first event, and whether a long token stream stalls.

`bench.py` starts `segue-kernel` once per carrier with that carrier as the only
exit and talks to it over SOCKS. Behind the relay, `sse_server.py` plays the
model: an SSE response that sends one event every 20 ms.

| column | what it is |
|---|---|
| cold TTFB | first event of the first flow on a just-started kernel: carrier handshake, session OPEN, request. An overseas route, because AI flows are refused until a session is up |
| warm TTFB | first event of a new AI flow on a running kernel, 0.5 s apart |
| token delay p99 / max | how late events arrive against the earliest one (no clock sync needed) |
| jitter | standard deviation of the gaps between events |
| stalls >300ms, >1s, stalled s | gaps between events over 300 ms and 1 s, and their total |

Over SOCKS the app waits for OPENED before it sends the request, so every
TTFB here has one round trip more than the TUN path, which sends the first
bytes inside OPEN. The ranking does not change.

## Local lab (Mac + Lima VM)

`lima/lab.sh` runs the node in a Lima Linux VM: Xray-core (REALITY over TCP,
XHTTP over H2 with REALITY, XHTTP over H3 with TLS), sing-box (Hysteria 2),
`segue-relay`, a fake home line and the SSE target. It shapes the VM's link
with netem (delay and loss both ways, `RTT` default 180, `LOSSES` default
`0 1 3`), writes the configs, and runs `bench.py` on the Mac.

```sh
limactl start --name=netlab lima/netlab.yaml   # once, after setting its mount to $LAB
LAB=/path/to/lab KBIN=<dir with segue-kernel> RELAY_LINUX=<linux segue-relay> \
  XRAY_LINUX=<linux xray 26.11.9> ./lima/lab.sh [bench.py options]
```

REALITY fetches its `dest`'s handshake on every connection, so the dest's
distance from the node adds to each REALITY handshake. The lab's dest is a
TLS 1.3 nginx in the VM (a nearby dest); `DEST=www.microsoft.com:443 SNI=www.microsoft.com`
measures one across this machine's internet link.

netem adds delay and random loss. It does not reproduce what the GFW does:
peak-hour UDP throttling, SNI blocking, active probing, or bursty loss. Read
the lab's numbers as a ranking of carriers and a before/after for a change,
not as what users in China will see.

## A real server

Run `bench.py` directly. It needs a kernel base config (listen address,
tickets, signed policy that sends the SSE target's name to the `ai` route
and its address to `overseas`), a carriers file with one engine outbound per
carrier and the relay address as the node sees it, and `sse_server.py`
running next to the relay:

```sh
python3 sse_server.py 8091            # on the server, next to segue-relay
python3 bench.py --kernel ./segue-kernel --base kernel-base.json \
  --carriers carriers.json --target <ai name>:8091 --cold-target <ip>:8091 \
  --out results.json
```

With no `--profile` it runs one profile named `as-is` on the real path and
prints the same table. `lima/lab.sh` shows the files it writes for the lab.

## Result 2026-12-10 (lab, 180 ms RTT)

`main` at `9af45c7` against the warm-carrier change, release builds, Xray-core
26.11.9 and sing-box 1.15.0-alpha.13 in the VM, nearby REALITY dest. Each cell
is 6 cold flows, 12 warm flows and 2 streams of 750 events at 20 ms; the 3 %
rows of REALITY-TCP and XHTTP-H2 add reruns (20 and 8 streams). Token delay
p99 is the worst stream's. TTFB is in ms over SOCKS.

| loss | carrier | cold TTFB | warm TTFB before | warm TTFB after | token delay p99 before / after | stalls >300 ms before / after |
|---|---|---:|---:|---:|---:|---:|
| 0 % | REALITY-TCP | 761 | 709 | **360** | 3 / 4 | 0 / 0 |
| 0 % | Hysteria 2 | 759 | 353 | 354 | 3 / 3 | 0 / 0 |
| 0 % | XHTTP-H2-REALITY | 762 | 354 | 354 | 3 / 3 | 0 / 0 |
| 0 % | XHTTP-H3-TLS | 540 | 350 | 351 | 3 / 3 | 0 / 0 |
| 1 % | REALITY-TCP | 765 | 712 | **350** | 147 / 145 | 0 / 0 |
| 1 % | Hysteria 2 | 857 | 351 | 353 | 77 / 38 | 0 / 0 |
| 1 % | XHTTP-H2-REALITY | 764 | 356 | 347 | 200 / 193 | 0 / 0 |
| 1 % | XHTTP-H3-TLS | 591 | 351 | 347 | 46 / 85 | 0 / 0 |
| 3 % | REALITY-TCP | 757 | 713 | **360** | 214 / 243 | 0 / 2 (20 streams each) |
| 3 % | Hysteria 2 | 751 | 345 | 359 | 160 / 149 | 0 / 0 |
| 3 % | XHTTP-H2-REALITY | 776 | 352 | 350 | 271 / 747 | 3 / 7 (8 streams each) |
| 3 % | XHTTP-H3-TLS | 585 | 348 | 351 | 164 / 169 | 0 / 0 |

- A new AI flow on REALITY-TCP paid TCP and TLS before its OPEN: 4 round
  trips against 2 on the multiplexed carriers. With a carrier dialed ahead it
  pays 2, like them. The multiplexed carriers do not move.
- XHTTP-H2-REALITY is the one carrier that stalls at 3 % loss, before and
  after: every session shares one TCP connection, so one loss holds all of
  them. REALITY-TCP's 2 stalls after (358 and 412 ms, in 20 streams) sit in
  the same spread as before (largest gap 292 ms); its p99 averages 159 ms
  before and 164 ms after.
- Cold TTFB is about 4 round trips for every carrier but XHTTP-H3 (3: QUIC
  has no separate TCP handshake). A connect probe now parks its carrier:
  after `POST /v1/connect`, the first AI flow on REALITY-TCP took 344 ms
  instead of 724 ms.
- With `DEST=www.microsoft.com:443` over this machine's link, each REALITY
  handshake waited about 600 ms for the dest's ServerHello.

## First request after an idle gap (`idle.py`)

A chat client sends its next prompt after the user has read the answer,
often minutes later, and Node clients drop idle keep-alive connections after
a few seconds, so that prompt is a new session. `idle.py` keeps one kernel
per carrier running, waits each gap, and times the first event of a new AI
flow:

```sh
cd $LAB/run && python3 /path/to/lab/ai-stream/idle.py --kernel <segue-kernel> \
  --base kernel-base.json --carriers carriers.json --gaps 5 45 200 400
```

Result 2026-12-20 (lab, 180 ms RTT, 0 % loss, `main` at `215045f` against
dialing ahead for 10 minutes after the exit's last use instead of 3; two
samples per cell, TTFB in ms over SOCKS; at 5 and 45 s both builds are
within 20 ms, before shown):

| carrier | 5 s | 45 s | 200 s before / after | 400 s before / after |
|---|---:|---:|---:|---:|
| REALITY-TCP | 350, 341 | 341, 341 | **687, 691** / 346, 353 | **668, 687** / 348, 352 |
| Hysteria 2 | 349, 349 | 335, 334 | 342, 350 / 352, 355 | 370, 359 / 338, 353 |
| XHTTP-H2-REALITY | 353, 335 | 334, 334 | 359, 338 / 346, 357 | **686, 696** / 342, 348 |
| XHTTP-H3-TLS | 348, 341 | 346, 336 | 376, 359 / 381, 364 | **589**, 347 / 405, 352 |

After 3 idle minutes REALITY-TCP paid TCP and TLS again; after about 5 the
multiplexed XHTTP connections had closed too. A parked carrier refreshed
every 30 s also keeps the multiplexed connection under it open. Past
10 minutes the first prompt pays the handshake as before.

## Carrier ladder (`ladder.py`)

One exit with three carriers to the same relay, REALITY Vision, then
Hysteria 2, then XHTTP REALITY, on the node `lima/lab.sh` set up. The script
blocks them with iptables DROP rules in the VM (a blackhole, not a reset),
opens new AI flows to `localhost:8091` over SOCKS, and reads the exit's
`carrier` from `/v1/status`.

```sh
python3 ladder.py --kernel <segue-kernel> --run $LAB/run
```

Result 2026-12-11 (no netem, release build):

| step | carrier | time to switch | next AI flow |
|---|---|---:|---:|
| start | reality | | 2 ms |
| block REALITY | hy2 | 9.3 s | 3 ms |
| a 40 s AI stream across that block | | | 2001/2001 events, no error |
| unblock REALITY | reality | 59 s | 5 ms |
| block UDP only | reality (no fallback) | | 3 ms |
| block both | xhttp_reality | 6.7 s | 3 ms |
| unblock UDP | hy2 | 66 s | 4 ms |
| unblock REALITY | reality | 61 s | 5 ms |

Switching down takes one carrier timeout (5 s per blocked rung) plus the
session's own retry. The kernel now waits 20 s between rounds and requires
three consecutive valid CTRL_HELLO replies on the same network to climb.
Each candidate gets 5 s for the dial and reply together. The probe confirms
only a control round trip to the relay. It opens no site, does not move live
streams and cannot verify end-to-end AI traffic or its protection.

Each probe uses the dialer's device ticket snapshot and briefly occupies a
relay control slot. When all slots are live, the relay closes the new stream;
the probe does not count as a win. Probing stops after 180 s without a dial;
the next dial below the top rung can start it again.

With UDP blackholed, a Hysteria 2 dial still succeeds for up to the
QUIC idle timeout (the engine reuses its connection), so the ladder also
steps down when the exit's sessions fail on a rung that handed out a carrier.
