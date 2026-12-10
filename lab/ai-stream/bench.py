#!/usr/bin/env python3
"""AI streaming bench: first-byte time and stalls per carrier, through segue-kernel.

For each carrier and each network profile it runs segue-kernel with that
carrier as the only exit and measures, through the kernel's SOCKS port,
an SSE stream from `sse_server.py` behind the relay:

  cold    first flow on a just-started kernel (an overseas route: AI flows
          are refused until a session is up): carrier handshake + OPEN + request
  warm    a new app flow on a running kernel (carrier already up)
  stream  one long token stream (default 750 events at 20 ms)

Usage (see README.md for the files):
  bench.py --kernel BIN --base kernel-base.json --carriers carriers.json \
      --target localhost:8091 [--profile 'name=shell command' ...] --out results.json

A profile's command runs before that profile (e.g. to set netem). With no
--profile, one profile named "as-is" runs with no command (a real path).
"""
import argparse
import json
import os
import re
import shlex
import socket
import statistics
import struct
import subprocess
import sys
import time

EVENT = re.compile(rb'"i":(\d+),"t":([0-9.]+)')


def socks_connect(port, host, tport, timeout):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise OSError("socks auth refused")
    h = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", tport))
    rep = b""
    while len(rep) < 10:
        chunk = s.recv(10 - len(rep))
        if not chunk:
            raise OSError("socks closed")
        rep += chunk
    if rep[1] != 0:
        raise OSError(f"socks rep {rep[1]}")
    return s


def fetch(port, host, tport, n, ms, timeout):
    """One SSE request on a new SOCKS flow. Returns (ttfb_ms, [(i, srv_ms, arr_ms)])."""
    t0 = time.monotonic()
    s = socks_connect(port, host, tport, timeout)
    s.settimeout(timeout)
    s.sendall(f"GET /sse?n={n}&ms={ms} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    buf, events, seen = b"", [], 0
    try:
        while seen < n:
            chunk = s.recv(65536)
            if not chunk:
                break
            now = (time.monotonic() - t0) * 1000
            buf += chunk
            for m in EVENT.finditer(buf):
                events.append((int(m.group(1)), float(m.group(2)), now))
                seen += 1
            cut = buf.rfind(b"\n\n")
            if cut >= 0:
                buf = buf[cut + 2 :]
    finally:
        s.close()
    if not events:
        raise OSError("no events")
    return events[0][2], events


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return float("nan")
    k = (len(xs) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def stream_stats(events, ms, n):
    owd = [arr - srv for _, srv, arr in events]
    base = min(owd)
    delay = [d - base for d in owd]
    gaps = [b[2] - a[2] for a, b in zip(events, events[1:])]
    stalls = [g for g in gaps if g > 300]
    return {
        "events": len(events),
        "complete": len(events) == n,
        "delay_p50": pct(delay, 50),
        "delay_p99": pct(delay, 99),
        "delay_max": max(delay),
        "jitter": statistics.pstdev(gaps) if len(gaps) > 1 else 0.0,
        "stalls_300": len(stalls),
        "stalls_1s": sum(1 for g in gaps if g > 1000),
        "stall_ms": sum(stalls),
        "gap_max": max(gaps) if gaps else 0.0,
    }


class Kernel:
    def __init__(self, args, carrier_name, carrier, workdir):
        base = json.load(open(args.base))
        base["outbounds"] = {carrier_name: carrier["outbound"]}
        base["exits"] = [
            {
                "name": "x",
                "carrier": carrier_name,
                "relay": carrier["relay"],
                "node_id": carrier.get("node_id", 1),
            }
        ]
        self.cfg = os.path.join(workdir, f"kernel-{carrier_name}.json")
        json.dump(base, open(self.cfg, "w"))
        self.port = int(base["listen"].rsplit(":", 1)[1])
        self.log = os.path.join(args.logdir, f"kernel-{carrier_name}.log")
        self.kernel = args.kernel
        self.proc = None

    def start(self):
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
            raise RuntimeError(f"127.0.0.1:{self.port} is already in use (a stale kernel?)")
        except OSError:
            pass
        logf = open(self.log, "a")
        self.proc = subprocess.Popen(
            [self.kernel, self.cfg], stdout=logf, stderr=subprocess.STDOUT, cwd=os.path.dirname(self.cfg)
        )
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.02)
        raise RuntimeError("kernel did not listen")

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None


def run_carrier(args, profile, name, carrier, workdir):
    host, tport = args.target.rsplit(":", 1)
    tport = int(tport)
    chost, cport = args.cold_target.rsplit(":", 1)
    cport = int(cport)
    k = Kernel(args, name, carrier, workdir)
    row = {"profile": profile, "carrier": name, "cold": [], "warm": [], "streams": [], "errors": []}
    for _ in range(args.cold):
        k.start()
        try:
            row["cold"].append(fetch(k.port, chost, cport, 3, 20, args.timeout)[0])
        except OSError as e:
            row["errors"].append(f"cold: {e}")
        k.stop()
        time.sleep(0.3)
    k.start()
    try:
        try:
            fetch(k.port, chost, cport, 3, 20, args.timeout)
            fetch(k.port, host, tport, 3, 20, args.timeout)
        except OSError as e:
            row["errors"].append(f"warmup: {e}")
        time.sleep(args.settle)
        for _ in range(args.warm):
            try:
                row["warm"].append(fetch(k.port, host, tport, 3, 20, args.timeout)[0])
            except OSError as e:
                row["errors"].append(f"warm: {e}")
            time.sleep(args.gap)
        for _ in range(args.streams):
            try:
                _, ev = fetch(k.port, host, tport, args.tokens, args.ms, args.timeout)
                row["streams"].append(stream_stats(ev, args.ms, args.tokens))
            except OSError as e:
                row["errors"].append(f"stream: {e}")
    finally:
        k.stop()
    return row


def summarize(row):
    st = row["streams"]
    agg = lambda key, f: f([s[key] for s in st]) if st else float("nan")
    return {
        "profile": row["profile"],
        "carrier": row["carrier"],
        "cold_p50": pct(row["cold"], 50),
        "cold_max": max(row["cold"]) if row["cold"] else float("nan"),
        "warm_p50": pct(row["warm"], 50),
        "warm_p90": pct(row["warm"], 90),
        "delay_p99": agg("delay_p99", max),
        "delay_max": agg("delay_max", max),
        "jitter": agg("jitter", statistics.mean),
        "stalls_300": agg("stalls_300", sum),
        "stalls_1s": agg("stalls_1s", sum),
        "stall_s": agg("stall_ms", sum) / 1000,
        "errors": len(row["errors"]),
    }


def table(rows):
    cols = [
        ("profile", "profile", "{}"),
        ("carrier", "carrier", "{}"),
        ("cold_p50", "cold TTFB p50 ms", "{:.0f}"),
        ("cold_max", "cold max", "{:.0f}"),
        ("warm_p50", "warm TTFB p50 ms", "{:.0f}"),
        ("warm_p90", "warm p90", "{:.0f}"),
        ("delay_p99", "token delay p99 ms", "{:.0f}"),
        ("delay_max", "delay max", "{:.0f}"),
        ("jitter", "jitter ms", "{:.1f}"),
        ("stalls_300", "stalls >300ms", "{}"),
        ("stalls_1s", ">1s", "{}"),
        ("stall_s", "stalled s", "{:.1f}"),
        ("errors", "errors", "{}"),
    ]
    out = ["| " + " | ".join(c[1] for c in cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        out.append("| " + " | ".join(c[2].format(r[c[0]]) for c in cols) + " |")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--base", required=True, help="kernel config without outbounds/exits")
    ap.add_argument("--carriers", required=True, help='{"name": {"outbound": {...}, "relay": "ip:port"}}')
    ap.add_argument("--only", help="comma-separated carrier names")
    ap.add_argument("--target", default="localhost:8091", help="SSE server as the relay reaches it")
    ap.add_argument(
        "--cold-target",
        default="127.0.0.1:8091",
        help="first flow on a fresh kernel; a non-AI route, since AI flows wait for a live session",
    )
    ap.add_argument("--profile", action="append", default=[], help="name=shell command")
    ap.add_argument("--cold", type=int, default=6)
    ap.add_argument("--warm", type=int, default=12)
    ap.add_argument("--streams", type=int, default=2)
    ap.add_argument("--tokens", type=int, default=750)
    ap.add_argument("--ms", type=float, default=20)
    ap.add_argument("--gap", type=float, default=0.5, help="seconds between warm flows")
    ap.add_argument("--settle", type=float, default=2.0, help="seconds after warmup before warm flows")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--out", default="results.json")
    args = ap.parse_args()
    args.logdir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(args.logdir, exist_ok=True)
    carriers = json.load(open(args.carriers))
    if args.only:
        carriers = {k: carriers[k] for k in args.only.split(",")}
    workdir = os.path.dirname(os.path.abspath(args.base))
    profiles = [p.split("=", 1) for p in args.profile] or [["as-is", ""]]
    rows = []
    for pname, cmd in profiles:
        if cmd:
            subprocess.run(cmd, shell=True, check=True)
        for name, carrier in carriers.items():
            row = run_carrier(args, pname, name, carrier, workdir)
            rows.append(row)
            print(table([summarize(row)]).splitlines()[-1], flush=True)
            json.dump(rows, open(args.out, "w"), indent=1)
    print()
    print(table([summarize(r) for r in rows]))


if __name__ == "__main__":
    sys.exit(main())
