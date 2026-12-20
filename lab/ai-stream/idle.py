#!/usr/bin/env python3
"""First byte of a new AI flow after the kernel sat idle, per carrier.

Runs one segue-kernel per carrier at the same time (ports 1190+, control
7550+), sends one AI flow to warm it, then for each gap waits that long and
times the first SSE event of a new flow. Files as for bench.py:

  idle.py --kernel BIN --base kernel-base.json --carriers carriers.json \
      [--gaps 5 45 200 400] [--reps 2] [--out idle.json]

Run it in the lab's run directory (lima/lab.sh writes the files there), with
the link shaped as you want it.
"""
import argparse
import json
import os
import shutil
import tempfile
import threading
import time

import bench


def run(args, i, name, carrier, results):
    d = tempfile.mkdtemp(prefix=f"idle-{name}-")
    for f in ("device.ticket", "policy.bundle", "policy.pub"):
        if os.path.exists(f):
            shutil.copy(f, d)
    base = json.load(open(args.base))
    base["listen"] = f"127.0.0.1:{1190 + i}"
    if "control" in base:
        base["control"]["listen"] = f"127.0.0.1:{7550 + i}"
    kargs = argparse.Namespace(base=os.path.join(d, "base.json"), logdir=d, kernel=args.kernel)
    json.dump(base, open(kargs.base, "w"))
    host, port = args.target.rsplit(":", 1)
    chost, cport = args.cold_target.rsplit(":", 1)
    k = bench.Kernel(kargs, name, carrier, d)
    rows = []
    k.start()
    try:
        bench.fetch(k.port, chost, int(cport), 3, 20, args.timeout)
        bench.fetch(k.port, host, int(port), 3, 20, args.timeout)
        for _ in range(args.reps):
            for gap in args.gaps:
                time.sleep(gap)
                try:
                    rows.append({"gap": gap, "ttfb": bench.fetch(k.port, host, int(port), 3, 20, args.timeout)[0]})
                except OSError as e:
                    rows.append({"gap": gap, "error": str(e)})
    finally:
        k.stop()
    results[name] = rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--carriers", required=True)
    ap.add_argument("--target", default="localhost:8091")
    ap.add_argument("--cold-target", default="127.0.0.1:8091")
    ap.add_argument("--gaps", type=float, nargs="+", default=[5, 45, 200, 400])
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--out", default="idle.json")
    args = ap.parse_args()
    carriers = json.load(open(args.carriers))
    results = {}
    threads = [
        threading.Thread(target=run, args=(args, i, n, c, results)) for i, (n, c) in enumerate(carriers.items())
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    json.dump(results, open(args.out, "w"), indent=1)
    print("| carrier | " + " | ".join(f"after {g:g} s" for g in args.gaps) + " |")
    print("|---|" + "---:|" * len(args.gaps))
    for name, rows in results.items():
        cells = []
        for g in args.gaps:
            xs = [round(r["ttfb"]) if "ttfb" in r else "err" for r in rows if r["gap"] == g]
            cells.append(" / ".join(map(str, xs)))
        print(f"| {name} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
