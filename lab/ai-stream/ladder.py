#!/usr/bin/env python3
"""Carrier ladder lab: block REALITY, UDP, then both, and watch one exit fall
back REALITY -> Hysteria 2 -> XHTTP REALITY and climb back.

Runs against the node `lima/lab.sh` set up (its run directory, the VM still
up): one kernel, one exit `x` whose carrier is `reality-tcp` with fallbacks
`hysteria2` and `xhttp-h2-reality`. Blocks are iptables DROP rules in the VM
(a blackhole, as a censor does it, not a reset). Every step opens new AI flows
to `localhost:8091` over SOCKS and reads `/v1/status` for the exit's carrier.

    python3 ladder.py --kernel <segue-kernel> --run <lab run dir> [--vm netlab]
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

RULES = {
    "reality": "-p tcp --dport 8443",
    "udp": "-p udp --dport 8444",
}


def vm(args, cmd):
    subprocess.run(["limactl", "shell", args.vm, "--", "sudo", "bash", "-c", cmd], check=True)


def block(args, what, on):
    flag = "-I" if on else "-D"
    vm(args, f"iptables {flag} INPUT -i lima0 {RULES[what]} -j DROP")


def status(ctl):
    req = urllib.request.Request(f"http://{ctl['addr']}/v1/status")
    req.add_header("Authorization", f"Bearer {ctl['token']}")
    with urllib.request.urlopen(req, timeout=5) as r:
        s = json.load(r)
    return dict(s["exits"][0]["carrier"], posture=s["posture"])


def flow(n=5, timeout=30):
    """One new AI flow; seconds to first byte, or None if it failed."""
    out = subprocess.run(
        ["curl", "-sS", "--socks5-hostname", "127.0.0.1:1090", f"http://localhost:8091/sse?n={n}&ms=20",
         "--max-time", str(timeout), "-o", "/dev/null", "-w", "%{http_code} %{time_starttransfer}"],
        capture_output=True, text=True)
    code, _, ttfb = out.stdout.partition(" ")
    if code != "200" and os.environ.get("LADDER_DEBUG"):
        print(f"  flow failed: {code} {out.stderr.strip()}", flush=True)
    return float(ttfb) if code == "200" else None


def wait_kind(ctl, kind, limit):
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit:
        c = status(ctl)
        if c["kind"] == kind:
            return time.monotonic() - t0, c
        # Probes run only while the exit is in use.
        flow()
        time.sleep(2)
    return None, status(ctl)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--vm", default="netlab")
    args = ap.parse_args()
    os.chdir(args.run)
    base = json.load(open("kernel-base.json"))
    carriers = json.load(open("carriers.json"))
    rungs = ["reality-tcp", "hysteria2", "xhttp-h2-reality"]
    base["outbounds"] = {t: carriers[t]["outbound"] for t in rungs}
    base["exits"] = [{"name": "x", "carrier": rungs[0], "fallbacks": rungs[1:],
                      "relay": carriers[rungs[0]]["relay"], "node_id": 1}]
    json.dump(base, open("kernel-ladder.json", "w"))
    for w in RULES:  # a run that died left its rules behind
        subprocess.run(["limactl", "shell", args.vm, "--", "sudo", "bash", "-c",
                        f"while iptables -D INPUT -i lima0 {RULES[w]} -j DROP 2>/dev/null; do :; done"])
    if os.path.exists("control.json"):
        os.remove("control.json")
    log = open("kernel-ladder.log", "w")
    kernel = subprocess.Popen([args.kernel, "kernel-ladder.json"], stdout=log, stderr=log)
    results = []

    def step(name, expect, limit=20):
        took, c = wait_kind(ctl, expect, limit)
        ttfb = flow()
        ok = took is not None and ttfb is not None
        results.append((name, expect, c, took, ttfb, ok))
        print(f"{'PASS' if ok else 'FAIL'} {name}: carrier={c['kind']} rung={c['rung']} "
              f"fallbacks={c['fallbacks']} recoveries={c['recoveries']} posture={c['posture']} "
              f"switched_in={'-' if took is None else f'{took:.1f}s'} "
              f"new_flow_ttfb={'fail' if ttfb is None else f'{ttfb*1000:.0f}ms'}", flush=True)

    try:
        for _ in range(50):
            if os.path.exists("control.json"):
                break
            time.sleep(0.1)
        ctl = json.load(open("control.json"))
        urllib.request.urlopen(urllib.request.Request(
            f"http://{ctl['addr']}/v1/connect", method="POST",
            headers={"Authorization": f"Bearer {ctl['token']}"}), timeout=30).read()
        step("baseline", "reality")

        # A 40 s AI stream rides through the REALITY block (RESUME onto Hy2).
        stream = subprocess.Popen(
            ["curl", "-sS", "--socks5-hostname", "127.0.0.1:1090",
             "http://localhost:8091/sse?n=2000&ms=20", "--max-time", "90", "-o", "stream.out"])
        time.sleep(5)
        block(args, "reality", True)
        step("block REALITY", "hy2")
        rc = stream.wait()
        events = open("stream.out", "rb").read().count(b"data:")
        ok = rc == 0 and events >= 2000
        results.append(("stream across the block", None, None, None, None, ok))
        print(f"{'PASS' if ok else 'FAIL'} AI stream across the REALITY block: curl exit {rc}, {events}/2000 events", flush=True)
        block(args, "reality", False)
        step("unblock REALITY", "reality", limit=150)

        block(args, "udp", True)
        for _ in range(3):
            flow()
        step("block UDP (REALITY still up)", "reality")
        block(args, "reality", True)
        step("block both", "xhttp_reality")
        block(args, "udp", False)
        step("unblock UDP", "hy2", limit=150)
        block(args, "reality", False)
        step("unblock REALITY", "reality", limit=150)
    finally:
        for w in RULES:
            subprocess.run(["limactl", "shell", args.vm, "--", "sudo", "bash", "-c",
                            f"while iptables -D INPUT -i lima0 {RULES[w]} -j DROP 2>/dev/null; do :; done"])
        kernel.terminate()
        kernel.wait()
    sys.exit(0 if all(r[-1] for r in results) else 1)


if __name__ == "__main__":
    main()
