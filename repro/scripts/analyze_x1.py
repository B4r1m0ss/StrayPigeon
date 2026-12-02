#!/usr/bin/env python3
"""Summarize the X1 signaling-channel control."""
from __future__ import annotations
import json, random, statistics as st, sys
from pathlib import Path

def q(xs, p):
    xs = sorted(xs)
    if not xs: return None
    k = max(0, min(len(xs)-1, int(round(p*(len(xs)-1)))))
    return xs[k]

def med(xs):
    return st.median(xs) if xs else None

def boot_diff(a, b, n=10000, seed=1):
    rng = random.Random(seed)
    diffs = []
    for _ in range(n):
        sa = [rng.choice(a) for _ in a]
        sb = [rng.choice(b) for _ in b]
        diffs.append(st.median(sb) - st.median(sa))
    diffs.sort()
    return diffs[int(0.025*n)], diffs[int(0.975*n)]

def hops(row):
    ev = {s: None for s in ("bound","peer_ready")}
    for x in row["A"].get("events", []):
        if x.get("state") in ev: ev[x["state"]] = x["t"]
    b1 = None
    for x in row["B"].get("events", []):
        if x.get("state") == "peer_ready": b1 = x["t"]
    if ev["bound"] and b1 and ev["peer_ready"]:
        return b1-ev["bound"], ev["peer_ready"]-b1
    return None, None

rows = json.load(open(sys.argv[1]))
out = {}
for arm in sorted({r["arm"] for r in rows}):
    rs = [r for r in rows if r["arm"] == arm]
    a = [r["A"]["connect_s"] for r in rs if r["A"].get("ok") and r["A"].get("connect_s") is not None]
    b = [r["B"]["connect_s"] for r in rs if r["B"].get("ok") and r["B"].get("connect_s") is not None]
    t1s, t2s, mins = [], [], []
    for r in rs:
        t1, t2 = hops(r)
        if t1 is not None:
            t1s.append(t1); t2s.append(t2); mins.append(min(t1,t2))
    out[arm] = dict(n=len(rs), ok=len(a), a_med=med(a), a_p95=q(a,.95), a_min=min(a) if a else None,
                    a_max=max(a) if a else None, b_med=med(b), b_p95=q(b,.95),
                    t1_med=med(t1s), t2_med=med(t2s), save_med=med(mins),
                    t2_share=med([t2/(t1+t2) for t1,t2 in zip(t1s,t2s)]) if t1s else None)
print(json.dumps(out, indent=2))
if "email" in out and "http" in out:
    a = [r["A"]["connect_s"] for r in rows if r["arm"]=="email" and r["A"].get("ok")]
    b = [r["A"]["connect_s"] for r in rows if r["arm"]=="http" and r["A"].get("ok")]
    lo, hi = boot_diff(b, a)
    print(f"email - http (A connect, median): {st.median(a)-st.median(b):.3f} s, bootstrap 95% CI [{lo:.3f}, {hi:.3f}]")
Path(sys.argv[2]).write_text(json.dumps(out, indent=2)) if len(sys.argv) > 2 else None
