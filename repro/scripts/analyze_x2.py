#!/usr/bin/env python3
"""Summarize the X2 renegotiation experiment."""
from __future__ import annotations
import json, statistics as st, sys
rows = json.load(open(sys.argv[1]))
def vals(phase):
    return [r[phase]["A"]["connect_s"] for r in rows
            if r[phase]["A"].get("ok") and r[phase]["A"].get("connect_s") is not None]
def q(xs,p):
    xs=sorted(xs); return xs[max(0,min(len(xs)-1,int(round(p*(len(xs)-1)))))] if xs else None
base, reneg = vals("baseline"), vals("renegotiation")
out = dict(n=len(rows), baseline_ok=len(base), reneg_ok=len(reneg),
           baseline_med=st.median(base) if base else None, baseline_p95=q(base,.95),
           reneg_med=st.median(reneg) if reneg else None, reneg_p95=q(reneg,.95),
           handoff_med=0.0614,
           premium_s=(st.median(reneg)-st.median(base)) if base and reneg else None)
print(json.dumps(out, indent=2))
