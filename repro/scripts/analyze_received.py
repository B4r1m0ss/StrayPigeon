#!/usr/bin/env python3
"""Summarize the Received-header latency probe."""
from __future__ import annotations
import json, statistics as st, sys
rows = json.load(open(sys.argv[1]))
def q(xs,p):
    xs=sorted(xs); return xs[max(0,min(len(xs)-1,int(round(p*(len(xs)-1)))))] if xs else None
out={}
for src,dst in [("163","126"),("126","163")]:
    rs=[r for r in rows if r.get("src")==src and r.get("dst")==dst and r.get("ok")]
    def vals(k): return [r[k] for r in rs if r.get(k) is not None]
    out[f"{src}->{dst}"]=dict(n=len(rs), total_med=st.median(vals("total_s")) if rs else None,
        submit_med=st.median(vals("submit_s")) if vals("submit_s") else None,
        queue_med=st.median(vals("queue_s")) if vals("queue_s") else None,
        visible_med=st.median(vals("visible_after_last_s")) if vals("visible_after_last_s") else None,
        total_p95=q(vals("total_s"),.95))
print(json.dumps(out, indent=2))
