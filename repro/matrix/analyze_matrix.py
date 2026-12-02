#!/usr/bin/env python3
import json, statistics as st
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
rows = [json.loads(l) for l in open(HERE/"matrix_rows.jsonl") if l.strip()]
accounts = json.load(open(HERE/"accounts.json"))
keys = list(accounts)
pairs = [(a,b) for a in keys for b in keys if a!=b]

def med(xs):
    xs=[x for x in xs if x is not None]
    return float(np.median(xs)) if xs else None
def p95(xs):
    xs=[x for x in xs if x is not None]
    return float(np.percentile(xs,95)) if xs else None

by_pair=defaultdict(list)
for r in rows:
    by_pair[(r["src"],r["dst"])].append(r)

pair_stats={}
for p in pairs:
    rs=by_pair.get(p,[])
    ok=[r for r in rs if r.get("ok")]
    found=[r for r in rs if r.get("found")]
    junk=[r for r in rs if r.get("folder") not in (None,"INBOX")]
    err=Counter()
    for r in rs:
        if not r.get("found"):
            reason=r.get("reason") or "not_visible"
            err[reason.split(":")[0]] += 1
    # sane decomposition: exclude obvious clock skew
    sane=[r for r in found if r.get("visible_after_last_s") is not None and -60 < r["visible_after_last_s"] < 600]
    pair_stats[f"{p[0]}->{p[1]}"]={
        "n":len(rs),"inbox":len(ok),"found":len(found),"junk":len(junk),
        "median_total":med([r.get("total_s") for r in ok]),
        "p95_total":p95([r.get("total_s") for r in ok]),
        "max_total":max([r["total_s"] for r in ok],default=None),
        "median_smtp_accept":med([r.get("smtp_accept_s") for r in ok]),
        "median_submit":med([r.get("submit_s") for r in sane]),
        "median_visible":med([r.get("visible_after_last_s") for r in sane]),
        "errors":dict(err),
    }

# provider effects: median of pair medians
src_eff={k:med([pair_stats[f"{k}->{d}"]["median_total"] for d in keys if d!=k]) for k in keys}
dst_eff={k:med([pair_stats[f"{s}->{k}"]["median_total"] for s in keys if s!=k]) for k in keys}

summary={"n_rows":len(rows),"pairs":pair_stats,"sender_effect":src_eff,"receiver_effect":dst_eff,
         "clock_skew_pairs":[p for p,v in pair_stats.items() if v["median_visible"] is None and v["found"]>0]}
(HERE/"matrix_summary.json").write_text(json.dumps(summary,indent=2))

# heatmap
M=np.full((len(keys),len(keys)), np.nan)
for i,a in enumerate(keys):
    for j,b in enumerate(keys):
        if a==b: continue
        v=pair_stats[f"{a}->{b}"]["median_total"]
        if v is not None: M[i,j]=v
fig,ax=plt.subplots(figsize=(7.2,5.6))
im=ax.imshow(M,cmap="YlOrRd")
ax.set_xticks(range(len(keys))); ax.set_yticks(range(len(keys)))
ax.set_xticklabels(keys); ax.set_yticklabels(keys)
ax.set_xlabel("receiver"); ax.set_ylabel("sender")
for i in range(len(keys)):
    for j in range(len(keys)):
        if not np.isnan(M[i,j]):
            ax.text(j,i,f"{M[i,j]:.1f}",ha="center",va="center",fontsize=8)
ax.set_title("Median SMTP-send to IMAP-visible (s)")
fig.colorbar(im,ax=ax,shrink=0.8)
fig.tight_layout(); fig.savefig(HERE/"matrix_heatmap.png",dpi=180)
print(json.dumps({k:summary[k] for k in ("n_rows","sender_effect","receiver_effect")},indent=2))
for p,v in pair_stats.items():
    print(f"{p:12s} n={v['n']:2d} inbox={v['inbox']:2d} med={v['median_total']} err={v['errors']}")
