# Reproduction package: mailbox-signaling measurement

This directory contains the new data and scripts for the P2PNA manuscript
“The Price of a Mailbox: Measuring Asynchronous Signaling for Direct P2P
Connection Setup”. The 25 per-round JSON files from the earlier 200-round
campaign are in the public repository's `repro/` directory; this package adds
the three experiments that the paper relies on.

## New data

| File | Experiment | Paper |
|---|---|---|
| `data/x1_lan_40.json` | X1, 40 mailbox + 40 HTTP trials, randomized | Table 3, Figure 3 |
| `data/x1_lan_40_summary.json` | Summary of the X1 rows | Table 3 |
| `data/x2_renegotiation.json` | X2, 20 baseline + 20 renegotiation sessions | Table 4, Figure 4 |
| `data/received_latency.json` | Received-header probe, 20 + 20 messages | §6.1 |
| `data/summary.json` | Consolidated values used in the text | all tables |

## Scripts

| File | Purpose |
|---|---|
| `scripts/run_x1.py` | Starts the two peers, randomizes the arms, writes `x1_lan_40.json` |
| `scripts/run_x2.py` | Runs the baseline and new-port sessions, writes `x2_renegotiation.json` |
| `scripts/received_probe.py` | Sends unique messages and records send/visible/Received times |
| `scripts/rendezvous_server.py` | Minimal HTTP rendezvous service for the X1 control arm |
| `scripts/analyze_x1.py` | Recomputes the X1 medians, two hops, and the bootstrap CI |
| `scripts/analyze_x2.py` | Recomputes the X2 medians and the handoff saving |
| `scripts/session_probe.py` | The headless Session probe used by the X1/X2 harnesses |
| `scripts/analyze_received.py` | Summarizes the Received probe |

`probe_accounts.example.json` shows the shape of the account file expected by
`received_probe.py`; copy it to `~/.config/straypigeon/probe_accounts.json`
and fill in the two accounts. `requirements.txt` lists the harness dependency
(`paramiko`).

## Recompute the paper's numbers

```bash
python scripts/analyze_x1.py data/x1_lan_40.json data/x1_lan_40_summary.json
python scripts/analyze_x2.py data/x2_renegotiation.json
python scripts/analyze_received.py data/received_latency.json
```

The scripts expect the experiment hosts from the paper's testbed. The X1/X2
runners use SSH keys (no passwords in the code) and the two mailboxes are
configured in `~/.config/straypigeon/mail.env` on each host. Credentials and
cloud-host details are not included.

## HTTP control arm

```bash
RDV_TOKEN=... python scripts/rendezvous_server.py --port 80
```

The client uses the same `Channel` interface as the mailbox channel; see
`p2p/signal/http_rendezvous.py` in the application repository.

## Note on the 200-round campaign

The earlier campaign (two groups of 100) is reported in Appendix A. Its
per-round JSON files and the original validation/aggregation scripts are in
the public repository's `repro/` directory (25 files, `schema.json`,
`validate.py`, `aggregate.py`). The new package does not duplicate them.
