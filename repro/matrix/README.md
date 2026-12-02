# Provider matrix and candidate-delay data (2026-11)

This directory contains the six-mailbox provider matrix and the candidate-delay arm used in
*The Price of a Mailbox: A Measurement Study of Asynchronous Signaling for Direct P2P
Connection Setup*.

## Data

| File | Content |
|---|---|
| `matrix_rows.jsonl` | 157 per-message rows, 30 ordered pairs, 6 mailboxes from 5 operators; mailbox addresses replaced by `<mailbox>` |
| `matrix_summary.json` | per-pair medians, sender effect, receiver effect |
| `failure_rows.jsonl` | candidate-delay arm; only the no-delay arm (3/3); delayed arms were stopped by the 126 SMTP rate limit |
| `paced_rows.jsonl` | 60 per-message rows, 20 ordered pairs, low-rate control (2026-11-22); mailbox addresses replaced by `<mailbox>` |
| `paced_summary_corrected.json` | low-rate summary with the pacing wait removed (`total_s - smtp_accept_s`); **use this, not `paced_summary.json`** |
| `paced.log` | run log of the low-rate control |
| `matrix_heatmap.png` | receiver-ordered heatmap (Figure 2) |
| `failure_cliff.png` | 45 s lease vs 40.7 s cross-operator tail (Figure 3) |

## Scripts

- `provider_matrix.py` — sends a realistic `p2p1/<sid>/<seq>` candidate email from each mailbox to
  each other mailbox; verifies the fetched `Subject` header; checks INBOX and Junk; writes JSONL.
- `provider_matrix_paced.py` — same probe with a global and per-sender minimum interval
  (`--interval`, `--sender-interval`) and a `--skip` option; used for the low-rate control.
- `analyze_matrix.py` — per-pair medians, sender/receiver effects, heatmap.
- `run_fullstack.py`, `session_probe_multi.py` — the end-to-end `Session` harness used on the two
  lab hosts.
- `accounts.example.json` — copy to `accounts.json` and fill application passwords.

## Commands

```bash
cp accounts.example.json accounts.json   # fill app passwords; never commit this file
python provider_matrix.py --rounds 10 --workers 3
python analyze_matrix.py
# low-rate control: 20 pairs x 3 rounds, 1 worker, 12 s global / 30 s per sender, 139 skipped
python provider_matrix_paced.py --rounds 3 --workers 1 --interval 12 \
  --sender-interval 30 --skip 139 --out paced_rows.jsonl --log paced.log
```

## Key numbers (redacted data)

- 30 ordered pairs, 157 rows; cross-operator median 14.2 s (range 1.2–40.7 s).
- Receiver effect: 126 2.2 s, Sina 2.6 s, 163 10.6 s, 189 30.7 s, QQ 40.6 s, 139 no receive.
- Sender effect: 6.7–22.5 s.
- 139: 0/25 outgoing accepted (550 spam score 18–30 or 552 one-minute limit); incoming not visible.
- QQ sender rate limit after ~15–20 messages; Sina outbound `SSLEOFError` in several rounds;
  189 `Received` clock ~14 h off and intermittent SMTP.
- Candidate-delay arm: no-delay 3/3; delayed arms stopped by the 126 SMTP rate limit.
- Low-rate control (20 pairs, 60 messages, 12 s/30 s): 126 and QQ no longer hit
  `SMTPServerDisconnected`; qq→sina 3/3 and qq→189 3/3. Corrected post-accept receiver medians:
  126 3.7 s (163/qq→126 still ~2 s), 163 9.9 s, 189 28.1 s, QQ 27.6 s, Sina 3.8 s; all-pair median
  9.9 s (old matrix same metric 10.15 s). The old QQ 40.6 s and qq→sina 0/5 are loaded/burst values;
  189→126 2/3 handshake timeouts and Sina 1/3 timeout + 1/3 EOF persist at low rate.

The numbers are a November 2026 snapshot of consumer-provider behavior, not a guarantee.
