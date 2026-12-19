# Public sanitized source snapshot (StrayPigeon B1)

> **Sanitized public source snapshot.** This tree is a redacted snapshot of the application, tests and experiment code from commit `d2eb4eec47e71ef7db2ebbaeaacffadf16eebf75` (`d2eb4ee`) of the StrayPigeon project (GPL-3.0-only, see `LICENSE`). The old `repro/` data package, internal `docs/`, local `state/` and all credentials/raw captures were removed from this repository. The B1 paper's de-identified reproducibility data package is separate (`[repository URL/DOI — TBD]`).

## What is here

| Path | Content |
|---|---|
| `p2p/` | Application source: legacy e-mail-signalled session, SMTP/IMAP signal layer, UDP hole punching, QUIC transport/handoff, QUIC identity/pinning, vault, GUI, signalling transports (file/HTTP rendezvous/IMAP/SMTP) |
| `experiments/b1/` | B1 experiment harness: campaign runner, T01/T02 analyzer, T02-M1a add-on analyzer, T04 role analysis, T03 netns NAT matrix, T07 attack matrix/VM runner, T08 weak-network bench/analyzer, slow-path simulator, remote probe |
| `experiments/t00_t05/` | T00/T05 local file-channel harness and schema verification used for early mechanism tests |
| `tests/` | Unit-test modules (302 tests at snapshot `d2eb4ee`; 37 modules / 271 tests at protocol-evaluation commit `41fe2fb`) covering crypto, vault, IMAP/TLS, punch, QUIC, handoff, T02/T04/M1a add-on analyzers, etc. |
| `scripts/` | Application helper/setup scripts and `run_tests.sh` |
| `setup.example*.json`, `.env.example` | Configuration examples with placeholder credentials |
| `DEVELOPMENT.md`, `README.md`, `LICENSE`, `pyproject.toml`, `requirements*.txt`, `.github/` | Upstream docs, GPL-3.0 licence, packaging metadata and CI |

Provenance: protocol evaluation was frozen at `41fe2fb`; the T02-M1a add-on analyzer (`experiments/b1/t02_m1a_addon_analyze.py`) and its tests (`tests/test_t02_m1a_addon_analyze.py`) were added at `d2eb4ee` on top of `41fe2fb`.

## What is not here

- `repro/` — the old (pre-B1) data package; removed from this repository (archived separately). Superseded by the separate B1 data package.
- `docs/` — internal drafts, paper-building assets and copyright materials.
- `state/` — local runtime state, logs and preview vaults.
- `.venv/`, `__pycache__/`, `*.pyc`, `.git/`.
- Internal protocol/deployment documents, lab configs, handover/execution notes, credentials, raw pcap/qlog/rawlog.

## Sanitization applied (no logic changes)

Only string literals, paths, comments and test fixtures were replaced; executable logic was not altered. Main substitutions:

| Original kind | Replacement |
|---|---|
| Cloud public IPv4 of the experiment host | `<cloud-ip>` |
| Lab VM IPv4 addresses | `<vm-a-ip>`, `<vm-b-ip>`, `<lan-ip>` |
| VM usernames / hostnames | `<vm-user-a>`, `<vm-user-b>`, `<vm-host-a>`, `<vm-host-b>` |
| Lab mailboxes and domain | `<mailbox-alice>`, `<mailbox-bob>`, `example.invalid` |
| Secret directory / accounts file / SSH key / VM credential file | `<secret-root>`, `<accounts-file>`, `<lab-accounts-file>`, `<ssh-key>`, `<vm-creds-file>` |
| Internal workspace / archive / raw / old-archive paths | `<workspace>`, `<repo-root>`, `<data-archive>`, `<raw-archive>`, `<old-archive>`, `<old-data-archive>`, `<new-experiment-data>` |
| Lab MTA config/deploy directories | `<mta-config-dir>`, `<mta-deploy-dir>` |
| Internal plans, handover notes and writing-plan documents | `<internal-plan-doc>`, `<internal-handover-doc>`, `<internal-writing-plan>`, `<internal-notes>` |
| Synthetic rootless-netns addresses (T03/T08) | RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) |
| Synthetic test fixtures (consumer-provider example mailboxes) | `example.org` / `example.com`, except provider-mapping tests (see below) |

**Intentionally retained (synthetic only)**:

- `p2p/onboarding.py` provider-host mapping (126/163/QQ/Gmail/Outlook/Yahoo/etc.) — product functionality, no account identities.
- `tests/test_onboarding.py` provider-mapping assertions using synthetic example addresses for consumer providers — synthetic unit-test fixtures.
- `experiments/b1/t03_netns_matrix.py` redaction-scanner detector literal for PEM private-key blocks — a detector constant, not a key.
- Synthetic placeholder authentication values in tests/examples — not real credentials.

No real mailbox address, private key, production credential or raw capture is present.

## Running a real lab experiment

The snapshot is designed to be safe to read, **not** to be run against the real internet out of the box:

1. **Replace placeholders locally** for your own hosts: `<vm-a-ip>`, `<vm-b-ip>`, `<cloud-ip>`, `<vm-user-a>`, `<vm-user-b>`, `example.invalid`, `<mta-config-dir>`. Default path constants point at `<workspace>` / `<data-archive>` / `<raw-archive>` placeholders.
2. **Provide your own credentials at runtime** (never commit them): mailbox app passwords / OAuth-equivalent, SSH keys, lab MTA accounts. The original harness read these from a local secret directory outside the repository; no such directory is present.
3. **Set environment variables / CLI paths** rather than editing code: e.g. `B1_WORKSPACE` and `B1_ARCHIVE_ROOT` (used by some scripts), and explicit `--data` / `--raw-dir` / `--out-dir` options.
4. **Real-mailbox campaigns require explicit approval, an e-mail budget and your own accounts.** T02/T04 used owned/authorized 163/126 accounts; T06 used a self-hosted Postfix+Dovecot lab MTA; T03/T08 used rootless netns; T07 ran only against owned lab VMs. Do not re-run campaigns blindly: real messages, provider rate limits and ToS apply.
5. **T03/T08 netns code** uses RFC 5737 documentation addresses as safe placeholders; re-running requires assigning your own local netns addresses and re-checking qdisc/netns setup.

Remote runners (`run_campaign.py`, `t07_vm.py`, `t08_weaknet_bench.py`, `t06_idle_addon.py`) additionally require `paramiko` / `aioquic` / `cryptography` and a lab topology; they are included for inspection and provenance.

## Running the unit tests

```bash
PYTHON=python3 bash scripts/run_tests.sh
# or with the project virtualenv:
# PYTHON=.venv/bin/python bash scripts/run_tests.sh
```

- `run_tests.sh` runs each `tests/test_*.py` module in isolation (Qt/QThread teardown workaround) and prints a module summary.
- Optional dependencies: `cryptography`, `aioquic`, `PyQt6` + `qasync`, `paramiko`. Tests without the relevant optional dependency may be skipped/failed as in the upstream repository; see `requirements.txt`, `requirements-gui.txt`.
- Tests are local-only; they do not send e-mail or contact real providers.

## Licence

Repository code is **GPL-3.0-only**; see `LICENSE`. Data, documentation and figure licences are separate (B1 data package licence pending the author's decision). No warranty is provided; this is a research prototype and has not undergone a production security audit.
