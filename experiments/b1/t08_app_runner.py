#!/usr/bin/env python3
"""T08 app-path runner: remote_probe + aioquic configuration monkeypatch.

Runs the *current app path* (``p2p.session.Session`` -> ``PunchQuicClient`` /
``PunchQuicServer`` handoff -> ``FileSender`` / ``FileReceiver``) on one side
of a T08 weak-network round, by importing :mod:`remote_probe` and calling
``remote_probe.main()`` in-process.

Without touching any ``p2p/`` source, this runner wraps
``p2p.quic_transport.client_configuration`` / ``server_configuration`` and:

* always attaches a ``QuicFileLogger`` (qlog) so every app-path QUIC
  connection has a qlog trace;
* when ``--tuning tuned`` is given, sets the T08 tuned parameters
  (``congestion_control_algorithm=cubic``, ``max_data=16 MiB``,
  ``max_stream_data=8 MiB``, ``max_datagram_size=1400``) on the freshly created
  ``QuicConfiguration`` before it is handed to ``PunchQuicClient/Server``;
* with ``--tuning none`` (``app_default``) the aioquic defaults are left
  untouched (reno / 1 MiB / 1 MiB / 1200) and only the logger is attached.

``remote_probe`` imports those two factories *inside* ``_run_handoff``
(``from p2p.quic_transport import client_configuration, server_configuration``),
so patching the module attributes before calling ``remote_probe.main()`` is
sufficient -- no p2p source edit is needed.

The runner measures its own CPU (``resource.getrusage(RUSAGE_SELF)`` around
``remote_probe.main``), records the qlog files written, captures the
``remote_probe`` result JSON and writes an enriched result to ``--out``.

Notably, the responder side's QUIC connection may be closed by
``PunchQuicServer.close()`` without waiting for aioquic's close timer, so its
qlog trace can still be pending in ``QuicFileLogger._traces`` when
``remote_probe.main()`` returns.  The runner flushes any leftover traces with
``QuicFileLogger.end_trace()`` and records how many it flushed.

No credentials, mailboxes, STUN or external network are used: signal=file,
stun_servers=[], all addresses are netns-internal.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import resource
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]


def _prepare_path(stray_root: str | None) -> Path:
    root = Path(stray_root).resolve() if stray_root else REPO_ROOT
    for p in (str(root), str(SCRIPT_DIR)):
        if p in sys.path:
            sys.path.remove(p)
        sys.path.insert(0, p)
    return root


TUNED_PARAMS: dict[str, Any] = {
    "congestion_control_algorithm": "cubic",
    "max_data": 16 * 1024 * 1024,
    "max_stream_data": 8 * 1024 * 1024,
    "max_datagram_size": 1400,
}
DEFAULT_PARAMS: dict[str, Any] = {
    "congestion_control_algorithm": "reno",
    "max_data": 1 * 1024 * 1024,
    "max_stream_data": 1 * 1024 * 1024,
    "max_datagram_size": 1200,
}


def _rusage() -> dict[str, Any]:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return {
        "user_s": round(r.ru_utime, 6),
        "sys_s": round(r.ru_stime, 6),
        "total_s": round(r.ru_utime + r.ru_stime, 6),
        "maxrss_kb": int(r.ru_maxrss),
    }


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int((time.time() % 1) * 1000):03d}Z"


def _config_summary(cfg: Any) -> dict[str, Any]:
    return {
        "type": type(cfg).__name__,
        "is_client": bool(getattr(cfg, "is_client", False)),
        "congestion_control_algorithm": str(getattr(cfg, "congestion_control_algorithm", "")),
        "max_data": int(getattr(cfg, "max_data", 0) or 0),
        "max_stream_data": int(getattr(cfg, "max_stream_data", 0) or 0),
        "max_datagram_size": int(getattr(cfg, "max_datagram_size", 0) or 0),
        "idle_timeout": float(getattr(cfg, "idle_timeout", 0.0) or 0.0),
        "alpn_protocols": list(getattr(cfg, "alpn_protocols", []) or []),
        "has_qlog_logger": bool(getattr(cfg, "quic_logger", None) is not None),
    }


def _flush_leftover_traces(logger: Any) -> list[str]:
    """Write qlog traces that aioquic did not end (e.g. server-side close)."""
    written: list[str] = []
    try:
        pending = list(getattr(logger, "_traces", []) or [])
    except Exception:  # noqa: BLE001
        return written
    for trace in pending:
        try:
            logger.end_trace(trace)
            try:
                odcid = trace.to_dict()["common_fields"]["ODCID"]
            except Exception:  # noqa: BLE001
                odcid = ""
            if odcid:
                written.append(odcid + ".qlog")
        except Exception:  # noqa: BLE001
            pass
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="T08 app-path runner (remote_probe + config monkeypatch)")
    ap.add_argument("--config", required=True, help="remote_probe JSON config (0600, deleted by probe)")
    ap.add_argument("--out", required=True, help="enriched result JSON output")
    ap.add_argument("--qlog-dir", required=True, help="directory for qlog files of this side")
    ap.add_argument("--tuning", choices=["none", "tuned"], default="none")
    ap.add_argument("--stray-root", default="", help="repo root to import p2p/remote_probe from")
    args = ap.parse_args(argv)

    root = _prepare_path(args.stray_root or None)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    qlog_dir = Path(args.qlog_dir)
    qlog_dir.mkdir(parents=True, exist_ok=True)

    cfg_raw: dict[str, Any] = {}
    try:
        cfg_raw = json.loads(Path(args.config).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - remote_probe will report E_CONFIG
        pass

    import remote_probe  # noqa: PLC0415
    import p2p.quic_transport as qt  # noqa: PLC0415
    from aioquic.quic.logger import QuicFileLogger  # noqa: PLC0415

    logger = QuicFileLogger(str(qlog_dir))
    observed: list[dict[str, Any]] = []
    orig_client = qt.client_configuration
    orig_server = qt.server_configuration

    def _make_patch(orig, kind: str, is_client: bool):
        def _patched(*a: Any, **kw: Any):
            cfg = orig(*a, **kw)
            cfg.quic_logger = logger
            if args.tuning == "tuned":
                for key, value in TUNED_PARAMS.items():
                    setattr(cfg, key, value)
            observed.append(
                {
                    "kind": kind,
                    "factory": getattr(orig, "__name__", "?"),
                    "args": [str(x)[:120] for x in a],
                    "kwargs": {k: (str(v)[:120] if not isinstance(v, (int, float, bool, type(None))) else v) for k, v in kw.items()},
                    "effective": _config_summary(cfg),
                }
            )
            return cfg

        return _patched

    qt.client_configuration = _make_patch(orig_client, "client_configuration", True)
    qt.server_configuration = _make_patch(orig_server, "server_configuration", False)

    r0 = _rusage()
    t0 = time.time()
    t0_wall = time.time()
    rc = 0
    err: str | None = None
    probe_stdout = io.StringIO()
    try:
        with contextlib.redirect_stdout(probe_stdout):
            rc = int(remote_probe.main(["--config", args.config, "--out", str(out_path)]))
    except SystemExit as exc:  # remote_probe.main() normally returns, be safe
        rc = int(exc.code or 0)
    except BaseException as exc:  # noqa: BLE001
        rc = 2
        err = f"{type(exc).__name__}: {exc}"
    t1_wall = time.time()
    t1 = time.time()
    r1 = _rusage()

    # Flush any qlog traces that the probe did not end (typically responder).
    leftover = _flush_leftover_traces(logger)
    qlog_files = []
    for p in sorted(qlog_dir.glob("*.qlog")):
        try:
            qlog_files.append({"name": p.name, "bytes": p.stat().st_size})
        except OSError:
            pass

    result: dict[str, Any] = {}
    if out_path.exists():
        try:
            result = json.loads(out_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            result = {}
            err = f"{err + '; ' if err else ''}result parse: {type(exc).__name__}: {exc}"
    if not result:
        # remote_probe prints its JSON result line on stdout even if --out failed.
        lines = [ln for ln in probe_stdout.getvalue().splitlines() if ln.strip().startswith("{")]
        for ln in reversed(lines):
            try:
                result = json.loads(ln)
                break
            except Exception:  # noqa: BLE001
                continue
    if not result:
        result = {
            "probe": "remote_probe",
            "ok": False,
            "failure_stage": "harness",
            "error_code": "E_WRAPPER_NO_RESULT",
            "error": err or "remote_probe produced no result",
        }

    result["t08"] = {
        "runner": "t08_app_runner",
        "runner_version": 1,
        "tuning": args.tuning,
        "stray_root": str(root),
        "side": str(cfg_raw.get("side") or result.get("side") or ""),
        "role": str(cfg_raw.get("role") or result.get("role") or ""),
        "qlog_dir": str(qlog_dir),
        "qlog_files": qlog_files,
        "qlog_flushed_unclosed_traces": leftover,
        "config_factory_calls": observed,
        "effective_config": observed[0]["effective"] if observed else None,
        "rc": rc,
        "error": err,
        "wrapper": {
            "wall_s": round(t1_wall - t0_wall, 6),
            "wall_start": t0_wall,
            "wall_end": t1_wall,
            "rusage_start": r0,
            "rusage_end": r1,
            "cpu_user_s": round(r1["user_s"] - r0["user_s"], 6),
            "cpu_sys_s": round(r1["sys_s"] - r0["sys_s"], 6),
            "cpu_total_s": round(r1["total_s"] - r0["total_s"], 6),
            "maxrss_kb": r1["maxrss_kb"],
        },
        "recorded_at_utc": _now_iso(),
    }

    tmp = out_path.with_name(out_path.name + ".tmp")
    tmp.write_text(json.dumps(result, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, out_path)
    return 0 if result else 2


if __name__ == "__main__":
    sys.exit(main())
