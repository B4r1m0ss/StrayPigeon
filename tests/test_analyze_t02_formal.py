"""Formal T02 expansion criteria tests (T02 §12.5; review F1/F3).

Default ``--t02`` (``formal=False``) must keep the legacy T02 criteria
unchanged.  ``--t02 --t02-formal`` applies the GO-frozen formal rules:
dynamic ``ceil(0.9*n_total)`` thresholds, cloud 0 E_MSG_TIMEOUT / report-only
emails=1 / F3 fallback e2e, P1 only on M1a early + M1b hit/early (fallback
rows reported separately), evidence >=90% over all M1b attempts, and
prior=150 / cap=300 real-email accounting.

All records are synthetic (in-memory / temp files); no archive data, Qt or
network access is required.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from experiments.b1 import analyze as az


# ---------------------------------------------------------------------------
# synthetic record builders
# ---------------------------------------------------------------------------
def _m1b_record(
    topo: str,
    rnd: int,
    *,
    ok: bool = True,
    error_code: str | None = None,
    emails: int = 1,
    e2e: float | None = 0.2,
    early_used: bool = True,
    hit: bool | None = None,
    fallback: bool | None = None,
    p1: int = 2,
    grace_effective_s: float | None = 1.5,
    pre_probe_elapsed_s: float | None = None,
    timestamps: dict | None = None,
) -> dict:
    if not ok:
        hit = False if hit is None else hit
        fallback = False if fallback is None else fallback
    else:
        fallback = False if fallback is None else fallback
        hit = (not fallback) if hit is None else hit
    emails_b = 1 if fallback else 0
    if not ok:
        classification = "failed"
    elif hit:
        classification = "hit_single"
    elif fallback:
        classification = "early_but_fallback" if early_used else "fallback_two"
    else:
        classification = "other"
    m1b: dict = {
        "hit": bool(hit),
        "fallback": bool(fallback),
        "hit_via": "p1_reply" if (hit and ok) else "",
        "grace_effective_s": grace_effective_s,
        "classification": classification,
    }
    if pre_probe_elapsed_s is not None:
        m1b["pre_probe_elapsed_s"] = pre_probe_elapsed_s
    return {
        "exp_id": "T02_M1b",
        "round": rnd,
        "run_id": f"{topo}-r{rnd:03d}-m1b",
        "arm": "M1b_one_delivery",
        "topology": topo,
        "ok": bool(ok),
        "error_code": error_code,
        "failure_stage": None if ok else "msg",
        "counters": {
            "emails_sent": emails,
            "emails_sent_b": emails_b,
            "p1_wire_est": p1,
            "p1_sent": 0,
            "p1_echoed": 0,
        },
        "derived": {
            "e2e_quic_s": e2e,
            "early_used": bool(early_used),
            "hop1_s": 0.0,
            "hop2_s": 0.0,
            "m1b": m1b,
            "watch": {
                "enabled": True,
                "matched": False,
                "p1_before_b_mail": bool(fallback),
                "p1_before_mta_b_saved": bool(fallback),
                "mta_b_saved_at": None,
            },
            "raw_secret_files": [],
        },
        "timestamps": dict(timestamps or {}),
    }


def _arm_record(
    topo: str,
    arm: str,
    rnd: int,
    *,
    emails: int = 2,
    e2e: float = 10.0,
    ok: bool = True,
    early_used: bool | None = None,
    p1: int = 2,
) -> dict:
    if early_used is None:
        early_used = arm == "M1a_early"
    return {
        "exp_id": "T02_M1b",
        "round": rnd,
        "run_id": f"{topo}-r{rnd:03d}-{arm}",
        "arm": arm,
        "topology": topo,
        "ok": bool(ok),
        "error_code": None,
        "failure_stage": None,
        "counters": {
            "emails_sent": emails,
            "emails_sent_b": 0,
            "p1_wire_est": p1,
            "p1_sent": 0,
            "p1_echoed": 0,
        },
        "derived": {
            "e2e_quic_s": e2e,
            "early_used": bool(early_used),
            "m1b": {},
            "watch": {"enabled": False, "matched": False},
            "raw_secret_files": [],
        },
        "timestamps": {},
    }


def _fake_pcap(rec: dict) -> dict:
    """Synthetic pcap evidence that satisfies the hit/fallback evidence rules."""
    rid = rec.get("run_id")
    m = (rec.get("derived") or {}).get("m1b") or {}
    if rec.get("ok") is not True:
        return {"run_id": rid, "available": False}
    fb = bool(m.get("fallback"))
    hit = bool(m.get("hit"))
    p1 = int((rec.get("counters") or {}).get("p1_wire_est") or 0)
    return {
        "run_id": rid,
        "available": True,
        "a": {
            "first_inbound_probe_ts": 1.0,
            "inbound_probe_count": p1,
            "first_probe_before_mta_b_saved": fb,
            "first_probe_before_watcher_visible": fb,
        },
        "b": {
            "a_echo_reply_seen_at_b": hit,
            "quic_initial_seen_at_b": hit,
        },
    }


def _criteria(
    topo: str,
    records: list[dict],
    *,
    formal: bool = True,
    s0_ref_rows: list[dict] | None = None,
    pcap_rows: dict | None = None,
    evidence: list[dict] | None = None,
    boot: int = 64,
) -> list[dict]:
    arms: dict[str, list[dict]] = {}
    for rec in records:
        arms.setdefault(rec["arm"], []).append(rec)
    groups = {
        arm: az._t02_group_stats(recs, boot=boot, seed=az.DEFAULT_SEED)
        for arm, recs in sorted(arms.items())
    }
    compare = az._t02_build_compare(
        records, s0_ref_rows=s0_ref_rows, boot=boot, seed=az.DEFAULT_SEED
    )
    if pcap_rows is None:
        pcap_rows = {r["run_id"]: _fake_pcap(r) for r in records}
    if evidence is None:
        evidence = [
            az._m1b_round_evidence(topo, r, pcap_rows.get(r["run_id"]))
            for r in records
            if r["arm"] == "M1b_one_delivery"
        ]
    return az._criteria_t02(
        topo,
        records,
        groups,
        compare=compare,
        evidence=evidence,
        pcap_rows=pcap_rows,
        s0_ref_rows=s0_ref_rows,
        boot=boot,
        seed=az.DEFAULT_SEED,
        formal=formal,
    )


def _check(checks: list[dict], needle: str) -> dict:
    hits = [c for c in checks if needle in c["check"]]
    if len(hits) != 1:
        raise AssertionError(
            f"expected exactly 1 check matching {needle!r}, got "
            f"{[c['check'] for c in hits]}"
        )
    return hits[0]


def _statuses(checks: list[dict]) -> dict[str, str]:
    return {c["check"]: c["status"] for c in checks}


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# fixture builders per topology
# ---------------------------------------------------------------------------
def _lan_records(ok_specs: list[dict], n_fail: int = 0, *, s0_n: int = 30, m1a_n: int = 30) -> list[dict]:
    records: list[dict] = []
    rnd = 0
    for _ in range(s0_n):
        records.append(_arm_record("LAN", "S0_serial", rnd, emails=2, e2e=0.28, p1=2))
        rnd += 1
    for _ in range(m1a_n):
        records.append(_arm_record("LAN", "M1a_early", rnd, emails=2, e2e=0.25, p1=2))
        rnd += 1
    for spec in ok_specs:
        spec = {"e2e": 0.20, "p1": 2, **spec}
        records.append(_m1b_record("LAN", rnd, **spec))
        rnd += 1
    for _ in range(n_fail):
        records.append(
            _m1b_record("LAN", rnd, ok=False, emails=2, e2e=None, early_used=False)
        )
        rnd += 1
    return records


def _real_lan_records(
    ok_specs: list[dict],
    n_fail: int = 0,
    *,
    s0_n: int = 10,
    s0_e2e: float = 10.0,
) -> list[dict]:
    records: list[dict] = []
    rnd = 0
    for _ in range(s0_n):
        records.append(
            _arm_record("LAN_real_mail", "S0_serial", rnd, emails=2, e2e=s0_e2e, p1=2)
        )
        rnd += 1
    for spec in ok_specs:
        spec = {"e2e": 2.0, "p1": 2, **spec}
        records.append(_m1b_record("LAN_real_mail", rnd, **spec))
        rnd += 1
    for _ in range(n_fail):
        records.append(
            _m1b_record("LAN_real_mail", rnd, ok=False, emails=2, e2e=None, early_used=False)
        )
        rnd += 1
    return records


HOME_S0_VALS = [10.90, 10.92, 10.94, 10.95, 10.96, 10.98, 11.00, 11.02]
CLOUD_S0_VALS = [8.6, 8.7, 8.8, 8.9, 9.1, 9.2, 9.3, 9.4]  # median = 9.0


def _home_s0_ref() -> list[dict]:
    return [
        _arm_record("home_to_cloud_fallback", "S0_serial", i, emails=2, e2e=v, p1=90)
        for i, v in enumerate(HOME_S0_VALS)
    ]


def _cloud_s0_ref(values: list[float] | None = None) -> list[dict]:
    vals = CLOUD_S0_VALS if values is None else values
    return [
        _arm_record("cloud_to_home", "S0_serial", i, emails=2, e2e=v, p1=11)
        for i, v in enumerate(vals)
    ]


def _home_records(
    *,
    fallback_ok: bool = True,
    failed_fallback: bool = False,
    fallback_e2e: float = 11.0,
    n_hits: int = 10,
    n_fail: int = 0,
) -> list[dict]:
    records: list[dict] = []
    rnd = 0
    if failed_fallback:
        records.append(
            _m1b_record(
                "home_to_cloud_fallback",
                rnd,
                ok=False,
                fallback=True,
                hit=False,
                emails=2,
                e2e=None,
                early_used=False,
                error_code="E_MSG_TIMEOUT",
            )
        )
        rnd += 1
    elif fallback_ok:
        records.append(
            _m1b_record(
                "home_to_cloud_fallback",
                rnd,
                fallback=True,
                hit=False,
                emails=2,
                e2e=fallback_e2e,
                early_used=False,
                p1=104,
                pre_probe_elapsed_s=1.6,
                timestamps={"b_m1b_fallback": 10.0, "b_sent": 10.02},
            )
        )
        rnd += 1
    for _ in range(n_hits):
        records.append(
            _m1b_record(
                "home_to_cloud_fallback",
                rnd,
                hit=True,
                emails=1,
                e2e=2.5,
                early_used=True,
                p1=10,
            )
        )
        rnd += 1
    for _ in range(n_fail):
        records.append(
            _m1b_record(
                "home_to_cloud_fallback",
                rnd,
                ok=False,
                emails=2,
                e2e=None,
                early_used=False,
            )
        )
        rnd += 1
    return records


def _cloud_records(
    *,
    n_hit: int = 10,
    fallback_e2e: tuple[float | None, ...] = (10.8, 11.0),
    fallback_grace: tuple[float | None, ...] = (1.5, 1.5),
    n_fail: int = 0,
    fail_error: str = "E_QUIC",
    failed_fallback: bool = False,
    fallback_p1: int = 21,
    hit_p1: int = 6,
    hit_e2e: float = 7.2,
    hit_emails: int = 1,
    hit_early_used: bool = True,
) -> list[dict]:
    records: list[dict] = []
    rnd = 0
    for _ in range(n_hit):
        records.append(
            _m1b_record(
                "cloud_to_home",
                rnd,
                hit=True,
                emails=hit_emails,
                e2e=hit_e2e,
                early_used=hit_early_used,
                p1=hit_p1,
            )
        )
        rnd += 1
    for e2e_v, grace_v in zip(fallback_e2e, fallback_grace):
        records.append(
            _m1b_record(
                "cloud_to_home",
                rnd,
                fallback=True,
                hit=False,
                emails=2,
                e2e=e2e_v,
                early_used=True,
                p1=fallback_p1,
                grace_effective_s=grace_v,
            )
        )
        rnd += 1
    if failed_fallback:
        records.append(
            _m1b_record(
                "cloud_to_home",
                rnd,
                ok=False,
                fallback=True,
                hit=False,
                error_code=fail_error,
                emails=2,
                e2e=10.1,
                early_used=True,
                p1=13,
            )
        )
        rnd += 1
    for _ in range(n_fail):
        records.append(
            _m1b_record(
                "cloud_to_home",
                rnd,
                ok=False,
                emails=2,
                e2e=None,
                early_used=False,
                error_code=fail_error,
            )
        )
        rnd += 1
    return records


# ---------------------------------------------------------------------------
# CLI + legacy compatibility
# ---------------------------------------------------------------------------
class TestFormalCliAndLegacy(unittest.TestCase):
    def test_parse_args_defaults_and_formal_flag(self) -> None:
        args = az._parse_args([])
        self.assertFalse(getattr(args, "t02", False))
        self.assertFalse(getattr(args, "t02_formal", False))
        args = az._parse_args(["--t02"])
        self.assertTrue(args.t02)
        self.assertFalse(args.t02_formal)
        args = az._parse_args(["--t02", "--t02-formal"])
        self.assertTrue(args.t02)
        self.assertTrue(args.t02_formal)

    def test_formal_flag_requires_t02(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = az.main(["--t02-formal"])
        self.assertEqual(rc, 2)
        self.assertIn("--t02-formal requires --t02", err.getvalue())

    def test_legacy_lan_thresholds_unchanged(self) -> None:
        # 23/25 emails=1 passes legacy threshold (>=23/25); 22/25 fails.
        ok_specs = [{"hit": True, "emails": 1} for _ in range(23)] + [
            {"fallback": True, "hit": False, "emails": 2, "e2e": 0.30, "p1": 2}
            for _ in range(2)
        ]
        checks = _criteria(
            "LAN", _lan_records(ok_specs, s0_n=25, m1a_n=25), formal=False
        )
        em = _check(checks, "M1b emails==1")
        self.assertIn(">= 23/25", em["check"])
        self.assertEqual(em["status"], "PASS")
        self.assertEqual(em["observed"]["n_one_ok"], 23)
        su = _check(checks, "M1b success")
        self.assertIn(">= 24/25", su["check"])
        self.assertEqual(su["status"], "PASS")
        self.assertEqual(
            _check(checks, "M1b hit/fallback evidence")["status"], "PASS"
        )
        self.assertEqual(
            _check(checks, "e2e M1b <= M1a + 0.5 s")["status"], "PASS"
        )
        self.assertEqual(
            _check(checks, "no regression on S0/M1a")["status"], "PASS"
        )
        # 22/25 emails=1 fails emails check, but 24/25 success stays PASS.
        ok_specs = [{"hit": True, "emails": 1} for _ in range(22)] + [
            {"fallback": True, "hit": False, "emails": 2, "e2e": 0.30, "p1": 2}
            for _ in range(2)
        ]
        checks = _criteria(
            "LAN", _lan_records(ok_specs, n_fail=1, s0_n=25, m1a_n=25), formal=False
        )
        self.assertEqual(_check(checks, "M1b emails==1")["status"], "FAIL")
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")
        self.assertEqual(
            _check(checks, "M1b hit/fallback evidence")["status"], "PASS"
        )
        # 23/25 success fails legacy threshold (>=24/25).
        ok_specs = [{"hit": True, "emails": 1} for _ in range(23)]
        checks = _criteria(
            "LAN", _lan_records(ok_specs, n_fail=2, s0_n=25, m1a_n=25), formal=False
        )
        self.assertEqual(_check(checks, "M1b emails==1")["status"], "PASS")
        self.assertEqual(_check(checks, "M1b success")["status"], "FAIL")
        self.assertIn(">= 24/25", _check(checks, "M1b success")["check"])

    def test_legacy_real_lan_8_of_10_passes_while_formal_fails(self) -> None:
        records = _real_lan_records(
            [{"hit": True, "emails": 1, "e2e": 2.0} for _ in range(8)],
            n_fail=2,
            s0_n=10,
        )
        legacy = _criteria("LAN_real_mail", records, formal=False)
        em_leg = _check(legacy, "M1b emails==1")
        self.assertIn(">= 6/7", em_leg["check"])
        self.assertEqual(em_leg["status"], "PASS")
        self.assertEqual(_check(legacy, "M1b success")["status"], "PASS")
        self.assertEqual(
            _check(legacy, "M1b evidence (hit: pcap P1 + echo + QUIC Initial")["status"],
            "PASS",
        )
        # Formal n=10 -> ceil(9) = 9/10: 8/10 fails emails, success and evidence.
        formal = _criteria("LAN_real_mail", records, formal=True)
        em_form = _check(formal, "M1b emails==1")
        self.assertIn(">= 9/10", em_form["check"])
        self.assertEqual(em_form["status"], "FAIL")
        self.assertEqual(em_form["observed"]["threshold"], 9)
        self.assertEqual(_check(formal, "M1b success")["status"], "FAIL")
        self.assertEqual(_check(formal, "M1b evidence >= ")["status"], "FAIL")
        self.assertEqual(
            _check(formal, "M1b median e2e <= S0 median - 1.0 s")["status"], "PASS"
        )


# ---------------------------------------------------------------------------
# LAN formal
# ---------------------------------------------------------------------------
class TestFormalLan(unittest.TestCase):
    def test_lan_27_of_30_passes(self) -> None:
        records = _lan_records(
            [{"hit": True, "emails": 1} for _ in range(27)], n_fail=3
        )
        checks = _criteria("LAN", records, formal=True)
        em = _check(checks, "M1b emails==1")
        self.assertIn(">= 27/30", em["check"])
        self.assertEqual(em["status"], "PASS")
        self.assertEqual(em["observed"]["threshold"], 27)
        su = _check(checks, "M1b success")
        self.assertIn(">= 27/30", su["check"])
        self.assertEqual(su["status"], "PASS")
        ev = _check(checks, "M1b evidence >= ")
        self.assertTrue(ev["check"].startswith("LAN"))
        self.assertIn(">= 27/30", ev["check"])
        self.assertEqual(ev["status"], "PASS")
        self.assertEqual(ev["observed"]["evidence_both"], 27)
        self.assertEqual(ev["observed"]["threshold"], 27)
        self.assertEqual(len(ev["observed"]["missing"]), 3)
        self.assertEqual(len(ev["observed"]["failed_attempts"]), 3)
        self.assertEqual(ev["observed"]["hit_evidence_ok"], 27)
        self.assertEqual(
            _check(checks, "e2e M1b <= M1a + 0.5 s")["status"], "PASS"
        )
        self.assertEqual(
            _check(checks, "no regression on S0/M1a")["status"], "PASS"
        )
        self.assertEqual(
            _check(checks, "P1 per handshake")["status"], "PASS"
        )
        self.assertFalse([c for c in checks if c["status"] == "FAIL"])

    def test_lan_26_of_30_fails(self) -> None:
        records = _lan_records(
            [{"hit": True, "emails": 1} for _ in range(26)], n_fail=4
        )
        checks = _criteria("LAN", records, formal=True)
        em = _check(checks, "M1b emails==1")
        self.assertIn(">= 27/30", em["check"])
        self.assertEqual(em["status"], "FAIL")
        self.assertEqual(em["observed"]["n_one_ok"], 26)
        self.assertEqual(_check(checks, "M1b success")["status"], "FAIL")
        ev = _check(checks, "M1b evidence >= ")
        self.assertEqual(ev["status"], "FAIL")
        self.assertEqual(ev["observed"]["evidence_both"], 26)
        self.assertEqual(len(ev["observed"]["missing"]), 4)

    def test_lan_emails_1_26_of_30_fails_even_when_success_ok(self) -> None:
        # 30/30 succeed, but only 26 have emails_sent==1 (4 fallbacks = 2 emails).
        specs = [{"hit": True, "emails": 1} for _ in range(26)] + [
            {"fallback": True, "hit": False, "emails": 2, "e2e": 0.30, "p1": 2}
            for _ in range(4)
        ]
        checks = _criteria("LAN", _lan_records(specs), formal=True)
        self.assertEqual(_check(checks, "M1b emails==1")["status"], "FAIL")
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")
        self.assertEqual(_check(checks, "M1b evidence >= ")["status"], "PASS")

    def test_lan_evidence_27_of_30_passes_26_of_30_fails(self) -> None:
        records = _lan_records([{"hit": True, "emails": 1} for _ in range(30)])
        pcap_rows = {r["run_id"]: _fake_pcap(r) for r in records}
        base_evidence = [
            az._m1b_round_evidence("LAN", r, pcap_rows[r["run_id"]])
            for r in records
            if r["arm"] == "M1b_one_delivery"
        ]
        self.assertEqual(len(base_evidence), 30)
        self.assertTrue(all(e["both"] for e in base_evidence))
        # 27/30 evidence -> PASS (3 rounds missing evidence listed).
        ev_27 = [dict(e) for e in base_evidence]
        for e in ev_27[-3:]:
            e["both"] = False
        checks = _criteria(
            "LAN", records, formal=True, pcap_rows=pcap_rows, evidence=ev_27
        )
        ev = _check(checks, "M1b evidence >= ")
        self.assertEqual(ev["status"], "PASS")
        self.assertEqual(ev["observed"]["evidence_both"], 27)
        self.assertEqual(len(ev["observed"]["missing"]), 3)
        self.assertTrue(all(e["ok"] is True for e in ev["observed"]["missing"]))
        # 26/30 evidence -> FAIL.
        ev_26 = [dict(e) for e in base_evidence]
        for e in ev_26[-4:]:
            e["both"] = False
        checks = _criteria(
            "LAN", records, formal=True, pcap_rows=pcap_rows, evidence=ev_26
        )
        ev = _check(checks, "M1b evidence >= ")
        self.assertEqual(ev["status"], "FAIL")
        self.assertEqual(ev["observed"]["evidence_both"], 26)
        self.assertEqual(len(ev["observed"]["missing"]), 4)

    def test_lan_p1_fallback_high_is_excluded_hit_high_fails(self) -> None:
        # 29 hits p1=2 + 1 fallback p1=25 (even with early_used=True):
        # fallback P1 must be reported separately and must not fail P1<20.
        specs = [{"hit": True, "emails": 1} for _ in range(29)] + [
            {
                "fallback": True,
                "hit": False,
                "emails": 2,
                "e2e": 0.30,
                "p1": 25,
                "early_used": True,
            }
        ]
        checks = _criteria("LAN", _lan_records(specs), formal=True)
        p1 = _check(checks, "P1 per handshake")
        self.assertEqual(p1["status"], "PASS")
        self.assertEqual(p1["observed"]["m1b_fallback_excluded"], 1)
        self.assertEqual(p1["observed"]["max_p1_per_round"], 2)
        fb_p1 = _check(checks, "M1b fallback P1")
        self.assertEqual(fb_p1["status"], "INFO")
        self.assertEqual(fb_p1["observed"]["p1_fallback"]["max"], 25)
        self.assertEqual(fb_p1["observed"]["per_round"][0]["p1"], 25)
        # A hit row with P1=21 fails the hit/early P1 check.
        specs[0] = {"hit": True, "emails": 1, "p1": 21}
        checks = _criteria("LAN", _lan_records(specs), formal=True)
        p1 = _check(checks, "P1 per handshake")
        self.assertEqual(p1["status"], "FAIL")
        self.assertEqual(p1["observed"]["max_p1_per_round"], 21)
        self.assertEqual(p1["observed"]["rounds_over_20"], 1)


# ---------------------------------------------------------------------------
# real_lan formal
# ---------------------------------------------------------------------------
class TestFormalRealLan(unittest.TestCase):
    def test_real_lan_18_of_20_passes(self) -> None:
        records = _real_lan_records(
            [{"hit": True, "emails": 1, "e2e": 2.0} for _ in range(18)],
            n_fail=2,
        )
        checks = _criteria("LAN_real_mail", records, formal=True)
        em = _check(checks, "M1b emails==1")
        self.assertIn(">= 18/20", em["check"])
        self.assertEqual(em["status"], "PASS")
        self.assertEqual(em["observed"]["threshold"], 18)
        su = _check(checks, "M1b success")
        self.assertIn(">= 18/20", su["check"])
        self.assertEqual(su["status"], "PASS")
        ev = _check(checks, "M1b evidence >= ")
        self.assertEqual(ev["status"], "PASS")
        self.assertEqual(ev["observed"]["evidence_both"], 18)
        saving = _check(checks, "M1b median e2e <= S0 median - 1.0 s")
        self.assertEqual(saving["status"], "PASS")
        self.assertEqual(saving["observed"]["saving_s"], 8.0)
        self.assertFalse([c for c in checks if c["status"] == "FAIL"])
        # fallback report is always emitted for formal real_lan (n=0 here)
        fb = _check(checks, "M1b fallback rounds")
        self.assertEqual(fb["status"], "INFO")
        self.assertEqual(fb["observed"]["fallback_n"], 0)

    def test_real_lan_17_of_20_fails(self) -> None:
        records = _real_lan_records(
            [{"hit": True, "emails": 1, "e2e": 2.0} for _ in range(17)],
            n_fail=3,
        )
        checks = _criteria("LAN_real_mail", records, formal=True)
        self.assertEqual(_check(checks, "M1b emails==1")["status"], "FAIL")
        self.assertEqual(_check(checks, "M1b success")["status"], "FAIL")
        self.assertEqual(_check(checks, "M1b evidence >= ")["status"], "FAIL")
        # saving criterion is unaffected by the 3 failures (ok-only median)
        self.assertEqual(
            _check(checks, "M1b median e2e <= S0 median - 1.0 s")["status"], "PASS"
        )

    def test_real_lan_fallback_rounds_reported(self) -> None:
        specs = [{"hit": True, "emails": 1, "e2e": 2.0} for _ in range(18)] + [
            {"fallback": True, "hit": False, "emails": 2, "e2e": 5.0, "p1": 10},
            {"fallback": True, "hit": False, "emails": 2, "e2e": 5.2, "p1": 10},
        ]
        checks = _criteria("LAN_real_mail", _real_lan_records(specs), formal=True)
        fb = _check(checks, "M1b fallback rounds")
        self.assertEqual(fb["status"], "INFO")
        self.assertEqual(fb["observed"]["fallback_n"], 2)
        self.assertEqual(fb["observed"]["fallback_n_ok"], 2)
        self.assertAlmostEqual(fb["observed"]["fallback_p50"], 5.1)
        self.assertAlmostEqual(fb["observed"]["s0_ref_p50"], 10.0)
        self.assertAlmostEqual(fb["observed"]["fallback_minus_s0_s"], -4.9)
        self.assertEqual(len(fb["observed"]["per_round"]), 2)
        self.assertEqual(
            _check(checks, "M1b evidence >= ")["status"], "PASS"
        )
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")


# ---------------------------------------------------------------------------
# home formal
# ---------------------------------------------------------------------------
class TestFormalHome(unittest.TestCase):
    def test_home_11_of_12_passes(self) -> None:
        records = _home_records(fallback_ok=True, n_hits=10, n_fail=1)
        self.assertEqual(len(records), 12)
        checks = _criteria(
            "home_to_cloud_fallback",
            records,
            formal=True,
            s0_ref_rows=_home_s0_ref(),
        )
        su = _check(checks, "M1b success")
        self.assertIn(">= 11/12", su["check"])
        self.assertEqual(su["status"], "PASS")
        self.assertEqual(su["observed"]["threshold"], 11)
        ev = _check(checks, "M1b evidence >= ")
        self.assertIn(">= 11/12", ev["check"])
        self.assertEqual(ev["status"], "PASS")
        self.assertEqual(ev["observed"]["evidence_both"], 11)
        fb = _check(checks, "fallback median e2e <= S0(T01 home) + 1.5 s")
        self.assertEqual(fb["status"], "PASS")
        self.assertEqual(fb["observed"]["fallback_n"], 1)
        self.assertEqual(fb["observed"]["fallback_n_ok"], 1)
        self.assertAlmostEqual(fb["observed"]["fallback_p50"], 11.0)
        self.assertAlmostEqual(fb["observed"]["s0_ref_p50"], 10.955)
        self.assertAlmostEqual(fb["observed"]["threshold_s"], 12.455)
        # cold/warm split and split INFO are report-only (no >=90% fallback rule)
        split = _check(checks, "M1b hit/fallback split")
        self.assertEqual(split["status"], "INFO")
        self.assertIn("no >=90% fallback hard criterion", split["check"])
        cold = _check(checks, "cold/warm NAT split")
        self.assertEqual(cold["status"], "INFO")
        self.assertTrue(cold["observed"]["round0_fallback"])
        self.assertEqual(cold["observed"]["later_round_hits"], 10)
        # fallback P1=104 excluded from hit/early P1<20 and reported separately
        p1 = _check(checks, "P1 per handshake")
        self.assertEqual(p1["status"], "PASS")
        self.assertEqual(p1["observed"]["m1b_fallback_excluded"], 1)
        self.assertEqual(p1["observed"]["max_p1_per_round"], 10)
        self.assertEqual(_check(checks, "M1b fallback P1")["status"], "INFO")
        self.assertFalse([c for c in checks if c["status"] == "FAIL"])

    def test_home_10_of_12_fails(self) -> None:
        records = _home_records(fallback_ok=True, n_hits=9, n_fail=2)
        self.assertEqual(len(records), 12)
        checks = _criteria(
            "home_to_cloud_fallback",
            records,
            formal=True,
            s0_ref_rows=_home_s0_ref(),
        )
        self.assertEqual(_check(checks, "M1b success")["status"], "FAIL")
        self.assertEqual(_check(checks, "M1b evidence >= ")["status"], "FAIL")
        self.assertEqual(
            _check(checks, "fallback median e2e <= S0(T01 home) + 1.5 s")["status"],
            "PASS",
        )

    def test_home_fallback_e2e_threshold(self) -> None:
        records = _home_records(fallback_ok=True, fallback_e2e=12.6, n_hits=11)
        checks = _criteria(
            "home_to_cloud_fallback",
            records,
            formal=True,
            s0_ref_rows=_home_s0_ref(),
        )
        fb = _check(checks, "fallback median e2e <= S0(T01 home) + 1.5 s")
        self.assertEqual(fb["status"], "FAIL")
        self.assertEqual(fb["observed"]["rounds_over_threshold"], 1)
        self.assertAlmostEqual(fb["observed"]["max_delta_s"], 12.6 - 10.955, places=3)
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")

    def test_home_failed_fallback_fails_fallback_criterion(self) -> None:
        records = _home_records(failed_fallback=True, n_hits=11)
        self.assertEqual(len(records), 12)
        checks = _criteria(
            "home_to_cloud_fallback",
            records,
            formal=True,
            s0_ref_rows=_home_s0_ref(),
        )
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")
        self.assertEqual(_check(checks, "M1b evidence >= ")["status"], "PASS")
        fb = _check(checks, "fallback median e2e <= S0(T01 home) + 1.5 s")
        self.assertEqual(fb["status"], "FAIL")
        self.assertEqual(fb["observed"]["fallback_n"], 1)
        self.assertEqual(fb["observed"]["fallback_n_ok"], 0)
        self.assertEqual(len(fb["observed"]["failed_fallback_rounds"]), 1)


# ---------------------------------------------------------------------------
# cloud formal (F1 + F3)
# ---------------------------------------------------------------------------
class TestFormalCloud(unittest.TestCase):
    def test_cloud_pass_emails_info_and_no_6s_threshold(self) -> None:
        # 6 hits + 5 fallbacks + 1 non-E_MSG failure -> 11/12 ok, emails=1 = 6/12.
        records = _cloud_records(
            n_hit=6,
            fallback_e2e=(10.5, 10.5, 10.5, 10.5, 10.5),
            fallback_grace=(1.5, 1.5, 1.5, 1.5, 1.5),
            n_fail=1,
            fail_error="E_QUIC",
        )
        self.assertEqual(len(records), 12)
        checks = _criteria(
            "cloud_to_home", records, formal=True, s0_ref_rows=_cloud_s0_ref()
        )
        self.assertFalse([c for c in checks if c["status"] == "FAIL"])
        # 0 E_MSG_TIMEOUT
        emsg = _check(checks, "0 M1b E_MSG_TIMEOUT")
        self.assertEqual(emsg["status"], "PASS")
        self.assertEqual(emsg["observed"]["e_msg_timeout_rounds"], 0)
        # emails=1 is report-only INFO even at 6/12 (50%, below T04 H2 75%)
        em = _check(checks, "M1b emails==1")
        self.assertEqual(em["status"], "INFO")
        self.assertEqual(em["observed"]["n_one_ok"], 6)
        self.assertEqual(em["observed"]["n_total"], 12)
        self.assertAlmostEqual(em["observed"]["rate_all"], 0.5)
        # success / evidence 11/12
        su = _check(checks, "M1b success")
        self.assertIn(">= 11/12", su["check"])
        self.assertEqual(su["status"], "PASS")
        ev = _check(checks, "M1b evidence >= ")
        self.assertIn(">= 11/12", ev["check"])
        self.assertEqual(ev["status"], "PASS")
        self.assertEqual(ev["observed"]["evidence_both"], 11)
        # F3 fallback e2e (p50 10.5 <= 9.0 + 2.0)
        f3 = _check(checks, "F3 fallback e2e")
        self.assertEqual(f3["status"], "PASS")
        obs = f3["observed"]
        self.assertTrue(obs["exercised"])
        self.assertEqual(obs["fallback_n"], 5)
        self.assertEqual(obs["fallback_n_ok"], 5)
        self.assertAlmostEqual(obs["fallback_p50"], 10.5)
        self.assertAlmostEqual(obs["s0_ref_p50"], 9.0)
        self.assertAlmostEqual(obs["grace_effective_p50"], 1.5)
        self.assertAlmostEqual(obs["allowance_s"], 2.0)
        self.assertAlmostEqual(obs["threshold_s"], 11.0)
        self.assertEqual(obs["rounds_over_threshold"], 0)
        self.assertAlmostEqual(obs["max_delta_s"], 1.5)
        # e2e report-only INFO: e2e > 6.0 s does not fail (no 6.0 s threshold)
        e2e = _check(checks, "e2e vs S0 reference")
        self.assertEqual(e2e["status"], "INFO")
        self.assertIn("no 6.0 s e2e threshold", e2e["check"])
        self.assertAlmostEqual(e2e["observed"]["m1b_p50"], 7.2)
        # P1: fallback rows with p1=21 are excluded; hit rows p1=6 pass.
        p1 = _check(checks, "P1 per handshake")
        self.assertEqual(p1["status"], "PASS")
        self.assertEqual(p1["observed"]["m1b_fallback_excluded"], 5)
        self.assertEqual(p1["observed"]["max_p1_per_round"], 6)
        fb_p1 = _check(checks, "M1b fallback P1")
        self.assertEqual(fb_p1["status"], "INFO")
        self.assertEqual(fb_p1["observed"]["p1_fallback"]["max"], 21)

    def test_cloud_e_msg_timeout_fails(self) -> None:
        records = _cloud_records(
            n_hit=6,
            fallback_e2e=(10.5, 10.5, 10.5, 10.5, 10.5),
            fallback_grace=(1.5, 1.5, 1.5, 1.5, 1.5),
            n_fail=1,
            fail_error="E_MSG_TIMEOUT",
        )
        checks = _criteria(
            "cloud_to_home", records, formal=True, s0_ref_rows=_cloud_s0_ref()
        )
        emsg = _check(checks, "0 M1b E_MSG_TIMEOUT")
        self.assertEqual(emsg["status"], "FAIL")
        self.assertEqual(emsg["observed"]["e_msg_timeout_rounds"], 1)
        self.assertEqual(
            emsg["observed"]["bad_rounds"][0]["error_code"], "E_MSG_TIMEOUT"
        )
        self.assertEqual(
            emsg["observed"]["error_code_counts"], {"E_MSG_TIMEOUT": 1}
        )
        # success / evidence still 11/12 PASS; F3 PASS
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")
        self.assertEqual(_check(checks, "M1b evidence >= ")["status"], "PASS")
        self.assertEqual(_check(checks, "F3 fallback e2e")["status"], "PASS")

    def test_cloud_success_10_of_12_fails(self) -> None:
        records = _cloud_records(
            n_hit=8,
            fallback_e2e=(10.5, 10.5),
            fallback_grace=(1.5, 1.5),
            n_fail=2,
            fail_error="E_QUIC",
        )
        self.assertEqual(len(records), 12)
        checks = _criteria(
            "cloud_to_home", records, formal=True, s0_ref_rows=_cloud_s0_ref()
        )
        self.assertEqual(_check(checks, "0 M1b E_MSG_TIMEOUT")["status"], "PASS")
        su = _check(checks, "M1b success")
        self.assertIn(">= 11/12", su["check"])
        self.assertEqual(su["status"], "FAIL")
        self.assertEqual(su["observed"]["n_ok"], 10)
        ev = _check(checks, "M1b evidence >= ")
        self.assertEqual(ev["status"], "FAIL")
        self.assertEqual(ev["observed"]["evidence_both"], 10)
        self.assertEqual(_check(checks, "F3 fallback e2e")["status"], "PASS")

    def _f3(self, records: list[dict], s0_ref: list[dict] | None = None) -> dict:
        checks = _criteria(
            "cloud_to_home",
            records,
            formal=True,
            s0_ref_rows=_cloud_s0_ref() if s0_ref is None else s0_ref,
        )
        return _check(checks, "F3 fallback e2e")

    def test_f3_pass_and_per_round_over_limit(self) -> None:
        # grace 1.5 -> max(1.5,1.5)+0.5 = 2.0 -> threshold 9.0+2.0 = 11.0
        f3 = self._f3(
            _cloud_records(
                n_hit=10, fallback_e2e=(10.8, 11.0), fallback_grace=(1.5, 1.5)
            )
        )
        self.assertEqual(f3["status"], "PASS")
        obs = f3["observed"]
        self.assertAlmostEqual(obs["fallback_p50"], 10.9)
        self.assertAlmostEqual(obs["threshold_s"], 11.0)
        self.assertEqual(obs["rounds_over_threshold"], 0)
        self.assertAlmostEqual(obs["max_delta_s"], 2.0)
        self.assertEqual(len(obs["per_round"]), 2)
        # p50 above threshold -> FAIL, both fallback rounds over allowance
        f3 = self._f3(
            _cloud_records(
                n_hit=10, fallback_e2e=(11.2, 11.4), fallback_grace=(1.5, 1.5)
            )
        )
        self.assertEqual(f3["status"], "FAIL")
        obs = f3["observed"]
        self.assertAlmostEqual(obs["fallback_p50"], 11.3)
        self.assertEqual(obs["rounds_over_threshold"], 2)
        self.assertAlmostEqual(obs["max_delta_s"], 2.4)
        self.assertFalse(obs["fallback_p50_within_threshold"])
        self.assertAlmostEqual(obs["fallback_minus_s0_s"], 2.3)

    def test_f3_grace_2_5_raises_allowance(self) -> None:
        # fallback p50 11.9: grace 1.5 -> threshold 11.0 FAIL; grace 2.5 -> 12.0 PASS.
        fail = self._f3(
            _cloud_records(
                n_hit=10, fallback_e2e=(11.8, 12.0), fallback_grace=(1.5, 1.5)
            )
        )
        self.assertEqual(fail["status"], "FAIL")
        self.assertAlmostEqual(fail["observed"]["allowance_s"], 2.0)
        passed = self._f3(
            _cloud_records(
                n_hit=10, fallback_e2e=(11.8, 12.0), fallback_grace=(2.5, 2.5)
            )
        )
        self.assertEqual(passed["status"], "PASS")
        obs = passed["observed"]
        self.assertAlmostEqual(obs["grace_effective_p50"], 2.5)
        self.assertAlmostEqual(obs["allowance_s"], 3.0)
        self.assertAlmostEqual(obs["threshold_s"], 12.0)
        self.assertEqual(obs["rounds_over_threshold"], 0)
        self.assertAlmostEqual(obs["max_delta_s"], 3.0)

    def test_f3_missing_grace_defaults_to_1_5(self) -> None:
        # grace_effective_s missing -> 1.5 -> allowance 2.0, threshold 11.0.
        passed = self._f3(
            _cloud_records(
                n_hit=10, fallback_e2e=(10.8, 11.0), fallback_grace=(None, None)
            )
        )
        self.assertEqual(passed["status"], "PASS")
        self.assertTrue(passed["observed"]["grace_default_used"])
        self.assertAlmostEqual(passed["observed"]["grace_effective_p50"], 1.5)
        self.assertAlmostEqual(passed["observed"]["allowance_s"], 2.0)
        failed = self._f3(
            _cloud_records(
                n_hit=10, fallback_e2e=(11.2, 11.4), fallback_grace=(None, None)
            )
        )
        self.assertEqual(failed["status"], "FAIL")
        self.assertAlmostEqual(failed["observed"]["threshold_s"], 11.0)
        self.assertEqual(failed["observed"]["rounds_over_threshold"], 2)

    def test_f3_in_data_s0_preferred_over_t01_ref(self) -> None:
        # In-data S0 p50 = 9.0 (T04 S0 when merged) vs T01 ref p50 = 8.0.
        # fallback p50 10.5: 10.5 <= 11.0 (in-data) PASS, > 10.0 (T01) FAIL.
        records = _cloud_s0_ref() + _cloud_records(
            n_hit=10, fallback_e2e=(10.5, 10.5), fallback_grace=(1.5, 1.5)
        )
        t01_ref = _cloud_s0_ref([7.8, 7.9, 7.95, 8.0, 8.0, 8.05, 8.1, 8.2])
        checks = _criteria(
            "cloud_to_home", records, formal=True, s0_ref_rows=t01_ref
        )
        f3 = _check(checks, "F3 fallback e2e")
        self.assertEqual(f3["status"], "PASS")
        obs = f3["observed"]
        self.assertIn("in-data S0", obs["s0_ref_source"])
        self.assertEqual(obs["s0_ref_n"], 8)
        self.assertAlmostEqual(obs["s0_ref_p50"], 9.0)
        self.assertAlmostEqual(obs["threshold_s"], 11.0)
        # sanity: using the T01 ref would have failed
        compare_ref = _criteria(
            "cloud_to_home",
            _cloud_records(
                n_hit=10, fallback_e2e=(10.5, 10.5), fallback_grace=(1.5, 1.5)
            ),
            formal=True,
            s0_ref_rows=t01_ref,
        )
        self.assertEqual(_check(compare_ref, "F3 fallback e2e")["status"], "FAIL")

    def test_f3_failed_fallback_fails_and_is_listed(self) -> None:
        # ok fallback p50 within threshold, but a second fallback failed:
        # fallback_n_ok != fallback_n must FAIL and list the failed round.
        records = _cloud_records(
            n_hit=10,
            fallback_e2e=(10.0,),
            fallback_grace=(1.5,),
            failed_fallback=True,
            fail_error="E_QUIC",
        )
        self.assertEqual(len(records), 12)
        checks = _criteria(
            "cloud_to_home", records, formal=True, s0_ref_rows=_cloud_s0_ref()
        )
        f3 = _check(checks, "F3 fallback e2e")
        self.assertEqual(f3["status"], "FAIL")
        obs = f3["observed"]
        self.assertEqual(obs["fallback_n"], 2)
        self.assertEqual(obs["fallback_n_ok"], 1)
        self.assertTrue(obs["fallback_p50_within_threshold"])
        self.assertEqual(len(obs["failed_fallback_rounds"]), 1)
        self.assertEqual(obs["failed_fallback_rounds"][0]["error_code"], "E_QUIC")
        self.assertEqual(len(obs["per_round"]), 2)
        # single failure still passes 11/12 success/evidence; E_MSG=0 passes.
        self.assertEqual(_check(checks, "M1b success")["status"], "PASS")
        self.assertEqual(_check(checks, "M1b evidence >= ")["status"], "PASS")
        self.assertEqual(_check(checks, "0 M1b E_MSG_TIMEOUT")["status"], "PASS")

    def test_f3_not_exercised_info(self) -> None:
        records = _cloud_records(n_hit=12, fallback_e2e=(), fallback_grace=())
        checks = _criteria(
            "cloud_to_home", records, formal=True, s0_ref_rows=_cloud_s0_ref()
        )
        f3 = _check(checks, "F3 fallback e2e")
        self.assertEqual(f3["status"], "INFO")
        self.assertFalse(f3["observed"]["exercised"])
        self.assertEqual(f3["observed"]["fallback_n"], 0)
        self.assertIn("NOT_EXERCISED", f3["observed"]["note"])
        self.assertFalse([c for c in checks if c["status"] == "FAIL"])


# ---------------------------------------------------------------------------
# global criteria + budget (end-to-end analyze_t02 / CLI)
# ---------------------------------------------------------------------------
class TestFormalGlobalAndBudget(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="t02-formal-test-")
        self.tmp = Path(self._tmp.name)
        self.cloud_ref = self.tmp / "t01_cloud_ref.jsonl"
        self.home_ref = self.tmp / "t01_home_ref.jsonl"
        _write_jsonl(self.cloud_ref, _cloud_s0_ref())
        _write_jsonl(self.home_ref, _home_s0_ref())
        self._patches = [
            patch.object(az, "SCHEMA_PATH", self.tmp / "no_schema.json")
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _analyze(
        self,
        records: list[dict],
        *,
        formal: bool,
        prefix: str,
        name: str = "data",
        cloud_ref: Path | None = None,
    ) -> dict:
        data = self.tmp / f"{name}.jsonl"
        _write_jsonl(data, records)
        out = self.tmp / f"out-{prefix}"
        with patch.object(
            az, "validate_pcap_round", side_effect=lambda raw_dir, rec: _fake_pcap(rec)
        ):
            return az.analyze_t02(
                [data],
                out,
                None,
                prefix,
                t01_home_ref=self.home_ref,
                t01_cloud_ref=cloud_ref or self.cloud_ref,
                t01_probe=self.tmp / "no_probe.json",
                boot=64,
                do_pcap=True,
                formal=formal,
            )

    def test_formal_vs_legacy_meta_budget_and_criteria(self) -> None:
        records = _cloud_records(
            n_hit=10, fallback_e2e=(10.8, 11.0), fallback_grace=(1.5, 1.5)
        )
        self.assertEqual(len(records), 12)
        t02_real = sum(int(r["counters"]["emails_sent"]) for r in records)
        self.assertEqual(t02_real, 14)
        formal = self._analyze(records, formal=True, prefix="formal")
        legacy = self._analyze(records, formal=False, prefix="legacy")
        # --- formal meta / budget ---
        fm = formal["meta"]
        self.assertEqual(fm["analysis_mode"], "formal")
        self.assertEqual(fm["budget"]["prior_real_emails"], 150)
        self.assertEqual(fm["budget"]["cap_real_emails"], 300)
        self.assertEqual(fm["budget"]["retired_legacy_cap"], 160)
        self.assertEqual(fm["budget"]["prior_breakdown"]["old_t01_real_emails"], 121)
        self.assertEqual(fm["budget"]["prior_breakdown"]["old_t02_real_emails"], 29)
        self.assertEqual(fm["budget"]["t02_formal_real_emails"], 14)
        self.assertEqual(fm["budget"]["total_real_emails"], 164)
        acc = fm["real_email_accounting"]
        self.assertEqual(acc["prior_real_emails"], 150)
        self.assertEqual(acc["t02_real_emails"], 14)
        self.assertEqual(acc["total_real_emails"], 164)
        self.assertEqual(acc["budget_cap"], 300)
        self.assertEqual(acc["budget_prior"], 150)
        budget = _check(formal["criteria"], "真实邮件预算记账")
        self.assertEqual(budget["status"], "PASS")
        self.assertEqual(budget["observed"]["budget_cap"], 300)
        self.assertEqual(budget["observed"]["total_real_emails"], 164)
        self.assertEqual(budget["observed"]["prior_real_emails"], 150)
        self.assertEqual(budget["observed"]["t02_formal_real_emails"], 14)
        # formal criteria: all PASS/INFO (F1/F3 on all-ok 12-round data)
        self.assertFalse([c for c in formal["criteria"] if c["status"] == "FAIL"])
        self.assertEqual(
            _check(formal["criteria"], "F3 fallback e2e")["status"], "PASS"
        )
        # --- legacy meta / budget unchanged ---
        lm = legacy["meta"]
        self.assertNotIn("analysis_mode", lm)
        self.assertNotIn("budget", lm)
        lacc = lm["real_email_accounting"]
        self.assertEqual(lacc["t01_real_emails"], 121)
        self.assertEqual(lacc["t02_real_emails"], 14)
        self.assertEqual(lacc["total_real_emails"], 135)
        self.assertEqual(lacc["budget_cap"], 160)
        lbudget = _check(legacy["criteria"], "真实邮件预算记账")
        self.assertIn("T01+T02", lbudget["check"])
        self.assertEqual(lbudget["observed"]["budget_cap"], 160)
        self.assertEqual(lbudget["observed"]["total_real_emails"], 135)
        # legacy cloud emails=1 check is PASS/FAIL (10/12 < ceil(10.8)=11 -> FAIL);
        # formal turns it into INFO report-only.
        leg_em = _check(legacy["criteria"], "M1b emails==1")
        self.assertEqual(leg_em["status"], "FAIL")
        self.assertEqual(
            _check(formal["criteria"], "M1b emails==1")["status"], "INFO"
        )
        # legacy P1 checks include early_but_fallback p1=21 -> FAIL; formal excludes it.
        self.assertEqual(
            _check(legacy["criteria"], "M1b/early 轮 P1")["status"], "FAIL"
        )
        self.assertEqual(
            _check(formal["criteria"], "M1b/early 轮 P1")["status"], "PASS"
        )
        self.assertEqual(
            _check(legacy["criteria"], "P1 per handshake")["status"], "FAIL"
        )
        self.assertEqual(
            _check(formal["criteria"], "P1 per handshake")["status"], "PASS"
        )

    def test_formal_budget_cap_300_boundary(self) -> None:
        # cloud M1b 2 real emails per attempt: 75 -> 150 + 150 = 300 PASS;
        # 76 -> 150 + 152 = 302 FAIL.
        pass_records = _cloud_records(
            n_hit=75, fallback_e2e=(), fallback_grace=(), hit_emails=2, hit_p1=2
        )
        self.assertEqual(sum(r["counters"]["emails_sent"] for r in pass_records), 150)
        summary = self._analyze(pass_records, formal=True, prefix="budget-pass", name="pass")
        budget = _check(summary["criteria"], "真实邮件预算记账")
        self.assertEqual(budget["status"], "PASS")
        self.assertEqual(budget["observed"]["total_real_emails"], 300)
        self.assertEqual(budget["observed"]["budget_cap"], 300)
        fail_records = _cloud_records(
            n_hit=76, fallback_e2e=(), fallback_grace=(), hit_emails=2, hit_p1=2
        )
        self.assertEqual(sum(r["counters"]["emails_sent"] for r in fail_records), 152)
        summary = self._analyze(fail_records, formal=True, prefix="budget-fail", name="fail")
        budget = _check(summary["criteria"], "真实邮件预算记账")
        self.assertEqual(budget["status"], "FAIL")
        self.assertEqual(budget["observed"]["total_real_emails"], 302)
        self.assertEqual(budget["observed"]["budget_cap"], 300)

    def test_t04_merge_uses_in_data_s0_for_f3(self) -> None:
        # T04-style merge: 8 in-data S0 (p50 9.0) + T02-formal cloud M1b 12
        # (fallback p50 10.5); T01 ref file has p50 8.0 (would make threshold 10.0
        # and FAIL).  In-data S0 must win -> threshold 11.0 -> PASS.
        records = _cloud_s0_ref() + _cloud_records(
            n_hit=10, fallback_e2e=(10.5, 10.5), fallback_grace=(1.5, 1.5)
        )
        self.assertEqual(len(records), 20)
        t01_ref_8 = self.tmp / "t01_cloud_ref_8.jsonl"
        _write_jsonl(
            t01_ref_8, _cloud_s0_ref([7.8, 7.9, 7.95, 8.0, 8.0, 8.05, 8.1, 8.2])
        )
        summary = self._analyze(
            records,
            formal=True,
            prefix="t04merge",
            name="t04merge",
            cloud_ref=t01_ref_8,
        )
        f3 = _check(summary["criteria"], "F3 fallback e2e")
        self.assertEqual(f3["status"], "PASS")
        self.assertIn("in-data S0", f3["observed"]["s0_ref_source"])
        self.assertEqual(f3["observed"]["s0_ref_n"], 8)
        self.assertAlmostEqual(f3["observed"]["s0_ref_p50"], 9.0)
        self.assertAlmostEqual(f3["observed"]["threshold_s"], 11.0)
        td = summary["topologies"]["cloud_to_home"]
        self.assertEqual(td["compare"]["s0_reference"]["source"], "T02")
        self.assertEqual(td["compare"]["s0_reference"]["n"], 8)
        self.assertEqual(_check(summary["criteria"], "M1b success")["status"], "PASS")
        self.assertEqual(summary["meta"]["analysis_mode"], "formal")

    def test_formal_global_p1_excludes_fallback_legacy_fails(self) -> None:
        # Old-style cloud shape: 2 hits + 1 early_but_fallback (p1=21) + 1 failed
        # early fallback (E_MSG_TIMEOUT).
        records = [
            _m1b_record("cloud_to_home", 0, hit=True, emails=1, e2e=7.2, early_used=True, p1=6),
            _m1b_record(
                "cloud_to_home",
                1,
                fallback=True,
                hit=False,
                emails=2,
                e2e=10.4,
                early_used=True,
                p1=21,
                grace_effective_s=0.8,
            ),
            _m1b_record("cloud_to_home", 2, hit=True, emails=1, e2e=7.3, early_used=True, p1=6),
            _m1b_record(
                "cloud_to_home",
                3,
                ok=False,
                fallback=True,
                hit=False,
                emails=2,
                e2e=10.1,
                early_used=True,
                p1=13,
                error_code="E_MSG_TIMEOUT",
            ),
        ]
        formal = self._analyze(records, formal=True, prefix="gpf", name="gpf")
        legacy = self._analyze(records, formal=False, prefix="gpl", name="gpl")
        # Legacy global and topology P1 include the fallback row (p1=21) -> FAIL.
        self.assertEqual(_check(legacy["criteria"], "M1b/early 轮 P1")["status"], "FAIL")
        self.assertEqual(_check(legacy["criteria"], "P1 per handshake")["status"], "FAIL")
        # Formal excludes M1b fallback rows -> P1 PASS, and lists the excluded row.
        gp1 = _check(formal["criteria"], "M1b/early 轮 P1")
        self.assertEqual(gp1["status"], "PASS")
        self.assertEqual(gp1["observed"]["m1b_fallback_excluded_count"], 1)
        self.assertEqual(
            gp1["observed"]["m1b_fallback_excluded"][0]["round"], 1
        )
        tp1 = _check(formal["criteria"], "P1 per handshake")
        self.assertEqual(tp1["status"], "PASS")
        self.assertEqual(tp1["observed"]["m1b_fallback_excluded"], 2)
        self.assertEqual(tp1["observed"]["max_p1_per_round"], 6)
        # Formal cloud checks: 0 E_MSG FAIL, success 3/4 FAIL, evidence 3/4 FAIL,
        # F3 FAIL (failed fallback), emails INFO. Legacy had legacy FAILs too.
        self.assertEqual(
            _check(formal["criteria"], "0 M1b E_MSG_TIMEOUT")["status"], "FAIL"
        )
        self.assertEqual(_check(formal["criteria"], "M1b success")["status"], "FAIL")
        self.assertEqual(_check(formal["criteria"], "M1b evidence >= ")["status"], "FAIL")
        f3 = _check(formal["criteria"], "F3 fallback e2e")
        self.assertEqual(f3["status"], "FAIL")
        self.assertEqual(f3["observed"]["fallback_n"], 2)
        self.assertEqual(f3["observed"]["fallback_n_ok"], 1)
        self.assertEqual(len(f3["observed"]["failed_fallback_rounds"]), 1)
        self.assertEqual(_check(formal["criteria"], "M1b emails==1")["status"], "INFO")

    def test_cli_t02_formal_end_to_end(self) -> None:
        records = _cloud_records(
            n_hit=10, fallback_e2e=(10.8, 11.0), fallback_grace=(1.5, 1.5)
        )
        data = self.tmp / "cli_cloud.jsonl"
        _write_jsonl(data, records)
        out = self.tmp / "cli_out"
        argv = [
            "--t02",
            "--t02-formal",
            "--data",
            str(data),
            "--raw-dir",
            str(self.tmp),
            "--derived-dir",
            str(out),
            "--out-prefix",
            "T02_m1b_formal_cli",
            "--t01-home-ref",
            str(self.home_ref),
            "--t01-cloud-ref",
            str(self.cloud_ref),
            "--probe-file",
            str(self.tmp / "no_probe.json"),
            "--boot",
            "64",
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(
            az, "validate_pcap_round", side_effect=lambda raw_dir, rec: _fake_pcap(rec)
        ), redirect_stdout(stdout), redirect_stderr(stderr):
            rc = az.main(argv)
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertIn("T02 mode=formal", stdout.getvalue())
        summary = json.loads((out / "T02_m1b_formal_cli_summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["meta"]["analysis_mode"], "formal")
        self.assertEqual(summary["meta"]["budget"]["prior_real_emails"], 150)
        self.assertEqual(summary["meta"]["budget"]["cap_real_emails"], 300)
        self.assertEqual(
            _check(summary["criteria"], "F3 fallback e2e")["status"], "PASS"
        )
        md = (out / "T02_m1b_formal_cli_summary.md").read_text(encoding="utf-8")
        self.assertIn("分析模式：**formal**", md)
        self.assertIn("新上限 300", md)
        self.assertIn("旧 160 上限已退役", md)
        # Same data without --t02-formal keeps legacy mode/meta.
        out_legacy = self.tmp / "cli_out_legacy"
        argv_legacy = [
            "--t02",
            "--data",
            str(data),
            "--raw-dir",
            str(self.tmp),
            "--derived-dir",
            str(out_legacy),
            "--out-prefix",
            "T02_m1b_legacy_cli",
            "--t01-home-ref",
            str(self.home_ref),
            "--t01-cloud-ref",
            str(self.cloud_ref),
            "--probe-file",
            str(self.tmp / "no_probe.json"),
            "--boot",
            "64",
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(
            az, "validate_pcap_round", side_effect=lambda raw_dir, rec: _fake_pcap(rec)
        ), redirect_stdout(stdout), redirect_stderr(stderr):
            rc = az.main(argv_legacy)
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertNotIn("T02 mode=formal", stdout.getvalue())
        legacy = json.loads(
            (out_legacy / "T02_m1b_legacy_cli_summary.json").read_text(encoding="utf-8")
        )
        self.assertNotIn("analysis_mode", legacy["meta"])
        self.assertEqual(legacy["meta"]["real_email_accounting"]["budget_cap"], 160)
        self.assertEqual(legacy["meta"]["real_email_accounting"]["total_real_emails"], 135)
        leg_md = (out_legacy / "T02_m1b_legacy_cli_summary.md").read_text(encoding="utf-8")
        self.assertNotIn("分析模式：**formal**", leg_md)


if __name__ == "__main__":
    unittest.main()
