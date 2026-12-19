"""Unit tests for experiments/b1/t04_role_analysis.py (T04 role reversal).

Synthetic fixtures only: no real data, no network, no Qt, no mailbox access.
Covers:
* reversal/favourable metrics + H1 support / refutation / boundary logic;
* H2 pass / fail / no-fallback / E_MSG_TIMEOUT / P1 thresholds;
* F3 formula PASS/FAIL, adaptive grace median and missing-grace default;
* budget accounting + row-count no-drop + schema missing rows retained;
* role_rounds derived fields and original-record preservation;
* deterministic output, missing-file/malformed-input errors, output protection;
* layered T02 §12.5 criteria (not overwriting T04 H2);
* time-block same-day flag vs observed dates;
* H3 old-vs-new decision table and non-extrapolation guards.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from experiments.b1 import t04_role_analysis as t04

TS_FAV = "2026-12-20T08:00:00Z"
TS_CLOUD = "2026-12-21T10:00:00Z"
TS_S0 = "2026-12-21T13:00:00Z"
TS_HOME = "2026-12-21T11:00:00Z"
TS_S0_NEXT_DAY = "2026-12-22T02:00:00Z"

FILENAMES = {
    "real_lan": "T02_m1b_rounds_formal_real_lan.jsonl",
    "cloud": "T02_m1b_rounds_formal_cloud.jsonl",
    "s0_addon": "T04_role_rounds_rev_S0_126to163_addon.jsonl",
    "home": "T02_m1b_rounds_formal_home.jsonl",
}


# ---------------------------------------------------------------------------
# synthetic record builders
# ---------------------------------------------------------------------------
def hit_spec(
    e2e: float | None = 6.5,
    *,
    p1: int = 2,
    ts: str = TS_CLOUD,
    grace: float = 1.5,
    hit_via: str = "p1_reply",
    ok: bool = True,
    error_code: str | None = None,
    failure_stage: str | None = None,
) -> dict:
    return {
        "kind": "m1b_hit",
        "ok": ok,
        "fallback": False,
        "hit": True,
        "hit_via": hit_via,
        "emails_a": 1,
        "emails_b": 0,
        "e2e": e2e,
        "p1": p1,
        "ts": ts,
        "grace": grace,
        "error_code": error_code,
        "failure_stage": failure_stage,
    }


def fallback_spec(
    e2e: float | None = 10.5,
    *,
    p1: int = 10,
    ts: str = TS_CLOUD,
    grace: float | None = 1.5,
    ok: bool = True,
    error_code: str | None = None,
    failure_stage: str | None = None,
    emails_b: int = 1,
    classification: str | None = None,
) -> dict:
    return {
        "kind": "m1b_fallback",
        "ok": ok,
        "fallback": True,
        "hit": False,
        "hit_via": "",
        "emails_a": 1,
        "emails_b": emails_b,
        "e2e": e2e,
        "p1": p1,
        "ts": ts,
        "grace": grace,
        "error_code": error_code,
        "failure_stage": failure_stage,
        "classification": classification
        if classification is not None
        else ("failed" if not ok else None),
    }


def s0_spec(
    e2e: float | None = 10.0,
    *,
    p1: int = 40,
    ts: str = TS_S0,
    ok: bool = True,
    error_code: str | None = None,
    failure_stage: str | None = None,
) -> dict:
    return {
        "kind": "s0",
        "ok": ok,
        "fallback": False,
        "hit": None,
        "hit_via": None,
        "emails_a": 1,
        "emails_b": 1,
        "e2e": e2e,
        "p1": p1,
        "ts": ts,
        "grace": None,
        "error_code": error_code,
        "failure_stage": failure_stage,
    }


def build_record(
    spec: dict,
    *,
    run_id: str,
    round_no: int,
    arm: str,
    topology: str,
    hop1: float | None = None,
    hop2: float | None = None,
    exp_id: str = "T02_M1b",
) -> dict:
    """Build a minimal schema-compatible record from a spec."""
    kind = spec["kind"]
    is_m1b = arm == "M1b_one_delivery"
    fallback = bool(spec.get("fallback")) if is_m1b else False
    hit = spec.get("hit") if is_m1b else None
    emails_a = spec.get("emails_a")
    emails_b = spec.get("emails_b")
    total = (
        (emails_a or 0) + (emails_b or 0)
        if (emails_a is not None or emails_b is not None)
        else None
    )
    classification = spec.get("classification")
    if is_m1b and classification is None:
        if not spec.get("ok"):
            classification = "failed"
        elif fallback:
            classification = "fallback_two"
        elif hit:
            classification = "hit_single"
    hit_via = spec.get("hit_via")
    watch = {
        "enabled": True,
        "matched": bool(fallback),
        "p1_before_b_mail": bool(fallback),
        "mta_b_saved_at": None,
    }
    m1b = None
    if is_m1b:
        m1b = {
            "hit": bool(hit),
            "fallback": bool(fallback),
            "classification": classification,
            "hit_via": hit_via or "",
            "quic_initial": hit_via == "quic_initial",
            "grace_effective_s": spec.get("grace"),
            "fallback_quic_initial": False,
            "probe_interval_s": 0.2,
            "emails_sent": total,
            "emails_sent_a": emails_a,
            "emails_sent_b": emails_b,
        }
    p1 = spec.get("p1")
    counters: dict = {
        "emails_sent": total,
        "emails_sent_a": emails_a,
        "emails_sent_b": emails_b,
    }
    if p1 is not None:
        counters.update({"p1_wire_est": p1, "p1_sent": p1, "p1_echoed": 0})
    error_code = spec.get("error_code")
    failure_stage = spec.get("failure_stage")
    derived: dict = {
        "e2e_quic_s": spec.get("e2e"),
        "hop1_s": hop1,
        "hop2_s": hop2,
        "watch": watch,
        "m1b": m1b,
        "errors": {
            "a": {"code": error_code, "stage": failure_stage, "error": None},
            "b": {"code": None, "stage": None, "error": None},
        },
    }
    return {
        "exp_id": exp_id,
        "round": round_no,
        "run_id": run_id,
        "arm": arm,
        "topology": topology,
        "role_a": "initiator",
        "role_b": "responder",
        "ts_utc": spec.get("ts"),
        "timestamps": {},
        "counters": counters,
        "ok": bool(spec.get("ok")),
        "error_code": error_code,
        "failure_stage": failure_stage,
        "fallback": fallback if is_m1b else False,
        "notes": "",
        "derived": derived,
    }


# ---------------------------------------------------------------------------
# test base
# ---------------------------------------------------------------------------
class T04RoleAnalysisTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._seq = 0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _next_id(self) -> int:
        self._seq += 1
        return self._seq

    # ---- source row builders ------------------------------------------------
    def _rows_for_source(
        self,
        source: str,
        specs: list[dict],
        *,
        ts_default: str,
    ) -> list[dict]:
        spec = t04.SOURCE_SPECS[source]
        rows: list[dict] = []
        for i, sp in enumerate(specs):
            sp = dict(sp)
            if sp.get("ts") is None:
                sp["ts"] = ts_default
            arm = spec.expected_arms
            arm_name = (
                "S0_serial"
                if sp.get("kind") == "s0"
                else "M1b_one_delivery"
            )
            topology = next(iter(spec.expected_topologies))
            if source == "real_lan":
                if sp.get("kind") == "s0":
                    hop1, hop2 = 1.0, 8.5
                elif sp.get("fallback"):
                    hop1, hop2 = 1.2, 8.5
                else:
                    hop1, hop2 = 1.2, None
            elif source == "cloud":
                if sp.get("fallback"):
                    hop1, hop2 = 6.2, 1.5
                else:
                    hop1, hop2 = 6.2, None
            elif source == "s0_addon":
                hop1, hop2 = 6.2, 1.8
            else:  # home
                if sp.get("fallback"):
                    hop1, hop2 = 1.2, 8.5
                else:
                    hop1, hop2 = 1.2, None
            run_id = f"r{i:03d}-{source}-{arm_name[:3]}-{self._next_id()}"
            rows.append(
                build_record(
                    sp,
                    run_id=run_id,
                    round_no=i,
                    arm=arm_name,
                    topology=topology,
                    hop1=hop1,
                    hop2=hop2,
                )
            )
        return rows

    def make_sources(
        self,
        *,
        fav_m1b: list[dict] | None = None,
        fav_s0: list[dict] | None = None,
        rev_m1b: list[dict] | None = None,
        rev_s0: list[dict] | None = None,
        home: list[dict] | None = None,
        include_home: bool = True,
        ts_cloud: str = TS_CLOUD,
        ts_s0: str = TS_S0,
        ts_fav: str = TS_FAV,
        ts_home: str = TS_HOME,
    ) -> dict[str, list[dict]]:
        if fav_m1b is None:
            fav_m1b = [hit_spec(1.5, ts=ts_fav) for _ in range(20)]
        if fav_s0 is None:
            fav_s0 = [s0_spec(10.0, ts=ts_fav) for _ in range(10)]
        if rev_m1b is None:
            rev_m1b = [hit_spec(6.5, ts=ts_cloud) for _ in range(12)]
        if rev_s0 is None:
            rev_s0 = [s0_spec(10.0, ts=ts_s0) for _ in range(8)]
        if home is None:
            home = [hit_spec(2.5, ts=ts_home) for _ in range(12)]
        sources: dict[str, list[dict]] = {
            "real_lan": self._rows_for_source(
                "real_lan", fav_s0 + fav_m1b, ts_default=ts_fav
            ),
            "cloud": self._rows_for_source(
                "cloud", rev_m1b, ts_default=ts_cloud
            ),
            "s0_addon": self._rows_for_source(
                "s0_addon", rev_s0, ts_default=ts_s0
            ),
        }
        if include_home:
            sources["home"] = self._rows_for_source(
                "home", home, ts_default=ts_home
            )
        return sources

    # ---- file + CLI helpers -------------------------------------------------
    def write_sources(
        self,
        sources: dict[str, list[dict]],
        *,
        subdir: str | None = None,
    ) -> dict[str, Path]:
        base = self.tmp / (subdir or f"in-{self._next_id()}")
        base.mkdir(parents=True, exist_ok=True)
        paths: dict[str, Path] = {}
        for key, rows in sources.items():
            path = base / FILENAMES[key]
            path.write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
                encoding="utf-8",
            )
            paths[key] = path
        return paths

    def run_cli(
        self,
        paths: dict[str, Path],
        *,
        out_sub: str | None = None,
        prefix: str = "T04_role_summary",
        include_home: bool | None = None,
        boot: int = 100,
        seed: int = 20261220,
        prior_real: int = 150,
        cap: int = 300,
        extra: list[str] | None = None,
    ) -> dict:
        out_sub = out_sub or f"out-{self._next_id()}"
        out_dir = self.tmp / "derived" / out_sub
        out_data = self.tmp / "data" / out_sub / "role_rounds.jsonl"
        args = [
            "--real-lan",
            str(paths["real_lan"]),
            "--cloud",
            str(paths["cloud"]),
            "--s0-addon",
            str(paths["s0_addon"]),
            "--out-data",
            str(out_data),
            "--out-dir",
            str(out_dir),
            "--prefix",
            prefix,
            "--seed",
            str(seed),
            "--boot",
            str(boot),
            "--prior-real",
            str(prior_real),
            "--cap",
            str(cap),
        ]
        use_home = ("home" in paths) if include_home is None else bool(include_home)
        if use_home and "home" in paths:
            args += ["--home", str(paths["home"])]
        if extra:
            args += list(extra)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = t04.main(args)
        result: dict = {
            "rc": rc,
            "stdout": out_buf.getvalue(),
            "stderr": err_buf.getvalue(),
            "out_dir": out_dir,
            "out_data": out_data,
            "json_path": out_dir / f"{prefix}.json",
            "md_path": out_dir / f"{prefix}.md",
            "meta_path": out_dir / "role_rounds_meta.json",
        }
        if result["json_path"].is_file():
            result["summary"] = json.loads(result["json_path"].read_text(encoding="utf-8"))
        if result["md_path"].is_file():
            result["md"] = result["md_path"].read_text(encoding="utf-8")
        if result["meta_path"].is_file():
            result["meta"] = json.loads(result["meta_path"].read_text(encoding="utf-8"))
        if result["out_data"].is_file():
            result["role_text"] = result["out_data"].read_text(encoding="utf-8")
            result["role_rows"] = [
                json.loads(line)
                for line in result["role_text"].splitlines()
                if line.strip()
            ]
        return result

    def baseline(self, **kwargs) -> dict:
        sources = self.make_sources(**kwargs)
        paths = self.write_sources(sources)
        return self.run_cli(paths, extra=["--s0-same-day"])

    # ---- direct evaluation helpers -----------------------------------------
    def cmp(self, m1b_e2e: list[float | None], s0_e2e: list[float | None]) -> dict:
        m_specs = [hit_spec(v, ts=TS_CLOUD) for v in m1b_e2e]
        s_specs = [s0_spec(v, ts=TS_S0) for v in s0_e2e]
        m_rows = self._rows_for_source("cloud", m_specs, ts_default=TS_CLOUD)
        s_rows = self._rows_for_source("s0_addon", s_specs, ts_default=TS_S0)
        return t04.build_comparison(m_rows, s_rows, boot=30, seed=7)

    def fav_cmp(self, m1b: float = 1.5, s0: float = 10.0) -> dict:
        m_specs = [hit_spec(m1b, ts=TS_FAV) for _ in range(20)]
        s_specs = [s0_spec(s0, ts=TS_FAV) for _ in range(10)]
        m_rows = self._rows_for_source("real_lan", m_specs, ts_default=TS_FAV)
        s_rows = self._rows_for_source("real_lan", s_specs, ts_default=TS_FAV)
        return t04.build_comparison(m_rows, s_rows, boot=30, seed=7)

    def h2_case(
        self,
        rev_specs: list[dict],
        *,
        s0_e2e: list[float] | None = None,
        boot: int = 30,
    ) -> tuple[dict, dict, dict]:
        cloud_rows = self._rows_for_source("cloud", rev_specs, ts_default=TS_CLOUD)
        group = t04.group_stats(cloud_rows, boot=boot, seed=7)
        fb_rows = [r for r in cloud_rows if t04._is_m1b_fallback(r)]
        s0_vals = list(s0_e2e) if s0_e2e is not None else [10.0] * 8
        f3 = t04.evaluate_f3(
            fallback_rows=fb_rows,
            s0_p50=t04.median(s0_vals),
            s0_n_ok=len(s0_vals),
        )
        h2 = t04.evaluate_h2(m1b_group=group, f3=f3, sample_complete=True)
        return h2, f3, group

    def f3_case(
        self,
        specs: list[dict],
        *,
        s0_p50: float | None = 10.0,
        s0_n_ok: int = 8,
    ) -> dict:
        rows = self._rows_for_source("cloud", specs, ts_default=TS_CLOUD)
        return t04.evaluate_f3(
            fallback_rows=rows, s0_p50=s0_p50, s0_n_ok=s0_n_ok
        )


# ---------------------------------------------------------------------------
# (a) role metrics + H1
# ---------------------------------------------------------------------------
class H1AndMetricsTests(T04RoleAnalysisTestBase):
    def test_h1_supported_end_to_end_metrics_and_outputs(self) -> None:
        src = self.make_sources()
        paths = self.write_sources(src)
        hashes_before = {
            k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in paths.items()
        }
        res = self.run_cli(paths, extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        summary = res["summary"]
        md = res["md"]
        self.assertTrue(res["json_path"].is_file())
        self.assertTrue(res["md_path"].is_file())
        self.assertTrue(res["meta_path"].is_file())
        self.assertTrue(res["out_data"].is_file())

        # H1: reversal saving 35% (<=40), M1b P50 6.5 (>=5), favourable 85% -> SUPPORTED
        h1 = summary["hypotheses"]["H1"]
        self.assertEqual(h1["status"], "SUPPORTED")
        self.assertAlmostEqual(h1["observed"]["reversal"]["saving_pct"], 35.0, places=2)
        self.assertAlmostEqual(h1["observed"]["reversal"]["saving_s"], 3.5, places=6)
        self.assertAlmostEqual(h1["observed"]["reversal"]["m1b_p50_s"], 6.5, places=6)
        self.assertAlmostEqual(h1["observed"]["favorable"]["saving_pct"], 85.0, places=2)
        self.assertTrue(h1["criteria"]["support_condition_met"])
        self.assertTrue(h1["criteria"]["favorable_control_ge_70"])
        self.assertFalse(h1["criteria"]["negated"])

        # role arm metrics
        rev = summary["role_tables"]["reversal"]
        fav = summary["role_tables"]["favorable"]
        self.assertEqual(rev["m1b"]["n_total"], 12)
        self.assertEqual(rev["m1b"]["n_ok"], 12)
        self.assertEqual(rev["s0"]["n_total"], 8)
        self.assertAlmostEqual(rev["m1b"]["e2e_s"]["p50"], 6.5, places=6)
        self.assertAlmostEqual(rev["m1b"]["e2e_s"]["p95"], 6.5, places=6)
        self.assertAlmostEqual(rev["m1b"]["hop1_s"]["p50"], 6.2, places=6)
        self.assertEqual(rev["m1b"]["hop2_s"]["n"], 0)  # M1b hit: hop2 torn down/absent
        self.assertAlmostEqual(rev["s0"]["e2e_s"]["p50"], 10.0, places=6)
        self.assertAlmostEqual(rev["s0"]["hop2_s"]["p50"], 1.8, places=6)
        self.assertEqual(rev["m1b"]["m1b"]["emails_one"]["n_one"], 12)
        self.assertEqual(rev["m1b"]["m1b"]["emails_one"]["n_total"], 12)
        self.assertAlmostEqual(
            rev["m1b"]["m1b"]["emails_one"]["ratio"], 1.0, places=4
        )
        self.assertEqual(rev["comparison"]["saving_pct"], 35.0)
        self.assertEqual(rev["comparison"]["bootstrap"]["B"], 100)
        self.assertEqual(rev["comparison"]["bootstrap"]["seed"], 20261220)
        self.assertEqual(fav["m1b"]["n_total"], 20)
        self.assertEqual(fav["s0"]["n_total"], 10)
        self.assertAlmostEqual(fav["comparison"]["saving_pct"], 85.0, places=2)

        # H2: 12/12 ok, 12/12 emails=1, no fallback -> N/A, P1<20, E_MSG=0 -> SUPPORTED
        h2 = summary["hypotheses"]["H2"]
        self.assertEqual(h2["status"], "SUPPORTED")
        self.assertEqual(h2["f3"]["status"], "N/A")
        self.assertEqual(h2["f3"]["fallback_n"], 0)
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["success_ge_90pct"]["status"], "PASS")
        self.assertEqual(checks["emails_one_ge_75pct"]["status"], "PASS")
        self.assertEqual(checks["fallback_rounds_success"]["status"], "N/A")
        self.assertEqual(checks["f3_fallback_e2e"]["status"], "N/A")
        self.assertEqual(checks["hit_early_p1_lt20"]["status"], "PASS")
        self.assertEqual(checks["e_msg_timeout_zero"]["status"], "PASS")

        # H3 decision table old-vs-new, guarded against extrapolation
        h3 = summary["hypotheses"]["H3"]
        self.assertEqual(h3["status"], "CONDITIONAL_SUPPORT")
        self.assertTrue(h3["role_dividend_conditional"])
        self.assertTrue(h3["slow_hop1_dominant_reversal"])
        self.assertEqual(len(h3["decision_table"]), 4)
        for row in h3["decision_table"]:
            self.assertIn("old_defaults_old_data", row)
            self.assertIn("new_defaults_current_data", row)
            self.assertIn("不外推", row["extrapolation_guard"])
        self.assertIn("85.00%", h3["decision_table"][0]["new_defaults_current_data"])
        self.assertIn("35.00%", h3["decision_table"][1]["new_defaults_current_data"])

        # budget
        b = summary["budget"]
        self.assertEqual(b["new_real_total"], 80)  # 40 + 12 + 16 + 12
        self.assertEqual(b["total_real"], 230)
        self.assertTrue(b["within_cap"])
        self.assertEqual(b["direction"]["sent_by_163"], 50)
        self.assertEqual(b["direction"]["sent_by_126"], 30)
        self.assertTrue(b["direction"]["matches"])
        self.assertEqual(b["expected_new_emails_range_all_four"], [80, 124])
        self.assertEqual(b["expected_total_range_all_four"], [230, 274])

        # role_rounds + row accounting
        self.assertEqual(len(res["role_rows"]), 50)
        self.assertEqual(len(summary["rounds"]["role"]), 50)
        self.assertEqual(len(summary["rounds"]["home_budget_only"]), 12)
        ra = summary["validation"]["row_accounting"]
        self.assertEqual(ra["input_rows_total"], 62)
        self.assertEqual(ra["role_rounds_rows"], 50)
        self.assertEqual(ra["home_budget_only_rows"], 12)
        self.assertTrue(ra["no_row_dropped"])
        self.assertTrue(summary["validation"]["schema_ok"])
        self.assertEqual(summary["meta"]["role_rounds"]["rows"], 50)

        # outputs / markdown sections
        for needle in (
            "## 1. 结论速览",
            "## 3. 角色臂指标",
            "## 4. H1 判定",
            "## 5. H2 判定",
            "## 6. T02 §12.5 分层判据",
            "## 7. H3 三因子与角色决策表",
            "## 8. 回退轮表",
            "## 9. 逐轮表",
            "## 10. 预算与记账",
            "## 11. Limitations",
            "## 12. 复算命令",
        ):
            self.assertIn(needle, md)
        self.assertIn("SUPPORTED（支持）", md)

        # no P99 anywhere in JSON keys
        def _walk_keys(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    yield k
                    yield from _walk_keys(v)
            elif isinstance(obj, list):
                for v in obj:
                    yield from _walk_keys(v)
        self.assertFalse(any("p99" in k.lower() for k in _walk_keys(summary)))

        # original inputs untouched
        for k, p in paths.items():
            self.assertEqual(
                hashlib.sha256(p.read_bytes()).hexdigest(), hashes_before[k]
            )
        # T02 real_lan layered criteria needs raw pcap -> INCOMPLETE without raw;
        # T02 cloud criteria can PASS independently of evidence.
        self.assertEqual(
            summary["t02_formal_criteria"]["cloud"]["overall_status"], "PASS"
        )
        self.assertEqual(
            summary["t02_formal_criteria"]["real_lan"]["overall_status"], "INCOMPLETE"
        )

    def test_h1_refuted_end_to_end(self) -> None:
        # Reversal saving 72.5% (>=70) while M1b P50 5.5 (>=5): refuted by pct only.
        src = self.make_sources(
            rev_m1b=[hit_spec(5.5, ts=TS_CLOUD) for _ in range(12)],
            rev_s0=[s0_spec(20.0, ts=TS_S0) for _ in range(8)],
        )
        res = self.run_cli(self.write_sources(src), extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        h1 = res["summary"]["hypotheses"]["H1"]
        self.assertEqual(h1["status"], "REFUTED")
        self.assertTrue(h1["criteria"]["negation_saving_pct_ge_70"])
        self.assertFalse(h1["criteria"]["negation_m1b_p50_le_3"])
        self.assertAlmostEqual(h1["observed"]["reversal"]["saving_pct"], 72.5, places=2)
        self.assertIn("H1 否定", h1["explanation"])
        # H2 can still pass here; layering/decision table must say H1 refuted.
        self.assertEqual(res["summary"]["hypotheses"]["H2"]["status"], "SUPPORTED")
        h3 = res["summary"]["hypotheses"]["H3"]
        self.assertEqual(h3["status"], "REFUTED")
        self.assertIs(h3["role_dividend_conditional"], False)
        self.assertIn("H1 否定", h3["decision_table"][1]["conclusion_supported_by_current_data"])

    def test_h1_boundary_partial_and_negation_logic(self) -> None:
        fav = self.fav_cmp()  # 85%
        # support at exact 40% boundary (saving_s=4.0 > 3.0, but pct <= 40)
        h1 = t04.evaluate_h1(
            reversal_comparison=self.cmp([6.0] * 2, [10.0] * 2),
            favorable_comparison=fav,
        )
        self.assertEqual(h1["status"], "SUPPORTED")
        self.assertTrue(h1["criteria"]["saving_pct_le_40"])
        self.assertFalse(h1["criteria"]["saving_s_le_3"])

        # middle: 45%, M1b 5.5 >= 5, saving_s 4.5 > 3 -> BOUNDARY
        h1 = t04.evaluate_h1(
            reversal_comparison=self.cmp([5.5] * 2, [10.0] * 2),
            favorable_comparison=fav,
        )
        self.assertEqual(h1["status"], "BOUNDARY")
        self.assertFalse(h1["criteria"]["support_condition_met"])
        self.assertFalse(h1["criteria"]["negated"])

        # middle: M1b 4.0 in (3, 5) even though pct 60% -> BOUNDARY
        h1 = t04.evaluate_h1(
            reversal_comparison=self.cmp([4.0] * 2, [10.0] * 2),
            favorable_comparison=fav,
        )
        self.assertEqual(h1["status"], "BOUNDARY")

        # negation by e2e <= 3.0 takes precedence even if pct would look "supported"
        h1 = t04.evaluate_h1(
            reversal_comparison=self.cmp([2.5] * 2, [4.0] * 2),  # pct 37.5%
            favorable_comparison=fav,
        )
        self.assertEqual(h1["status"], "REFUTED")
        self.assertTrue(h1["criteria"]["negation_m1b_p50_le_3"])

        # negation by pct >= 70% while M1b P50 stays >= 5
        h1 = t04.evaluate_h1(
            reversal_comparison=self.cmp([5.5] * 2, [20.0] * 2),  # 72.5%
            favorable_comparison=fav,
        )
        self.assertEqual(h1["status"], "REFUTED")

        # reversal support met, but favourable control only 60% -> PARTIAL_SUPPORT
        weak_fav = self.cmp([4.0] * 2, [10.0] * 2)  # 60%
        h1 = t04.evaluate_h1(
            reversal_comparison=self.cmp([6.5] * 2, [10.0] * 2),  # 35%
            favorable_comparison=weak_fav,
        )
        self.assertEqual(h1["status"], "PARTIAL_SUPPORT")
        self.assertFalse(h1["criteria"]["favorable_control_ge_70"])

        # insufficient data
        h1 = t04.evaluate_h1(
            reversal_comparison={"m1b_p50_s": 6.5, "s0_p50_s": None, "bootstrap": {}},
            favorable_comparison=fav,
        )
        self.assertEqual(h1["status"], "INSUFFICIENT")


# ---------------------------------------------------------------------------
# (b) H2 + (c) F3
# ---------------------------------------------------------------------------
class H2AndF3Tests(T04RoleAnalysisTestBase):
    def test_h2_no_fallback_pass(self) -> None:
        h2, f3, group = self.h2_case([hit_spec(6.5) for _ in range(12)])
        self.assertEqual(f3["status"], "N/A")
        self.assertEqual(h2["status"], "SUPPORTED")
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["fallback_rounds_success"]["status"], "N/A")
        self.assertEqual(checks["f3_fallback_e2e"]["status"], "N/A")
        self.assertEqual(checks["success_ge_90pct"]["details"]["required_count"], 11)
        self.assertEqual(checks["emails_one_ge_75pct"]["details"]["required_count"], 9)

    def test_h2_fallback_f3_pass(self) -> None:
        specs = [hit_spec(6.5) for _ in range(10)] + [
            fallback_spec(10.5, grace=1.5) for _ in range(2)
        ]
        h2, f3, group = self.h2_case(specs)
        self.assertEqual(f3["status"], "PASS")
        self.assertAlmostEqual(f3["threshold_s"], 12.0, places=6)
        self.assertAlmostEqual(f3["fallback_p50_s"], 10.5, places=6)
        self.assertEqual(h2["status"], "SUPPORTED")
        self.assertEqual(h2["observed"]["fallback_ok"], 2)
        self.assertEqual(h2["observed"]["emails_one_n"], 10)
        self.assertEqual(h2["observed"]["n_total"], 12)
        self.assertAlmostEqual(h2["observed"]["emails_one_rate"], 10 / 12, places=4)
        self.assertEqual(h2["observed"]["p1_hit_early"]["n_rows"], 10)
        self.assertEqual(h2["observed"]["p1_hit_early"]["max"], 2)

    def test_h2_f3_fail_marks_not_met(self) -> None:
        specs = [hit_spec(6.5) for _ in range(10)] + [
            fallback_spec(13.0, grace=1.5) for _ in range(2)
        ]
        h2, f3, _ = self.h2_case(specs)
        self.assertEqual(f3["status"], "FAIL")
        self.assertLess(f3["headroom_s"], 0)
        self.assertEqual(h2["status"], "NOT_MET")
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["f3_fallback_e2e"]["status"], "FAIL")
        self.assertEqual(checks["fallback_rounds_success"]["status"], "PASS")

    def test_h2_refuted_by_success_and_e_msg(self) -> None:
        specs = [hit_spec(6.5) for _ in range(8)] + [
            fallback_spec(
                10.5,
                ok=False,
                error_code="E_MSG_TIMEOUT",
                failure_stage="message",
            )
            for _ in range(4)
        ]
        h2, f3, group = self.h2_case(specs)
        self.assertEqual(h2["status"], "REFUTED")
        self.assertEqual(h2["observed"]["n_ok"], 8)
        self.assertEqual(h2["observed"]["n_total"], 12)
        self.assertEqual(h2["observed"]["e_msg_timeout"], 4)
        self.assertEqual(f3["status"], "INSUFFICIENT")  # no ok fallback e2e
        neg = {n["id"]: n for n in h2["negation_checks"]}
        self.assertTrue(neg["success_lt_75pct"]["triggered"])
        self.assertFalse(neg["emails_one_lt_50pct"]["triggered"])
        self.assertEqual(group["failures"]["e_msg_timeout"], 4)
        self.assertEqual(group["e2e_s"]["n"], 8)

    def test_h2_refuted_by_emails_one_lt_50pct(self) -> None:
        specs = [hit_spec(6.5) for _ in range(5)] + [
            fallback_spec(10.0, grace=1.5) for _ in range(7)
        ]
        h2, _, _ = self.h2_case(specs)
        self.assertEqual(h2["observed"]["n_ok"], 12)
        self.assertEqual(h2["observed"]["emails_one_n"], 5)
        self.assertEqual(h2["status"], "REFUTED")
        neg = {n["id"]: n for n in h2["negation_checks"]}
        self.assertTrue(neg["emails_one_lt_50pct"]["triggered"])
        self.assertFalse(neg["success_lt_75pct"]["triggered"])

    def test_h2_not_met_emails_between_50_and_75(self) -> None:
        specs = [hit_spec(6.5) for _ in range(8)] + [
            fallback_spec(10.5, grace=1.5) for _ in range(4)
        ]
        h2, f3, _ = self.h2_case(specs)
        self.assertEqual(f3["status"], "PASS")
        self.assertEqual(h2["observed"]["emails_one_n"], 8)
        self.assertEqual(h2["status"], "NOT_MET")
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["emails_one_ge_75pct"]["status"], "FAIL")
        self.assertIn("emails_one_ge_75pct", h2["unmet_criteria"])

    def test_h2_e_msg_timeout_blocks_support(self) -> None:
        # 11 ok hits + 1 failed hit with E_MSG_TIMEOUT: success 91.7%, emails=1 100%,
        # no fallback, P1<20, but E_MSG_TIMEOUT=1 -> not supported.
        specs = [hit_spec(6.5) for _ in range(11)] + [
            hit_spec(
                6.5,
                ok=False,
                error_code="E_MSG_TIMEOUT",
                failure_stage="message",
            )
        ]
        h2, f3, group = self.h2_case(specs)
        self.assertEqual(group["failures"]["e_msg_timeout"], 1)
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["success_ge_90pct"]["status"], "PASS")
        self.assertEqual(checks["emails_one_ge_75pct"]["status"], "PASS")
        self.assertEqual(checks["fallback_rounds_success"]["status"], "N/A")
        self.assertEqual(checks["e_msg_timeout_zero"]["status"], "FAIL")
        self.assertEqual(h2["status"], "NOT_MET")

    def test_h2_p1_threshold_20(self) -> None:
        specs = [hit_spec(6.5, p1=2) for _ in range(11)] + [hit_spec(6.5, p1=20)]
        h2, _, _ = self.h2_case(specs)
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["hit_early_p1_lt20"]["status"], "FAIL")
        self.assertEqual(checks["hit_early_p1_lt20"]["details"]["ge_20"], 1)
        self.assertEqual(h2["status"], "NOT_MET")

        specs = [hit_spec(6.5, p1=2) for _ in range(11)] + [hit_spec(6.5, p1=19)]
        h2, _, _ = self.h2_case(specs)
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["hit_early_p1_lt20"]["status"], "PASS")
        self.assertEqual(h2["status"], "SUPPORTED")

    def test_h2_fallback_p1_is_reported_not_gated(self) -> None:
        specs = [hit_spec(6.5, p1=2) for _ in range(10)] + [
            fallback_spec(10.5, p1=25, grace=1.5) for _ in range(2)
        ]
        h2, f3, group = self.h2_case(specs)
        self.assertEqual(f3["status"], "PASS")
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["hit_early_p1_lt20"]["status"], "PASS")
        self.assertEqual(h2["status"], "SUPPORTED")
        self.assertEqual(group["m1b"]["p1_fallback"]["max"], 25)
        self.assertEqual(group["m1b"]["p1_fallback"]["n"], 2)

    def test_h2_fallback_failure_blocks_support(self) -> None:
        specs = [hit_spec(6.5) for _ in range(11)] + [
            fallback_spec(
                10.5, ok=False, error_code="E_QUIC_TIMEOUT", failure_stage="quic"
            )
        ]
        h2, f3, _ = self.h2_case(specs)
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["fallback_rounds_success"]["status"], "FAIL")
        self.assertEqual(h2["status"], "NOT_MET")
        self.assertEqual(f3["status"], "INSUFFICIENT")

    # ---- F3 formula detail -------------------------------------------------
    def test_f3_formula_boundaries_and_grace(self) -> None:
        # grace 1.5 default, S0 10 -> threshold 12.0; exact boundary passes
        f3 = self.f3_case([fallback_spec(12.0, grace=1.5)])
        self.assertEqual(f3["status"], "PASS")
        self.assertAlmostEqual(f3["threshold_s"], 12.0, places=6)
        self.assertAlmostEqual(f3["headroom_s"], 0.0, places=6)
        f3 = self.f3_case([fallback_spec(12.01, grace=1.5)])
        self.assertEqual(f3["status"], "FAIL")

        # adaptive grace median: grace [1.5, 2.5] -> median 2.0; threshold 12.5
        f3 = self.f3_case(
            [
                fallback_spec(12.3, grace=1.5),
                fallback_spec(12.3, grace=2.5),
            ],
            s0_p50=10.0,
        )
        self.assertEqual(f3["status"], "PASS")
        self.assertAlmostEqual(f3["grace_effective_p50_s"], 2.0, places=6)
        self.assertAlmostEqual(f3["grace_used_s"], 2.0, places=6)
        self.assertAlmostEqual(f3["threshold_s"], 12.5, places=6)
        self.assertAlmostEqual(f3["grace_present_n"], 2)
        self.assertEqual(f3["grace_missing_n"], 0)

        # grace p50 below floor is clamped to 1.5
        f3 = self.f3_case(
            [fallback_spec(11.9, grace=1.0), fallback_spec(11.9, grace=1.0)],
            s0_p50=10.0,
        )
        self.assertAlmostEqual(f3["grace_used_s"], 1.5, places=6)
        self.assertAlmostEqual(f3["threshold_s"], 12.0, places=6)
        self.assertEqual(f3["status"], "PASS")

        # missing grace_effective_s defaults to 1.5 per fallback round
        f3 = self.f3_case(
            [fallback_spec(11.0, grace=None), fallback_spec(11.0, grace=None)],
            s0_p50=10.0,
        )
        self.assertEqual(f3["grace_missing_n"], 2)
        self.assertAlmostEqual(f3["grace_effective_p50_s"], 1.5, places=6)
        self.assertAlmostEqual(f3["threshold_s"], 12.0, places=6)
        self.assertEqual(f3["status"], "PASS")

        # mixed present/missing: missing counts as 1.5 in the median
        f3 = self.f3_case(
            [fallback_spec(11.0, grace=None), fallback_spec(11.0, grace=2.5)],
            s0_p50=10.0,
        )
        self.assertAlmostEqual(f3["grace_effective_p50_s"], 2.0, places=6)
        self.assertAlmostEqual(f3["threshold_s"], 12.5, places=6)

        # no fallback -> N/A; missing S0 -> INSUFFICIENT; no ok fallback e2e -> INSUFFICIENT
        self.assertEqual(self.f3_case([], s0_p50=10.0)["status"], "N/A")
        self.assertEqual(self.f3_case([fallback_spec(10.5)], s0_p50=None)["status"], "INSUFFICIENT")
        self.assertEqual(
            self.f3_case(
                [fallback_spec(10.5, ok=False, error_code="E_MSG_TIMEOUT")],
                s0_p50=10.0,
            )["status"],
            "INSUFFICIENT",
        )

    def test_h2_dynamic_threshold_for_partial_n(self) -> None:
        h2, _, _ = self.h2_case([hit_spec(6.5) for _ in range(11)])
        self.assertEqual(h2["status"], "SUPPORTED")
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["success_ge_90pct"]["details"]["required_count"], 10)
        self.assertEqual(checks["emails_one_ge_75pct"]["details"]["required_count"], 9)

    def test_empty_optimistic_condition_fails_h2(self) -> None:
        # 10 ok hits + 2 ok hits with E_MSG only on hit? covered above; test ok=10,
        # failed=2 gives 83.3% success: not refuted (<75) but not supported -> NOT_MET
        specs = [hit_spec(6.5) for _ in range(10)] + [
            hit_spec(6.5, ok=False, error_code="E_QUIC_TIMEOUT", failure_stage="quic")
            for _ in range(2)
        ]
        h2, _, _ = self.h2_case(specs)
        self.assertEqual(h2["status"], "NOT_MET")
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["success_ge_90pct"]["status"], "FAIL")
        self.assertEqual(checks["e_msg_timeout_zero"]["status"], "PASS")


# ---------------------------------------------------------------------------
# (d) budget / accounting / no-drop
# ---------------------------------------------------------------------------
class BudgetAndValidationTests(T04RoleAnalysisTestBase):
    def test_budget_and_direction_accounting(self) -> None:
        res = self.baseline()
        self.assertEqual(res["rc"], 0, res["stderr"])
        b = res["summary"]["budget"]
        by_src = {f["role_source"]: f for f in b["files"]}
        self.assertEqual(by_src["T02_formal_real_lan"]["emails_total"], 40)
        self.assertEqual(by_src["T02_formal_cloud"]["emails_total"], 12)
        self.assertEqual(by_src["T04_S0_addon"]["emails_total"], 16)
        self.assertEqual(by_src["T02_formal_home"]["emails_total"], 12)
        self.assertTrue(by_src["T02_formal_real_lan"]["within_expected_range"])
        self.assertTrue(by_src["T02_formal_cloud"]["within_expected_range"])
        self.assertTrue(by_src["T04_S0_addon"]["within_expected_range"])
        self.assertTrue(by_src["T02_formal_home"]["within_expected_range"])
        self.assertEqual(by_src["T02_formal_real_lan"]["sent_163"], 30)
        self.assertEqual(by_src["T02_formal_real_lan"]["sent_126"], 10)
        self.assertEqual(by_src["T02_formal_cloud"]["sent_163"], 0)
        self.assertEqual(by_src["T02_formal_cloud"]["sent_126"], 12)
        self.assertEqual(by_src["T04_S0_addon"]["sent_163"], 8)
        self.assertEqual(by_src["T04_S0_addon"]["sent_126"], 8)
        self.assertEqual(by_src["T02_formal_home"]["sent_163"], 12)
        self.assertEqual(by_src["T02_formal_home"]["sent_126"], 0)
        self.assertEqual(b["total_real"], 230)
        self.assertTrue(b["within_cap"])

    def test_home_omitted_is_uncounted_and_flagged(self) -> None:
        src = self.make_sources(include_home=False)
        paths = self.write_sources(src)
        res = self.run_cli(paths, extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        b = res["summary"]["budget"]
        self.assertEqual(b["new_real_total"], 68)
        self.assertEqual(b["total_real"], 218)
        self.assertFalse(b["checks"]["home_counted"])
        home = {f["role_source"]: f for f in b["files"]}["T02_formal_home"]
        self.assertFalse(home["provided"])
        self.assertFalse(home["counted"])
        self.assertIsNone(home["emails_total"])
        self.assertIn("未提供", home["note"])
        self.assertTrue(any("未提供" in w and "home" in w.lower() for w in b["warnings"]))
        self.assertEqual(len(res["role_rows"]), 50)
        self.assertEqual(res["summary"]["rounds"]["home_budget_only"], [])
        self.assertEqual(b["expected_new_emails_range_counted"], [68, 100])
        self.assertEqual(b["expected_new_emails_range_all_four"], [80, 124])

    def test_over_cap_reported_without_crash(self) -> None:
        src = self.make_sources()
        paths = self.write_sources(src)
        res = self.run_cli(paths, cap=200, extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        b = res["summary"]["budget"]
        self.assertFalse(b["within_cap"])
        self.assertEqual(b["over_cap_by"], 30)
        self.assertEqual(b["remaining"], -30)
        self.assertTrue(any("cap 200" in w for w in b["warnings"]))

    def test_missing_emails_and_directional_fields_are_flagged_not_faked(self) -> None:
        src = self.make_sources()
        # Strip directional counters from one cloud row but keep emails_sent.
        row = src["cloud"][0]
        row["counters"].pop("emails_sent_a", None)
        row["counters"].pop("emails_sent_b", None)
        row["derived"]["m1b"].pop("emails_sent_a", None)
        row["derived"]["m1b"].pop("emails_sent_b", None)
        # Strip emails_sent from one home row entirely.
        src["home"][0]["counters"].pop("emails_sent", None)
        src["home"][0]["counters"].pop("emails_sent_a", None)
        src["home"][0]["counters"].pop("emails_sent_b", None)
        src["home"][0]["derived"].pop("m1b", None)
        res = self.run_cli(self.write_sources(src), extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        b = res["summary"]["budget"]
        cloud = {f["role_source"]: f for f in b["files"]}["T02_formal_cloud"]
        self.assertEqual(len(cloud["directional_missing_rows"]), 1)
        self.assertFalse(cloud["directional_sum_matches"])
        self.assertFalse(b["direction"]["matches"])
        home = {f["role_source"]: f for f in b["files"]}["T02_formal_home"]
        self.assertEqual(len(home["emails_missing_rows"]), 1)
        self.assertEqual(b["emails_missing_rows_total"], 1)
        # known emails only, no fabricated values: home still has 11 rows known
        self.assertEqual(home["emails_total"], 11)
        self.assertTrue(any("缺失" in w or "缺少" in w for w in b["warnings"]))

    def test_schema_missing_row_retained_and_strict_mode(self) -> None:
        src = self.make_sources(include_home=False)
        # Remove derived from a favourable M1b hit row; required field missing.
        target = src["real_lan"][10]  # first M1b row (S0 first 10)
        target_run_id = target["run_id"]
        target.pop("derived")
        paths = self.write_sources(src)
        res = self.run_cli(paths, extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        summary = res["summary"]
        self.assertFalse(summary["validation"]["schema_ok"])
        issues = [
            i
            for s in summary["validation"]["sources"]
            for i in s["schema_issues"]
        ]
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["missing"], ["derived"])
        self.assertEqual(issues[0]["run_id"], target_run_id)
        # no row dropped; row retained with original fields
        self.assertEqual(len(res["role_rows"]), 50)
        self.assertIn(target_run_id, [r["run_id"] for r in res["role_rows"]])
        self.assertTrue(summary["validation"]["row_accounting"]["no_row_dropped"])
        # metrics: ok count 20, but ok e2e n = 19 (missing derived e2e not fabricated)
        fav_m1b = summary["role_tables"]["favorable"]["m1b"]
        self.assertEqual(fav_m1b["n_ok"], 20)
        self.assertEqual(fav_m1b["e2e_s"]["n"], 19)
        self.assertTrue(any("schema" in w.lower() for w in summary["warnings"]))

        # strict mode -> clear error, no outputs written
        out_dir = self.tmp / "derived" / "strict"
        out_data = self.tmp / "data" / "strict" / "role_rounds.jsonl"
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(out_data),
                    "--out-dir", str(out_dir),
                    "--strict-schema",
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("strict-schema", err.getvalue())
        self.assertFalse(out_data.exists())
        self.assertFalse(out_dir.exists())

    def test_unexpected_arm_kept_in_role_rounds_but_excluded(self) -> None:
        src = self.make_sources(include_home=False)
        # Append an unexpected M1a row to real_lan: retained in role_rounds but not
        # aggregated into M1b/S0 (no silent drop).
        extra_row = build_record(
            hit_spec(2.0, ts=TS_FAV),
            run_id="r999-real-m1a-extra",
            round_no=30,
            arm="M1a_early",
            topology="LAN_real_mail",
            hop1=1.1,
            hop2=None,
        )
        extra_row["derived"].pop("m1b", None)
        src["real_lan"].append(extra_row)
        res = self.run_cli(self.write_sources(src), extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        summary = res["summary"]
        self.assertEqual(len(res["role_rows"]), 51)
        self.assertEqual(summary["role_tables"]["favorable"]["m1b"]["n_total"], 20)
        self.assertEqual(summary["role_tables"]["favorable"]["s0"]["n_total"], 10)
        real_lan_val = {
            s["role_source"]: s for s in summary["validation"]["sources"]
        }["T02_formal_real_lan"]
        self.assertEqual(real_lan_val["unexpected_arms"], ["M1a_early"])
        self.assertIn(
            "M1a_early",
            summary["role_tables"]["favorable"]["constraints"][
                "unexpected_arms_excluded_from_aggregation"
            ]["T02_formal_real_lan"],
        )
        self.assertTrue(any("非预期臂" in w for w in summary["warnings"]))

    def test_partial_sample_warns_and_uses_dynamic_thresholds(self) -> None:
        src = self.make_sources(include_home=False)
        src["cloud"] = src["cloud"][:11]  # one fewer M1b
        res = self.run_cli(self.write_sources(src), extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        summary = res["summary"]
        self.assertFalse(summary["meta"]["sample_complete_role"])
        self.assertTrue(
            any("样本" in w and "不一致" in w for w in summary["warnings"])
        )
        self.assertEqual(summary["hypotheses"]["H2"]["status"], "SUPPORTED")
        checks = {c["id"]: c for c in summary["hypotheses"]["H2"]["checks"]}
        self.assertEqual(checks["success_ge_90pct"]["details"]["required_count"], 10)
        self.assertEqual(checks["emails_one_ge_75pct"]["details"]["required_count"], 9)
        cloud_v = {
            s["role_source"]: s for s in summary["validation"]["sources"]
        }["T02_formal_cloud"]
        self.assertEqual(cloud_v["count_status"], "PARTIAL")
        self.assertEqual(len(res["role_rows"]), 49)

    def test_missing_file_gives_clear_error_no_outputs(self) -> None:
        src = self.make_sources(include_home=False)
        paths = self.write_sources(src)
        missing_real = self.tmp / "does_not_exist_real_lan.jsonl"
        out_dir = self.tmp / "derived" / "missing"
        out_data = self.tmp / "data" / "missing" / "role_rounds.jsonl"
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(missing_real),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(out_data),
                    "--out-dir", str(out_dir),
                ]
            )
        self.assertEqual(rc, 2)
        msg = err.getvalue()
        self.assertIn("missing/unreadable input file", msg)
        self.assertIn("does_not_exist_real_lan.jsonl", msg)
        self.assertNotIn("Traceback", msg)
        self.assertFalse(out_data.exists())
        self.assertFalse(out_dir.exists())

        # explicit --home that does not exist is also a clear error
        err2 = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err2):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--home", str(self.tmp / "missing_home.jsonl"),
                    "--out-data", str(out_data),
                    "--out-dir", str(out_dir),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("missing_home.jsonl", err2.getvalue())

    def test_malformed_json_and_empty_file_errors(self) -> None:
        src = self.make_sources(include_home=False)
        paths = self.write_sources(src)
        bad = self.tmp / "bad_cloud.jsonl"
        bad.write_text(
            json.dumps(src["cloud"][0], ensure_ascii=False)
            + "\n{not valid json}\n",
            encoding="utf-8",
        )
        out_dir = self.tmp / "derived" / "bad"
        out_data = self.tmp / "data" / "bad" / "role_rounds.jsonl"
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(bad),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(out_data),
                    "--out-dir", str(out_dir),
                ]
            )
        self.assertEqual(rc, 2)
        msg = err.getvalue()
        self.assertIn("invalid JSON", msg)
        self.assertIn("line 2", msg)
        self.assertNotIn("Traceback", msg)
        self.assertFalse(out_data.exists())

        empty = self.tmp / "empty_cloud.jsonl"
        empty.write_text("\n\n", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(empty),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(out_data),
                    "--out-dir", str(out_dir),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("0 records", err.getvalue())

    def test_duplicate_run_id_is_fatal(self) -> None:
        src = self.make_sources(include_home=False)
        src["cloud"][1]["run_id"] = src["cloud"][0]["run_id"]
        paths = self.write_sources(src)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(self.tmp / "x" / "role_rounds.jsonl"),
                    "--out-dir", str(self.tmp / "x" / "derived"),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("duplicate run_id", err.getvalue())


# ---------------------------------------------------------------------------
# (e) role_rounds preservation
# ---------------------------------------------------------------------------
class RoleRoundsTests(T04RoleAnalysisTestBase):
    def test_role_rounds_derived_fields_and_original_preservation(self) -> None:
        src = self.make_sources()
        # add nested/extra original fields on one row of each role source
        src["real_lan"][0]["original_extra"] = {"nested": [1, 2, {"k": "v"}]}
        src["cloud"][0]["original_extra"] = "keep-me"
        src["s0_addon"][0]["original_extra"] = {"flag": True}
        paths = self.write_sources(src)
        res = self.run_cli(paths, extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        rows = res["role_rows"]
        self.assertEqual(len(rows), 50)
        by_source = {
            "T02_formal_real_lan": [],
            "T02_formal_cloud": [],
            "T04_S0_addon": [],
        }
        for row in rows:
            self.assertIn(row["role_source"], by_source)
            by_source[row["role_source"]].append(row)
        self.assertEqual(len(by_source["T02_formal_real_lan"]), 30)
        self.assertEqual(len(by_source["T02_formal_cloud"]), 12)
        self.assertEqual(len(by_source["T04_S0_addon"]), 8)
        expected_meta = {
            "real_lan": ("T02_formal_real_lan", "163->126", "favorable", FILENAMES["real_lan"]),
            "cloud": ("T02_formal_cloud", "126->163", "reversal", FILENAMES["cloud"]),
            "s0_addon": ("T04_S0_addon", "126->163", "reversal", FILENAMES["s0_addon"]),
        }
        for key, (source, direction, arm, fname) in expected_meta.items():
            self.assertTrue(all(r["role_source"] == source for r in by_source[source]))
            self.assertTrue(all(r["role_direction"] == direction for r in by_source[source]))
            self.assertTrue(all(r["role_arm"] == arm for r in by_source[source]))
            self.assertTrue(all(r["source_file"] == fname for r in by_source[source]))
            self.assertTrue(all("role_date_utc" in r for r in by_source[source]))
            self.assertTrue(all("role_date_local" in r for r in by_source[source]))
            # original records preserved key-by-key
            orig_rows = src[key]
            for out_row, orig in zip(by_source[source], orig_rows):
                for k, v in orig.items():
                    self.assertIn(k, out_row)
                    self.assertEqual(out_row[k], v)
                self.assertEqual(out_row["run_id"], orig["run_id"])
        # extra fields preserved
        self.assertEqual(
            next(r for r in rows if r["run_id"] == src["real_lan"][0]["run_id"])[
                "original_extra"
            ],
            {"nested": [1, 2, {"k": "v"}]},
        )
        # role_rounds must not contain local absolute paths / home rows
        text = res["role_text"]
        self.assertNotIn(str(self.tmp), text)
        self.assertNotIn("home", {r["role_source"] for r in rows})
        self.assertNotIn("/home/", text)
        # exact date derivation (Asia/Shanghai): TS_CLOUD 10:00Z -> 18:00 same local day
        cloud_row = by_source["T02_formal_cloud"][0]
        self.assertEqual(cloud_row["role_date_utc"], "2026-12-21")
        self.assertEqual(cloud_row["role_date_local"], "2026-12-21")
        # home rows were read but not in role_rounds
        self.assertNotIn(FILENAMES["home"], {r["source_file"] for r in rows})
        self.assertEqual(len(res["summary"]["rounds"]["home_budget_only"]), 12)


# ---------------------------------------------------------------------------
# determinism, generated-at, output protection, same-day, layering, evidence
# ---------------------------------------------------------------------------
class MiscTests(T04RoleAnalysisTestBase):
    def test_deterministic_outputs_and_generated_at(self) -> None:
        src = self.make_sources()
        paths = self.write_sources(src)
        r1 = self.run_cli(paths, out_sub="det1", extra=["--s0-same-day"])
        r2 = self.run_cli(paths, out_sub="det2", extra=["--s0-same-day"])
        self.assertEqual(r1["rc"], 0, r1["stderr"])
        self.assertEqual(r2["rc"], 0, r2["stderr"])
        for key in ("role_text", "md"):
            self.assertEqual(r1[key], r2[key])
        for p1, p2 in (
            (r1["json_path"], r2["json_path"]),
            (r1["meta_path"], r2["meta_path"]),
        ):
            self.assertEqual(p1.read_bytes(), p2.read_bytes())
        self.assertIsNone(r1["summary"]["meta"]["generated_at"])
        self.assertTrue(r1["summary"]["meta"]["deterministic"])

        # fixed --generated-at is recorded verbatim; output remains deterministic
        r3 = self.run_cli(
            paths,
            out_sub="det3",
            extra=["--s0-same-day", "--generated-at", "2026-12-19T00:00:00Z"],
        )
        r4 = self.run_cli(
            paths,
            out_sub="det4",
            extra=["--s0-same-day", "--generated-at", "2026-12-19T00:00:00Z"],
        )
        self.assertEqual(r3["summary"]["meta"]["generated_at"], "2026-12-19T00:00:00Z")
        self.assertIn("2026-12-19T00:00:00Z", r3["md"])
        self.assertEqual(r3["json_path"].read_bytes(), r4["json_path"].read_bytes())
        self.assertEqual(r3["meta_path"].read_bytes(), r4["meta_path"].read_bytes())

    def test_output_protection(self) -> None:
        src = self.make_sources(include_home=False)
        paths = self.write_sources(src)
        real_bytes = paths["real_lan"].read_bytes()
        # 1) out-data == input
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(paths["real_lan"]),
                    "--out-dir", str(self.tmp / "derived" / "prot"),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("refusing to overwrite an input file", err.getvalue())
        self.assertEqual(paths["real_lan"].read_bytes(), real_bytes)

        # 2) protected prefix
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(self.tmp / "prot2" / "role_rounds.jsonl"),
                    "--out-dir", str(self.tmp / "prot2" / "derived"),
                    "--prefix", "t04_role_tables",
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("protected", err.getvalue())
        self.assertFalse((self.tmp / "prot2").exists())

        # 3) role_rounds_meta collision via prefix
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            rc = t04.main(
                [
                    "--real-lan", str(paths["real_lan"]),
                    "--cloud", str(paths["cloud"]),
                    "--s0-addon", str(paths["s0_addon"]),
                    "--out-data", str(self.tmp / "prot3" / "role_rounds.jsonl"),
                    "--out-dir", str(self.tmp / "prot3" / "derived"),
                    "--prefix", "role_rounds_meta",
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("collide", err.getvalue())

        # 4) old t04_role_tables.* in out_dir untouched when writing new prefix
        out_dir = self.tmp / "derived" / "old_guard"
        out_dir.mkdir(parents=True, exist_ok=True)
        old_json = out_dir / "t04_role_tables.json"
        old_md = out_dir / "t04_role_tables.md"
        old_json.write_text("{\"old\": true}\n", encoding="utf-8")
        old_md.write_text("old tables\n", encoding="utf-8")
        res = self.run_cli(paths, out_sub="old_guard", extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        self.assertEqual(old_json.read_text(encoding="utf-8"), "{\"old\": true}\n")
        self.assertEqual(old_md.read_text(encoding="utf-8"), "old tables\n")

    def test_same_day_flag_and_observed_dates(self) -> None:
        # same local day (both 2026-12-21 in Asia/Shanghai)
        src = self.make_sources(ts_cloud=TS_CLOUD, ts_s0=TS_S0)
        paths = self.write_sources(src)
        r_same = self.run_cli(paths, out_sub="same", extra=["--s0-same-day"])
        tb = r_same["summary"]["time_blocks"]["reversal"]
        self.assertTrue(tb["observed_same_local_date"])
        self.assertTrue(tb["observed_same_utc_date"])
        self.assertIs(tb["s0_same_day_flag"], True)
        self.assertTrue(tb["flag_consistent_with_observed_local_date"])
        self.assertEqual(tb["date_gap_days"], 0)
        self.assertIn("同日", tb["status_text"])

        # flag contradicts observed same-day
        r_contra = self.run_cli(paths, out_sub="contra", extra=["--no-s0-same-day"])
        tb2 = r_contra["summary"]["time_blocks"]["reversal"]
        self.assertIs(tb2["s0_same_day_flag"], False)
        self.assertFalse(tb2["flag_consistent_with_observed_local_date"])
        self.assertTrue(any("不一致" in w for w in r_contra["summary"]["warnings"]))

        # cross-day: S0 on next local day
        src_next = self.make_sources(
            ts_cloud=TS_CLOUD, ts_s0=TS_S0_NEXT_DAY
        )
        paths_next = self.write_sources(src_next)
        r_next = self.run_cli(
            paths_next, out_sub="next", extra=["--no-s0-same-day"]
        )
        tb3 = r_next["summary"]["time_blocks"]["reversal"]
        self.assertFalse(tb3["observed_same_local_date"])
        self.assertEqual(tb3["date_gap_days"], 1)
        self.assertTrue(tb3["flag_consistent_with_observed_local_date"])
        self.assertIn("跨日", tb3["status_text"])
        # undefined flag is a placeholder, not silently treated as same-day
        r_unspec = self.run_cli(paths_next, out_sub="unspec")
        tb4 = r_unspec["summary"]["time_blocks"]["reversal"]
        self.assertIsNone(tb4["s0_same_day_flag"])
        self.assertIsNone(tb4["flag_consistent_with_observed_local_date"])
        self.assertTrue(any("--s0-same-day" in w for w in r_unspec["summary"]["warnings"]))
        # time-block caveat present in H1/H2 notes and limitations
        self.assertTrue(
            any("时间块" in n for n in r_unspec["summary"]["hypotheses"]["H1"]["notes"])
        )
        self.assertTrue(
            any("时间块" in lim for lim in r_unspec["summary"]["limitations"])
        )

    def test_t02_layering_does_not_override_h2(self) -> None:
        # 8 hit + 4 ok fallback: success 12/12, F3 pass (10.5 <= 12.0),
        # emails=1 = 8/12 = 66.7% (<75%, >=50%) -> H2 NOT_MET, T02 cloud PASS
        # (T02 §12.5 reports emails=1 only; it does not gate on it).
        specs = [hit_spec(6.0) for _ in range(8)] + [
            fallback_spec(10.5, grace=1.5) for _ in range(4)
        ]
        src = self.make_sources(rev_m1b=specs, include_home=False)
        res = self.run_cli(self.write_sources(src), extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        summary = res["summary"]
        h2 = summary["hypotheses"]["H2"]
        t02c = summary["t02_formal_criteria"]["cloud"]
        self.assertEqual(h2["status"], "NOT_MET")
        self.assertEqual(h2["observed"]["emails_one_n"], 8)
        self.assertEqual(t02c["overall_status"], "PASS")
        checks = {c["id"]: c for c in t02c["checks"]}
        self.assertEqual(checks["emails_one_report_only"]["status"], "INFO")
        self.assertEqual(checks["hit_fallback_explainable"]["status"], "INFO")
        self.assertEqual(checks["f3_fallback_e2e"]["status"], "PASS")
        self.assertIn("不互相覆盖", t02c["note"])
        self.assertIn("T02 通过、T04 角色阈值未达", t02c["note"])
        self.assertIn("T02 §12.5 分层判据", res["md"])

    def test_failures_conditional_e2e_and_e_msg_timeout(self) -> None:
        # 10 ok hits + 1 ok fallback (10.5) + 1 failed fallback E_MSG_TIMEOUT (e2e=100
        # must NOT enter quantiles): success 11/12, emails=1 10/12, fallback ok 1/2,
        # E_MSG=1 -> H2 NOT_MET; T02 cloud FAIL (E_MSG gate).
        specs = [hit_spec(6.5) for _ in range(10)] + [
            fallback_spec(10.5, grace=1.5),
            fallback_spec(
                100.0,
                ok=False,
                error_code="E_MSG_TIMEOUT",
                failure_stage="message",
                grace=1.5,
            ),
        ]
        src = self.make_sources(rev_m1b=specs, include_home=False)
        res = self.run_cli(self.write_sources(src), extra=["--s0-same-day"])
        self.assertEqual(res["rc"], 0, res["stderr"])
        summary = res["summary"]
        rev_m1b = summary["role_tables"]["reversal"]["m1b"]
        self.assertEqual(rev_m1b["n_ok"], 11)
        self.assertEqual(rev_m1b["e2e_s"]["n"], 11)
        self.assertEqual(rev_m1b["e2e_s"]["max"], 10.5)  # failed 100.0 excluded
        self.assertAlmostEqual(rev_m1b["e2e_s"]["p50"], 6.5, places=6)
        h2 = summary["hypotheses"]["H2"]
        checks = {c["id"]: c for c in h2["checks"]}
        self.assertEqual(checks["success_ge_90pct"]["status"], "PASS")
        self.assertEqual(checks["emails_one_ge_75pct"]["status"], "PASS")
        self.assertEqual(checks["fallback_rounds_success"]["status"], "FAIL")
        self.assertEqual(checks["f3_fallback_e2e"]["status"], "PASS")
        self.assertEqual(checks["e_msg_timeout_zero"]["status"], "FAIL")
        self.assertEqual(h2["status"], "NOT_MET")
        self.assertEqual(h2["observed"]["e_msg_timeout"], 1)
        self.assertEqual(summary["failures"]["overall"]["e_msg_timeout"], 1)
        failed = summary["failures"]["overall"]["failed_rounds"]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["error_code"], "E_MSG_TIMEOUT")
        self.assertEqual(failed[0]["failure_stage"], "message")
        self.assertEqual(
            summary["failures"]["by_role_arm"]["reversal"]["M1b"]["e_msg_timeout"], 1
        )
        self.assertEqual(
            summary["t02_formal_criteria"]["cloud"]["overall_status"], "FAIL"
        )
        # fallback table lists both fallback rounds, failed one flagged
        fb_rounds = summary["role_tables"]["reversal"]["fallback"]["rounds"]
        self.assertEqual(len(fb_rounds), 2)
        self.assertEqual(sum(1 for r in fb_rounds if not r["ok"]), 1)
        self.assertEqual(len(summary["rounds"]["role"]), 50)

    def test_evidence_jsonl_proxy_and_pcap_semantics(self) -> None:
        # End-to-end without raw: both must be null, JSONL proxy counted.
        res = self.baseline(include_home=False)
        self.assertEqual(res["rc"], 0)
        ev = res["summary"]["role_tables"]["reversal"]["m1b"]["m1b"]["evidence"]
        self.assertEqual(ev["pcap_available_rounds"], 0)
        self.assertIsNone(ev["hit"]["both_n"])
        self.assertEqual(ev["hit"]["jsonl_proxy_n"], 12)
        self.assertEqual(ev["hit"]["n"], 12)
        self.assertEqual(ev["fallback"]["n"], 0)
        self.assertEqual(
            res["summary"]["meta"]["evidence"]["pcap_rounds_available"], 0
        )
        self.assertIsNone(ev["both_total"])
        self.assertTrue(
            any("pcap 证据不可用" in w for w in res["summary"]["warnings"])
        )
        self.assertIn("pcap 不可用", res["md"])

        # Pure pcap evidence semantics (mirrors analyze._m1b_round_evidence)
        def rec_for(spec: dict) -> dict:
            r = build_record(
                spec,
                run_id=f"ev-{self._next_id()}",
                round_no=0,
                arm="M1b_one_delivery",
                topology="cloud_to_home",
                hop1=6.2,
            )
            return r

        hit = rec_for(hit_spec(6.5, hit_via="p1_reply"))
        pcap = {
            "a": {"first_inbound_probe_ts": 1.0, "first_probe_before_watcher_visible": True},
            "b": {"a_echo_reply_seen_at_b": True, "quic_initial_seen_at_b": True},
        }
        e = t04._evidence_from_pcap(hit, pcap)
        self.assertTrue(e["pcap_available"])
        self.assertIs(e["both"], True)
        # p1_reply hit needs echo; missing echo -> False
        pcap_no_echo = {
            "a": {"first_inbound_probe_ts": 1.0},
            "b": {"a_echo_reply_seen_at_b": False, "quic_initial_seen_at_b": True},
        }
        self.assertIs(t04._evidence_from_pcap(hit, pcap_no_echo)["both"], False)
        # quic_initial hit does not require echo
        hit_q = rec_for(hit_spec(6.5, hit_via="quic_initial"))
        self.assertIs(t04._evidence_from_pcap(hit_q, pcap_no_echo)["both"], True)
        # missing inbound P1 -> False
        self.assertIs(
            t04._evidence_from_pcap(
                hit_q,
                {"a": {}, "b": {"a_echo_reply_seen_at_b": False, "quic_initial_seen_at_b": True}},
            )["both"],
            False,
        )

        fb = rec_for(fallback_spec(10.5))
        pcap_fb = {
            "a": {
                "first_inbound_probe_ts": 1.0,
                "first_probe_before_watcher_visible": True,
            },
            "b": {},
        }
        e_fb = t04._evidence_from_pcap(fb, pcap_fb)
        self.assertIs(e_fb["both"], True)
        pcap_fb_late = {"a": {"first_probe_before_watcher_visible": False}, "b": {}}
        self.assertIs(t04._evidence_from_pcap(fb, pcap_fb_late)["both"], False)

        # aggregate both counts: 2 hit (both true) + 1 fallback (both true)
        hit_rows = [rec_for(hit_spec(6.5)), rec_for(hit_spec(6.5, hit_via="quic_initial"))]
        fb_rows = [rec_for(fallback_spec(10.5))]
        emap = {
            hit_rows[0]["run_id"]: t04._evidence_from_pcap(hit_rows[0], pcap),
            hit_rows[1]["run_id"]: t04._evidence_from_pcap(hit_rows[1], pcap_no_echo),
            fb_rows[0]["run_id"]: t04._evidence_from_pcap(fb_rows[0], pcap_fb),
        }
        summ = t04.summarize_evidence(hit_rows + fb_rows, emap)
        self.assertEqual(summ["hit"]["both_n"], 2)
        self.assertEqual(summ["hit"]["n"], 2)
        self.assertEqual(summ["fallback"]["both_n"], 1)
        self.assertEqual(summ["both_total"], 3)
        self.assertEqual(summ["pcap_available_rounds"], 3)

    def test_subprocess_cli_entrypoint(self) -> None:
        src = self.make_sources(include_home=False)
        paths = self.write_sources(src)
        out_dir = self.tmp / "derived" / "subproc"
        out_data = self.tmp / "data" / "subproc" / "role_rounds.jsonl"
        repo_root = Path(__file__).resolve().parents[1]
        cmd = [
            sys.executable,
            "experiments/b1/t04_role_analysis.py",
            "--real-lan", str(paths["real_lan"]),
            "--cloud", str(paths["cloud"]),
            "--s0-addon", str(paths["s0_addon"]),
            "--out-data", str(out_data),
            "--out-dir", str(out_dir),
            "--prefix", "T04_role_summary",
            "--boot", "50",
            "--s0-same-day",
            "--no-pcap-evidence",
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("verdicts:", proc.stdout)
        self.assertTrue((out_dir / "T04_role_summary.json").is_file())
        self.assertTrue((out_dir / "T04_role_summary.md").is_file())
        self.assertTrue((out_dir / "role_rounds_meta.json").is_file())
        self.assertEqual(len(out_data.read_text(encoding="utf-8").splitlines()), 50)
        # malformed/missing via subprocess: clear stderr, exit 2, no traceback
        proc2 = subprocess.run(
            cmd[:2]
            + [a if a != str(paths["real_lan"]) else str(self.tmp / "nope.jsonl") for a in cmd[2:]],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc2.returncode, 2)
        self.assertIn("missing/unreadable input file", proc2.stderr)
        self.assertNotIn("Traceback", proc2.stderr)

    def test_no_pcap_evidence_flag(self) -> None:
        src = self.make_sources(include_home=False)
        res = self.run_cli(
            self.write_sources(src),
            extra=["--s0-same-day", "--no-pcap-evidence"],
        )
        self.assertEqual(res["rc"], 0, res["stderr"])
        self.assertFalse(res["summary"]["meta"]["evidence"]["pcap_enabled"])
        self.assertIsNone(
            res["summary"]["role_tables"]["reversal"]["m1b"]["m1b"]["evidence"][
                "both_total"
            ]
        )
        self.assertTrue(any("--no-pcap-evidence" in w for w in res["summary"]["warnings"]))


if __name__ == "__main__":
    unittest.main()
