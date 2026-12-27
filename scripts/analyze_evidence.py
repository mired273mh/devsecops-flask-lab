"""Phân tích bộ GitHub Actions Artifacts và lịch sử Git qua 3 trạng thái thực nghiệm.

Đầu vào:
    - evidence/baseline/
    - evidence/remediated/
    - evidence/regression/
    - Lịch sử commit Git từ tag `baseline-v1` đến `remediated-v1`

Đầu ra:
    - analysis/csv/findings_comparison.csv
    - analysis/csv/pipeline_timing.csv
    - analysis/csv/triage_accuracy.csv
    - analysis/csv/remediation_mttr.csv
    - analysis/charts/findings_before_after_regression.png (300 DPI)
    - analysis/charts/pipeline_stage_timing.png (300 DPI)
    - analysis/charts/triage_accuracy_precision.png (300 DPI)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from evaluate_gate import evaluate_all  # noqa: E402

STATES: tuple[tuple[str, str], ...] = (
    ("baseline", "1. Baseline (Chưa vá)"),
    ("remediated", "2. Remediated (Đã vá)"),
    ("regression", "3. Regression (Hồi quy)"),
)

REQUIRED_FILES: tuple[str, ...] = (
    "pytest-report.json",
    "gitleaks.json",
    "bandit.json",
    "semgrep.json",
    "trivy-fs.json",
    "trivy-image.json",
    "trivy-config.json",
    "sbom.cdx.json",
    "zap-report.json",
    "quality-gate-result.json",
    "timing-unit-test.json",
    "timing-secret-scan.json",
    "timing-sast-scan.json",
    "timing-sca-sbom.json",
    "timing-dast-scan.json",
)

TIMING_JOB_LABELS: dict[str, str] = {
    "unit-test": "1. Unit Test (pytest)",
    "secret-scan": "2. Secret Scan (Gitleaks)",
    "sast-scan": "3. SAST (Bandit + Semgrep)",
    "sca-sbom": "4-5. SCA & SBOM (Trivy + CycloneDX)",
    "dast-scan": "6. DAST (OWASP ZAP Baseline)",
}

SECURITY_JOBS: tuple[str, ...] = (
    "secret-scan",
    "sast-scan",
    "sca-sbom",
    "dast-scan",
)

VULN_TARGET_META: dict[str, dict[str, str]] = {
    "VULN-01": {
        "group": "SAST",
        "title": "SQL Injection trong auth & search (CWE-89)",
    },
    "VULN-02": {
        "group": "SAST",
        "title": "Reflected XSS tại /search (CWE-79)",
    },
    "VULN-03": {
        "group": "SAST",
        "title": "Flask Debug Mode & Bind 0.0.0.0 (CWE-489)",
    },
    "VULN-04": {
        "group": "Secret Scan",
        "title": "Hardcoded Fake Secret/Token trong config (CWE-798)",
    },
    "VULN-05": {
        "group": "SCA / SBOM",
        "title": "Thư viện Flask/Werkzeug/Jinja2 cũ có CVE (CWE-1395)",
    },
    "VULN-06": {
        "group": "DAST",
        "title": "Thiếu HTTP Security Headers, Cookie Flags & Anti-CSRF (CWE-693)",
    },
    "VULN-07": {
        "group": "Container IaC",
        "title": "Container chạy root & thiếu HEALTHCHECK (CWE-250)",
    },
    "FP-01": {
        "group": "SAST (FP Triage)",
        "title": "Bandit B311 random.choice chọn badge UI (False Positive)",
    },
}


def validate_evidence_tree(evidence_dir: Path) -> dict[str, Path]:
    """Kiểm tra đủ toàn bộ file JSON bắt buộc trong 3 thư mục thực nghiệm."""
    if not evidence_dir.exists():
        raise FileNotFoundError(
            f"Không tìm thấy thư mục evidence tại: {evidence_dir.resolve()}"
        )

    state_dirs: dict[str, Path] = {}
    missing: list[str] = []
    for state, _ in STATES:
        sdir = evidence_dir / state
        if not sdir.is_dir():
            missing.append(f"{state}/ (thiếu thư mục)")
            continue
        for fname in REQUIRED_FILES:
            fpath = sdir / fname
            if not fpath.is_file():
                missing.append(f"{state}/{fname}")
        state_dirs[state] = sdir

    if missing:
        raise FileNotFoundError(
            "Thiếu dữ liệu minh chứng bắt buộc:\n- " + "\n- ".join(missing)
        )
    return state_dirs


def read_json(path: Path) -> Any:
    """Đọc JSON và báo lỗi rõ ràng nếu tệp rỗng hoặc sai cú pháp."""
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        raise ValueError(f"Tệp JSON rỗng: {path}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Lỗi cú pháp JSON tại {path}: {exc}") from exc


def build_findings_comparison(
    state_dirs: dict[str, Path], policy_path: Path
) -> pd.DataFrame:
    """Tổng hợp số phát hiện theo công cụ và mức độ nghiêm trọng qua 3 trạng thái."""
    rows: list[dict[str, Any]] = []
    for state, state_label in STATES:
        sdir = state_dirs[state]
        gate_doc = read_json(sdir / "quality-gate-result.json")
        # Đánh giá trực tiếp lại từ raw reports theo policy để bảo đảm nhất quán
        evaluated = evaluate_all(sdir, policy_path)
        verdict = evaluated["verdict"]
        archived_verdict = gate_doc.get("verdict", verdict)
        if verdict != archived_verdict:
            raise ValueError(
                f"Mâu thuẫn verdict ở {state}: archived={archived_verdict}, evaluated={verdict}"
            )

        for check in evaluated["checks"]:
            counts = check.get("counts") or {}
            rows.append(
                {
                    "state": state,
                    "state_label": state_label,
                    "gate_verdict": verdict,
                    "tool": check["tool"],
                    "layer": check["layer"],
                    "status": check["status"],
                    "critical": int(counts.get("CRITICAL", 0)),
                    "high": int(counts.get("HIGH", 0)),
                    "medium": int(counts.get("MEDIUM", 0)),
                    "low": int(counts.get("LOW", 0)),
                    "info": int(counts.get("INFO", 0)),
                    "total_items": int(check.get("total", 0)),
                    "summary": check.get("summary", ""),
                    "block_reason": "; ".join(check.get("reasons") or []) or "-",
                }
            )
    return pd.DataFrame(rows)


def build_pipeline_timing(state_dirs: dict[str, Path]) -> pd.DataFrame:
    """Tổng hợp thời gian thực thi từng stage và tính security overhead từ timing-*.json."""
    rows: list[dict[str, Any]] = []
    for state, state_label in STATES:
        sdir = state_dirs[state]
        gate_doc = read_json(sdir / "quality-gate-result.json")
        verdict = gate_doc.get("verdict", "UNKNOWN")

        job_records: dict[str, dict[str, Any]] = {}
        for job_key in TIMING_JOB_LABELS:
            tdata = read_json(sdir / f"timing-{job_key}.json")
            job_records[job_key] = tdata

        unit_sec = float(job_records["unit-test"]["duration_seconds"])
        sec_sum = round(
            sum(float(job_records[k]["duration_seconds"]) for k in SECURITY_JOBS), 2
        )
        total_sum = round(
            sum(float(job_records[k]["duration_seconds"]) for k in TIMING_JOB_LABELS), 2
        )
        critical_path = round(
            max(float(job_records[k]["duration_seconds"]) for k in TIMING_JOB_LABELS), 2
        )
        overhead_vs_unit = round(sec_sum / unit_sec, 2) if unit_sec > 0 else 0.0
        parallel_overhead_vs_unit = (
            round(max(0.0, critical_path - unit_sec), 2)
        )

        for job_key, job_label in TIMING_JOB_LABELS.items():
            rec = job_records[job_key]
            dur = float(rec["duration_seconds"])
            share_pct = round((dur / total_sum) * 100, 1) if total_sum > 0 else 0.0
            rows.append(
                {
                    "state": state,
                    "state_label": state_label,
                    "row_type": "job",
                    "job": job_key,
                    "job_label": job_label,
                    "status": rec.get("status", ""),
                    "duration_seconds": dur,
                    "share_of_cumulative_pct": share_pct,
                    "security_overhead_vs_unit_x": overhead_vs_unit,
                    "critical_path_delta_vs_unit_s": parallel_overhead_vs_unit,
                    "run_id": str(rec.get("run_id", "")),
                    "event_name": rec.get("event_name", ""),
                    "gate_verdict": verdict,
                }
            )

        rows.append(
            {
                "state": state,
                "state_label": state_label,
                "row_type": "summary_security_sum",
                "job": "security-layers-sum",
                "job_label": "Tổng 4 lớp bảo mật (cộng dồn)",
                "status": verdict,
                "duration_seconds": sec_sum,
                "share_of_cumulative_pct": round((sec_sum / total_sum) * 100, 1)
                if total_sum > 0
                else 0.0,
                "security_overhead_vs_unit_x": overhead_vs_unit,
                "critical_path_delta_vs_unit_s": parallel_overhead_vs_unit,
                "run_id": str(job_records["unit-test"].get("run_id", "")),
                "event_name": job_records["unit-test"].get("event_name", ""),
                "gate_verdict": verdict,
            }
        )
        rows.append(
            {
                "state": state,
                "state_label": state_label,
                "row_type": "summary_total_sum",
                "job": "all-jobs-sum",
                "job_label": "Tổng cộng dồn 5 job",
                "status": verdict,
                "duration_seconds": total_sum,
                "share_of_cumulative_pct": 100.0,
                "security_overhead_vs_unit_x": overhead_vs_unit,
                "critical_path_delta_vs_unit_s": parallel_overhead_vs_unit,
                "run_id": str(job_records["unit-test"].get("run_id", "")),
                "event_name": job_records["unit-test"].get("event_name", ""),
                "gate_verdict": verdict,
            }
        )
        rows.append(
            {
                "state": state,
                "state_label": state_label,
                "row_type": "summary_critical_path",
                "job": "parallel-critical-path",
                "job_label": "Critical Path song song (max job)",
                "status": verdict,
                "duration_seconds": critical_path,
                "share_of_cumulative_pct": round((critical_path / total_sum) * 100, 1)
                if total_sum > 0
                else 0.0,
                "security_overhead_vs_unit_x": overhead_vs_unit,
                "critical_path_delta_vs_unit_s": parallel_overhead_vs_unit,
                "run_id": str(job_records["unit-test"].get("run_id", "")),
                "event_name": job_records["unit-test"].get("event_name", ""),
                "gate_verdict": verdict,
            }
        )

    return pd.DataFrame(rows)


def _classify_bandit_item(item: dict[str, Any]) -> str:
    test_id = str(item.get("test_id", ""))
    filename = str(item.get("filename", "")).replace("\\", "/")
    if test_id == "B311" and filename.endswith("app/routes.py"):
        return "FP"
    if test_id in {"B201", "B104", "B608", "B105"}:
        return "TP"
    raise ValueError(f"Bandit finding chưa phân loại: {test_id} @ {filename}")


def _classify_semgrep_item(item: dict[str, Any]) -> str:
    path = str(item.get("path", "")).replace("\\", "/")
    if any(path.endswith(suffix) for suffix in ("app/db.py", "app/routes.py", "run.py")):
        return "TP"
    raise ValueError(f"Semgrep finding chưa phân loại: {item.get('check_id')} @ {path}")


def build_triage_accuracy(baseline_dir: Path) -> pd.DataFrame:
    """Đọc toàn bộ findings của Baseline, đối chiếu TP/FP và tính Precision từng công cụ."""
    records: list[dict[str, Any]] = []

    def add_row(
        tool: str,
        layer: str,
        tp: int,
        fp: int,
        info_only: int,
        notes: str,
    ) -> None:
        actionable = tp + fp
        precision = round((tp / actionable) * 100, 2) if actionable > 0 else 0.0
        records.append(
            {
                "tool": tool,
                "layer": layer,
                "raw_total_findings": tp + fp + info_only,
                "true_positive": tp,
                "false_positive": fp,
                "informational_non_vuln": info_only,
                "actionable_total": actionable,
                "precision_pct": precision,
                "notes": notes,
            }
        )

    # 1. Gitleaks
    gl_items = read_json(baseline_dir / "gitleaks.json")
    gl_tp = sum(1 for x in gl_items if x.get("RuleID") == "lab-fake-secret")
    if gl_tp != len(gl_items):
        raise ValueError("Phát hiện finding Gitleaks ngoài danh mục kiểm soát")
    add_row(
        "Gitleaks v8.30.1",
        "2. Secret Scan",
        tp=gl_tp,
        fp=0,
        info_only=0,
        notes="2/2 phát hiện đúng fake secret/token (VULN-04) ở app/config.py",
    )

    # 2. Bandit
    bd_results = read_json(baseline_dir / "bandit.json").get("results") or []
    bd_tp = sum(1 for r in bd_results if _classify_bandit_item(r) == "TP")
    bd_fp = sum(1 for r in bd_results if _classify_bandit_item(r) == "FP")
    add_row(
        "Bandit 1.9.4",
        "3a. SAST (Bandit)",
        tp=bd_tp,
        fp=bd_fp,
        info_only=0,
        notes="6 TP (B201, B104, B608 x2, B105 x2); 1 FP (FP-01: B311 random UI badge)",
    )

    # 3. Semgrep
    sg_results = read_json(baseline_dir / "semgrep.json").get("results") or []
    sg_tp = sum(1 for r in sg_results if _classify_semgrep_item(r) == "TP")
    add_row(
        "Semgrep 1.190.0",
        "3b. SAST (Semgrep)",
        tp=sg_tp,
        fp=0,
        info_only=0,
        notes="9/9 cảnh báo trỏ đúng vị trí VULN-01/02/03 (gồm 1 rule django trùng mẫu ở routes.py)",
    )

    # 4a. Trivy FS
    tf_results = read_json(baseline_dir / "trivy-fs.json").get("Results") or []
    tf_vulns = [v for res in tf_results for v in (res.get("Vulnerabilities") or [])]
    add_row(
        "Trivy FS v0.70.0",
        "4a. SCA (Dependencies)",
        tp=len(tf_vulns),
        fp=0,
        info_only=0,
        notes="13/13 CVE thật trên Flask 3.0.0, Jinja2 3.1.2, Werkzeug 3.0.1 (VULN-05)",
    )

    # 4b. Trivy Image
    ti_results = read_json(baseline_dir / "trivy-image.json").get("Results") or []
    ti_vulns = [v for res in ti_results for v in (res.get("Vulnerabilities") or [])]
    app_pkg_vulns = [
        v for v in ti_vulns if v.get("PkgName") in {"Flask", "Jinja2", "Werkzeug"}
    ]
    pip_pkg_vulns = [v for v in ti_vulns if v.get("PkgName") == "pip"]
    add_row(
        "Trivy Image v0.70.0",
        "4b. SCA (Container Image)",
        tp=len(ti_vulns),
        fp=0,
        info_only=0,
        notes=(
            f"{len(app_pkg_vulns)} CVE app packages + {len(pip_pkg_vulns)} CVE thật ở pip 25.0.1 "
            "(công cụ build base image, không lộ qua HTTP runtime)"
        ),
    )

    # 4c. Trivy Config
    tc_results = read_json(baseline_dir / "trivy-config.json").get("Results") or []
    tc_fails = [
        m
        for res in tc_results
        for m in (res.get("Misconfigurations") or [])
        if str(m.get("Status", "FAIL")).upper() == "FAIL"
    ]
    add_row(
        "Trivy Config v0.70.0",
        "4c. IaC (Dockerfile)",
        tp=len(tc_fails),
        fp=0,
        info_only=0,
        notes="2/2 misconfiguration thật trên Dockerfile: DS-0002 (root) & DS-0026 (HEALTHCHECK)",
    )

    # 5. OWASP ZAP Baseline (dedup by pluginid khớp logic Quality Gate)
    zap_sites = read_json(baseline_dir / "zap-report.json").get("site") or []
    zap_plugins: dict[str, str] = {}
    for site in zap_sites:
        for alert in site.get("alerts") or []:
            pid = str(alert.get("pluginid", ""))
            zap_plugins.setdefault(pid, str(alert.get("riskcode", "0")))
    zap_tp = sum(1 for risk in zap_plugins.values() if risk in {"1", "2", "3"})
    zap_info = sum(1 for risk in zap_plugins.values() if risk == "0")
    add_row(
        "OWASP ZAP 2.17.1",
        "6. DAST (Baseline)",
        tp=zap_tp,
        fp=0,
        info_only=zap_info,
        notes="9 plugin cảnh báo thật (Medium 3, Low 6); 3 plugin Informational (10111, 10049, 10112)",
    )

    df = pd.DataFrame(records)
    total_tp = int(df["true_positive"].sum())
    total_fp = int(df["false_positive"].sum())
    total_info = int(df["informational_non_vuln"].sum())
    total_actionable = total_tp + total_fp
    df.loc[len(df)] = {
        "tool": "TOTAL_ALL_TOOLS",
        "layer": "Tổng hợp 6 lớp",
        "raw_total_findings": total_tp + total_fp + total_info,
        "true_positive": total_tp,
        "false_positive": total_fp,
        "informational_non_vuln": total_info,
        "actionable_total": total_actionable,
        "precision_pct": round((total_tp / total_actionable) * 100, 2)
        if total_actionable > 0
        else 0.0,
        "notes": "Tỷ lệ xác minh đúng tổng thể trên toàn bộ cảnh báo có mức độ Low trở lên",
    }
    return df


def _git_output(repo_dir: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def build_remediation_mttr(
    repo_dir: Path, baseline_tag: str, remediated_tag: str
) -> pd.DataFrame:
    """Trích xuất lịch sử Git thật để tính thời gian khắc phục (MTTR) từng mã lỗi."""
    baseline_raw = _git_output(
        repo_dir, ["log", "-1", "--format=%H|%cI|%s", baseline_tag]
    )
    base_sha, base_iso, _ = baseline_raw.split("|", 2)
    base_dt = datetime.fromisoformat(base_iso)

    log_raw = _git_output(
        repo_dir,
        ["log", "--reverse", "--format=%H|%cI|%s", f"{baseline_tag}..{remediated_tag}"],
    )
    commits: list[tuple[str, datetime, str]] = []
    for line in log_raw.splitlines():
        if not line.strip():
            continue
        sha, iso_str, subject = line.split("|", 2)
        commits.append((sha, datetime.fromisoformat(iso_str), subject))

    rows: list[dict[str, Any]] = []
    prev_dt = base_dt
    for idx, (vuln_id, meta) in enumerate(VULN_TARGET_META.items()):
        pattern = re.compile(rf"\b{re.escape(vuln_id)}\b")
        matched = [c for c in commits if pattern.search(c[2])]
        if not matched:
            raise ValueError(
                f"Không tìm thấy commit khắc phục cho {vuln_id} trong dải {baseline_tag}..{remediated_tag}"
            )

        first_sha, first_dt, first_subj = matched[0]
        final_sha, final_dt, final_subj = matched[-1]
        elapsed_base_sec = int(round((final_dt - base_dt).total_seconds()))
        inc_sec = int(round((final_dt - prev_dt).total_seconds()))
        prev_dt = final_dt

        rows.append(
            {
                "vuln_id": vuln_id,
                "group": meta["group"],
                "description": meta["title"],
                "baseline_commit": base_sha[:7],
                "baseline_timestamp": base_dt.isoformat(),
                "first_fix_commit": first_sha[:7],
                "final_fix_commit": final_sha[:7],
                "commit_count": len(matched),
                "commit_message": final_subj if len(matched) == 1 else f"{first_subj} -> {final_subj}",
                "fix_timestamp": final_dt.isoformat(),
                "incremental_fix_seconds": inc_sec,
                "incremental_fix_minutes": round(inc_sec / 60.0, 2),
                "elapsed_from_baseline_seconds": elapsed_base_sec,
                "elapsed_from_baseline_minutes": round(elapsed_base_sec / 60.0, 2),
                "order_index": idx + 1,
            }
        )

    df = pd.DataFrame(rows)
    vuln_only = df[df["vuln_id"].str.startswith("VULN-")]
    merge_sha, merge_dt, merge_subj = commits[-1]
    total_cycle_sec = int(round((merge_dt - base_dt).total_seconds()))
    mean_inc_min = round(float(vuln_only["incremental_fix_minutes"].mean()), 2)
    mean_base_min = round(float(vuln_only["elapsed_from_baseline_minutes"].mean()), 2)

    df.loc[len(df)] = {
        "vuln_id": "SUMMARY_MTTR",
        "group": "7 VULN",
        "description": f"Trung bình MTTR (7 lỗ hổng) & Tổng chu kỳ tới {merge_subj}",
        "baseline_commit": base_sha[:7],
        "baseline_timestamp": base_dt.isoformat(),
        "first_fix_commit": "-",
        "final_fix_commit": merge_sha[:7],
        "commit_count": len(commits),
        "commit_message": merge_subj,
        "fix_timestamp": merge_dt.isoformat(),
        "incremental_fix_seconds": int(vuln_only["incremental_fix_seconds"].sum()),
        "incremental_fix_minutes": mean_inc_min,
        "elapsed_from_baseline_seconds": total_cycle_sec,
        "elapsed_from_baseline_minutes": mean_base_min,
        "order_index": len(df) + 1,
    }
    return df.drop(columns=["order_index"])


def setup_plot_style() -> None:
    """Cấu hình font hỗ trợ tiếng Việt và giao diện biểu đồ 300 DPI."""
    plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Segoe UI", "Arial"]
    plt.rcParams["axes.unicode_minus"] = False
    plt.rcParams["figure.dpi"] = 150
    plt.rcParams["savefig.dpi"] = 300


def plot_findings_comparison(df: pd.DataFrame, out_path: Path) -> None:
    """Vẽ biểu đồ cột so sánh số phát hiện qua 3 trạng thái theo từng công cụ."""
    tools_order = [
        ("gitleaks", "Gitleaks\n(Secret)"),
        ("bandit", "Bandit\n(SAST)"),
        ("semgrep", "Semgrep\n(SAST)"),
        ("trivy_fs", "Trivy FS\n(SCA PyPI)"),
        ("trivy_image", "Trivy Image\n(Container)"),
        ("trivy_config", "Trivy IaC\n(Dockerfile)"),
        ("zap", "OWASP ZAP\n(DAST >= Low)"),
    ]

    # Với ZAP, chỉ tính cảnh báo bảo mật mức Low trở lên (loại Info telemetry)
    def value_for(state: str, tool: str) -> int:
        row = df[(df["state"] == state) & (df["tool"] == tool)].iloc[0]
        if tool == "zap":
            return int(row["critical"] + row["high"] + row["medium"] + row["low"])
        return int(row["total_items"])

    labels = [label for _, label in tools_order]
    base_vals = [value_for("baseline", t) for t, _ in tools_order]
    rem_vals = [value_for("remediated", t) for t, _ in tools_order]
    reg_vals = [value_for("regression", t) for t, _ in tools_order]

    x = list(range(len(labels)))
    width = 0.26

    fig, ax = plt.subplots(figsize=(12, 6.2))
    bars_b = ax.bar(
        [i - width for i in x], base_vals, width, label="1. Baseline (FAIL)", color="#d62728"
    )
    bars_r = ax.bar(
        x, rem_vals, width, label="2. Remediated (PASS)", color="#2ca02c"
    )
    bars_g = ax.bar(
        [i + width for i in x], reg_vals, width, label="3. Regression (BLOCKED)", color="#ff7f0e"
    )

    for bars in (bars_b, bars_r, bars_g):
        for bar in bars:
            h = int(bar.get_height())
            ax.annotate(
                f"{h}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=9,
                fontweight="bold",
            )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.5)
    ax.set_ylabel("Số lượng phát hiện (findings / CVEs / alerts)", fontsize=10.5)
    ax.set_title(
        "So sánh số phát hiện bảo mật giữa Baseline vs Remediated vs Controlled Regression",
        fontsize=12.5,
        fontweight="bold",
        pad=14,
    )
    ax.set_ylim(0, max(base_vals + rem_vals + reg_vals) + 4)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper left", frameon=True)

    fig.text(
        0.5,
        0.01,
        "Ghi chú: 6 CVE còn lại ở Trivy Image (Remediated/Regression) thuộc gói pip 25.0.1 trong base image python:3.12.16-slim (0 CVE ở Flask/Jinja2/Werkzeug).",
        ha="center",
        fontsize=8.5,
        color="#444444",
    )
    plt.tight_layout(rect=[0, 0.04, 1, 1])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)


def plot_pipeline_timing(df: pd.DataFrame, out_path: Path) -> None:
    """Vẽ biểu đồ thời gian chạy từng job across 3 trạng thái thực nghiệm."""
    job_df = df[df["row_type"] == "job"].copy()
    job_order = list(TIMING_JOB_LABELS.keys())
    job_names = [TIMING_JOB_LABELS[k] for k in job_order]

    def dur_for(state: str, job: str) -> float:
        sub = job_df[(job_df["state"] == state) & (job_df["job"] == job)]
        return float(sub["duration_seconds"].iloc[0])

    base_d = [dur_for("baseline", j) for j in job_order]
    rem_d = [dur_for("remediated", j) for j in job_order]
    reg_d = [dur_for("regression", j) for j in job_order]

    y = list(range(len(job_names)))
    h = 0.25

    fig, ax = plt.subplots(figsize=(11.5, 6.2))
    b1 = ax.barh(
        [i - h for i in y], base_d, h, label="1. Baseline", color="#d62728"
    )
    b2 = ax.barh(
        y, rem_d, h, label="2. Remediated (PR #1)", color="#2ca02c"
    )
    b3 = ax.barh(
        [i + h for i in y], reg_d, h, label="3. Regression (PR #2)", color="#ff7f0e"
    )

    for bars in (b1, b2, b3):
        for bar in bars:
            w = bar.get_width()
            ax.annotate(
                f"{w:.2f}s",
                xy=(w, bar.get_y() + bar.get_height() / 2),
                xytext=(4, 0),
                textcoords="offset points",
                ha="left",
                va="center",
                fontsize=8.5,
            )

    ax.set_yticks(y)
    ax.set_yticklabels(job_names, fontsize=9.5)
    ax.invert_yaxis()
    ax.set_xlabel("Thời gian thực thi từng job (giây)", fontsize=10.5)
    ax.set_title(
        "Thời gian thực thi các Stage trong Pipeline DevSecOps (Chạy song song trên ubuntu-latest)",
        fontsize=12,
        fontweight="bold",
        pad=14,
    )
    ax.set_xlim(0, max(base_d + rem_d + reg_d) * 1.18)
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    ax.legend(loc="upper right", frameon=True)

    summary_lines = []
    for st, lbl in STATES:
        unit_s = dur_for(st, "unit-test")
        cpath_s = float(
            df[(df["state"] == st) & (df["row_type"] == "summary_critical_path")][
                "duration_seconds"
            ].iloc[0]
        )
        sum_s = float(
            df[(df["state"] == st) & (df["row_type"] == "summary_total_sum")][
                "duration_seconds"
            ].iloc[0]
        )
        summary_lines.append(
            f"{lbl}: Unit={unit_s:.2f}s | Critical Path (max job)={cpath_s:.2f}s | Tổng cộng dồn 5 job={sum_s:.2f}s"
        )

    fig.text(
        0.5,
        0.015,
        "\n".join(summary_lines),
        ha="center",
        va="bottom",
        fontsize=8,
        color="#333333",
        linespacing=1.35,
    )
    plt.tight_layout(rect=[0, 0.11, 1, 1])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)


def plot_triage_accuracy(df: pd.DataFrame, out_path: Path) -> None:
    """Vẽ biểu đồ phân loại True Positive / False Positive / Informational theo công cụ."""
    tools_df = df[df["tool"] != "TOTAL_ALL_TOOLS"].copy()
    labels = tools_df["tool"].tolist()
    tp_vals = tools_df["true_positive"].astype(int).tolist()
    fp_vals = tools_df["false_positive"].astype(int).tolist()
    info_vals = tools_df["informational_non_vuln"].astype(int).tolist()
    precisions = tools_df["precision_pct"].astype(float).tolist()

    x = list(range(len(labels)))
    fig, ax = plt.subplots(figsize=(11.5, 6.0))

    ax.bar(x, tp_vals, width=0.52, label="True Positive (TP)", color="#1f77b4")
    ax.bar(
        x,
        fp_vals,
        width=0.52,
        bottom=tp_vals,
        label="False Positive (FP)",
        color="#d62728",
    )
    bottom_info = [t + f for t, f in zip(tp_vals, fp_vals)]
    ax.bar(
        x,
        info_vals,
        width=0.52,
        bottom=bottom_info,
        label="Informational (Non-vuln)",
        color="#9467bd",
    )

    for idx, (tot, prec, fp_cnt, inf_cnt) in enumerate(
        zip([b + i for b, i in zip(bottom_info, info_vals)], precisions, fp_vals, info_vals)
    ):
        suffix = f"TP={tp_vals[idx]}"
        if fp_cnt:
            suffix += f", FP={fp_cnt}"
        if inf_cnt:
            suffix += f", Info={inf_cnt}"
        ax.annotate(
            f"{prec:.1f}%\n({suffix})",
            xy=(idx, tot),
            xytext=(0, 5),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right", fontsize=9.5)
    ax.set_ylabel("Số lượng cảnh báo ở mốc Baseline", fontsize=10.5)
    ax.set_title(
        "Độ chính xác xác minh (True Positive vs False Positive & Precision) theo từng công cụ",
        fontsize=12,
        fontweight="bold",
        pad=14,
    )
    ax.set_ylim(0, max(b + i for b, i in zip(bottom_info, info_vals)) + 5)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="upper left", frameon=True)

    fig.text(
        0.5,
        0.015,
        "Ghi chú: Precision = TP / (TP + FP) trên các cảnh báo bảo mật (>= Low); 3 cảnh báo ZAP Informational được tách riêng làm telemetry.",
        ha="center",
        fontsize=8.5,
        color="#444444",
    )
    plt.tight_layout(rect=[0, 0.05, 1, 1])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)


def run_analysis(
    evidence_dir: Path,
    output_dir: Path,
    policy_path: Path,
    repo_dir: Path,
    baseline_tag: str,
    remediated_tag: str,
) -> dict[str, Path]:
    """Điều phối toàn bộ pipeline phân tích dữ liệu, xuất CSV và biểu đồ 300 DPI."""
    state_dirs = validate_evidence_tree(evidence_dir)
    csv_dir = output_dir / "csv"
    charts_dir = output_dir / "charts"
    csv_dir.mkdir(parents=True, exist_ok=True)
    charts_dir.mkdir(parents=True, exist_ok=True)

    findings_df = build_findings_comparison(state_dirs, policy_path)
    timing_df = build_pipeline_timing(state_dirs)
    triage_df = build_triage_accuracy(state_dirs["baseline"])
    mttr_df = build_remediation_mttr(repo_dir, baseline_tag, remediated_tag)

    outputs: dict[str, Path] = {
        "findings_csv": csv_dir / "findings_comparison.csv",
        "timing_csv": csv_dir / "pipeline_timing.csv",
        "triage_csv": csv_dir / "triage_accuracy.csv",
        "mttr_csv": csv_dir / "remediation_mttr.csv",
        "findings_chart": charts_dir / "findings_before_after_regression.png",
        "timing_chart": charts_dir / "pipeline_stage_timing.png",
        "triage_chart": charts_dir / "triage_accuracy_precision.png",
    }

    findings_df.to_csv(outputs["findings_csv"], index=False, encoding="utf-8-sig")
    timing_df.to_csv(outputs["timing_csv"], index=False, encoding="utf-8-sig")
    triage_df.to_csv(outputs["triage_csv"], index=False, encoding="utf-8-sig")
    mttr_df.to_csv(outputs["mttr_csv"], index=False, encoding="utf-8-sig")

    setup_plot_style()
    plot_findings_comparison(findings_df, outputs["findings_chart"])
    plot_pipeline_timing(timing_df, outputs["timing_chart"])
    plot_triage_accuracy(triage_df, outputs["triage_chart"])

    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phân tích GitHub Actions Artifacts và Git MTTR cho DevSecOps Flask Lab"
    )
    parser.add_argument("--evidence-dir", type=Path, default=Path("evidence"))
    parser.add_argument("--output-dir", type=Path, default=Path("analysis"))
    parser.add_argument("--policy", type=Path, default=Path("policy/quality-gate.json"))
    parser.add_argument("--repo-dir", type=Path, default=Path("."))
    parser.add_argument("--baseline-tag", default="baseline-v1")
    parser.add_argument("--remediated-tag", default="remediated-v1")
    args = parser.parse_args(argv)

    outputs = run_analysis(
        evidence_dir=args.evidence_dir,
        output_dir=args.output_dir,
        policy_path=args.policy,
        repo_dir=args.repo_dir,
        baseline_tag=args.baseline_tag,
        remediated_tag=args.remediated_tag,
    )
    print("Da xuat thanh cong toan bo tep phan tich:")
    for key, path in outputs.items():
        print(f"  - {key}: {path.as_posix()} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
