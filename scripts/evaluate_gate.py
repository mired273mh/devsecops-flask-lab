"""Đánh giá Quality Gate từ các báo cáo JSON thu thập trên CI/CD."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def load_json_file(path: Path) -> tuple[Any | None, str | None]:
    """Đọc file JSON an toàn, trả về (data, error_message)."""
    if not path.exists():
        return None, f"Thiếu file báo cáo: {path.name}"
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return None, None
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, f"Lỗi cú pháp JSON ở {path.name}: {exc}"


def empty_counts() -> dict[str, int]:
    """Tạo bộ đếm mức độ nghiêm trọng chuẩn."""
    return {level: 0 for level in SEVERITY_LEVELS}


def _evaluate_pytest(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "pytest-report.json")
    if err or not isinstance(data, dict):
        return {
            "tool": "pytest",
            "layer": "1. Unit Test",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
            "reasons": [err or "Báo cáo pytest không hợp lệ"],
        }

    total = int(data.get("total", 0))
    passed = int(data.get("passed", 0))
    failed = int(data.get("failed", 0))
    errors = int(data.get("errors", 0))
    reasons: list[str] = []

    if rule.get("require_total_gt_zero", True) and total <= 0:
        reasons.append("Không có test case nào được chạy (total == 0)")
    if failed > int(rule.get("max_failed", 0)):
        reasons.append(f"Test failed = {failed} > {rule.get('max_failed', 0)}")
    if errors > int(rule.get("max_errors", 0)):
        reasons.append(f"Test errors = {errors} > {rule.get('max_errors', 0)}")

    return {
        "tool": "pytest",
        "layer": "1. Unit Test",
        "status": "FAIL" if reasons else "PASS",
        "counts": empty_counts(),
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "summary": f"{passed}/{total} passed (failed={failed}, errors={errors})",
        "reasons": reasons,
    }


def _evaluate_gitleaks(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "gitleaks.json")
    if err:
        return {
            "tool": "gitleaks",
            "layer": "2. Secret Scan",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing report",
            "reasons": [err],
        }

    findings = data if isinstance(data, list) else []
    counts = empty_counts()
    counts["CRITICAL"] = len(findings)
    max_findings = int(rule.get("max_findings", 0))
    reasons = (
        [f"Phát hiện {len(findings)} secret bị lộ (> {max_findings})"]
        if len(findings) > max_findings
        else []
    )

    return {
        "tool": "gitleaks",
        "layer": "2. Secret Scan",
        "status": "FAIL" if reasons else "PASS",
        "counts": counts,
        "total": len(findings),
        "summary": f"{len(findings)} secret(s)",
        "reasons": reasons,
    }


def _evaluate_bandit(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "bandit.json")
    if err or not isinstance(data, dict):
        return {
            "tool": "bandit",
            "layer": "3a. SAST (Bandit)",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing/invalid report",
            "reasons": [err or "Báo cáo Bandit không hợp lệ"],
        }

    counts = empty_counts()
    results = data.get("results") or []
    for item in results:
        sev = str(item.get("issue_severity", "LOW")).upper()
        counts[sev if sev in counts else "LOW"] += 1

    reasons: list[str] = []
    if counts["HIGH"] > int(rule.get("max_high", 0)):
        reasons.append(f"HIGH = {counts['HIGH']} > {rule.get('max_high', 0)}")
    if counts["MEDIUM"] > int(rule.get("max_medium", 0)):
        reasons.append(f"MEDIUM = {counts['MEDIUM']} > {rule.get('max_medium', 0)}")
    if "max_low" in rule and counts["LOW"] > int(rule["max_low"]):
        reasons.append(f"LOW = {counts['LOW']} > {rule['max_low']}")

    return {
        "tool": "bandit",
        "layer": "3a. SAST (Bandit)",
        "status": "FAIL" if reasons else "PASS",
        "counts": counts,
        "total": len(results),
        "summary": f"H:{counts['HIGH']} M:{counts['MEDIUM']} L:{counts['LOW']}",
        "reasons": reasons,
    }


def _evaluate_semgrep(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "semgrep.json")
    if err or not isinstance(data, dict):
        return {
            "tool": "semgrep",
            "layer": "3b. SAST (Semgrep)",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing/invalid report",
            "reasons": [err or "Báo cáo Semgrep không hợp lệ"],
        }

    counts = empty_counts()
    results = data.get("results") or []
    severity_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "INFO"}
    for item in results:
        raw_sev = str((item.get("extra") or {}).get("severity", "INFO")).upper()
        mapped = severity_map.get(raw_sev, "INFO")
        counts[mapped] += 1

    reasons: list[str] = []
    if counts["HIGH"] > int(rule.get("max_error", 0)):
        reasons.append(f"ERROR/HIGH = {counts['HIGH']} > {rule.get('max_error', 0)}")
    if counts["MEDIUM"] > int(rule.get("max_warning", 0)):
        reasons.append(
            f"WARNING/MEDIUM = {counts['MEDIUM']} > {rule.get('max_warning', 0)}"
        )

    return {
        "tool": "semgrep",
        "layer": "3b. SAST (Semgrep)",
        "status": "FAIL" if reasons else "PASS",
        "counts": counts,
        "total": len(results),
        "summary": f"H:{counts['HIGH']} M:{counts['MEDIUM']} I:{counts['INFO']}",
        "reasons": reasons,
    }


def _evaluate_trivy_vulns(
    artifacts_dir: Path,
    filename: str,
    tool_name: str,
    layer_name: str,
    rule: dict[str, Any],
) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / filename)
    if err or not isinstance(data, dict):
        return {
            "tool": tool_name,
            "layer": layer_name,
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing/invalid report",
            "reasons": [err or f"Báo cáo {filename} không hợp lệ"],
        }

    counts = empty_counts()
    total = 0
    for result in data.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            sev = str(vuln.get("Severity", "LOW")).upper()
            counts[sev if sev in counts else "LOW"] += 1
            total += 1

    reasons: list[str] = []
    if counts["CRITICAL"] > int(rule.get("max_critical", 0)):
        reasons.append(f"CRITICAL = {counts['CRITICAL']} > {rule.get('max_critical', 0)}")
    if counts["HIGH"] > int(rule.get("max_high", 0)):
        reasons.append(f"HIGH = {counts['HIGH']} > {rule.get('max_high', 0)}")

    return {
        "tool": tool_name,
        "layer": layer_name,
        "status": "FAIL" if reasons else "PASS",
        "counts": counts,
        "total": total,
        "summary": f"C:{counts['CRITICAL']} H:{counts['HIGH']} M:{counts['MEDIUM']} L:{counts['LOW']}",
        "reasons": reasons,
    }


def _evaluate_trivy_config(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "trivy-config.json")
    if err or not isinstance(data, dict):
        return {
            "tool": "trivy_config",
            "layer": "4c. IaC (Trivy Config)",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing/invalid report",
            "reasons": [err or "Báo cáo trivy-config.json không hợp lệ"],
        }

    counts = empty_counts()
    total = 0
    for result in data.get("Results") or []:
        for misconf in result.get("Misconfigurations") or []:
            if str(misconf.get("Status", "FAIL")).upper() != "FAIL":
                continue
            sev = str(misconf.get("Severity", "LOW")).upper()
            counts[sev if sev in counts else "LOW"] += 1
            total += 1

    reasons: list[str] = []
    if counts["CRITICAL"] > int(rule.get("max_critical", 0)):
        reasons.append(f"CRITICAL = {counts['CRITICAL']} > {rule.get('max_critical', 0)}")
    if counts["HIGH"] > int(rule.get("max_high", 0)):
        reasons.append(f"HIGH = {counts['HIGH']} > {rule.get('max_high', 0)}")

    return {
        "tool": "trivy_config",
        "layer": "4c. IaC (Trivy Config)",
        "status": "FAIL" if reasons else "PASS",
        "counts": counts,
        "total": total,
        "summary": f"C:{counts['CRITICAL']} H:{counts['HIGH']} M:{counts['MEDIUM']} L:{counts['LOW']}",
        "reasons": reasons,
    }


def _evaluate_cyclonedx(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "sbom.cdx.json")
    if err or not isinstance(data, dict):
        return {
            "tool": "cyclonedx",
            "layer": "5. SBOM (CycloneDX)",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing/invalid SBOM",
            "reasons": [err or "Báo cáo sbom.cdx.json không hợp lệ"],
        }

    components = data.get("components") or []
    min_comp = int(rule.get("min_components", 1))
    reasons: list[str] = []
    if data.get("bomFormat") != "CycloneDX":
        reasons.append("bomFormat không phải CycloneDX")
    if len(components) < min_comp:
        reasons.append(f"Số component SBOM = {len(components)} < {min_comp}")

    return {
        "tool": "cyclonedx",
        "layer": "5. SBOM (CycloneDX)",
        "status": "FAIL" if reasons else "PASS",
        "counts": empty_counts(),
        "total": len(components),
        "summary": f"{len(components)} components (spec {data.get('specVersion', '?')})",
        "reasons": reasons,
    }


def _evaluate_zap(artifacts_dir: Path, rule: dict[str, Any]) -> dict[str, Any]:
    data, err = load_json_file(artifacts_dir / "zap-report.json")
    if err or not isinstance(data, dict):
        return {
            "tool": "zap",
            "layer": "6. DAST (OWASP ZAP)",
            "status": "FAIL",
            "counts": empty_counts(),
            "total": 0,
            "summary": "missing/invalid report",
            "reasons": [err or "Báo cáo zap-report.json không hợp lệ"],
        }

    risk_map = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
    counts = empty_counts()
    seen_plugins: dict[str, dict[str, str]] = {}

    for site in data.get("site") or []:
        for alert in site.get("alerts") or []:
            pid = str(alert.get("pluginid", ""))
            risk_code = str(alert.get("riskcode", "0"))
            sev = risk_map.get(risk_code, "INFO")
            if pid not in seen_plugins:
                seen_plugins[pid] = {"severity": sev, "name": str(alert.get("name", pid))}
                counts[sev] += 1

    blocked_ids = {str(x) for x in (rule.get("blocked_plugin_ids") or [])}
    hit_blocked = sorted(pid for pid in seen_plugins if pid in blocked_ids)

    reasons: list[str] = []
    if counts["HIGH"] > int(rule.get("max_high", 0)):
        reasons.append(f"High alerts = {counts['HIGH']} > {rule.get('max_high', 0)}")
    if counts["MEDIUM"] > int(rule.get("max_medium", 0)):
        reasons.append(f"Medium alerts = {counts['MEDIUM']} > {rule.get('max_medium', 0)}")
    if hit_blocked:
        labels = ", ".join(f"{pid} ({seen_plugins[pid]['name']})" for pid in hit_blocked)
        reasons.append(f"Vi phạm plugin bắt buộc chặn: {labels}")

    return {
        "tool": "zap",
        "layer": "6. DAST (OWASP ZAP)",
        "status": "FAIL" if reasons else "PASS",
        "counts": counts,
        "total": len(seen_plugins),
        "blocked_plugins_hit": hit_blocked,
        "summary": f"H:{counts['HIGH']} M:{counts['MEDIUM']} L:{counts['LOW']} I:{counts['INFO']}",
        "reasons": reasons,
    }


def collect_timings(artifacts_dir: Path) -> list[dict[str, Any]]:
    """Thu thập toàn bộ file timing-*.json từ các job."""
    timings: list[dict[str, Any]] = []
    for path in sorted(artifacts_dir.glob("timing-*.json")):
        data, err = load_json_file(path)
        if not err and isinstance(data, dict):
            timings.append(data)
    return timings


def build_markdown_summary(result: dict[str, Any]) -> str:
    """Tạo bảng Markdown tổng hợp trạng thái Quality Gate và thời gian chạy."""
    verdict_icon = "PASS" if result["verdict"] == "PASS" else "FAIL (BLOCKED)"
    lines = [
        f"## DevSecOps Quality Gate: **{verdict_icon}**",
        "",
        "| Lớp kiểm soát | Trạng thái | Tóm tắt phát hiện | Lý do chặn (nếu có) |",
        "| :--- | :---: | :--- | :--- |",
    ]
    for check in result["checks"]:
        badge = "PASS" if check["status"] == "PASS" else "FAIL"
        reason_text = "; ".join(check["reasons"]) if check["reasons"] else "-"
        lines.append(
            f"| {check['layer']} | **{badge}** | {check.get('summary', '-')} | {reason_text} |"
        )

    if result["timings"]:
        total_sec = sum(float(t.get("duration_seconds", 0.0)) for t in result["timings"])
        lines.extend(
            [
                "",
                "### Thời gian thực thi từng Stage",
                "",
                "| Job / Stage | Trạng thái | Thời gian (giây) |",
                "| :--- | :---: | ---: |",
            ]
        )
        for t in result["timings"]:
            lines.append(
                f"| `{t.get('job', 'unknown')}` | {t.get('status', '-')} | {float(t.get('duration_seconds', 0.0)):.2f}s |"
            )
        lines.append(f"| **Tổng cộng (cộng dồn các job)** | — | **{total_sec:.2f}s** |")

    lines.append("")
    return "\n".join(lines)


def evaluate_all(artifacts_dir: Path, policy_path: Path) -> dict[str, Any]:
    """Chạy kiểm tra Quality Gate trên toàn bộ artifacts."""
    policy_data, err = load_json_file(policy_path)
    if err or not isinstance(policy_data, dict):
        raise RuntimeError(err or f"Không đọc được policy tại {policy_path}")

    gates = policy_data.get("gates") or {}
    checks = [
        _evaluate_pytest(artifacts_dir, gates.get("pytest", {})),
        _evaluate_gitleaks(artifacts_dir, gates.get("gitleaks", {})),
        _evaluate_bandit(artifacts_dir, gates.get("bandit", {})),
        _evaluate_semgrep(artifacts_dir, gates.get("semgrep", {})),
        _evaluate_trivy_vulns(
            artifacts_dir,
            "trivy-fs.json",
            "trivy_fs",
            "4a. SCA (Trivy FS)",
            gates.get("trivy_fs", {}),
        ),
        _evaluate_trivy_vulns(
            artifacts_dir,
            "trivy-image.json",
            "trivy_image",
            "4b. SCA (Trivy Image)",
            gates.get("trivy_image", {}),
        ),
        _evaluate_trivy_config(artifacts_dir, gates.get("trivy_config", {})),
        _evaluate_cyclonedx(artifacts_dir, gates.get("cyclonedx", {})),
        _evaluate_zap(artifacts_dir, gates.get("zap", {})),
    ]

    verdict = "FAIL" if any(c["status"] == "FAIL" for c in checks) else "PASS"
    timings = collect_timings(artifacts_dir)

    return {
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "policy_version": policy_data.get("policy_version", "1.0"),
        "verdict": verdict,
        "checks": checks,
        "timings": timings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate DevSecOps Quality Gate")
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    result = evaluate_all(args.artifacts_dir, args.policy)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    markdown = build_markdown_summary(result)
    print(markdown)

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")

    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
