# DevSecOps Secure SDLC Lab — Python Flask + 6-Layer GitHub Actions Pipeline

Dự án thực nghiệm cho **Đề tài 10: Tích hợp kiểm soát an toàn vào vòng đời phát triển ứng dụng Web (Secure SDLC)** trên ứng dụng web mẫu **Python Flask + SQLite** đóng gói bằng Docker, tự động hóa hoàn toàn kiểm soát bảo mật và cổng chất lượng (**Quality Gate**) trên GitHub Actions (`ubuntu-latest`).

## Thông tin nhóm thực hiện & Minh chứng nộp bài

| Hạng mục | Thông tin chính thức |
| :--- | :--- |
| **Thành viên 1** | **Ngô Phú Minh Hùng** — `077206003789` *(Nhóm trưởng — App, Tests, Quality Gate & Branch Protection)* |
| **Thành viên 2** | **Nguyễn Ngọc Đông** — `075207024208` *(Gitleaks, Bandit/Semgrep, FP Triage & Regression)* |
| **Thành viên 3** | **Trương Hoàng Việt Hùng** — `079206039582` *(Trivy, CycloneDX SBOM, OWASP ZAP DAST & Analytics)* |
| **Video Demo** | [demo/Nhom10_DeTai10_Demo.mp4](demo/Nhom10_DeTai10_Demo.mp4) (`1080p`, thuyết minh tiếng Việt) • Phụ đề: [demo/Nhom10_DeTai10_Demo.srt](demo/Nhom10_DeTai10_Demo.srt) |

---

## 1. Kiến trúc Pipeline 6 lớp & Quality Gate

Pipeline thiết kế theo mô hình **Collect All Evidence, Then Gate**: 5 job kiểm thử & quét bảo mật chạy song song và luôn tải toàn bộ báo cáo thô (`JSON`, `CycloneDX SBOM`, `timing-*.json`) lên Artifacts kể cả khi có phát hiện lỗi; job **Quality Gate** chạy cuối (`if: always()`) để đánh giá tổng thể dựa trên chính sách [policy/quality-gate.json](policy/quality-gate.json) và khóa merge PR qua **GitHub Branch Protection** trên nhánh `main`.

```mermaid
flowchart TD
    T["Trigger: push (main, baseline, fix/**) & pull_request (main)"] --> J1
    T --> J2
    T --> J3
    T --> J4
    T --> J5

    subgraph Parallel["5 Job Chạy Song Song (Collect All Evidence)"]
        J1["1. Unit Test\npytest 9.2.0\n-> pytest-report.json"]
        J2["2. Secret Scan\nGitleaks v8.30.1 (dir + PR git)\n-> gitleaks.json"]
        J3["3. SAST\nBandit 1.9.4 + Semgrep 1.190.0\n-> bandit.json, semgrep.json"]
        J4["4-5. SCA & SBOM\nCycloneDX 9.0.2 + Trivy v0.70.0\n(FS + Image + Config)\n-> sbom.cdx.json, trivy-*.json"]
        J5["6. DAST\nDocker lab-dast-net + OWASP ZAP 2.17.1\nTarget: http://lab-app:5000\n-> zap-report.json"]
    end

    J1 --> UP["Upload Artifacts (if: always())"]
    J2 --> UP
    J3 --> UP
    J4 --> UP
    J5 --> UP

    UP --> QG["Quality Gate (scripts/evaluate_gate.py)"]
    QG -->|"Đạt ngưỡng"| PASS["PASS: Cho phép merge PR vào main"]
    QG -->|"Vi phạm ngưỡng"| FAIL["FAIL (exit 1): Chặn PR merge"]
```

---

## 2. Bảng phiên bản ghim cứng (Version Pinning)

| Thành phần | Phiên bản cố định | Vai trò trong hệ thống |
| :--- | :--- | :--- |
| **CI/CD Runner** | `ubuntu-latest` | Runner Linux kèm Docker Engine & Compose |
| **GitHub Actions Core** | `actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8` | Checkout, setup Python, thu thập & tải Artifacts |
| **Python & Base Image** | `Python 3.12.16` / `python:3.12.16-slim` | Runtime ứng dụng & môi trường phân tích |
| **Web Stack (Baseline)** | `Flask==3.0.0`, `Werkzeug==3.0.1`, `Jinja2==3.1.2`, `gunicorn==27.0.1` | Mốc Baseline cài sẵn CVE để kiểm chứng SCA |
| **Web Stack (Remediated)** | `Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`, `gunicorn==27.0.1` | Bản đã vá toàn bộ CVE ứng dụng (`VULN-05`) |
| **1. Unit Test** | `pytest==9.2.0` | 5 test chức năng + 5 test hồi quy bảo mật |
| **2. Secret Scan** | `Gitleaks v8.30.1` | Phát hiện bí mật giả lập (`LAB_FAKE_...`) |
| **3. SAST** | `bandit==1.9.4`, `semgrep==1.190.0` | Phân tích tĩnh mã nguồn & rule Flask tùy chỉnh |
| **4. SCA & Container IaC** | `aquasecurity/trivy-action@v0.36.0` (`Trivy v0.70.0`) | Quét `requirements.txt`, Docker image, `Dockerfile` |
| **5. SBOM** | `cyclonedx-bom==9.0.2` | Xuất SBOM định dạng JSON chuẩn CycloneDX `1.6` |
| **6. DAST** | `ghcr.io/zaproxy/zaproxy:2.17.1` | ZAP Baseline Scan trong mạng cô lập `lab-dast-net` |
| **Data Analytics** | `pandas==3.1.2`, `matplotlib==3.11.2` | Xử lý JSON/Git log -> xuất CSV & biểu đồ 300 DPI |

---

## 3. Tóm tắt kết quả thực nghiệm (3 trạng thái đối chứng)

Dữ liệu thô được lưu đầy đủ tại [evidence/](evidence/) và tổng hợp tự động tại [analysis/csv/](analysis/csv/) và [analysis/charts/](analysis/charts/):

| Chỉ số đo lường | 1. Baseline (`baseline-v1`) | 2. Remediated (PR #1 -> `remediated-v1`) | 3. Controlled Regression (PR #2) |
| :--- | :---: | :---: | :---: |
| **GitHub Actions Run ID** | `#52151002705` | `#52154833233` | `#52155855661` |
| **Quality Gate Verdict** | **FAIL (BLOCKED)** | **PASS** | **FAIL (BLOCKED — Khóa nút Merge)** |
| **1. Unit Test (`pytest`)** | `5/5 PASS` (`4.72s`) | `10/10 PASS` (`9.44s`) | `10/10 PASS` (`7.64s`) |
| **2. Secret Scan (`Gitleaks`)** | `2` secrets (`1.36s`) — **FAIL** | `0` secrets (`2.28s`) — **PASS** | `1` secret (`2.63s`) — **FAIL** |
| **3a. SAST (`Bandit`)** | `7` (`H:1 M:3 L:3`, có 1 FP `B311`) — **FAIL** | `0` (`H:0 M:0 L:0`) — **PASS** | `1` (`H:0 M:0 L:1` `B105`) — **PASS** |
| **3b. SAST (`Semgrep`)** | `9` (`H:4 M:5 I:0`) — **FAIL** | `0` (`H:0 M:0 I:0`) — **PASS** | `0` (`H:0 M:0 I:0`) — **PASS** |
| **4a. SCA (`Trivy FS`)** | `13` (`C:0 H:1 M:11 L:1`) — **FAIL** | `0` — **PASS** | `0` — **PASS** |
| **4b. SCA (`Trivy Image`)** | `19` (`C:0 H:1 M:16 L:2`) — **FAIL** | `6` (`M:5 L:1`, đều ở `pip 25.0.1`) — **PASS** | `6` (`M:5 L:1`, `pip 25.0.1`) — **PASS** |
| **4c. IaC (`Trivy Config`)** | `2` (`H:1 L:1`) — **FAIL** | `0` — **PASS** | `0` — **PASS** |
| **5. SBOM (`CycloneDX 1.6`)** | `4 components` | `4 components` | `4 components` |
| **6. DAST (`OWASP ZAP`)** | `12` plugins (`M:3 L:6 I:3`, `69.04s`) — **FAIL** | `3` Info (`H:0 M:0 L:0 I:3`, `74.25s`) — **PASS** | `3` Info (`H:0 M:0 L:0 I:3`, `67.47s`) — **PASS** |
| **Critical Path / Cộng dồn 5 job** | `69.04s` / `119.32s` | `74.25s` / `139.44s` | `67.47s` / `131.44s` |

- **Độ chính xác xác minh (Baseline Precision):** `60 TP / (60 TP + 1 FP) = 98.36%` (ngoại trừ `3` thông báo Informational của ZAP; riêng Bandit đạt `85.71%` do chứa mẫu đối chứng `FP-01: B311`).
- **Chu kỳ khắc phục (MTTR từ Git log):** Chu kỳ từ `baseline-v1` (`20561fe`) đến khi PR #1 hợp nhất hoàn tất (`4884c63`) kéo dài `35.92 phút`; thời gian tăng thêm trung bình trên mỗi commit vá trong `7` lỗ hổng là `3.24 phút/lỗi`.

---

## 4. Mục lục hồ sơ & Minh chứng thực nghiệm

### Tài liệu kỹ thuật & Quản trị
- [docs/architecture.md](docs/architecture.md): Thiết kế kiến trúc 6 lớp, ma trận 7 lỗ hổng + `FP-01` và chính sách Quality Gate.
- [docs/fp-triage.md](docs/fp-triage.md): Biên bản xác minh False Positive `FP-01` (`Bandit B311`) và chính sách Gitleaks trên PR.
- [docs/traceability-matrix.md](docs/traceability-matrix.md) & [docs/traceability-matrix.csv](docs/traceability-matrix.csv): Ma trận truy vết minh chứng `EVID-01..EVID-14`.
- [docs/sbom-and-tool-tradeoffs.md](docs/sbom-and-tool-tradeoffs.md): Phân tích SBOM CycloneDX, quy trình xử lý CVE và trade-off công cụ.
- [docs/ai-disclosure.md](docs/ai-disclosure.md): Bảng công khai sử dụng công cụ AI và phạm vi kiểm chứng của nhóm.
- [demo/Nhom10_DeTai10_Demo.mp4](demo/Nhom10_DeTai10_Demo.mp4) & [demo/Nhom10_DeTai10_Demo.srt](demo/Nhom10_DeTai10_Demo.srt): Video thuyết minh hoàn chỉnh (`1080p`, `03:17`) kèm phụ đề tiếng Việt.
- [scripts/evaluate_gate.py](scripts/evaluate_gate.py) & [scripts/analyze_evidence.py](scripts/analyze_evidence.py): Script đánh giá Quality Gate và script phân tích số liệu thực nghiệm.

### Dữ liệu thô 3 trạng thái & Báo cáo tổng hợp
- Minh chứng thô GitHub Actions: [evidence/baseline/](evidence/baseline/) (Run `#52151002705`), [evidence/remediated/](evidence/remediated/) (Run `#52154833233`), [evidence/regression/](evidence/regression/) (Run `#52155855661`).
- Bảng CSV tổng hợp: [findings_comparison.csv](analysis/csv/findings_comparison.csv), [pipeline_timing.csv](analysis/csv/pipeline_timing.csv), [triage_accuracy.csv](analysis/csv/triage_accuracy.csv), [remediation_mttr.csv](analysis/csv/remediation_mttr.csv).
- Biểu đồ `300 DPI`: [findings_before_after_regression.png](analysis/charts/findings_before_after_regression.png), [pipeline_stage_timing.png](analysis/charts/pipeline_stage_timing.png), [triage_accuracy_precision.png](analysis/charts/triage_accuracy_precision.png).

---

## 5. Hướng dẫn cài đặt & tái tạo thực nghiệm trên máy khác

### Bước 1: Clone repository (kèm tags lịch sử) và dựng môi trường Python
```powershell
git clone --tags https://github.com/mired273mh/devsecops-flask-lab.git
cd devsecops-flask-lab
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-dev.txt
```
*(Trên Linux/macOS dùng `source .venv/bin/activate`.)*

### Bước 2: Chạy kiểm thử cục bộ & phân tích tĩnh
```powershell
python -m pytest -v
bandit -r --ini .bandit
```

### Bước 3: Dựng ứng dụng trong container Docker cô lập
```powershell
docker compose up --build -d
Invoke-WebRequest http://127.0.0.1:5000/health -UseBasicParsing
# Hoặc trên Linux/macOS: curl -fsS http://127.0.0.1:5000/health
# Kiểm tra xong thì tắt container:
docker compose down
```

### Bước 4: Tái chạy phân tích số liệu thực nghiệm (CSV & biểu đồ 300 DPI)
```powershell
python scripts/analyze_evidence.py
```
Kết quả được xuất tự động vào `analysis/csv/` (`findings_comparison.csv`, `pipeline_timing.csv`, `triage_accuracy.csv`, `remediation_mttr.csv`) và `analysis/charts/` (`3` biểu đồ `PNG` `300 DPI`).

### Bước 5: Tái chạy kiểm thử Quality Gate cục bộ trên dữ liệu có sẵn
```powershell
python scripts/evaluate_gate.py --artifacts-dir evidence/remediated --policy policy/quality-gate.json --output reports/local-gate-check.json
```

---

## 6. Quy trình hoàn nguyên (Rollback Procedure)

Khi một bản vá bảo mật vô tình gây lỗi nghiệp vụ hoặc làm sai lệch hành vi ứng dụng trong sản xuất, thực hiện hoàn nguyên có kiểm soát như sau (vẫn tôn trọng **Branch Protection** trên `main`):

### Tình huống A — Hoàn nguyên chỉ 1 bản vá lỗi cụ thể (Khuyến nghị)
Ví dụ cần gỡ bỏ tạm thời thay đổi của `VULN-06` (`4775edf`) trong lúc điều tra lỗi tương thích giao diện:
```powershell
git checkout main
git pull origin main
git checkout -b revert/rollback-vuln-06
git revert --no-edit 4775edf
python -m pytest -v
git push -u origin revert/rollback-vuln-06
```
Sau đó mở Pull Request từ `revert/rollback-vuln-06` vào `main` để pipeline 6 lớp kiểm tra lại trước khi merge.

### Tình huống B — Hoàn nguyên toàn bộ PR #1 hoặc kiểm chứng lại mốc `baseline-v1`
1. **Kiểm tra đối chiếu cục bộ ở trạng thái Baseline (chỉ đọc/test lab cô lập):**
   ```powershell
   git checkout baseline-v1
   # Lưu ý: baseline-v1 chứa lỗ hổng có kiểm soát — tuyệt đối không deploy ra mạng ngoài!
   ```
2. **Hoàn nguyên toàn bộ merge commit PR #1 (`4884c63`) qua PR mới (không force-push lên `main`):**
   ```powershell
   git checkout main
   git checkout -b revert/rollback-pr-1
   git revert -m 1 4884c63
   git push -u origin revert/rollback-pr-1
   ```
   *(Lưu ý: Do `baseline-v1` không đạt ngưỡng bảo mật, PR revert toàn bộ sẽ bị `Quality Gate` cảnh báo/chặn theo đúng chính sách nếu không kèm ngoại lệ khẩn cấp được phê duyệt.)*

### Tình huống C — Hoàn nguyên Container Image đang chạy
```powershell
docker compose down
# Dựng lại đúng image từ tag ổn định trước đó (ví dụ remediated-v1 hoặc release tag trước)
git checkout remediated-v1
docker compose up --build -d
```
