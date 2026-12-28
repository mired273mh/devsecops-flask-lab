# Kiến trúc hệ thống DevSecOps — Đề tài 10

> **Đề tài:** Tích hợp kiểm soát an toàn vào vòng đời phát triển ứng dụng Web (Secure SDLC)  
> **Repository:** `devsecops-flask-lab/`  
> **Nền tảng CI/CD:** GitHub Actions (`ubuntu-latest`, miễn phí)

---

## 1. Ma trận ghim phiên bản công cụ & nền tảng (Version Pinning)

| Thành phần | Phiên bản ghim | Lý do kỹ thuật & Ghi chú tái tạo |
| :--- | :--- | :--- |
| **Runner CI/CD** | `ubuntu-latest` | Có sẵn Docker Engine và Docker Compose v2 trên GitHub Actions. |
| **GitHub Actions Core** | `actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8` | Runtime Node 24 mới nhất, cơ chế xử lý token an toàn, hỗ trợ artifact song song và `merge-multiple` ổn định. |
| **Python & Docker Base** | Python `3.12.16` / `python:3.12.16-slim` | Cố định tag patch cụ thể để bảo đảm tính tái tạo giữa các lần chạy Baseline / Remediated / Regression. |
| **Web Stack (Baseline)** | `Flask==3.0.0`, `Werkzeug==3.0.1`, `Jinja2==3.1.2`, `gunicorn==27.0.1` | Cài sẵn CVE đã biết ở Flask/Werkzeug/Jinja2 cho thử nghiệm SCA; `gunicorn==27.0.1` sạch CVE để không gây nhiễu dữ liệu. |
| **Web Stack (Remediated)** | `Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6`, `gunicorn==27.0.1` | Nâng cấp lên phiên bản đã vá toàn bộ CVE thuộc nhóm `VULN-05`. |
| **1. Unit Test** | `pytest==9.2.0` | Kiểm thử chức năng & hồi quy bảo mật qua public HTTP endpoints, bảo đảm không gãy nghiệp vụ khi vá lỗi. |
| **2. Secret Scanning** | `Gitleaks CLI v8.30.1` (`ghcr.io/gitleaks/gitleaks:v8.30.1`) | Dùng CLI/container trực tiếp để không phụ thuộc `GITLEAKS_LICENSE` nếu repo nằm trong GitHub Organization của nhóm. |
| **3. SAST** | `bandit==1.9.4`, `semgrep==1.190.0` | Chạy `semgrep scan --config p/python --config .semgrep/custom-flask-rules.yml` chế độ standalone, không cần `SEMGREP_APP_TOKEN`. |
| **4. SCA & Container IaC** | `aquasecurity/trivy-action@v0.36.0` (ghim `version: 'v0.70.0'`) | Quét 3 lớp: `fs` (`requirements.txt`), `image` (Docker image), `config` (`Dockerfile`). |
| **5. SBOM** | `cyclonedx-bom==9.0.2` | Xuất `sbom.cdx.json` chuẩn CycloneDX `1.6` từ `requirements.txt` bằng `cyclonedx-py requirements`. |
| **6. DAST** | `ghcr.io/zaproxy/zaproxy:2.17.1` | Chạy `zap-baseline.py` trong mạng Docker cô lập `lab-dast-net`, xuất báo cáo JSON qua cờ `-J`. |
| **Phân tích dữ liệu (Chặng 5)** | `pandas==3.1.2`, `matplotlib==3.11.2` | Tổng hợp Artifact JSON & lịch sử Git thành CSV và biểu đồ `300 DPI`. |

---

## 2. Cấu trúc thư mục Repository

```text
devsecops-flask-lab/
├── .github/
│   └── workflows/
│       └── devsecops.yml               # Pipeline 6 lớp + thu thập JSON/SBOM + Quality Gate
├── analysis/
│   ├── charts/                         # 3 biểu đồ thực nghiệm 300 DPI (PNG)
│   └── csv/                            # 4 bảng CSV tổng hợp số liệu & MTTR
├── app/
│   ├── __init__.py                     # App factory create_app(), security headers & Anti-CSRF
│   ├── config.py                       # Cấu hình ứng dụng (env-based secrets, cookie flags)
│   ├── db.py                           # SQLite schema, seed data & parameterized queries
│   ├── routes.py                       # Web UI & API endpoints (/health, /login, /register, /search, /notes, /api/notes)
│   └── templates/
│       ├── base.html                   # Layout cơ sở kèm CSRF protection helper
│       ├── index.html                  # Trang chủ, danh sách & tìm kiếm ghi chú
│       ├── login.html                  # Giao diện đăng nhập
│       ├── register.html               # Giao diện đăng ký tài khoản test
│       └── search.html                 # Kết quả tìm kiếm với Jinja2 auto-escaping (vá VULN-02)
├── demo/
│   ├── Nhom10_DeTai10_Demo.mp4         # Video demo hoàn chỉnh 1080p thuyết minh tiếng Việt
│   └── Nhom10_DeTai10_Demo.srt         # Phụ đề SRT đồng bộ
├── docs/
│   ├── architecture.md                 # Tài liệu kiến trúc & tiêu chí thực nghiệm
│   ├── fp-triage.md                    # Biên bản triage False Positive FP-01 & chính sách Gitleaks
│   ├── traceability-matrix.md          # Ma trận truy vết minh chứng (EVID-01..EVID-14)
│   ├── traceability-matrix.csv         # Bản CSV của ma trận truy vết minh chứng
│   ├── sbom-and-tool-tradeoffs.md      # Phân tích SBOM CycloneDX, quản lý CVE & trade-off công cụ
│   └── ai-disclosure.md                # Công khai sử dụng AI & phạm vi kiểm chứng
├── evidence/
│   ├── baseline/                       # Bộ artifact thô Trạng thái 1 (Run #52151002705)
│   ├── remediated/                     # Bộ artifact thô Trạng thái 2 (Run #52154833233)
│   └── regression/                     # Bộ artifact thô Trạng thái 3 (Run #52155855661)
├── policy/
│   └── quality-gate.json               # Policy-as-Code định nghĩa ngưỡng Quality Gate
├── scripts/
│   ├── evaluate_gate.py                # Đọc các báo cáo JSON, đối chiếu policy và ra quyết định PASS/BLOCK
│   └── analyze_evidence.py             # Phân tích Artifact JSON & Git log -> xuất CSV và biểu đồ 300 DPI
├── tests/
│   ├── conftest.py                     # Pytest fixtures với DB SQLite tạm cô lập
│   └── test_app.py                     # 5 test chức năng + 5 security regression tests
├── .bandit                             # Cấu hình Bandit
├── .gitleaks.toml                      # Rule Gitleaks mở rộng nhận diện secret giả lập an toàn
├── .semgrep/
│   └── custom-flask-rules.yml          # Rule Semgrep bổ sung cho Flask
├── .zap/
│   └── rules.tsv                       # Quy tắc phân loại cảnh báo OWASP ZAP Baseline
├── .dockerignore
├── .gitignore
├── .env.example                        # Mẫu biến môi trường (không chứa bí mật thật)
├── Dockerfile                          # Đóng gói ứng dụng (non-root appuser + Gunicorn + HEALTHCHECK)
├── docker-compose.yml                  # Mạng cô lập lab-dast-net chạy ứng dụng và kiểm thử cục bộ
├── requirements.txt                    # Dependencies runtime ghim cứng (tách khỏi dev/security tools)
├── requirements-dev.txt                # Công cụ pytest/SAST/SBOM/analytics ghim cứng
├── pytest.ini                          # Cấu hình pythonpath = . và testpaths cho pytest
├── run.py                              # Entrypoint chạy local (FLASK_DEBUG mặc định false)
└── README.md                           # Hướng dẫn vận hành, tái tạo thực nghiệm & quy trình rollback
```

---

## 3. Sơ đồ luồng CI/CD & Nguyên tắc thiết kế

Pipeline áp dụng mô hình **Collect All Evidence, Then Gate**: toàn bộ 5 nhánh kiểm soát chạy song song và luôn xuất báo cáo thô (`JSON` + `SBOM` + thời gian chạy từng stage) bất kể phát hiện lỗi hay không, giúp thu thập đầy đủ dữ liệu cho cả 3 trạng thái (*Baseline*, *Remediated*, *Regression*). Job `Quality Gate` đứng cuối với `if: always()` để tổng hợp artifact và chặn bản dựng nếu vi phạm chính sách.

```mermaid
flowchart TD
    T["Trigger: push (main, baseline, fix/**) & pull_request (main)"] --> J1
    T --> J2
    T --> J3
    T --> J4
    T --> J5

    subgraph Parallel["5 Nhánh Kiểm Soát Chạy Song Song (Thu Thập Báo Cáo & Timing JSON)"]
        J1["1. Unit Test (pytest 9.2.0)\n-> pytest-report.json"]
        J2["2. Secret Scan (Gitleaks v8.30.1)\n-> gitleaks.json"]
        J3["3. SAST (Bandit 1.9.4 + Semgrep 1.190.0)\n-> bandit.json, semgrep.json"]
        J4["4-5. SCA & SBOM (CycloneDX 9.0.2 + Trivy v0.70.0)\n-> sbom.cdx.json, trivy-fs/image/config.json"]
        J5["6. DAST (Docker lab-dast-net + ZAP 2.17.1)\nTarget: http://lab-app:5000 -> zap-report.json"]
    end

    J1 --> UP["Upload Artifacts (if: always())"]
    J2 --> UP
    J3 --> UP
    J4 --> UP
    J5 --> UP

    UP --> QG["Quality Gate Job (scripts/evaluate_gate.py + policy/quality-gate.json)"]
    QG -->|"Đạt mọi ngưỡng"| PASS["PASS (Xanh): Cho phép merge PR / Hợp lệ hóa bản dựng"]
    QG -->|"Vi phạm bất kỳ ngưỡng nào"| FAIL["BLOCK (Đỏ, exit 1): Chặn PR merge & xuất quality-gate-result.json"]
```

**Lưu ý kỹ thuật:**
- **Gitleaks (`dir` vs `git` diff):** Chạy `gitleaks dir` trên mã nguồn hiện hành (kết hợp `gitleaks git --log-opts="<base>..<head>"` trên `pull_request`) để không bị kẹt bởi lịch sử commit Baseline khi chuyển sang Remediated; trong sản xuất thực tế bắt buộc thu hồi/rotate bí mật và dọn lịch sử bằng `git filter-repo`.
- **DAST cô lập:** Container ứng dụng và ZAP giao tiếp qua mạng Docker nội bộ `lab-dast-net` (`http://lab-app:5000`), tuyệt đối không quét domain bên ngoài.

---

## 4. Danh sách 7 lỗ hổng mẫu (4 nhóm) & 1 mẫu kiểm chứng False Positive

| Mã lỗi | Nhóm kiểm soát | Tên lỗ hổng & CWE / CVE | Vị trí cài đặt (Baseline) | Mức độ | Công cụ phát hiện | Phương án vá (Chặng 4) | Phân loại TP/FP |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | SAST | **SQL Injection** (`CWE-89`) — nối f-string trực tiếp vào `conn.execute(...)` | `app/db.py` (`authenticate_user`, `search_notes`) | `MEDIUM` (Bandit `B608`), `ERROR`/High (Semgrep) | `Bandit`, `Semgrep` | Dùng parameterized query (`?` placeholder) kèm `_escape_like()` (`ESCAPE '\'`) | **True Positive** |
| **VULN-02** | SAST | **Reflected XSS** (`CWE-79`) — render trực tiếp input người dùng qua `render_template_string(f"...")` | `app/routes.py` (`/search`) | `WARNING`/Medium & `ERROR`/High (Semgrep) | `Semgrep` | Chuyển sang `render_template("search.html", ...)` với Jinja2 auto-escape | **True Positive** |
| **VULN-03** | SAST | **Flask Debug Mode & Bind `0.0.0.0`** (`CWE-94`, `CWE-605`, `CWE-489`) | `run.py` & `Dockerfile` | `HIGH` (Bandit `B201`), `MEDIUM` (Bandit `B104`) | `Bandit`, `Semgrep` | Tắt `FLASK_DEBUG` mặc định (`false`), bind `127.0.0.1` khi chạy local, container dùng `gunicorn==27.0.1` | **True Positive** |
| **VULN-04** | Secret Scanning | **Hardcoded Fake Secret** (`CWE-798`) — dùng chuỗi giả `LAB_FAKE_...` tránh bị GitHub Push Protection chặn push bài lab | `app/config.py` | `CRITICAL` (Gate Blocker), `LOW` (Bandit `B105`) | `Gitleaks`, `Bandit` | Xóa khỏi code, đọc từ biến môi trường, fallback `secrets.token_hex(32)` + `.env.example` | **True Positive** |
| **VULN-05** | SCA | **Thư viện cũ có CVE** (`CWE-1395`): `Werkzeug==3.0.1` (`1 HIGH` + `6 MEDIUM`), `Jinja2==3.1.2` (`5 MEDIUM`), `Flask==3.0.0` (`1 LOW`) — tổng `13 CVEs` trong `requirements.txt` | `requirements.txt` | `HIGH`, `MEDIUM`, `LOW` | `Trivy` (`fs` + `image`), `CycloneDX` SBOM | Nâng cấp lên `Flask==3.1.3`, `Werkzeug==3.1.9`, `Jinja2==3.1.6` | **True Positive** |
| **VULN-06** | DAST | **Thiếu HTTP Security Headers, Cookie Flags & Anti-CSRF** (`CWE-693`, `CWE-1004`, `CWE-1275`) — gồm `10202` Anti-CSRF, CSP (`10038`), `X-Frame-Options` (`10020`), `X-Content-Type-Options` (`10021`), `HttpOnly` (`10010`), `SameSite` (`10054`) | `app/__init__.py`, `app/config.py`, templates | `MEDIUM` (`10202`, `10038`, `10020`) & `LOW` (`10021`, `10010`, `10054`, `10063`, `90004`, `10036`) | `OWASP ZAP` Baseline | Thêm `@app.after_request` gắn đủ headers, bật `SESSION_COOKIE_HTTPONLY=True`, `SAMESITE="Lax"` & Anti-CSRF token | **True Positive** |
| **VULN-07** | Container IaC | **Container chạy quyền `root` & thiếu `HEALTHCHECK`** (`CWE-250`) | `Dockerfile` | `HIGH` (Trivy `DS-0002`), `LOW` (`DS-0026`) | `Trivy` (`config` scan) | Tạo `appuser` non-root (`USER appuser`) và thêm `HEALTHCHECK` | **True Positive** |
| **FP-01** *(Đối chứng)* | SAST *(False Positive)* | Dùng `random.choice(...)` chọn màu hiển thị UI badge (không phục vụ bảo mật/mật mã) | `app/routes.py` | `LOW` (Bandit `B311`) | `Bandit` | Xác minh thủ công là False Positive tại [docs/fp-triage.md](fp-triage.md), gắn `# nosec B311` đúng 1 dòng | **False Positive** |

---

## 5. Bộ tiêu chí Quality Gate (`policy/quality-gate.json`)

| Lớp kiểm soát | Công cụ | Điều kiện **BLOCK (Fail Workflow)** | Điều kiện **WARN (Ghi nhận, không chặn)** | Lý do kỹ thuật |
| :--- | :--- | :--- | :--- | :--- |
| **1. Unit Test** | `pytest` | `failed > 0` hoặc `errors > 0` hoặc `total == 0` | — | Ngăn bản vá bảo mật làm gãy chức năng ứng dụng. |
| **2. Secret Scan** | `Gitleaks` | `findings > 0` | — | Không khoan nhượng với bí mật rò rỉ trong code hoặc PR. |
| **3. SAST** | `Bandit` + `Semgrep` | `Bandit`: `HIGH > 0` hoặc `MEDIUM > 0`<br>`Semgrep`: `ERROR > 0` hoặc `WARNING > 0` | `Bandit LOW <= 3` (theo dõi FP như `B311`), `Semgrep INFO` | Bandit xếp SQLi `B608` ở mức `MEDIUM`, nên phải chặn cả `MEDIUM` trong Bandit. |
| **4. SCA & IaC** | `Trivy` (`fs`, `image`, `config`) | `CRITICAL > 0` hoặc `HIGH > 0` (`ignore-unfixed: true` ở `image` scan) | `MEDIUM` / `LOW` ở gói OS Debian chưa có bản vá hoặc tác động gián tiếp | Không bị kẹt bởi OS CVE chưa có bản vá từ upstream, nhưng vẫn chặn mọi CVE thư viện Python & lỗi `Dockerfile` mức High/Critical. |
| **5. SBOM** | `CycloneDX` | Thiếu `sbom.cdx.json` hoặc `components == 0` | — | Bảo đảm khả năng kiểm kê chuỗi cung ứng cho mọi bản dựng. |
| **6. DAST** | `OWASP ZAP` | `High >= 1` hoặc `Medium >= 1` hoặc phát hiện `blocked_plugin_ids` (`10038`, `10020`, `10021`, `10010`, `10054`) | `Informational` (`riskcode == 0`) hoặc `Low` ngoài danh sách chặn | Chặn đúng lỗi thiếu Security Headers / Cookie Flags mà không bị nhiễu bởi cảnh báo Informational nội bộ. |
