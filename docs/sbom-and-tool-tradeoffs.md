# Phân tích SBOM (CycloneDX), Quản lý CVE & Đánh giá Trade-off Công cụ

---

## 1. So sánh SBOM CycloneDX trước và sau khi vá (`VULN-05`)

Pipeline sử dụng `cyclonedx-bom==9.0.2` (`cyclonedx-py requirements requirements.txt --spec-version 1.6`) để xuất tệp SBOM chuẩn JSON cho mọi trạng thái:

| Thành phần (`purl`) | Baseline (`baseline/sbom.cdx.json`) | CVE ở Baseline (`trivy-fs.json`) | Remediated (`remediated/sbom.cdx.json`) | CVE ở Remediated (`trivy-fs.json`) |
| :--- | :---: | :--- | :---: | :---: |
| `pkg:pypi/flask` | `3.0.0` | `1 LOW` (`CVE-2026-27205`) | `3.1.3` | `0` |
| `pkg:pypi/jinja2` | `3.1.2` | `5 MEDIUM` (`CVE-2024-22195`, `CVE-2024-34064`, `CVE-2024-56201`, `CVE-2024-56326`, `CVE-2025-27516`) | `3.1.6` | `0` |
| `pkg:pypi/werkzeug` | `3.0.1` | `1 HIGH` (`CVE-2024-34069`) + `6 MEDIUM` (`CVE-2024-49766`, `CVE-2024-49767`, `CVE-2025-66221`, `CVE-2026-102598`, `CVE-2026-21860`, `CVE-2026-27199`) | `3.1.9` | `0` |
| `pkg:pypi/gunicorn` | `27.0.1` | `0` | `27.0.1` | `0` |
| **Tổng cộng (`requirements.txt`)** | **4 components (spec 1.6)** | **13 CVEs (`H:1, M:11, L:1`)** | **4 components (spec 1.6)** | **0 CVEs** |

### Phát hiện quan trọng khi đối chiếu SBOM với Trivy Image Scan
1. **Khoảng trống phụ thuộc bắc cầu (Transitive Dependencies) và công cụ đóng gói:** `cyclonedx-py requirements` đọc tệp khai báo trực tiếp `requirements.txt` nên chỉ liệt kê 4 gói khai báo tường minh (không liệt kê `markupsafe`, `itsdangerous`, `click`, `blinker` hay gói `pip` nằm sẵn trong image `python:3.12.16-slim`).
2. **CVE tồn dư trong Container Image (`trivy-image.json`):** Khi vá xong `VULN-05`, số CVE ở `trivy-fs.json` giảm từ `13 -> 0`, nhưng `trivy-image.json` giảm từ `19 -> 6` (`M:5, L:1`). Toàn bộ 6 CVE còn lại (`CVE-2025-8869`, `CVE-2026-13346`, `CVE-2026-3219`, `CVE-2026-6357`, `CVE-2026-8643`, `CVE-2026-1703`) đều thuộc **`pip 25.0.1`** cài sẵn trong base image `python:3.12.16-slim` — không phải dependency của ứng dụng Flask và không lộ qua bề mặt HTTP của Gunicorn.
3. **Hướng cải tiến Production:** Chuyển sang `cyclonedx-py environment` (trong virtualenv sau `pip install`) hoặc khóa hash bằng `pip-compile`/`uv.lock` để SBOM bao phủ 100% transitive packages; đồng thời cân nhắc nâng `pip` hoặc dùng multi-stage build xóa công cụ build ở stage runtime.

---

## 2. Quy trình xử lý thư viện có CVE & Ngoại lệ có thời hạn (Exception Governance)

Khi `Trivy` phát hiện CVE mới trong pipeline:
1. **Phân loại nhanh (Triage):** Xác định mức nghiêm trọng (`CRITICAL/HIGH` vs `MEDIUM/LOW`), kiểm tra `FixedVersion` (có bản vá upstream chưa) và **khả năng khai thác thực tế (reachability)** — ví dụ CVE trong `Flask/Werkzeug/Jinja2` xử lý request trực tiếp so với CVE trong `pip 25.0.1` chỉ dùng lúc build.
2. **Ưu tiên khắc phục:** Nếu có `FixedVersion` và thuộc gói runtime (`VULN-05`), nâng cấp ngay bản vá nhỏ nhất tương thích trên nhánh PR và chạy lại toàn bộ `pytest` để bảo đảm không gãy API.
3. **Ngoại lệ có kiểm soát & có thời hạn (Time-bound Exception):** Chỉ áp dụng khi upstream **chưa có bản vá** (`ignore-unfixed: true` ở mức OS/base image) hoặc bản nâng cấp phá vỡ tương thích ngược cần thời gian refactor. Mọi ngoại lệ phải khai báo tập trung (ví dụ `.trivyignore.yaml` kèm `expired_at` tối đa 30 ngày, mã CVE, lý do kỹ thuật, biện pháp giảm thiểu bù đắp và issue theo dõi) thay vì tắt cảnh báo vĩnh viễn.

---

## 3. Hạn chế thực tế của từng công cụ & Đánh giá Trade-off tốc độ vs độ bao phủ

Số liệu đo thực tế từ `evidence/` (`pipeline_timing.csv` và `triage_accuracy.csv`) cho thấy sự khác biệt rõ rệt về chi phí thời gian và giới hạn phát hiện của từng lớp:

| Công cụ / Lớp | Thời gian thực tế (Remediated / Baseline) | Tỷ lệ Precision đo được | Hạn chế kỹ thuật quan sát được |
| :--- | :---: | :---: | :--- |
| **Gitleaks v8.30.1** (Secret Scan) | `2.28s` / `1.36s` | `100.0%` (`2 TP, 0 FP`) | Chỉ bắt các chuỗi khớp regex/entropy; cần xử lý rõ ranh giới giữa quét working tree (`dir`) và dải commit PR (`git`) để không kẹt lịch sử lab cũ nhưng vẫn chặn được chuỗi mới như PR #2 (`b3a4e70`). Nếu secret thật từng bị push, xóa ở commit mới là chưa đủ — phải rotate secret và dùng `git filter-repo`. |
| **Bandit 1.9.4** (SAST) | `15.89s` / `11.44s` *(cùng Semgrep)* | `85.71%` (`6 TP, 1 FP`) | Phân tích AST từng tệp riêng lẻ (không taint-tracking liên hàm/liên tệp); dễ sinh False Positive theo tên hàm hoặc biến (ví dụ `B311` với `random.choice` chọn CSS badge `FP-01`), và xếp SQLi (`B608`) ở mức `MEDIUM` nên Quality Gate phải chặn cả `MEDIUM`. |
| **Semgrep 1.190.0** (SAST) | `15.89s` / `11.44s` *(cùng Bandit)* | `100.0%` (`9 TP, 0 FP`) | Quy tắc mặc định `p/python` đôi khi gán chéo framework (ví dụ rule `python.django.security.injection.raw-html-format` báo trùng lên đoạn HTML string của Flask ở `routes.py:63`), làm tăng số cảnh báo trùng lặp cho cùng 1 dòng lỗi. |
| **Trivy v0.70.0 + CycloneDX** (SCA/IaC) | `37.58s` / `32.76s` | `100.0%` | Chiếm ~27% tổng thời gian cộng dồn do phải dựng image và tải cơ sở dữ liệu CVE; nếu không bật `ignore-unfixed: true` ở `image` scan sẽ ngập trong OS CVE chưa có bản vá từ Debian; `trivy fs` chỉ quét manifest mà bỏ qua gói cài sẵn trong base image như `pip`. |
| **OWASP ZAP 2.17.1** (DAST Baseline) | `74.25s` / `69.04s` | `100.0%` (`9 TP`; `3 Info`) | Là nút thắt cổ chai lớn nhất (`51.3%–57.9%` tổng thời gian job cộng dồn, quyết định **Critical Path** của toàn pipeline song song). Ở chế độ Baseline chỉ spider thụ động không đăng nhập nên không tự dò được SQLi/Stored XSS sau màn hình login, và phát sinh 3 cảnh báo `Informational` (`10111`, `10049`, `10112`) cần lọc riêng ở tầng Quality Gate. |

### Đề xuất cân bằng tốc độ và độ bao phủ
- **Chạy song song & giới hạn tầng PR:** Mô hình 5 job song song giúp thời gian chờ thực tế của lập trình viên chỉ tương đương job chậm nhất (`Critical Path` `~67–74s` + setup/Gate `~30s` = `1m 30s – 1m 44s` tổng wall-clock trên GitHub Actions), nhanh hơn nhiều so với chạy tuần tự (`131–139s` cộng dồn + setup mỗi bước).
- **Phân tầng tần suất quét (Tiered Pipeline) khi mở rộng dự án lớn:**
  - *Mỗi commit / PR:* Giữ Unit Test + Secret Scan (`~2s`) + SAST (`~16s`) + Trivy FS/IaC để phản hồi nhanh trong `< 45s` trước khi review code.
  - *Trước khi merge vào `main` / Release:* Chạy đầy đủ container Trivy Image + SBOM + OWASP ZAP Baseline (`~74s`) làm **Required Check** (`Quality Gate`).
  - *Chạy định kỳ hàng đêm (Nightly Schedule):* Chạy **ZAP Full/Authenticated Active Scan** và quét toàn bộ lịch sử Git/Registry để phát hiện CVE mới công bố mà không làm chậm luồng merge PR ban ngày.
