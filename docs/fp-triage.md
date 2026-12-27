# Biên bản xác minh thủ công & Triage (False Positive / Exception Governance)

## 1. Xử lý ngoại lệ có kiểm soát cho `FP-01` (Bandit `B311`)

| Thuộc tính | Giá trị ghi nhận |
| :--- | :--- |
| **Mã đối chiếu** | `FP-01` |
| **Công cụ & Rule ID** | Bandit `1.9.4` — `B311` (`blacklist`: Standard pseudo-random generators) |
| **Mức độ theo công cụ** | `Severity: LOW` / `Confidence: HIGH` |
| **Vị trí mã nguồn** | `app/routes.py` (`badge_class = random.choice(UI_BADGE_CLASSES)  # nosec B311`) |
| **Minh chứng gốc** | [bandit.json](../evidence/baseline/bandit.json) (Baseline Run `#52151002705`) |
| **Kết luận xác minh** | **False Positive (ngữ cảnh phi bảo mật)** |

### Lý do kỹ thuật
1. Hàm `random.choice(UI_BADGE_CLASSES)` chỉ lựa chọn ngẫu nhiên một trong 3 CSS class trang trí giao diện (`"badge-teal"`, `"badge-blue"`, `"badge-purple"`) cho thẻ hiển thị lượt truy cập trên trang chủ.
2. Giá trị trả về **không** dùng làm mật khẩu, khóa phiên, Anti-CSRF token, mã OTP hay bất kỳ thành phần nhạy cảm mật mã nào.
3. Toàn bộ thành phần mật mã thực sự của ứng dụng đều đã dùng thư viện an toàn:
   - `FLASK_SECRET_KEY` fallback & Anti-CSRF token: `secrets.token_hex(32)` và `secrets.token_urlsafe(32)` (CSPRNG của Python `secrets`).
   - So sánh CSRF token: `hmac.compare_digest(...)` (constant-time comparison).
   - Băm mật khẩu người dùng: `werkzeug.security.generate_password_hash` / `check_password_hash`.

### Biện pháp kiểm soát
- **Không tắt rule `B311` toàn cục** trong `.bandit` (vì làm mất khả năng phát hiện nếu lập trình viên lạm dụng `random` cho token/OTP ở file khác).
- Chỉ gắn ngoại lệ inline đích danh tại đúng dòng gọi hàm (`# nosec B311  # FP-01 ...`) kèm tham chiếu tới tài liệu này để kiểm toán định kỳ khi mã nguồn thay đổi.

---

## 2. Chính sách Gitleaks đối với lịch sử commit Baseline (`VULN-04`)

- Ở bản Baseline (`commit 20561fe`, tag `baseline-v1`), 2 chuỗi giả lập `LAB_FAKE_SECRET_...` và `LAB_FAKE_TOKEN_...` được cài cố ý tại `app/config.py` và đã bị xóa hoàn toàn ở commit `fix(VULN-04)` trên nhánh `fix/remediate-baseline`.
- Để không làm tắc nghẽn pipeline Remediated trong môi trường phòng lab (giữ nguyên mốc commit `baseline-v1` phục vụ đối chiếu mà không `git filter-repo` viết lại lịch sử), [.github/workflows/devsecops.yml](../.github/workflows/devsecops.yml) thiết lập:
  1. `gitleaks dir --config .gitleaks.toml .` để quét toàn bộ cây mã nguồn hiện hành (đảm bảo Working Tree sạch 100%).
  2. Trên sự kiện `pull_request`, chạy thêm `gitleaks git --log-opts="${BASE_SHA}..${HEAD_SHA}"` để kiểm tra mọi commit mới trong PR (nếu một PR mới cố tình đưa lại `LAB_FAKE_...` ở Pha 4B, Gitleaks vẫn phát hiện và chặn Quality Gate).
- Trong [.gitleaks.toml](../.gitleaks.toml), chỉ allowlist thư mục tài liệu (`docs/`), tests (`tests/`), môi trường cục bộ (`.venv/`, `.git/`), và các tệp cấu hình mẫu không chứa bí mật thật (`.env.example`, `.gitleaks.toml`).
- **Quy trình thực tế Production:** Khi phát hiện secret thật bị commit lên Git, việc xóa ở commit mới là **chưa đủ** — bắt buộc phải **thu hồi/rotate bí mật ngay lập tức** và xóa khỏi toàn bộ lịch sử bằng `git filter-repo`.
