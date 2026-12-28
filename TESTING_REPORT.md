# SentinelMFA — Testing & Verification Report

**Date:** 2026-12-24  
**Environment:** Windows, Python 3.15.3 (`.venv`), Flask 3.1.3, Flask-WTF 1.3.0, OpenCV 4.14.0, Scikit-learn 1.10.0, SQLite 3  
**Server URL:** `http://127.0.0.1:5000`

---

## 1. Automated Test Suite Results

Command run:
```powershell
.venv\Scripts\python.exe -m unittest tests/test_app.py -v
```

**Result:** `Ran 12 tests in 16.379s — OK` (0 failures, 0 errors)

| # | Test Case | Status | What Was Verified |
| :--- | :--- | :---: | :--- |
| 1 | `test_01_landing_and_security_headers` | PASS | Landing page loads (`200`), `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy` headers present. |
| 2 | `test_02_csrf_protection_blocks_missing_token` | PASS | POST without valid CSRF token is rejected (`302`/`400`). |
| 3 | `test_03_registration_validation_and_password_hashing` | PASS | Weak/duplicate registrations return `400`; valid account stores salted hash (never plaintext). |
| 4 | `test_04_sql_injection_rejected` | PASS | SQL injection payload (`' OR '1'='1`) safely rejected with `401`. |
| 5 | `test_05_rate_limiting_after_five_failures` | PASS | 5 consecutive failed logins trigger HTTP `429` cooldown even if correct password is entered next. |
| 6 | `test_06_otp_full_flow_and_hashed_storage` | PASS | 6-digit OTP stored as salted HMAC-SHA256 hash (`salt$digest`); wrong OTP decrements attempts; correct OTP completes MFA login. |
| 7 | `test_07_otp_max_three_attempts_lockout` | PASS | 3 incorrect OTP submissions invalidate the challenge, redirect to `/login`, and log `OTP_LOCKED`. |
| 8 | `test_08_otp_expiry_after_two_minutes` | PASS | Expired OTP rejected and logged as `OTP_EXPIRED`. |
| 9 | `test_09_ai_risk_engine_real_ml_and_non_blocking` | PASS | Trained `RandomForestClassifier` loads (`is_ml_prediction=True`); Low Risk < 35, High Risk >= 65 with perturbation factors; High Risk is **not** auto-blocked and still proceeds to OTP. |
| 10 | `test_10_rbac_and_admin_dashboard` | PASS | Regular users get `403` on `/admin`, `/admin/users`, `/admin/export-history`; admin accesses KPIs, charts, live `/api/admin/analyze-risk`, and CSV export. |
| 11 | `test_11_face_auth_error_handling_and_descriptor_similarity` | PASS | Descriptor similarity > 0.90 for noisy same pattern vs lower for different pattern; blank image returns friendly `400` (`No clear face detected`); OTP fallback from `/mfa/face` works. |
| 12 | `test_12_security_helpers` | PASS | CSV formula-injection neutralization (`=SUM(...)` prefixed with `'`) and browser/OS User-Agent parsing verified. |

---

## 2. AI / Machine Learning Evaluation (Real Test Split)

- **Dataset:** `ml/login_risk_dataset.csv` — 1,800 synthetic labeled login events (1,440 train / 360 test, stratified 80/20 split)
- **Class Distribution:** Low Risk: `951` · Medium Risk: `380` · High Risk: `469`
- **Primary Model:** `RandomForestClassifier (Scikit-learn)`
  - **Test Accuracy:** `91.94%`
  - **Weighted Precision:** `93.02%`
  - **Weighted Recall:** `91.94%`
  - **Weighted F1 Score:** `92.22%`
- **Baseline Comparison:** `LogisticRegression (Scikit-learn)`
  - **Test Accuracy:** `93.61%` · **Weighted F1:** `93.66%`
  - *(Note: On a linearly structured synthetic latent score, Logistic Regression slightly outperforms Random Forest — honestly reported for academic transparency.)*

**Confusion Matrix (Rows = Actual, Columns = Predicted `[Low, Medium, High]`):**
```text
[[176, 14,  0],
 [  5, 70,  1],
 [  0,  9, 85]]
```

**Top Feature Importances (Random Forest Gini):**
1. Recent Failed Attempts — `25.9%`
2. IP Changes (Last 24h) — `18.5%`
3. New / Changed IP Address — `13.8%`
4. Unusual Login Hour — `10.5%`
5. New / Unseen Device — `10.4%`
6. Rapid Retry After Failure — `8.1%`
7. Login Hour (0–23) — `7.0%`
8. Hours Since Last Login — `5.8%`

---

## 3. Issues Found & Fixed Automatically During Development

1. **OpenCV 5.1.0 compatibility issue:** Initially installed `opencv-python==5.1.0.95`, which removed `cv2.CascadeClassifier` and bundled Haar Cascade XML files. Fixed by installing and pinning `opencv-python==4.14.0.94`, verifying `cv2.CascadeClassifier` and `haarcascade_frontalface_default.xml` are both built in and work offline.
2. **Windows SQLite connection handle leak:** Python's `with sqlite3.connect(...)` commits/rolls back but does not close connections, causing `PermissionError` when cleaning temp test DBs on Windows. Fixed cleanly with `contextlib.closing` in `core/database.py` and `tests/test_app.py`.
3. **Class balance tuning:** Adjusted synthetic dataset Medium Risk boundary in `ml/generate_dataset.py` so the three classes are better represented (increasing Random Forest accuracy from `89.17%` to `91.94%`).

---

## 4. Live Server & Browser Verification Note

- The Flask application server is running live at **`http://127.0.0.1:5000`** via `.venv\Scripts\python.exe app.py`.
- Automated browser walkthrough successfully navigated `/`, `/register`, `/login`, authenticated with the demo admin account, and reached `/mfa/otp` (showing the simulated 6-digit OTP code and countdown timer).
- The user took over the browser tab directly via the Stop button during the OTP step, so automated screenshot saving to `screenshots/` was paused to avoid interrupting the user's open browser session. You can browse all pages directly in that tab (or ask me anytime to resume and save screenshots into `screenshots/`).

---

## 5. Known Limitations

- **OTP Delivery:** Simulated locally in a clearly labeled banner (no real SMS/email API used).
- **Face Liveness:** 2D appearance-based face matching does **not** claim reliable anti-spoofing/liveness detection.
- **ML Dataset:** Documented synthetic demo dataset (`ml/login_risk_dataset.csv`), not real production user logs.
- **Production Deployment:** Intended for local college demonstration; use HTTPS + Waitress/Gunicorn for real hosting.
