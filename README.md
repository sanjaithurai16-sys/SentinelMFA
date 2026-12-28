# SentinelMFA — AI-Based Multi-Factor Authentication System

A complete, beginner-friendly, final-year college project built with **Python, Flask, HTML5, CSS3, JavaScript, SQLite, OpenCV, and Scikit-learn**.

It protects user accounts with multiple verification factors (**Password + 6-digit OTP or Face Verification**) and detects suspicious login activities using a **real trained Machine Learning model** (`RandomForestClassifier`).

---

## 1. Key Features

- **User Registration** — Full name, email, username, strong password validation, live strength meter, and salted password hashing (`Werkzeug` scrypt/PBKDF2).
- **Secure User Login** — Username or email login with constant-time hash verification, friendly error messages, and database-backed rate limiting (5 failed attempts → 10-minute cooldown).
- **6-Digit OTP Verification** — Cryptographically random OTP generated with `secrets.randbelow`, stored **hashed** in SQLite, expires after **2 minutes (120s)**, maximum **3 attempts**, resend cooldown, and a clearly labeled **Simulated OTP Delivery** box for local demo.
- **Face Authentication (OpenCV)** — Webcam capture via browser + image upload fallback, OpenCV 4.14 Haar Cascade single-face detection, CLAHE lighting normalization, multi-feature spatial/LBP/Sobel descriptor matching (cosine similarity), graceful camera permission/missing-camera errors, and a one-click **Use OTP Verification Instead** fallback.
  - *Honest Limitation*: 2D appearance-based face matching does **not** implement reliable liveness / anti-spoofing detection.
- **AI-Based Risk Detection (Scikit-learn)** — Trained `RandomForestClassifier` pipeline on a documented synthetic demo dataset (`ml/login_risk_dataset.csv`, 1,800 rows). Analyzes login hour, unusual hour, new device, new IP address, recent failed attempts, 24-hour IP changes, hours since last login, and rapid retries.
  - Classifies logins as **Low Risk**, **Medium Risk**, or **High Risk** with a continuous **0–100 risk score**, class probabilities, and perturbation-based plain-English explanations.
  - *Safety Policy*: Never automatically blocks users solely based on AI predictions — High Risk triggers step-up verification and flags the event for admin review.
- **Admin Security Dashboard (SOC)** — Total users, successful logins, failed attempts, suspicious login alerts, interactive offline-ready HTML5 Canvas charts (7-day trend, risk distribution doughnut, ML feature importances), real ML model metrics, recent login activity, safe CSV export, and a **Live AI Risk Analyzer** for viva demonstrations.
- **Login History & Audit Log** — Date/time, user info, IP, browser/OS device, verification method & status, risk level/score, suspicious details, and AI explanation. Regular users see only their own logs; admins see all accounts with search and filters.

---

## 2. Project Folder Structure

```text
AI_MFA_Project/
├── app.py                     # Main Flask web application and routes
├── config.py                  # Security, OTP, rate-limit, face, and ML settings
├── requirements.txt           # Pinned Python dependencies (tested on Python 3.15)
├── start_app.bat              # Double-click Windows launcher for beginners
├── README.md                  # Project guide and setup instructions
├── TESTING_REPORT.md          # Automated & live verification report
├── core/
│   ├── __init__.py
│   ├── database.py            # SQLite schema, parameterized queries & demo seeding
│   ├── security.py            # Password hashing, OTP HMAC, rate limiting, UA parser
│   ├── face_auth.py           # OpenCV Haar Cascade detection & 2D feature matcher
│   └── risk_engine.py         # Scikit-learn ML inference & perturbation attribution
├── ml/
│   ├── __init__.py
│   ├── generate_dataset.py    # Documented synthetic login dataset generator
│   ├── train_model.py         # Trains RandomForest vs LogisticRegression baseline
│   ├── login_risk_dataset.csv # 1,800 labeled demo login events
│   ├── risk_model.joblib      # Trained Scikit-learn pipeline
│   └── model_metrics.json     # Real test-set evaluation metrics
├── data/
│   ├── mfa_system.db          # SQLite database (auto-created on first run)
│   └── faces/                 # Enrolled user face templates (.npy + .png)
├── static/
│   ├── css/style.css          # Dark navy + blue/cyan cybersecurity UI theme
│   └── js/
│       ├── main.js            # Sidebar toggle, password meter, OTP timer, CSRF
│       ├── face_capture.js    # Webcam API, error handling, snapshot capture
│       └── charts.js          # Interactive offline HTML5 Canvas charts
├── templates/                 # Responsive Jinja2 HTML5 templates
├── tests/
│   └── test_app.py            # Automated unittest suite (12 tests)
└── screenshots/               # Screenshots of the running application
```

---

## 3. Sample Demo Accounts (Fictional Only)

| Role | Username | Email | Password |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `admin@sentinelmfa.edu` | `Admin@Sentinel2026` |
| **Student User** | `arjun_demo` | `arjun.sharma@sentinelmfa.edu` | `Student@Demo2026` |
| **Student User** | `priya_demo` | `priya.nair@sentinelmfa.edu` | `Priya@Demo2026` |
| **Student User** | `rahul_demo` | `rahul.verma@sentinelmfa.edu` | `Rahul@Demo2026` |

> These are **fictional demonstration accounts** seeded locally into SQLite for college presentation. Change them before any public deployment.

---

## 4. Beginner Installation & Setup Instructions (Windows)

Open **PowerShell** inside the `AI_MFA_Project` folder and run these commands one by one:

### Step 1 — Check Python
```powershell
python --version
```
*(What this does: confirms Python is installed. On this machine, Python 3.15 is located at `C:\Users\acer\AppData\Local\Programs\Python\Python315\python.exe`.)*

### Step 2 — Create a Virtual Environment (already done in this folder)
```powershell
C:\Users\acer\AppData\Local\Programs\Python\Python315\python.exe -m venv .venv
```
*(What this does: creates an isolated `.venv` folder so project libraries do not conflict with other apps.)*

### Step 3 — Install Required Packages
```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```
*(What this does: installs Flask, Flask-WTF, Scikit-learn, OpenCV 4.14, NumPy, SciPy, Pandas, Pillow, and Joblib.)*

### Step 4 — Generate Demo Dataset & Train the AI Model (optional — already pre-trained)
```powershell
.venv\Scripts\python.exe -m ml.generate_dataset
.venv\Scripts\python.exe -m ml.train_model
```
*(What this does: creates `ml/login_risk_dataset.csv`, trains the `RandomForestClassifier`, and saves metrics to `ml/model_metrics.json`.)*

---

## 5. How to Run the Application

**Easiest way:** Double-click **`start_app.bat`** inside the project folder.

**Or from PowerShell:**
```powershell
.venv\Scripts\python.exe app.py
```
Then open your web browser and go to:
**http://127.0.0.1:5000**

To stop the server, press `Ctrl + C` in the terminal window.

---

## 6. How to Run Automated Tests

```powershell
.venv\Scripts\python.exe -m unittest tests/test_app.py -v
```
*(What this does: runs 12 automated tests covering registration, password hashing, SQL injection safety, CSRF protection, rate limiting, OTP expiry/lockout, OpenCV face handling, AI risk scoring, RBAC, and CSV export safety.)*

---

## 7. Security Controls Implemented

- Password hashing via Werkzeug (`scrypt`) — zero plaintext passwords.
- CSRF protection via `Flask-WTF` on every POST form and JSON API endpoint.
- SQL injection protection via parameterized `?` SQLite queries everywhere.
- Session cookie flags (`HttpOnly`, `SameSite=Lax`, idle timeout 30 min) + session regeneration after MFA completion.
- HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`, `Permissions-Policy`).
- Database-backed login rate limiting (5 failures → 10-minute cooldown).
- Salted HMAC-SHA256 hashed OTP storage, 2-minute expiration, max 3 attempts.
- CSV formula-injection neutralization (`safe_csv_cell`) on admin log exports.
- No automatic account lockouts based solely on AI predictions.

---

## 8. Known Limitations (Academic Transparency)

1. **Simulated OTP Delivery**: Real SMS/email gateways require paid third-party credentials (e.g., Twilio/SMTP). For safe local demo, the generated 6-digit OTP is shown in a clearly labeled simulator box on the OTP screen while still being stored hashed in SQLite.
2. **Face Liveness / Anti-Spoofing**: OpenCV 2D appearance matching (Haar Cascade + spatial/LBP/Sobel descriptors) verifies face appearance similarity only. It does **not** guarantee defense against printed photos or screen replays.
3. **Synthetic ML Dataset**: `ml/login_risk_dataset.csv` is synthetically generated and documented for educational training because real user authentication logs contain private personal data.
4. **Local HTTP Server**: Flask's built-in development server is suitable for local college demo only. Use HTTPS + a production WSGI server (e.g., Gunicorn/Waitress) for real deployment.
