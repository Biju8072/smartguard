# SmartGuard — Campus Safety & Emergency Response System

**SmartGuard** is a full-stack campus safety web application built with **Django 4.2**, **Django REST Framework**, **scikit-learn**, and a **Leaflet + Chart.js** frontend. It connects students, campus safety analytics, and security officers in real time.

---

## 1. Quick Start

### Start the Server
```bash
./env/bin/python manage.py runserver 127.0.0.1:8000
```

- **Main Portal:** http://127.0.0.1:8000/
- **Django Admin:** http://127.0.0.1:8000/admin/

### Run System Checks & Tests
```bash
./env/bin/python manage.py check
./env/bin/python manage.py test -v 2
```

### Retrain AI Models (Optional)
```bash
./env/bin/python safety_api/ml/train_models.py
```

---

## 2. Test Data Accounts (Seeded Local Test Fixtures Only)

> **Note:** Seeded accounts below are **test fixtures for local development/testing only** (not real users). The quick-switch bar is rendered only when `DJANGO_DEBUG=True`.

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Security Officer (Test Data)** | `security` | `SmartGuard@2026` | View live SOS coordinates, Acknowledge / Dispatch / Resolve SOS, Triage incidents |
| **Student (Test Data)** | `student` | `Student@2026` | Trigger SOS, track own SOS status, file reports (normal or anonymous), view Campus Map & Analytics |

- **Create Real Organisations & Accounts:** Use **Organisation Admin Login → Create Organisation & Admin Account** (`POST /api/organisations/setup/`), then share the Student or Security joining links (`/?join=<TOKEN>`) for admin-approved onboarding.

---

## 3. Project File Structure

```text
smart gaurd/
├── manage.py                          # Django CLI entry point
├── db.sqlite3                         # SQLite database (zones, contacts, users, alerts, incidents)
├── README.md                          # This project guide
│
├── smartguard_backend/                # Django project configuration
│   ├── settings.py                    # Installed apps, DB, static/media paths, DRF & CORS settings
│   ├── urls.py                        # Root URL routing (/admin/ and safety_api)
│   ├── wsgi.py / asgi.py              # WSGI / ASGI entry points
│
├── safety_api/                        # Core safety backend & API app
│   ├── models.py                      # UserProfile, CampusZone, Incident, SOSAlert, CampusSafetyHotspot, EmergencyContact
│   ├── serializers.py                 # JSON serializers + privacy & anonymity masking rules
│   ├── views.py                       # Auth, SOS, Incidents, Map, Analytics, Zones, Contacts, Demo Seeder
│   ├── urls.py                        # API & web view URL routes
│   ├── admin.py                       # Django Admin registrations
│   ├── tests.py                       # Automated unit & API tests (6 test suites)
│   ├── migrations/                    # Database schema migrations (0001_initial, 0002_...)
│   └── ml/                            # Machine learning pipeline
│       ├── train_models.py            # Trains NLP & Hotspot Random Forest models
│       ├── predictor.py               # Inference engine (classification, confidence, action, risk reasons)
│       └── models/                    # Saved .joblib models
│           ├── incident_category_model.joblib
│           ├── incident_severity_model.joblib
│           └── hotspot_risk_model.joblib
│
├── templates/
│   └── index.html                     # Single-page portal (SOS & Report, Campus Map, Analytics, Security)
│
├── static/
│   ├── css/
│   │   ├── style.css                  # Dark glassmorphism UI styles & responsive rules
│   │   └── leaflet.css                # Leaflet map styles
│   └── js/
│       ├── app.js                     # Client app (auth, geolocation, SOS polling, AI preview, map, charts)
│       ├── leaflet.js                 # Interactive map library
│       ├── chart.min.js               # Chart.js analytics library
│       └── lucide.min.js              # Icon library
│
└── media/
    └── incidents/images/              # Uploaded incident photo evidence
```

---

## 4. How Every Part Works

### A. Student Portal (`SOS & Report` Tab)
1. **1-Tap & Silent SOS:**
   - Detects GPS coordinates (`navigator.geolocation`) and matches the nearest `CampusZone` on the server via the Haversine formula (`calculate_distance`).
   - Saves the triggered SOS ID in the session (`owned_sos_ids`) and `localStorage` so the student sees a live **My SOS Status** banner updating every 3.5 seconds.
2. **Simple Incident Reporting:**
   - 3 main fields (**What happened**, **Short details**, **Campus area**), a **Report Anonymously** toggle, and a collapsible section for optional room, contact info, and photo upload.
   - As the user types, `/api/ai/classify/` predicts category, urgency, confidence (`%`), and a recommended action.
3. **24/7 Emergency Helplines & Recent Reports:**
   - Displays campus emergency numbers and privacy-protected recent reports.

### B. Emergency Acknowledgement Flow
1. Student triggers SOS → status starts as `ACTIVE`.
2. Security sees the active alert in **Security → Active SOS Alerts** (with audio siren + browser notification) and clicks **Acknowledge Alert** (`ACKNOWLEDGE`), **Dispatch Unit** (`DISPATCH`), or **Resolve Safe** (`RESOLVE`).
3. The student's screen automatically updates within ~3.5 seconds to show that Security received their alert (with the acknowledging officer's name).

### C. Anonymous Reporting & Location Privacy
- Checking **Report Anonymously** sets `is_anonymous=True` and strips `reporter_name`, `reporter_phone`, and user linkage on save.
- `IncidentSerializer` and `SOSAlertSerializer` mask personal identity, phone numbers, and exact student GPS coordinates from non-security viewers (`CampusMapDataView` also omits personal SOS pins for non-security users).

### D. AI & Explainability (`safety_api/ml/predictor.py`)
- **Incident NLP (`classify_incident_text`):** Uses `TfidfVectorizer` + `LogisticRegression` for category and urgency, boosts critical emergency phrases (`unconscious`, `chest pain`, `fire`, `live wire`, etc.), and returns confidence scores + a tailored `recommended_action`.
- **Zone Risk (`predict_zone_risk`):** Uses a `RandomForestClassifier` on zone code, hour, weekend flag, lighting rating, and crowd rating, then factors in live open incidents and active SOS alerts and outputs human-readable `reasons` (e.g., low lighting, nighttime hours, active incidents).

### E. Campus Map (`Campus Map` Tab)
- Displays color-coded zone circles (**Green** `LOW`, **Orange** `MEDIUM`, **Red** `HIGH`) using Leaflet.
- Clicking any zone opens the **Zone Safety** panel showing risk score (`%`), lighting rating, open/total reports, **Why this rating?** reasons, safety tip, and a **Preview Time of Day** slider.

### F. AI Safety Analytics (`Analytics` Tab)
- Displays 4 summary KPIs and 4 Chart.js visualizations powered by `/api/analytics/summary/`:
  - **Most frequently reported campus zones**
  - **Common incident categories**
  - **High-risk time periods** (six 4-hour windows combining logged incidents/SOS with AI risk)
  - **Average incident resolution time** & current zone risk scores

### G. Security Triage (`Security` Tab)
- Protected by role-based authentication (`SECURITY` or `ADMIN`).
- Includes a one-click demo security sign-in gate, active SOS action buttons, KPI cards, status filters, search, **Load Demo Data**, and a Triage modal where officers can **override AI priority/category** and mark incidents `RESOLVED` (recording `resolved_at`).

---

## 5. API Endpoints

| Endpoint | Methods | Access | Purpose |
| :--- | :--- | :--- | :--- |
| `/` | `GET` | Public | Serves the web portal |
| `/api/auth/me/` | `GET` | Public | Current user role & profile; sets CSRF cookie |
| `/api/auth/login/` | `POST` | Public | Session sign-in |
| `/api/auth/register/` | `POST` | Public | Create Student/Staff account |
| `/api/auth/logout/` | `POST` | Authenticated | Sign out |
| `/api/ai/classify/` | `POST` | Public | Live NLP category, urgency, confidence & action preview |
| `/api/incidents/` | `GET`, `POST` | Public (masked) | List reports (masked for non-security) / create report |
| `/api/incidents/<pk>/` | `GET`, `PATCH` | `GET` Public / `PATCH` Security | Inspect or triage & override priority/status |
| `/api/sos/trigger/` | `POST` | Public | Trigger 1-Tap or Silent SOS |
| `/api/sos/active/` | `GET` | Security / Admin | List active SOS distress calls |
| `/api/sos/<pk>/status/` | `GET` | Owner / Security | Student live SOS acknowledgement status |
| `/api/sos/<pk>/resolve/` | `POST` | Security / Admin | `ACKNOWLEDGE`, `DISPATCH`, or `RESOLVE` SOS |
| `/api/map/data/` | `GET` | Public (SOS restricted) | Zones, AI risk scores + reasons, open incidents |
| `/api/analytics/summary/` | `GET` | Public (aggregate) | Top zones, categories, time periods, avg resolution time |
| `/api/zones/` & `/api/zones/<pk>/` | `GET`, `POST`, `PATCH`, `DELETE` | `GET` Public / Mutate Security | Manage campus zones |
| `/api/contacts/` | `GET`, `POST` | `GET` Public / `POST` Security | 24/7 emergency helplines |
| `/api/seed-data/` | `POST` | Security / Admin | Seed sample zones, contacts, and incidents |
