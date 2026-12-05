# SmartGuard — Production Deployment Guide (Host-Agnostic)

This guide covers deploying SmartGuard on any Python/PostgreSQL host (VPS, Railway, Render, Fly.io, Heroku, Docker, etc.).

---

## 1. Required Environment Variables

Set these variables in your production environment (never commit secrets to Git):

| Variable | Example / Default | Purpose |
| :--- | :--- | :--- |
| `DJANGO_DEBUG` | `False` | Enables HSTS, HTTPS redirect, secure cookies, and hides `DEV MODE` test bar |
| `DJANGO_SECRET_KEY` | *(long random string)* | Required when `DJANGO_DEBUG=False` |
| `ALLOWED_HOSTS` | `safety.yourcampus.edu,www.safety.yourcampus.edu` | Comma-separated hostnames |
| `CSRF_TRUSTED_ORIGINS` | `https://safety.yourcampus.edu` | Comma-separated `https://` origins |
| `CORS_ALLOWED_ORIGINS` | `https://safety.yourcampus.edu` | Allowed browser origins (`DJANGO_CORS_ALLOW_ALL=False` in prod) |
| `DATABASE_URL` | `postgres://user:pass@host:5432/smartguard` | PostgreSQL connection URL (defaults to local SQLite if unset) |
| `DJANGO_SECURE_SSL_REDIRECT` | `True` | Redirects HTTP to HTTPS behind TLS proxy |
| `DJANGO_SECURE_HSTS_SECONDS` | `31536000` | HSTS max-age (`1 year`) |
| `SMARTGUARD_SHOW_AI_UI` | `False` | Set `True` to re-enable hidden AI & Analytics UI tabs |

---

## 2. Uploaded Media Storage (Important Warning)

> **Warning:** Many PaaS hosts use ephemeral container filesystems that **wipe uploaded files on every restart or redeploy**. If you rely on local `./media/` without a persistent volume or object storage, uploaded **evidence photos, profile photos, and organisation logos will be lost on redeploy**.

Choose one of two persistent storage options:

### Option A: Persistent Disk Volume (Simple for single-server / VPS / persistent disk)
Mount a persistent volume (for example `/var/data/smartguard-media`) and set:
```bash
DJANGO_MEDIA_ROOT=/var/data/smartguard-media
SMARTGUARD_STORAGE_BACKEND=LOCAL
```

### Option B: Cloud Object Storage (S3 / Cloudflare R2 / DigitalOcean Spaces)
Install `django-storages` and `boto3`, then set:
```bash
SMARTGUARD_STORAGE_BACKEND=S3
AWS_STORAGE_BUCKET_NAME=your-bucket-name
AWS_S3_REGION_NAME=ap-south-1
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
# Optional for R2/Spaces/MinIO:
AWS_S3_ENDPOINT_URL=https://...
```
All protected photos (`/api/sos/<id>/evidence/`, `/api/incidents/<id>/evidence/`, `/api/profiles/<user_id>/photo/`) continue to stream exclusively through SmartGuard's authenticated, organisation-isolated Django endpoints.

---

## 3. Build & Start Commands

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Collect static assets (served via WhiteNoise):**
   ```bash
   python manage.py collectstatic --noinput
   ```
3. **Run database migrations:**
   ```bash
   python manage.py migrate --noinput
   ```
4. **Start web server (`Procfile` `web` process):**
   ```bash
   gunicorn smartguard_backend.wsgi:application --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 60
   ```

---

## 4. Unacknowledged SOS Re-Alert Job

Run the background re-alert job alongside the web process (`Procfile` `worker` process) so unaccepted SOS alerts re-alert all approved officers & admins every 2 minutes (max 3 rounds):

- **Recommended continuous worker (polls every 30 seconds):**
  ```bash
  python manage.py run_sos_escalation --loop --interval 30
  ```
- **Or scheduled cron job (every 1 minute):**
  ```cron
  * * * * * cd /path/to/smartguard && /path/to/venv/bin/python manage.py run_sos_escalation
  ```

---

## 5. Create the First Organisation & Admin Account

1. Open `https://your-domain/` in a browser.
2. Click **Organisation Admin Login**.
3. Click **Create Organisation & Admin Account**.
4. Enter your campus organisation details and first administrator username/password, then submit.
5. In **Org Admin → Org Profile**, set your **Campus Security Emergency Phone** (used by the student **Call Campus Security** button).
6. In **Org Admin → Joining Links**, copy and share the separate **Student** and **Security Officer** joining links (`/?join=<TOKEN>`), and approve requests in **Requests & Members**.

---

## 6. PWA Verification Under HTTPS

- Manifest: `/static/manifest.webmanifest`
- Icons: `/static/pwa-icon-192.png`, `/static/pwa-icon-512.png`, `/static/favicon.svg`
- Service worker: `/sw.js` (`Service-Worker-Allowed: /`)
- Security rule: `static/sw.js` caches only `/static/` shell assets and explicitly skips `/api/`, `/media/`, and `/admin/` so protected evidence/profile photos and live SOS/API data are never cached offline.
