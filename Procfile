release: python manage.py collectstatic --noinput && python manage.py migrate --noinput
web: gunicorn smartguard_backend.wsgi:application --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 60
worker: python manage.py run_sos_escalation --loop --interval 30
