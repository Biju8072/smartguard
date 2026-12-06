import json
import logging

import pywebpush
from django.conf import settings
from django.utils import timezone

from .models import PushSubscription
from .notifications import get_approved_security_and_admin_users

logger = logging.getLogger(__name__)


def is_vapid_configured() -> bool:
    """Return True only when all required VAPID environment variables are set."""
    pub = (getattr(settings, 'VAPID_PUBLIC_KEY', '') or '').strip()
    priv = (getattr(settings, 'VAPID_PRIVATE_KEY', '') or '').strip()
    claim = (getattr(settings, 'VAPID_CLAIM_EMAIL', '') or '').strip()
    return bool(pub and priv and claim)


def _format_vapid_sub(claim_email: str) -> str:
    clean = (claim_email or '').strip()
    if clean.startswith('mailto:'):
        return clean
    return f'mailto:{clean}'


def build_sos_push_payload(sos_alert, round_num: int = 0) -> dict:
    """
    Build a concise lock-screen-safe Web Push payload (no photos, no exact coordinates).
    """
    cat_label = (
        (sos_alert.get_category_display() if hasattr(sos_alert, 'get_category_display') else '')
        or sos_alert.category
        or 'Emergency'
    )
    student_name = (sos_alert.user_name or 'Campus Member').strip() or 'Campus Member'
    desc_preview = (sos_alert.notes or '').strip()[:80]
    body = (
        f'{student_name}: {desc_preview}'
        if desc_preview
        else f'{student_name} triggered an emergency SOS alert'
    )
    title = (
        f'EMERGENCY: {cat_label}'
        if round_num == 0
        else f'EMERGENCY RE-ALERT #{round_num}: {cat_label}'
    )
    return {
        'title': title,
        'body': body,
        'sos_id': sos_alert.id,
        'url': f'/?sos={sos_alert.id}',
        'tag': f'smartguard-sos-{sos_alert.id}',
        'round': round_num,
        'is_realert': round_num > 0,
    }


def send_sos_web_pushes(sos_alert, round_num: int = 0) -> dict:
    """
    Send Web Push notifications to every subscribed approved SECURITY officer and
    ORG_ADMIN in `sos_alert.organisation`.
    - Removes expired/gone subscriptions (HTTP 404 or 410).
    - Never raises on failure so SOS creation and re-alerts are never blocked.
    """
    if not sos_alert or not getattr(sos_alert, 'organisation', None):
        return {'sent': 0, 'removed': 0, 'failed': 0, 'skipped': True}
    if not is_vapid_configured():
        return {'sent': 0, 'removed': 0, 'failed': 0, 'skipped': True}

    org = sos_alert.organisation
    approved_users = get_approved_security_and_admin_users(org)
    approved_ids = {u.id for u in approved_users}
    if not approved_ids:
        return {'sent': 0, 'removed': 0, 'failed': 0, 'skipped': False}

    subscriptions = list(
        PushSubscription.objects.filter(organisation=org, user_id__in=approved_ids)
    )
    if not subscriptions:
        return {'sent': 0, 'removed': 0, 'failed': 0, 'skipped': False}

    payload_json = json.dumps(build_sos_push_payload(sos_alert, round_num=round_num))
    vapid_private_key = (getattr(settings, 'VAPID_PRIVATE_KEY', '') or '').strip()
    vapid_claims = {'sub': _format_vapid_sub(getattr(settings, 'VAPID_CLAIM_EMAIL', ''))}

    sent = 0
    removed = 0
    failed = 0
    for sub in subscriptions:
        subscription_info = {
            'endpoint': sub.endpoint,
            'keys': sub.keys or {},
        }
        try:
            pywebpush.webpush(
                subscription_info=subscription_info,
                data=payload_json,
                vapid_private_key=vapid_private_key,
                vapid_claims=vapid_claims,
            )
            sub.last_success_at = timezone.now()
            sub.save(update_fields=['last_success_at'])
            sent += 1
        except pywebpush.WebPushException as exc:
            status_code = getattr(getattr(exc, 'response', None), 'status_code', None)
            if status_code in (404, 410):
                PushSubscription.objects.filter(pk=sub.pk).delete()
                removed += 1
            else:
                failed += 1
                logger.exception(
                    'Web push failed (sos_id=%s, status=%s, subscription_id=%s, user_id=%s, organisation_id=%s)',
                    sos_alert.id,
                    status_code,
                    sub.id,
                    sub.user_id,
                    org.id,
                )
        except Exception:
            failed += 1
            logger.exception(
                'Web push failed (sos_id=%s, subscription_id=%s, user_id=%s, organisation_id=%s)',
                sos_alert.id,
                sub.id,
                sub.user_id,
                org.id,
            )

    return {'sent': sent, 'removed': removed, 'failed': failed, 'skipped': False}
