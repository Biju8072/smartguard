import logging
import math
from datetime import timedelta
from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from django.contrib.auth.models import User
from .models import (
    AuditLog,
    LiveLocationMarker,
    OrganisationMembership,
    SOSAlert,
    SOSNotificationAttempt,
    normalize_phone_e164,
)
from .notifications import create_sos_notifications
from .push import send_sos_web_pushes

logger = logging.getLogger(__name__)


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute distance in meters between two WGS84 coordinates using Haversine formula."""
    earth_radius_m = 6371000.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lon2 - lon1)

    a = (
        math.sin(delta_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lambda / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))
    return earth_radius_m * c


def find_nearest_security_officers(organisation, lat: float, lon: float, max_age_minutes: int = None, now=None) -> list:
    """
    Purely informational helper: compute distances between an SOS coordinate and available,
    approved security officers in `organisation` who have a fresh `LiveLocationMarker`.
    Not used for alert routing (all approved officers and admins are alerted simultaneously).
    """
    if not organisation or lat is None or lon is None:
        return []
    if not (math.isfinite(float(lat)) and math.isfinite(float(lon))):
        return []

    now = now or timezone.now()
    if max_age_minutes is None:
        max_age_minutes = getattr(settings, 'SOS_OFFICER_LOCATION_MAX_AGE_MINUTES', 15)
    cutoff = now - timedelta(minutes=max_age_minutes)

    approved_sec_ids = set(
        OrganisationMembership.objects.filter(
            organisation=organisation,
            status='APPROVED',
            role__in=('SECURITY', 'ORG_ADMIN'),
            user__is_active=True,
        ).values_list('user_id', flat=True)
    )
    if not approved_sec_ids:
        return []

    markers = (
        LiveLocationMarker.objects.filter(
            organisation=organisation,
            marker_type='SECURITY',
            is_active=True,
            user_id__in=approved_sec_ids,
            updated_at__gte=cutoff,
        )
        .select_related('user', 'user__profile', 'zone')
        .order_by('-updated_at')
    )

    seen_users = set()
    ranked = []
    for m in markers:
        if m.user_id in seen_users:
            continue
        profile = getattr(m.user, 'profile', None)
        if profile and not profile.is_available:
            continue
        seen_users.add(m.user_id)

        if m.latitude is None or m.longitude is None:
            continue
        if not (math.isfinite(float(m.latitude)) and math.isfinite(float(m.longitude))):
            continue
        dist_m = round(haversine_meters(float(lat), float(lon), float(m.latitude), float(m.longitude)), 1)
        ranked.append({
            'officer_id': m.user_id,
            'username': m.user.username,
            'full_name': m.user.get_full_name() or m.user.username,
            'phone_number': profile.phone_number if profile else '',
            'distance_meters': dist_m,
            'zone_name': m.zone.name if m.zone else 'Campus Grounds',
            'marker_id': m.id,
            'marker_label': m.label,
            'updated_at': m.updated_at.isoformat(),
        })

    ranked.sort(key=lambda item: item['distance_meters'])
    return ranked


def _get_org_alert_recipients(organisation) -> list:
    """
    Return every active, APPROVED SECURITY officer and ORG_ADMIN belonging to `organisation`.
    Excludes pending, rejected, removed, inactive, student/staff, and cross-org accounts.
    """
    if not organisation:
        return []

    memberships = (
        OrganisationMembership.objects.filter(
            organisation=organisation,
            status='APPROVED',
            role__in=('SECURITY', 'ORG_ADMIN'),
            user__is_active=True,
        )
        .select_related('user', 'user__profile')
        .order_by('id')
    )

    seen_user_ids = set()
    recipients = []
    for mem in memberships:
        if mem.user_id in seen_user_ids:
            continue
        seen_user_ids.add(mem.user_id)
        prof = getattr(mem.user, 'profile', None)
        recipients.append({
            'user_id': mem.user_id,
            'username': mem.user.username,
            'full_name': (mem.user.get_full_name() or mem.user.username).strip(),
            'role': mem.role,
            'phone_number': prof.phone_number if prof else '',
        })
    return recipients


def _build_sos_message(sos_alert: SOSAlert, round_num: int, distance_meters=None) -> str:
    org = sos_alert.organisation
    zone_label = sos_alert.zone.name if sos_alert.zone else 'Campus Grounds'
    if sos_alert.latitude is not None and sos_alert.longitude is not None:
        location_line = (
            f"Map: https://www.openstreetmap.org/?mlat={sos_alert.latitude:.5f}"
            f"&mlon={sos_alert.longitude:.5f}#map=18/{sos_alert.latitude:.5f}/{sos_alert.longitude:.5f}"
        )
    else:
        location_line = "Location: Live GPS not shared"
    prefix = (
        "SMARTGUARD SOS ALERT"
        if round_num == 0
        else f"UNACKNOWLEDGED SOS RE-ALERT (#{round_num})"
    )
    dist_line = f"\nInformational distance from post: {int(round(distance_meters))} m" if distance_meters is not None else ""
    cat_label = (sos_alert.get_category_display() if hasattr(sos_alert, 'get_category_display') else '') or sos_alert.category or 'Other'
    desc_line = f"\nDetails: {sos_alert.notes[:140]}" if sos_alert.notes else ""
    return (
        f"{prefix} (#SOS-{sos_alert.id})\n"
        f"Organisation: {org.name} ({org.organisation_code})\n"
        f"Caller: {sos_alert.user_name or 'Campus Member'} ({sos_alert.user_phone or 'No phone'})\n"
        f"Category: {cat_label} | Zone: {zone_label}{dist_line}{desc_line}\n"
        f"{location_line}"
    )


def _record_and_send_attempt(
    sos_alert: SOSAlert,
    round_num: int,
    recipient_name: str,
    recipient_role: str,
    recipient_phone: str,
    message_body: str,
    recipient_user_id=None,
    recipient_username: str = '',
    distance_meters=None,
    actor=None,
):
    """
    Create a deduplicated SOSNotificationAttempt for `round_num` (0=initial, 1..3=re-alert)
    and write an AuditLog record for every notification created.
    """
    norm_phone = normalize_phone_e164(recipient_phone) if recipient_phone else ''

    if recipient_user_id is not None:
        if SOSNotificationAttempt.objects.filter(
            sos_alert=sos_alert, escalation_level=round_num, recipient_user_id=recipient_user_id
        ).exists():
            return None

    clean_name = (recipient_name or recipient_username or 'Officer')[:120]
    if SOSNotificationAttempt.objects.filter(
        sos_alert=sos_alert,
        escalation_level=round_num,
        recipient_name=clean_name,
        recipient_phone=norm_phone[:40],
    ).exists():
        if recipient_user_id is None:
            return None
        clean_name = f"{clean_name[:85]} (@{recipient_username})"[:120]
        if SOSNotificationAttempt.objects.filter(
            sos_alert=sos_alert,
            escalation_level=round_num,
            recipient_name=clean_name,
            recipient_phone=norm_phone[:40],
        ).exists():
            return None

    notif_status = 'LOGGED'

    try:
        attempt = SOSNotificationAttempt.objects.create(
            sos_alert=sos_alert,
            organisation=sos_alert.organisation,
            escalation_level=round_num,
            recipient_user_id=recipient_user_id,
            recipient_name=clean_name,
            recipient_role=recipient_role[:30],
            recipient_phone=norm_phone[:40],
            distance_meters=distance_meters,
            channel='IN_APP',
            status=notif_status,
        )
    except IntegrityError:
        return None

    AuditLog.objects.create(
        organisation=sos_alert.organisation,
        actor=actor,
        actor_username=(actor.username if actor else 'system_realert'),
        action='SOS_NOTIFICATION_SENT' if round_num == 0 else 'SOS_REALERT_NOTIFICATION_SENT',
        target_type='SOSAlert',
        target_id=str(sos_alert.id),
        details={
            'attempt_id': attempt.id,
            'round': round_num,
            'recipient_user_id': recipient_user_id,
            'recipient_name': attempt.recipient_name,
            'recipient_role': attempt.recipient_role,
            'channel': attempt.channel,
        },
    )
    return attempt


def notify_initial_sos(sos_alert: SOSAlert, now=None) -> list:
    """
    Broadcast a new SOS immediately to EVERY approved SECURITY officer and ORG_ADMIN
    in `sos_alert.organisation`. Officer distances are stored purely for display.
    """
    org = sos_alert.organisation
    if not org:
        return []

    nearest = find_nearest_security_officers(org, sos_alert.latitude, sos_alert.longitude, now=now)
    dist_by_user = {item['officer_id']: item['distance_meters'] for item in nearest}
    sos_alert.nearest_officers_snapshot = nearest
    sos_alert.save(update_fields=['nearest_officers_snapshot'])

    recipients = _get_org_alert_recipients(org)
    attempts = []
    for rec in recipients:
        dist_m = dist_by_user.get(rec['user_id'])
        msg = _build_sos_message(sos_alert, round_num=0, distance_meters=dist_m)
        att = _record_and_send_attempt(
            sos_alert,
            round_num=0,
            recipient_name=rec['full_name'],
            recipient_role=rec['role'],
            recipient_phone=rec['phone_number'],
            message_body=msg,
            recipient_user_id=rec['user_id'],
            recipient_username=rec['username'],
            distance_meters=dist_m,
            actor=sos_alert.user,
        )
        if att:
            attempts.append(att)

    if attempts:
        zone_label = sos_alert.zone.name if sos_alert.zone else 'Campus Grounds'
        cat_label = (sos_alert.get_category_display() if hasattr(sos_alert, 'get_category_display') else '') or sos_alert.category or 'Emergency'
        recipient_users = User.objects.filter(
            id__in=[a.recipient_user_id for a in attempts if a.recipient_user_id]
        )
        create_sos_notifications(
            sos_alert,
            'SOS_NEW',
            f"{cat_label} SOS (#SOS-{sos_alert.id})",
            f"{sos_alert.user_name or 'Student'} reported {cat_label} ({zone_label}).",
            recipient_users,
        )

    AuditLog.objects.create(
        organisation=org,
        actor=sos_alert.user,
        actor_username=sos_alert.user.username if sos_alert.user else 'system',
        action='SOS_INITIAL_BROADCAST',
        target_type='SOSAlert',
        target_id=str(sos_alert.id),
        details={
            'recipients_notified': len(attempts),
            'informational_markers_count': len(nearest),
        },
    )

    try:
        send_sos_web_pushes(sos_alert, round_num=0)
    except Exception:
        logger.exception('SOS initial web push dispatch failed (sos_id=%s)', sos_alert.id)

    return attempts


def run_sos_escalation_cycle(now=None) -> dict:
    """
    Scheduled re-alert job for unacknowledged active SOS alerts:
    - If no officer has accepted after SOS_REALERT_INTERVAL_SECONDS (default 120s),
      marks `is_unacknowledged=True` and re-notifies all approved officers & org admins.
    - Repeats every 120s up to SOS_MAX_REALERTS (default 3) total re-alerts.
    - Safe & deduplicated if run twice concurrently or back-to-back.
    - Stops immediately once accepted, dispatched, resolved, cancelled, or marked false alarm.
    """
    now = now or timezone.now()
    interval_seconds = int(getattr(settings, 'SOS_REALERT_INTERVAL_SECONDS', 120))
    max_realerts = int(getattr(settings, 'SOS_MAX_REALERTS', 3))

    candidate_ids = list(
        SOSAlert.objects.filter(
            is_active=True,
            status='ACTIVE',
            acknowledged_at__isnull=True,
            organisation__isnull=False,
        ).values_list('id', flat=True)
    )

    checked = 0
    realerted = 0
    notifications_sent = 0

    for alert_id in candidate_ids:
        with transaction.atomic():
            alert = (
                SOSAlert.objects.select_for_update()
                .select_related('organisation', 'zone')
                .filter(
                    pk=alert_id,
                    is_active=True,
                    status='ACTIVE',
                    acknowledged_at__isnull=True,
                    organisation__isnull=False,
                )
                .first()
            )
            if not alert:
                continue
            checked += 1

            if alert.realert_count >= max_realerts:
                continue

            anchor = alert.last_realerted_at or alert.triggered_at
            elapsed = (now - anchor).total_seconds()
            if elapsed < interval_seconds:
                continue

            next_round = alert.realert_count + 1
            nearest = find_nearest_security_officers(alert.organisation, alert.latitude, alert.longitude, now=now)
            dist_by_user = {item['officer_id']: item['distance_meters'] for item in nearest}
            recipients = _get_org_alert_recipients(alert.organisation)

            round_sent = 0
            for rec in recipients:
                dist_m = dist_by_user.get(rec['user_id'])
                msg = _build_sos_message(alert, round_num=next_round, distance_meters=dist_m)
                att = _record_and_send_attempt(
                    alert,
                    round_num=next_round,
                    recipient_name=rec['full_name'],
                    recipient_role=rec['role'],
                    recipient_phone=rec['phone_number'],
                    message_body=msg,
                    recipient_user_id=rec['user_id'],
                    recipient_username=rec['username'],
                    distance_meters=dist_m,
                    actor=None,
                )
                if att:
                    round_sent += 1
                    notifications_sent += 1

            alert.is_unacknowledged = True
            alert.realert_count = next_round
            alert.last_realerted_at = now
            alert.nearest_officers_snapshot = nearest
            alert.save(update_fields=[
                'is_unacknowledged',
                'realert_count',
                'last_realerted_at',
                'nearest_officers_snapshot',
            ])

            if round_sent > 0:
                zone_label = alert.zone.name if alert.zone else 'Campus Grounds'
                realert_users = User.objects.filter(
                    id__in=[
                        a.recipient_user_id for a in SOSNotificationAttempt.objects.filter(
                            sos_alert=alert, escalation_level=next_round, recipient_user_id__isnull=False
                        )
                    ]
                )
                create_sos_notifications(
                    alert,
                    'SOS_REALERT',
                    f"Unacknowledged SOS Re-alert #{next_round} (#SOS-{alert.id})",
                    f"{alert.user_name or 'Student'}'s SOS at {zone_label} is still unacknowledged.",
                    realert_users,
                )

            AuditLog.objects.create(
                organisation=alert.organisation,
                actor_username='system_realert',
                action='SOS_UNACKNOWLEDGED_REALERT',
                target_type='SOSAlert',
                target_id=str(alert.id),
                details={
                    'realert_round': next_round,
                    'elapsed_since_anchor_seconds': round(elapsed, 1),
                    'notified_count': round_sent,
                },
            )
            try:
                send_sos_web_pushes(alert, round_num=next_round)
            except Exception:
                logger.exception('SOS re-alert web push dispatch failed (sos_id=%s, round=%s)', alert.id, next_round)
            realerted += 1

    return {
        'checked': checked,
        'realerted': realerted,
        'notifications_sent': notifications_sent,
    }
