from django.contrib.auth.models import User

from .models import Notification, OrganisationMembership


def get_approved_security_and_admin_users(organisation) -> list:
    """Return active User objects with APPROVED SECURITY or ORG_ADMIN membership in `organisation`."""
    if not organisation:
        return []
    user_ids = (
        OrganisationMembership.objects.filter(
            organisation=organisation,
            status='APPROVED',
            role__in=('SECURITY', 'ORG_ADMIN'),
            user__is_active=True,
        )
        .values_list('user_id', flat=True)
        .distinct()
    )
    return list(User.objects.filter(id__in=user_ids, is_active=True))


def create_sos_notifications(sos_alert, notification_type: str, title: str, message: str, recipients) -> list:
    """
    Persist Notification records strictly for users who hold an active APPROVED
    membership in `sos_alert.organisation`. Never notifies pending, rejected,
    removed, inactive, or cross-organisation users.
    """
    org = getattr(sos_alert, 'organisation', None)
    if not sos_alert or not org or not recipients:
        return []

    candidate_ids = {u.id for u in recipients if u and u.is_active}
    if not candidate_ids:
        return []

    approved_ids = set(
        OrganisationMembership.objects.filter(
            organisation=org,
            user_id__in=candidate_ids,
            status='APPROVED',
            user__is_active=True,
        ).values_list('user_id', flat=True)
    )
    if not approved_ids:
        return []

    rows = [
        Notification(
            recipient_id=uid,
            organisation=org,
            notification_type=notification_type,
            sos_alert=sos_alert,
            title=(title or 'SmartGuard Alert')[:160],
            message=message or '',
        )
        for uid in approved_ids
    ]
    return Notification.objects.bulk_create(rows)


def dispatch_sos_status_notifications(sos_alert, action: str, acting_user=None):
    """
    Create in-app Notification records when an SOS transitions status:
    - Notifies all approved Security Officers & Org Admins in the same org
    - Notifies the triggering student (if still approved member of that org)
    """
    org = getattr(sos_alert, 'organisation', None)
    if not sos_alert or not org:
        return []

    actor_label = (
        (acting_user.get_full_name() or acting_user.username)
        if acting_user
        else 'Security'
    )
    student_label = sos_alert.user_name or 'Campus Student'
    zone_label = sos_alert.zone.name if sos_alert.zone else 'Campus Grounds'

    action_map = {
        'ACKNOWLEDGE': (
            'SOS_ACCEPTED',
            f"SOS Accepted (#SOS-{sos_alert.id})",
            f"{actor_label} accepted {student_label}'s emergency alert at {zone_label}.",
            f"Security received your alert (#SOS-{sos_alert.id}). Accepted by {actor_label}.",
        ),
        'DISPATCH': (
            'SOS_EN_ROUTE',
            f"Officer En Route (#SOS-{sos_alert.id})",
            f"{actor_label} is en route to {student_label} ({zone_label}).",
            f"Officer {actor_label} is en route to your location ({zone_label}).",
        ),
        'RESOLVE': (
            'SOS_RESOLVED',
            f"SOS Resolved (#SOS-{sos_alert.id})",
            f"Alert #SOS-{sos_alert.id} for {student_label} was marked Resolved by {actor_label}.",
            f"Your emergency alert (#SOS-{sos_alert.id}) has been marked Resolved.",
        ),
        'CANCEL': (
            'SOS_CANCELLED',
            f"SOS Cancelled (#SOS-{sos_alert.id})",
            f"{student_label} cancelled alert #SOS-{sos_alert.id} (marked safe).",
            f"Your emergency alert (#SOS-{sos_alert.id}) has been cancelled.",
        ),
        'FALSE_ALARM': (
            'SOS_FALSE_ALARM',
            f"SOS False Alarm (#SOS-{sos_alert.id})",
            f"Alert #SOS-{sos_alert.id} ({student_label}) was marked False Alarm by {actor_label}.",
            f"Your alert (#SOS-{sos_alert.id}) was closed as False Alarm by {actor_label}.",
        ),
    }

    spec = action_map.get(action)
    if not spec:
        return []

    notif_type, title, staff_msg, student_msg = spec
    created = []

    staff_recipients = get_approved_security_and_admin_users(org)
    created.extend(create_sos_notifications(sos_alert, notif_type, title, staff_msg, staff_recipients))

    if sos_alert.user and sos_alert.user.is_active:
        # Avoid duplicate notification if the triggering user is also an officer/admin
        staff_ids = {u.id for u in staff_recipients}
        if sos_alert.user_id not in staff_ids:
            created.extend(create_sos_notifications(sos_alert, notif_type, title, student_msg, [sos_alert.user]))

    return created
