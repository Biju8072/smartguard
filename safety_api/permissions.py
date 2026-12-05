from .models import AuditLog, Organisation, OrganisationMembership, UserProfile


def is_platform_super_admin(user) -> bool:
    """Return True if the user is a Platform Super Admin."""
    if not user or not user.is_authenticated:
        return False
    if user.is_superuser:
        return True
    profile = getattr(user, 'profile', None)
    return bool(profile and profile.role == 'SUPER_ADMIN')


def get_approved_membership(user, organisation):
    """Return the user's APPROVED OrganisationMembership for a given organisation, if any."""
    if not user or not user.is_authenticated or not organisation:
        return None
    return OrganisationMembership.objects.filter(
        user=user,
        organisation=organisation,
        status='APPROVED'
    ).select_related('organisation').first()


def get_user_org_context(request):
    """
    Resolve (active_org, effective_role, membership, is_super_admin) strictly from
    verified database memberships. Never trust unverified client-supplied org IDs.
    """
    user = getattr(request, 'user', None)
    if not user or not user.is_authenticated:
        return None, 'GUEST', None, False

    super_admin = is_platform_super_admin(user)
    profile, _ = UserProfile.objects.get_or_create(
        user=user,
        defaults={'role': 'SUPER_ADMIN' if super_admin else 'STUDENT'}
    )

    requested_org_id = (
        request.headers.get('X-Organisation-ID')
        or request.query_params.get('organisation_id')
        if hasattr(request, 'query_params') else request.headers.get('X-Organisation-ID')
    )

    if super_admin:
        active_org = None
        if requested_org_id:
            active_org = Organisation.objects.filter(pk=requested_org_id, is_active=True).first()
        if not active_org and profile.organisation and profile.organisation.is_active:
            active_org = profile.organisation
        if not active_org:
            active_org = Organisation.objects.filter(is_active=True).order_by('id').first()
        return active_org, 'SUPER_ADMIN', None, True

    # Non-super-admin users must have an APPROVED membership in any org they access
    membership = None
    if requested_org_id:
        membership = OrganisationMembership.objects.filter(
            user=user,
            organisation_id=requested_org_id,
            organisation__is_active=True,
            status='APPROVED'
        ).select_related('organisation').first()

    if not membership and profile.organisation_id:
        membership = OrganisationMembership.objects.filter(
            user=user,
            organisation_id=profile.organisation_id,
            organisation__is_active=True,
            status='APPROVED'
        ).select_related('organisation').first()

    if not membership:
        membership = OrganisationMembership.objects.filter(
            user=user,
            organisation__is_active=True,
            status='APPROVED'
        ).select_related('organisation').order_by('-requested_at').first()
        if membership and profile.organisation_id != membership.organisation_id:
            profile.organisation = membership.organisation
            profile.role = membership.role
            profile.save(update_fields=['organisation', 'role'])

    if membership:
        return membership.organisation, membership.role, membership, False

    return None, profile.role or 'STUDENT', None, False


def is_security_or_admin(user, organisation=None) -> bool:
    """Return True if user is Super Admin, or an APPROVED ORG_ADMIN / SECURITY for `organisation`."""
    if not user or not user.is_authenticated:
        return False
    if is_platform_super_admin(user):
        return True
    if organisation is None:
        return False
    return OrganisationMembership.objects.filter(
        user=user,
        organisation=organisation,
        status='APPROVED',
        role__in=('SECURITY', 'ORG_ADMIN')
    ).exists()


def is_org_admin_for(user, organisation) -> bool:
    """Return True if user is Super Admin or APPROVED ORG_ADMIN for `organisation`."""
    if not user or not user.is_authenticated:
        return False
    if is_platform_super_admin(user):
        return True
    if organisation is None:
        return False
    return OrganisationMembership.objects.filter(
        user=user,
        organisation=organisation,
        status='APPROVED',
        role='ORG_ADMIN'
    ).exists()


def get_client_ip(request):
    xff = request.META.get('HTTP_X_FORWARDED_FOR')
    if xff:
        return xff.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


def log_audit(request, action: str, organisation=None, target_type: str = '', target_id: str = '', details=None):
    """Record a security/admin audit trail entry."""
    user = request.user if getattr(request, 'user', None) and request.user.is_authenticated else None
    AuditLog.objects.create(
        organisation=organisation,
        actor=user,
        actor_username=user.username if user else 'anonymous',
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else '',
        details=details or {},
        ip_address=get_client_ip(request),
    )


def build_auth_payload(request, include_token=False):
    """Build a consistent auth + organisation + memberships payload for web & API clients."""
    from django.conf import settings
    from rest_framework.authtoken.models import Token
    from .serializers import OrganisationMembershipSerializer, OrganisationSerializer

    user = getattr(request, 'user', None)
    if not user or not user.is_authenticated:
        return {
            'authenticated': False,
            'dev_mode': bool(settings.DEBUG),
            'show_ai_ui': bool(getattr(settings, 'SHOW_AI_AND_ANALYTICS_UI', False)),
            'username': '',
            'full_name': 'Guest',
            'role': 'GUEST',
            'is_super_admin': False,
            'is_org_admin': False,
            'is_security': False,
            'phone_number': '',
            'student_staff_id': '',
            'profile_photo': None,
            'organisation': None,
            'approved_memberships': [],
            'pending_memberships': [],
        }

    active_org, effective_role, _, super_admin = get_user_org_context(request)
    profile = getattr(user, 'profile', None)

    approved = OrganisationMembership.objects.filter(
        user=user, status='APPROVED', organisation__is_active=True
    ).select_related('organisation')
    pending = OrganisationMembership.objects.filter(
        user=user, status='PENDING', organisation__is_active=True
    ).select_related('organisation')

    payload = {
        'authenticated': True,
        'dev_mode': bool(settings.DEBUG),
        'show_ai_ui': bool(getattr(settings, 'SHOW_AI_AND_ANALYTICS_UI', False)),
        'username': user.username,
        'full_name': user.get_full_name() or user.username,
        'role': effective_role,
        'is_super_admin': super_admin,
        'is_org_admin': is_org_admin_for(user, active_org),
        'is_security': is_security_or_admin(user, active_org),
        'phone_number': profile.phone_number if profile else '',
        'student_staff_id': profile.student_staff_id if profile else '',
        'profile_photo': f'/api/profiles/{user.id}/photo/' if (profile and profile.profile_photo) else None,
        'organisation': OrganisationSerializer(active_org, context={'request': request}).data if active_org else None,
        'approved_memberships': OrganisationMembershipSerializer(approved, many=True).data,
        'pending_memberships': OrganisationMembershipSerializer(pending, many=True).data,
    }

    if include_token:
        token, _ = Token.objects.get_or_create(user=user)
        payload['api_token'] = token.key

    return payload
