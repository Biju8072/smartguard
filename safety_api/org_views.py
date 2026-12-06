from datetime import timedelta
from django.contrib.auth import authenticate, login
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import (
    AuditLog,
    Organisation,
    OrganisationInvitation,
    OrganisationMembership,
    PushSubscription,
    UserProfile,
)
from .permissions import (
    build_auth_payload,
    is_org_admin_for,
    is_platform_super_admin,
    log_audit,
)
from .serializers import (
    AuditLogSerializer,
    OrganisationInvitationSerializer,
    OrganisationMembershipSerializer,
    OrganisationPublicPreviewSerializer,
    OrganisationSerializer,
)
from .services import provision_organisation_defaults


def _revoke_user_sessions_and_tokens(user_id):
    """Immediately invalidate all DRF API tokens and active Django sessions for a user."""
    Token.objects.filter(user_id=user_id).delete()
    uid_str = str(user_id)
    for sess in Session.objects.filter(expire_date__gte=timezone.now()):
        try:
            data = sess.get_decoded()
        except Exception:
            continue
        if str(data.get('_auth_user_id', '')) == uid_str:
            sess.delete()


def _build_join_link_payload(request, inv: OrganisationInvitation) -> dict:
    join_path = f"/?join={inv.code}"
    join_url = request.build_absolute_uri(join_path) if request else join_path
    is_valid, _ = inv.is_valid()
    return {
        'id': inv.id,
        'role': inv.role,
        'role_display': inv.get_role_display(),
        'token': inv.code,
        'join_path': join_path,
        'join_url': join_url,
        'is_active': inv.is_active,
        'is_currently_valid': is_valid,
        'used_count': inv.used_count,
        'created_at': inv.created_at.isoformat() if inv.created_at else None,
    }


def _ensure_role_join_link(org: Organisation, role: str, created_by=None) -> OrganisationInvitation:
    inv = (
        OrganisationInvitation.objects.filter(organisation=org, role=role, is_active=True)
        .order_by('-created_at')
        .first()
    )
    if inv and inv.is_valid()[0]:
        if not inv.requires_approval:
            inv.requires_approval = True
            inv.save(update_fields=['requires_approval'])
        return inv
    return OrganisationInvitation.objects.create(
        organisation=org,
        role=role,
        requires_approval=True,
        created_by=created_by,
    )


class OrganisationAdminSetupView(APIView):
    """
    Create a new Organisation alongside its initial Organisation Administrator account.
    Accessible only during unauthenticated Admin onboarding (or by an existing Admin/Super Admin).
    Student and Security accounts cannot create organisations or admin accounts.
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    throttle_scope = 'auth'

    def post(self, request):
        if request.user.is_authenticated:
            is_existing_admin = (
                is_platform_super_admin(request.user)
                or OrganisationMembership.objects.filter(
                    user=request.user, status='APPROVED', role='ORG_ADMIN'
                ).exists()
            )
            if not is_existing_admin:
                return Response(
                    {'error': 'Student and Security accounts cannot create an Organisation or Admin account.'},
                    status=status.HTTP_403_FORBIDDEN,
                )

        data = request.data.copy()
        org_name = (data.get('org_name') or data.get('name') or '').strip()
        username = (data.get('username') or '').strip()
        password = data.get('password') or ''
        confirm_password = data.get('confirm_password')
        full_name = (data.get('full_name') or '').strip()
        admin_email = (data.get('admin_email') or data.get('email') or data.get('contact_email') or '').strip()
        admin_phone = (data.get('admin_phone') or data.get('phone_number') or data.get('contact_phone') or '').strip()

        if not org_name:
            return Response({'error': 'Organisation name is required.'}, status=status.HTTP_400_BAD_REQUEST)
        if not username or len(username) < 3 or ' ' in username:
            return Response({'error': 'A valid admin username (at least 3 characters, no spaces) is required.'}, status=status.HTTP_400_BAD_REQUEST)
        if User.objects.filter(username__iexact=username).exists():
            return Response({'error': 'That username is already taken.'}, status=status.HTTP_400_BAD_REQUEST)
        if not password:
            return Response({'error': 'Admin password is required.'}, status=status.HTTP_400_BAD_REQUEST)
        if confirm_password is not None and password != confirm_password:
            return Response({'error': 'Passwords do not match.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            validate_password(password)
        except DjangoValidationError as exc:
            return Response({'error': ' '.join(exc.messages)}, status=status.HTTP_400_BAD_REQUEST)

        org_payload = {
            'name': org_name,
            'organisation_type': data.get('organisation_type') or 'UNIVERSITY',
            'address': (data.get('address') or '').strip(),
            'latitude': data.get('latitude') or 12.9715987,
            'longitude': data.get('longitude') or 77.5945627,
            'contact_email': (data.get('contact_email') or admin_email or '').strip(),
            'contact_phone': (data.get('contact_phone') or admin_phone or '').strip(),
        }
        if data.get('logo'):
            org_payload['logo'] = data.get('logo')

        org_serializer = OrganisationSerializer(data=org_payload, context={'request': request})
        if not org_serializer.is_valid():
            return Response(org_serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        name_parts = full_name.split(None, 1) if full_name else [username]
        first_name = name_parts[0][:150]
        last_name = (name_parts[1] if len(name_parts) > 1 else '')[:150]

        with transaction.atomic():
            admin_user = User.objects.create_user(
                username=username,
                password=password,
                email=admin_email,
                first_name=first_name,
                last_name=last_name,
            )
            org = org_serializer.save(created_by=admin_user)
            provision_organisation_defaults(org, created_by=admin_user, seed_sample_incidents=False)

            OrganisationMembership.objects.create(
                user=admin_user,
                organisation=org,
                role='ORG_ADMIN',
                status='APPROVED',
                reviewed_at=timezone.now(),
                reviewed_by=admin_user,
                notes='Initial Organisation Administrator',
            )
            UserProfile.objects.create(
                user=admin_user,
                organisation=org,
                role='ORG_ADMIN',
                phone_number=admin_phone,
            )

            login(request, admin_user)
            log_audit(
                request,
                'ORGANISATION_CREATED',
                organisation=org,
                target_type='Organisation',
                target_id=org.id,
                details={'name': org.name, 'admin_username': admin_user.username},
            )

        return Response(build_auth_payload(request, include_token=True), status=status.HTTP_201_CREATED)


class OrganisationListCreateView(APIView):
    """
    GET: List organisations the user belongs to (or all organisations for Super Admin).
    POST: Create a new organisation (restricted from Student and Security accounts).
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]

    def get(self, request):
        if not request.user.is_authenticated:
            return Response({'error': 'Authentication required.'}, status=status.HTTP_401_UNAUTHORIZED)

        if is_platform_super_admin(request.user):
            orgs = Organisation.objects.all()
            return Response(OrganisationSerializer(orgs, many=True, context={'request': request}).data)

        approved_ids = OrganisationMembership.objects.filter(
            user=request.user, status='APPROVED'
        ).values_list('organisation_id', flat=True)
        orgs = Organisation.objects.filter(id__in=approved_ids, is_active=True)
        return Response(OrganisationSerializer(orgs, many=True, context={'request': request}).data)

    def post(self, request):
        if not request.user.is_authenticated:
            return Response({'error': 'Authentication required to create an organisation.'}, status=status.HTTP_401_UNAUTHORIZED)

        if not is_platform_super_admin(request.user):
            has_non_admin_role = OrganisationMembership.objects.filter(
                user=request.user, role__in=('STUDENT', 'STAFF', 'SECURITY')
            ).exists()
            prof = getattr(request.user, 'profile', None)
            if has_non_admin_role or (prof and prof.role in ('STUDENT', 'STAFF', 'SECURITY')):
                return Response(
                    {'error': 'Student and Security accounts cannot create an Organisation or Admin account.'},
                    status=status.HTTP_403_FORBIDDEN,
                )

        data = request.data.copy()
        name = (data.get('name') or '').strip()
        if not name:
            return Response({'error': 'Organisation name is required.'}, status=status.HTTP_400_BAD_REQUEST)

        if not data.get('organisation_code'):
            data.pop('organisation_code', None)

        serializer = OrganisationSerializer(data=data, context={'request': request})
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        with transaction.atomic():
            org = serializer.save(created_by=request.user)
            provision_organisation_defaults(org, created_by=request.user, seed_sample_incidents=False)

            OrganisationMembership.objects.update_or_create(
                user=request.user,
                organisation=org,
                defaults={
                    'role': 'ORG_ADMIN',
                    'status': 'APPROVED',
                    'reviewed_at': timezone.now(),
                    'reviewed_by': request.user,
                    'notes': 'Organisation creator',
                }
            )
            profile, _ = UserProfile.objects.get_or_create(user=request.user)
            if not is_platform_super_admin(request.user):
                profile.organisation = org
                profile.role = 'ORG_ADMIN'
                profile.save(update_fields=['organisation', 'role'])
            elif not profile.organisation:
                profile.organisation = org
                profile.save(update_fields=['organisation'])

            log_audit(
                request,
                'ORGANISATION_CREATED',
                organisation=org,
                target_type='Organisation',
                target_id=org.id,
                details={'name': org.name, 'code': org.organisation_code}
            )

        return Response(OrganisationSerializer(org, context={'request': request}).data, status=status.HTTP_201_CREATED)


class OrganisationDetailView(APIView):
    """
    GET: View organisation details (approved members or Super Admin only).
    PATCH: Update organisation profile, logo, or coordinates (Org Admin of this org or Super Admin).
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]

    def get(self, request, pk):
        try:
            org = Organisation.objects.get(pk=pk)
        except Organisation.DoesNotExist:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)

        if not request.user.is_authenticated:
            return Response({'error': 'Authentication required.'}, status=status.HTTP_401_UNAUTHORIZED)

        if not is_platform_super_admin(request.user):
            is_member = OrganisationMembership.objects.filter(
                user=request.user, organisation=org, status='APPROVED'
            ).exists()
            if not is_member:
                return Response({'error': 'Access denied to this organisation.'}, status=status.HTTP_403_FORBIDDEN)

        return Response(OrganisationSerializer(org, context={'request': request}).data)

    def patch(self, request, pk):
        try:
            org = Organisation.objects.get(pk=pk)
        except Organisation.DoesNotExist:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)

        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        serializer = OrganisationSerializer(org, data=request.data, partial=True, context={'request': request})
        if serializer.is_valid():
            updated = serializer.save()
            log_audit(
                request,
                'ORGANISATION_UPDATED',
                organisation=updated,
                target_type='Organisation',
                target_id=updated.id,
                details={'updated_fields': list(request.data.keys())}
            )
            return Response(OrganisationSerializer(updated, context={'request': request}).data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class OrganisationJoinLinksView(APIView):
    """
    GET: Return the organisation's current active Student and Security joining links (Org Admin only).
    POST: Generate or regenerate the Student or Security joining link (revokes prior link for that role).
    """
    def get(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        stu_inv = _ensure_role_join_link(org, 'STUDENT', created_by=request.user)
        sec_inv = _ensure_role_join_link(org, 'SECURITY', created_by=request.user)
        return Response({
            'student_link': _build_join_link_payload(request, stu_inv),
            'security_link': _build_join_link_payload(request, sec_inv),
        }, status=status.HTTP_200_OK)

    def post(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        role = (request.data.get('role') or '').strip().upper()
        if role not in ('STUDENT', 'SECURITY'):
            return Response(
                {'error': 'Joining links can only be generated for STUDENT or SECURITY roles.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        with transaction.atomic():
            OrganisationInvitation.objects.filter(organisation=org, role=role, is_active=True).update(is_active=False)
            new_inv = OrganisationInvitation.objects.create(
                organisation=org,
                role=role,
                requires_approval=True,
                created_by=request.user,
            )
            log_audit(
                request,
                'JOIN_LINK_REGENERATED',
                organisation=org,
                target_type='OrganisationInvitation',
                target_id=new_inv.id,
                details={'role': role},
            )

        stu_inv = new_inv if role == 'STUDENT' else _ensure_role_join_link(org, 'STUDENT', created_by=request.user)
        sec_inv = new_inv if role == 'SECURITY' else _ensure_role_join_link(org, 'SECURITY', created_by=request.user)
        return Response({
            'link': _build_join_link_payload(request, new_inv),
            'student_link': _build_join_link_payload(request, stu_inv),
            'security_link': _build_join_link_payload(request, sec_inv),
        }, status=status.HTTP_201_CREATED)


def _resolve_active_join_link(raw_token: str):
    token = (raw_token or '').strip().upper()
    if not token:
        return None, 'Joining link token is required.'
    inv = OrganisationInvitation.objects.select_related('organisation').filter(code=token).first()
    if not inv:
        return None, 'Invalid joining link.'
    valid, reason = inv.is_valid()
    if not valid:
        return None, reason or 'This joining link is no longer active.'
    if inv.role not in ('STUDENT', 'SECURITY'):
        return None, 'This link is not authorised for self-service joining.'
    return inv, ''


class OrganisationJoinLinkPublicView(APIView):
    """Inspect a public Student or Security joining link (returns locked role & org preview)."""
    throttle_scope = 'invite_verify'

    def get(self, request, token):
        inv, err = _resolve_active_join_link(token)
        if err:
            return Response({'error': err}, status=status.HTTP_404_NOT_FOUND)
        return Response({
            'organisation': OrganisationPublicPreviewSerializer(inv.organisation, context={'request': request}).data,
            'role': inv.role,
            'role_display': inv.get_role_display(),
            'token': inv.code,
            'requires_approval': True,
        }, status=status.HTTP_200_OK)


class OrganisationJoinLinkSubmitView(APIView):
    """
    Register or sign in via an organisation's Student or Security joining link.
    Role is strictly locked by the link token and always creates a PENDING membership request.
    """
    throttle_scope = 'invite_verify'

    def post(self, request, token):
        inv, err = _resolve_active_join_link(token)
        if err:
            return Response({'error': err}, status=status.HTTP_400_BAD_REQUEST)

        # Prevent clients from overriding the link's assigned role or organisation
        requested_role = (request.data.get('role') or '').strip().upper()
        if requested_role and requested_role != inv.role:
            return Response(
                {'error': 'You cannot choose or change the role on a joining link.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        requested_org = request.data.get('organisation') or request.data.get('organisation_id')
        if requested_org and str(requested_org) != str(inv.organisation_id):
            return Response(
                {'error': 'Joining link applies strictly to its issued organisation.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        org = inv.organisation
        target_role = inv.role
        mode = (request.data.get('mode') or '').strip().lower()
        if not mode:
            mode = 'authenticated' if request.user.is_authenticated else 'register'

        with transaction.atomic():
            if mode == 'register':
                username = (request.data.get('username') or '').strip()
                password = request.data.get('password') or ''
                full_name = (request.data.get('full_name') or '').strip()
                email = (request.data.get('email') or '').strip()
                phone_number = (request.data.get('phone_number') or '').strip()
                student_staff_id = (request.data.get('student_staff_id') or '').strip()

                if not username or len(username) < 3 or ' ' in username:
                    return Response({'error': 'Username must be at least 3 characters with no spaces.'}, status=status.HTTP_400_BAD_REQUEST)
                if User.objects.filter(username__iexact=username).exists():
                    return Response({'error': 'Username is already registered. Switch to Existing Account Sign In.'}, status=status.HTTP_400_BAD_REQUEST)
                if not password:
                    return Response({'error': 'Password is required.'}, status=status.HTTP_400_BAD_REQUEST)
                try:
                    validate_password(password)
                except DjangoValidationError as exc:
                    return Response({'error': ' '.join(exc.messages)}, status=status.HTTP_400_BAD_REQUEST)

                parts = full_name.split(None, 1) if full_name else [username]
                user = User.objects.create_user(
                    username=username,
                    password=password,
                    email=email,
                    first_name=parts[0][:150],
                    last_name=(parts[1] if len(parts) > 1 else '')[:150],
                )
                UserProfile.objects.create(
                    user=user,
                    organisation=None,
                    role=target_role,
                    phone_number=phone_number,
                    student_staff_id=student_staff_id,
                )
                login(request, user)
            elif mode == 'login':
                username = (request.data.get('username') or '').strip()
                password = request.data.get('password') or ''
                user = authenticate(request, username=username, password=password)
                if user is None:
                    return Response({'error': 'Invalid username or password.'}, status=status.HTTP_401_UNAUTHORIZED)
                if not user.is_active:
                    return Response({'error': 'This account is inactive.'}, status=status.HTTP_403_FORBIDDEN)
                login(request, user)
            elif request.user.is_authenticated:
                user = request.user
            else:
                return Response({'error': 'Authentication or registration details are required.'}, status=status.HTTP_401_UNAUTHORIZED)

            if is_platform_super_admin(user):
                return Response({'error': 'Platform Super Admin cannot join via role link.'}, status=status.HTTP_400_BAD_REQUEST)

            existing = OrganisationMembership.objects.filter(user=user, organisation=org).first()
            if existing:
                if existing.status == 'DEACTIVATED':
                    return Response({'error': 'Your access to this organisation has been deactivated.'}, status=status.HTTP_403_FORBIDDEN)
                if existing.status == 'APPROVED':
                    if existing.role == target_role:
                        return Response({
                            'membership': OrganisationMembershipSerializer(existing).data,
                            'requires_approval': False,
                            'already_approved': True,
                            'auth': build_auth_payload(request, include_token=True),
                            'message': f'You are already an approved {existing.get_role_display()} in {org.name}.',
                        }, status=status.HTTP_200_OK)
                    return Response(
                        {'error': 'You already hold a different approved role in this organisation.'},
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                if existing.status == 'PENDING' and existing.role == target_role:
                    return Response({
                        'membership': OrganisationMembershipSerializer(existing).data,
                        'requires_approval': True,
                        'auth': build_auth_payload(request, include_token=False),
                        'message': f'Your {existing.get_role_display()} request for {org.name} is already pending administrator approval.',
                    }, status=status.HTTP_200_OK)

                existing.role = target_role
                existing.status = 'PENDING'
                existing.invitation = inv
                existing.reviewed_at = None
                existing.reviewed_by = None
                existing.notes = f'Requested via {target_role.lower()} joining link'
                existing.save()
                membership = existing
            else:
                membership = OrganisationMembership.objects.create(
                    user=user,
                    organisation=org,
                    role=target_role,
                    status='PENDING',
                    invitation=inv,
                    notes=f'Requested via {target_role.lower()} joining link',
                )

            OrganisationInvitation.objects.filter(pk=inv.pk).update(used_count=F('used_count') + 1)
            log_audit(
                request,
                'MEMBERSHIP_REQUESTED',
                organisation=org,
                target_type='OrganisationMembership',
                target_id=membership.id,
                details={'role': target_role, 'status': 'PENDING', 'via': 'join_link'},
            )

        return Response({
            'membership': OrganisationMembershipSerializer(membership).data,
            'requires_approval': True,
            'auth': build_auth_payload(request, include_token=False),
            'message': f'Joining request sent to {org.name} as {membership.get_role_display()}. An Organisation Admin must approve it before you can access the dashboard.',
        }, status=status.HTTP_201_CREATED)


def _resolve_code(raw_code: str):
    """Resolve active joining link/invitation token only (legacy raw org codes like KAR2026 no longer bypass approval)."""
    inv, err = _resolve_active_join_link(raw_code)
    if err:
        return None, None, err
    return inv.organisation, inv, ''


class OrganisationVerifyCodeView(APIView):
    """Validate an active invitation/link token and return org preview + locked role."""
    throttle_scope = 'invite_verify'

    def post(self, request):
        raw_code = request.data.get('code', '')
        portal = (request.data.get('portal') or '').lower()
        org, inv, err = _resolve_code(raw_code)
        if err:
            return Response({'error': err}, status=status.HTTP_400_BAD_REQUEST)

        if portal == 'security' and inv.role != 'SECURITY':
            return Response({'error': 'This link is for students only, not Security Officer access.'}, status=status.HTTP_400_BAD_REQUEST)
        if portal == 'student' and inv.role != 'STUDENT':
            return Response({'error': 'This link is for Security Officers only.'}, status=status.HTTP_400_BAD_REQUEST)

        return Response({
            'organisation': OrganisationPublicPreviewSerializer(org, context={'request': request}).data,
            'invite_role': inv.role,
            'requires_approval': True,
            'code': inv.code,
        }, status=status.HTTP_200_OK)


class OrganisationJoinView(APIView):
    """Legacy API alias: join via active link token only (always creates PENDING membership)."""
    throttle_scope = 'invite_verify'

    def post(self, request):
        if not request.user.is_authenticated:
            return Response({'error': 'Please sign in or register before joining an organisation.'}, status=status.HTTP_401_UNAUTHORIZED)

        raw_code = request.data.get('code', '')
        portal = (request.data.get('portal') or '').lower()

        with transaction.atomic():
            org, inv, err = _resolve_code(raw_code)
            if err:
                return Response({'error': err}, status=status.HTTP_400_BAD_REQUEST)

            if portal == 'security' and inv.role != 'SECURITY':
                return Response({'error': 'Security Portal requires a Security Officer joining link.'}, status=status.HTTP_400_BAD_REQUEST)
            if portal == 'student' and inv.role != 'STUDENT':
                return Response({'error': 'Student Portal requires a Student joining link.'}, status=status.HTTP_400_BAD_REQUEST)

            target_role = inv.role
            existing = OrganisationMembership.objects.filter(user=request.user, organisation=org).first()
            if existing:
                if existing.status == 'DEACTIVATED':
                    return Response({'error': 'Your membership in this organisation has been deactivated.'}, status=status.HTTP_403_FORBIDDEN)
                if existing.status == 'APPROVED' and existing.role == target_role:
                    return Response({
                        'membership': OrganisationMembershipSerializer(existing).data,
                        'requires_approval': False,
                        'message': f'Already an approved member of {org.name}.',
                    }, status=status.HTTP_200_OK)
                if existing.status == 'PENDING' and existing.role == target_role:
                    return Response({
                        'membership': OrganisationMembershipSerializer(existing).data,
                        'requires_approval': True,
                        'message': f'Your membership request for {org.name} is pending administrator approval.',
                    }, status=status.HTTP_200_OK)
                existing.role = target_role
                existing.status = 'PENDING'
                existing.invitation = inv
                existing.reviewed_at = None
                existing.reviewed_by = None
                existing.save()
                membership = existing
            else:
                membership = OrganisationMembership.objects.create(
                    user=request.user,
                    organisation=org,
                    role=target_role,
                    status='PENDING',
                    invitation=inv,
                    notes='Joined via role joining token',
                )

            OrganisationInvitation.objects.filter(pk=inv.pk).update(used_count=F('used_count') + 1)
            log_audit(
                request,
                'MEMBERSHIP_REQUESTED',
                organisation=org,
                target_type='OrganisationMembership',
                target_id=membership.id,
                details={'role': membership.role, 'status': 'PENDING'},
            )

        return Response({
            'membership': OrganisationMembershipSerializer(membership).data,
            'requires_approval': True,
            'message': f'Joining request submitted for {org.name}. Waiting for Organisation Administrator approval.',
        }, status=status.HTTP_200_OK)


class OrganisationSwitchView(APIView):
    """Switch the authenticated user's active organisation among their APPROVED memberships."""
    def post(self, request):
        if not request.user.is_authenticated:
            return Response({'error': 'Authentication required.'}, status=status.HTTP_401_UNAUTHORIZED)

        org_id = request.data.get('organisation_id')
        if not org_id:
            return Response({'error': 'organisation_id is required.'}, status=status.HTTP_400_BAD_REQUEST)

        org = Organisation.objects.filter(pk=org_id, is_active=True).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)

        if is_platform_super_admin(request.user):
            profile, _ = UserProfile.objects.get_or_create(user=request.user)
            profile.organisation = org
            profile.save(update_fields=['organisation'])
            return Response({'organisation': OrganisationSerializer(org).data, 'role': 'SUPER_ADMIN'})

        membership = OrganisationMembership.objects.filter(
            user=request.user, organisation=org, status='APPROVED'
        ).first()
        if not membership:
            return Response({'error': 'You do not have an approved membership in this organisation.'}, status=status.HTTP_403_FORBIDDEN)

        profile, _ = UserProfile.objects.get_or_create(user=request.user)
        profile.organisation = org
        profile.role = membership.role
        profile.save(update_fields=['organisation', 'role'])
        return Response({'organisation': OrganisationSerializer(org).data, 'role': membership.role})


class OrganisationInvitationListCreateView(APIView):
    """List or generate role-locked joining tokens (STUDENT or SECURITY only, approval always required)."""
    def get(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        invites = org.invitations.filter(role__in=('STUDENT', 'SECURITY'))
        return Response(OrganisationInvitationSerializer(invites, many=True).data)

    def post(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        role = (request.data.get('role') or 'STUDENT').upper()
        if role not in ('STUDENT', 'SECURITY'):
            return Response({'error': 'Joining links only support STUDENT or SECURITY roles.'}, status=status.HTTP_400_BAD_REQUEST)

        expires_at = None
        expires_hours = request.data.get('expires_in_hours')
        if expires_hours not in (None, '', 0, '0'):
            try:
                expires_at = timezone.now() + timedelta(hours=float(expires_hours))
            except (ValueError, TypeError):
                return Response({'error': 'Invalid expires_in_hours value.'}, status=status.HTTP_400_BAD_REQUEST)

        max_uses = request.data.get('max_uses')
        if max_uses in (None, ''):
            max_uses = None
        else:
            try:
                max_uses = int(max_uses)
                if max_uses <= 0:
                    raise ValueError()
            except ValueError:
                return Response({'error': 'max_uses must be a positive integer.'}, status=status.HTTP_400_BAD_REQUEST)

        inv = OrganisationInvitation.objects.create(
            organisation=org,
            role=role,
            requires_approval=True,
            expires_at=expires_at,
            max_uses=max_uses,
            created_by=request.user,
        )
        log_audit(
            request,
            'INVITATION_CREATED',
            organisation=org,
            target_type='OrganisationInvitation',
            target_id=inv.id,
            details={'role': inv.role, 'requires_approval': True}
        )
        return Response(OrganisationInvitationSerializer(inv).data, status=status.HTTP_201_CREATED)


class OrganisationInvitationActionView(APIView):
    """Revoke or regenerate an organisation joining link/token."""
    def post(self, request, pk, inv_id, action):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        inv = OrganisationInvitation.objects.filter(pk=inv_id, organisation=org).first()
        if not inv:
            return Response({'error': 'Joining link not found in this organisation.'}, status=status.HTTP_404_NOT_FOUND)

        action_name = action.lower()
        if action_name == 'revoke':
            inv.is_active = False
            inv.save(update_fields=['is_active'])
            log_audit(request, 'INVITATION_REVOKED', organisation=org, target_type='OrganisationInvitation', target_id=inv.id)
            return Response(OrganisationInvitationSerializer(inv).data)

        if action_name == 'regenerate':
            if inv.role not in ('STUDENT', 'SECURITY'):
                return Response({'error': 'Only STUDENT or SECURITY links can be regenerated.'}, status=status.HTTP_400_BAD_REQUEST)
            OrganisationInvitation.objects.filter(organisation=org, role=inv.role, is_active=True).update(is_active=False)
            new_inv = OrganisationInvitation.objects.create(
                organisation=org,
                role=inv.role,
                requires_approval=True,
                expires_at=inv.expires_at,
                max_uses=inv.max_uses,
                created_by=request.user,
            )
            log_audit(
                request,
                'INVITATION_REGENERATED',
                organisation=org,
                target_type='OrganisationInvitation',
                target_id=new_inv.id,
                details={'replaced_id': inv.id, 'role': new_inv.role}
            )
            return Response(OrganisationInvitationSerializer(new_inv).data, status=status.HTTP_201_CREATED)

        return Response({'error': 'Unsupported invitation action.'}, status=status.HTTP_400_BAD_REQUEST)


class OrganisationMemberListView(APIView):
    """List all members and pending membership requests for an organisation."""
    def get(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        members = org.memberships.select_related('user', 'user__profile', 'organisation').all()
        status_filter = request.query_params.get('status')
        role_filter = request.query_params.get('role')
        if status_filter:
            members = members.filter(status=status_filter.upper())
        if role_filter:
            members = members.filter(role=role_filter.upper())
        return Response(OrganisationMembershipSerializer(members, many=True).data)


class OrganisationMemberActionView(APIView):
    """Approve, reject, deactivate, reactivate, update role, or remove a member within an organisation."""
    def post(self, request, pk, member_id):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        member = OrganisationMembership.objects.filter(pk=member_id, organisation=org).select_related('user').first()
        if not member:
            return Response({'error': 'Membership not found in this organisation.'}, status=status.HTTP_404_NOT_FOUND)

        action = (request.data.get('action') or '').upper()
        if action == 'APPROVE':
            member.status = 'APPROVED'
            member.reviewed_at = timezone.now()
            member.reviewed_by = request.user
            member.save()
        elif action == 'REJECT':
            member.status = 'REJECTED'
            member.reviewed_at = timezone.now()
            member.reviewed_by = request.user
            member.save()
            PushSubscription.objects.filter(user_id=member.user_id, organisation=org).delete()
            if not OrganisationMembership.objects.filter(user_id=member.user_id, status='APPROVED').exists():
                _revoke_user_sessions_and_tokens(member.user_id)
        elif action == 'DEACTIVATE':
            if member.user_id == request.user.id:
                return Response({'error': 'You cannot deactivate your own admin membership.'}, status=status.HTTP_400_BAD_REQUEST)
            member.status = 'DEACTIVATED'
            member.reviewed_at = timezone.now()
            member.reviewed_by = request.user
            member.save()
            PushSubscription.objects.filter(user_id=member.user_id, organisation=org).delete()
            _revoke_user_sessions_and_tokens(member.user_id)
        elif action == 'REACTIVATE':
            member.status = 'APPROVED'
            member.reviewed_at = timezone.now()
            member.reviewed_by = request.user
            member.save()
        elif action == 'SET_ROLE':
            new_role = (request.data.get('role') or '').upper()
            if new_role not in ('STUDENT', 'STAFF', 'SECURITY', 'ORG_ADMIN'):
                return Response({'error': 'Invalid role.'}, status=status.HTTP_400_BAD_REQUEST)
            member.role = new_role
            member.reviewed_at = timezone.now()
            member.reviewed_by = request.user
            member.save()
            if new_role not in ('SECURITY', 'ORG_ADMIN'):
                PushSubscription.objects.filter(user_id=member.user_id, organisation=org).delete()
        elif action == 'REMOVE':
            if member.user_id == request.user.id:
                return Response({'error': 'You cannot remove yourself.'}, status=status.HTTP_400_BAD_REQUEST)
            target_uid = member.user_id
            target_username = member.user.username
            member.delete()
            PushSubscription.objects.filter(user_id=target_uid, organisation=org).delete()
            profile = UserProfile.objects.filter(user_id=target_uid, organisation=org).first()
            if profile:
                fallback = OrganisationMembership.objects.filter(user_id=target_uid, status='APPROVED').first()
                profile.organisation = fallback.organisation if fallback else None
                profile.role = fallback.role if fallback else 'STUDENT'
                profile.save(update_fields=['organisation', 'role'])
            _revoke_user_sessions_and_tokens(target_uid)
            log_audit(
                request,
                'MEMBER_REMOVED',
                organisation=org,
                target_type='OrganisationMembership',
                target_id=member_id,
                details={'removed_username': target_username},
            )
            return Response({'message': 'Member removed and active sessions/tokens revoked.'}, status=status.HTTP_200_OK)
        else:
            return Response({'error': 'Invalid member action.'}, status=status.HTTP_400_BAD_REQUEST)

        # Keep UserProfile synced
        profile, _ = UserProfile.objects.get_or_create(user=member.user)
        if member.status == 'APPROVED':
            if not profile.organisation_id or profile.organisation_id == org.id:
                if not is_platform_super_admin(member.user):
                    profile.organisation = org
                    profile.role = member.role
                    profile.save(update_fields=['organisation', 'role'])
        elif profile.organisation_id == org.id:
            fallback = OrganisationMembership.objects.filter(user=member.user, status='APPROVED').first()
            profile.organisation = fallback.organisation if fallback else None
            profile.role = fallback.role if fallback else 'STUDENT'
            profile.save(update_fields=['organisation', 'role'])

        log_audit(
            request,
            f'MEMBER_{action}',
            organisation=org,
            target_type='OrganisationMembership',
            target_id=member.id,
            details={'target_user': member.user.username, 'role': member.role, 'status': member.status}
        )
        return Response(OrganisationMembershipSerializer(member).data)


class OrganisationAuditLogListView(APIView):
    """View security & admin audit logs scoped to a specific organisation."""
    def get(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        logs = AuditLog.objects.filter(organisation=org)[:100]
        return Response(AuditLogSerializer(logs, many=True).data)
