import logging
import math
import mimetypes
import os
from datetime import datetime, timedelta
from django.conf import settings
from django.core.paginator import Paginator
from django.http import FileResponse, HttpResponse
from django.utils import timezone
from django.shortcuts import render
from django.db.models import Count, Q
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.views.decorators.csrf import ensure_csrf_cookie
from django.utils.decorators import method_decorator
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.parsers import MultiPartParser, FormParser, JSONParser

from .models import (
    CampusZone, Incident, SOSAlert, EmergencyContact, UserProfile,
    Organisation, OrganisationMembership, LiveLocationMarker, SOSOfficerResponse, Notification,
    PushSubscription
)
from .serializers import (
    CampusZoneSerializer, IncidentSerializer,
    SOSAlertSerializer, EmergencyContactSerializer,
    OrganisationSerializer, OrganisationMembershipSerializer,
    LiveLocationMarkerSerializer, SOSOfficerResponseSerializer, NotificationSerializer,
    validate_uploaded_image
)
from .permissions import (
    build_auth_payload, get_user_org_context, is_org_admin_for,
    is_platform_super_admin, is_security_or_admin, log_audit
)
from .escalation import haversine_meters, notify_initial_sos
from .notifications import dispatch_sos_status_notifications
from .push import is_vapid_configured
from .services import provision_organisation_defaults, seed_platform_demo_data
from .ml.predictor import classify_incident_text, predict_zone_risk

logger = logging.getLogger(__name__)


def calculate_distance(lat1, lon1, lat2, lon2):
    """Haversine formula to compute distance in meters between two lat/lon coordinates."""
    return haversine_meters(lat1, lon1, lat2, lon2)


def find_nearest_zone(lat, lon, organisation):
    """Finds the nearest active campus zone strictly within `organisation`."""
    if not organisation or lat is None or lon is None:
        return None
    if not (math.isfinite(lat) and math.isfinite(lon)):
        return None
    zones = CampusZone.objects.filter(organisation=organisation, is_active=True)
    if not zones.exists():
        return None

    best_zone = None
    min_dist = float('inf')
    for z in zones:
        if z.latitude is None or z.longitude is None:
            continue
        if not (math.isfinite(z.latitude) and math.isfinite(z.longitude)):
            continue
        dist = calculate_distance(lat, lon, z.latitude, z.longitude)
        if dist < min_dist:
            min_dist = dist
            best_zone = z
    return best_zone


def _auth_payload(request, include_token=False):
    """Build a consistent auth + organisation + memberships payload for web & mobile clients."""
    return build_auth_payload(request, include_token=include_token)


def _require_org_member(request):
    """Ensure the caller is authenticated and belongs to an active approved organisation."""
    if not request.user.is_authenticated:
        return None, None, False, Response({'error': 'Authentication required.'}, status=status.HTTP_401_UNAUTHORIZED)
    active_org, effective_role, _, is_super_admin = get_user_org_context(request)
    if not active_org:
        return None, effective_role, is_super_admin, Response(
            {'error': 'No active organisation selected. Please join or create an organisation first.'},
            status=status.HTTP_403_FORBIDDEN
        )
    return active_org, effective_role, is_super_admin, None


@method_decorator(ensure_csrf_cookie, name='dispatch')
class AuthMeView(APIView):
    """Returns current session/token user info, active organisation, and memberships."""
    def get(self, request):
        return Response(_auth_payload(request, include_token=False), status=status.HTTP_200_OK)


class AuthLoginView(APIView):
    """Authenticate a user strictly within their matching portal ('student', 'security', or 'orgadmin')."""
    throttle_scope = 'auth'

    def post(self, request):
        username = (request.data.get('username') or '').strip()
        password = request.data.get('password') or ''
        portal = (request.data.get('portal') or '').strip().lower()

        if portal not in ('student', 'security', 'orgadmin'):
            return Response(
                {'error': 'Please choose Student, Security, or Organisation Admin login.'},
                status=status.HTTP_400_BAD_REQUEST
            )

        user = authenticate(request, username=username, password=password)
        if user is None:
            return Response({'error': 'Invalid username or password.'}, status=status.HTTP_401_UNAUTHORIZED)
        if not user.is_active:
            return Response({'error': 'This account is inactive.'}, status=status.HTTP_403_FORBIDDEN)

        super_admin = is_platform_super_admin(user)
        approved_qs = OrganisationMembership.objects.filter(
            user=user, status='APPROVED', organisation__is_active=True
        ).select_related('organisation')
        pending_qs = OrganisationMembership.objects.filter(
            user=user, status='PENDING', organisation__is_active=True
        )

        if portal == 'orgadmin':
            if not super_admin and not approved_qs.filter(role='ORG_ADMIN').exists():
                return Response(
                    {'error': 'Organisation Admin credentials required. Students and Security Officers cannot use Admin Login.'},
                    status=status.HTTP_403_FORBIDDEN
                )
        elif portal == 'security':
            if super_admin:
                return Response(
                    {'error': 'Admin accounts must sign in through Organisation Admin Login.'},
                    status=status.HTTP_403_FORBIDDEN
                )
            if approved_qs.exists():
                if not approved_qs.filter(role='SECURITY').exists():
                    return Response(
                        {'error': 'This account does not belong to Security. Please use Student or Organisation Admin Login.'},
                        status=status.HTTP_403_FORBIDDEN
                    )
            elif not pending_qs.filter(role='SECURITY').exists():
                return Response(
                    {'error': 'No active or pending Security Officer account found. Open your organisation\'s Security joining link first.'},
                    status=status.HTTP_403_FORBIDDEN
                )
        else:  # portal == 'student'
            if super_admin:
                return Response(
                    {'error': 'Admin accounts must sign in through Organisation Admin Login.'},
                    status=status.HTTP_403_FORBIDDEN
                )
            if approved_qs.exists():
                if not approved_qs.filter(role__in=('STUDENT', 'STAFF')).exists():
                    return Response(
                        {'error': 'Security Officers and Admins cannot log in through Student Login.'},
                        status=status.HTTP_403_FORBIDDEN
                    )
            elif not pending_qs.filter(role__in=('STUDENT', 'STAFF')).exists():
                return Response(
                    {'error': 'No active or pending Student account found. Open your organisation\'s Student joining link first.'},
                    status=status.HTTP_403_FORBIDDEN
                )

        # Ensure profile matches the active approved role for the chosen portal
        if not super_admin and approved_qs.exists():
            role_filter = (
                ('ORG_ADMIN',) if portal == 'orgadmin'
                else (('SECURITY',) if portal == 'security' else ('STUDENT', 'STAFF'))
            )
            matching_mem = approved_qs.filter(role__in=role_filter).order_by('-requested_at').first()
            if matching_mem:
                profile, _ = UserProfile.objects.get_or_create(user=user)
                if profile.organisation_id != matching_mem.organisation_id or profile.role != matching_mem.role:
                    profile.organisation = matching_mem.organisation
                    profile.role = matching_mem.role
                    profile.save(update_fields=['organisation', 'role'])

        login(request, user)
        log_audit(request, 'USER_LOGIN', organisation=getattr(getattr(user, 'profile', None), 'organisation', None), details={'portal': portal})
        return Response(_auth_payload(request, include_token=True), status=status.HTTP_200_OK)


class AuthLogoutView(APIView):
    """Log out the current user session and clean up Web Push subscriptions."""
    def post(self, request):
        if request.user.is_authenticated:
            endpoint = ''
            if isinstance(getattr(request, 'data', None), dict):
                endpoint = str(request.data.get('endpoint') or '').strip()
            if endpoint:
                PushSubscription.objects.filter(user=request.user, endpoint=endpoint).delete()
            else:
                PushSubscription.objects.filter(user=request.user).delete()
            log_audit(request, 'USER_LOGOUT')
        logout(request)
        return Response(_auth_payload(request, include_token=False), status=status.HTTP_200_OK)


class AIClassifyPreviewView(APIView):
    """Live AI NLP preview endpoint: returns category, severity, confidence, and recommended action."""
    def post(self, request):
        description = request.data.get('description', '')
        if not description:
            return Response({'error': 'Description is required'}, status=status.HTTP_400_BAD_REQUEST)
        return Response(classify_incident_text(description), status=status.HTTP_200_OK)


class IncidentListCreateView(APIView):
    """
    GET: List incidents strictly within the user's active organisation.
         Security/Admins see all org incidents; Students/Staff see only their own reported incidents.
    POST: Create a new incident scoped to the user's active organisation with AI NLP classification.
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]

    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        incidents = Incident.objects.filter(organisation=active_org)
        if not is_security_or_admin(request.user, active_org):
            incidents = incidents.filter(reporter=request.user)

        status_filter = request.query_params.get('status')
        severity_filter = request.query_params.get('severity')
        category_filter = request.query_params.get('category')

        if status_filter:
            incidents = incidents.filter(status=status_filter)
        if severity_filter:
            incidents = incidents.filter(severity=severity_filter)
        if category_filter:
            incidents = incidents.filter(reported_category=category_filter)

        serializer = IncidentSerializer(incidents, many=True, context={'request': request})
        return Response(serializer.data, status=status.HTTP_200_OK)

    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        data = request.data.copy()
        description = data.get('description', '')
        title = data.get('title', '')

        if not description and not title:
            return Response({'error': 'Title or description is required.'}, status=status.HTTP_400_BAD_REQUEST)

        raw_anon = data.get('is_anonymous', False)
        is_anon = str(raw_anon).lower() in ('true', '1', 'on', 'yes')
        data['is_anonymous'] = is_anon
        if is_anon:
            data['reporter_name'] = 'Anonymous'
            data['reporter_phone'] = ''
        elif not data.get('reporter_name'):
            data['reporter_name'] = request.user.get_full_name() or request.user.username

        ai_result = classify_incident_text(f"{title} {description}")

        # Validate zone belongs strictly to active_org
        zone_id = data.get('zone')
        if zone_id:
            if not CampusZone.objects.filter(pk=zone_id, organisation=active_org, is_active=True).exists():
                return Response({'error': 'Selected zone does not belong to your organisation.'}, status=status.HTTP_400_BAD_REQUEST)
        else:
            lat = data.get('latitude')
            lng = data.get('longitude')
            if lat and lng:
                try:
                    nearest = find_nearest_zone(float(lat), float(lng), active_org)
                    if nearest:
                        data['zone'] = nearest.id
                except ValueError:
                    pass

        serializer = IncidentSerializer(data=data, context={'request': request})
        if serializer.is_valid():
            incident = serializer.save(
                organisation=active_org,
                reporter=request.user,  # Kept internally so the student can track their own report; masked by serializer when is_anonymous=True
                ai_predicted_category=ai_result.get('predicted_category', 'OTHER'),
                ai_confidence_score=ai_result.get('confidence', 0.0),
                ai_severity=ai_result.get('predicted_severity', 'MEDIUM'),
            )

            if not data.get('severity') or ai_result.get('predicted_severity') == 'CRITICAL':
                incident.severity = ai_result.get('predicted_severity', 'MEDIUM')

            if incident.reported_category == 'OTHER' and incident.ai_predicted_category != 'OTHER':
                incident.reported_category = incident.ai_predicted_category

            incident.save()
            log_audit(request, 'INCIDENT_CREATED', organisation=active_org, target_type='Incident', target_id=incident.id, details={'anonymous': is_anon})
            return Response(IncidentSerializer(incident, context={'request': request}).data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class IncidentDetailView(APIView):
    """
    GET, PATCH incident details strictly within the caller's active organisation.
    PATCH is restricted to Security/Admin of that organisation.
    """
    def get(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        incident = Incident.objects.filter(pk=pk, organisation=active_org).first()
        if not incident:
            return Response({'error': 'Incident not found'}, status=status.HTTP_404_NOT_FOUND)

        if not is_security_or_admin(request.user, active_org) and incident.reporter_id != request.user.id:
            return Response({'error': 'Not authorized to view this incident.'}, status=status.HTTP_403_FORBIDDEN)

        return Response(IncidentSerializer(incident, context={'request': request}).data)

    def patch(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        if not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Security or Admin authentication required for your organisation.'}, status=status.HTTP_403_FORBIDDEN)

        incident = Incident.objects.filter(pk=pk, organisation=active_org).first()
        if not incident:
            return Response({'error': 'Incident not found'}, status=status.HTTP_404_NOT_FOUND)

        serializer = IncidentSerializer(incident, data=request.data, partial=True, context={'request': request})
        if serializer.is_valid():
            updated_inc = serializer.save()
            if updated_inc.status == 'RESOLVED' and not updated_inc.resolved_at:
                updated_inc.resolved_at = timezone.now()
                updated_inc.save(update_fields=['resolved_at'])
            elif updated_inc.status != 'RESOLVED' and updated_inc.resolved_at is not None:
                updated_inc.resolved_at = None
                updated_inc.save(update_fields=['resolved_at'])
            log_audit(
                request,
                'INCIDENT_TRIAGED',
                organisation=active_org,
                target_type='Incident',
                target_id=updated_inc.id,
                details={'status': updated_inc.status, 'severity': updated_inc.severity}
            )
            return Response(IncidentSerializer(updated_inc, context={'request': request}).data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


def _serve_protected_evidence(request, active_org, record, owner_id, label='evidence'):
    """Authorize and stream an ImageField attachment strictly within the active organisation."""
    if not record or not record.image_evidence:
        return Response({'error': 'Evidence file not found.'}, status=status.HTTP_404_NOT_FOUND)

    if record.organisation_id != active_org.id:
        return Response(
            {'error': f'Access denied: cross-organisation {label} is forbidden.'},
            status=status.HTTP_403_FORBIDDEN,
        )

    if not is_security_or_admin(request.user, active_org) and owner_id != request.user.id:
        return Response(
            {'error': f'Not authorized to view this {label}.'},
            status=status.HTTP_403_FORBIDDEN,
        )

    try:
        file_handle = record.image_evidence.open('rb')
    except (FileNotFoundError, OSError, ValueError):
        return Response({'error': 'Evidence file missing from storage.'}, status=status.HTTP_404_NOT_FOUND)

    content_type, _ = mimetypes.guess_type(record.image_evidence.name or '')
    response = FileResponse(
        file_handle,
        content_type=content_type or 'application/octet-stream',
    )
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, max-age=300'
    return response


class ProtectedIncidentEvidenceView(APIView):
    """
    Authenticated, organisation-isolated file serving for incident evidence images.
    Permits access only to the incident's reporter or Security/Org Admin in the same organisation.
    """
    def get(self, request, pk=None, filename=None):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        incident = None
        if pk is not None:
            incident = Incident.objects.select_related('organisation').filter(pk=pk).first()
        elif filename:
            clean_name = os.path.basename(filename)
            incident = Incident.objects.select_related('organisation').filter(
                image_evidence=f'incidents/images/{clean_name}'
            ).first()

        return _serve_protected_evidence(
            request, active_org, incident,
            incident.reporter_id if incident else None,
            label='incident evidence',
        )


class ProtectedSOSEvidenceView(APIView):
    """
    Authenticated, organisation-isolated file serving for optional SOS emergency photos.
    Permits access only to the SOS caller or Security/Org Admin in the same organisation.
    """
    def get(self, request, pk=None, filename=None):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        alert = None
        if pk is not None:
            alert = SOSAlert.objects.select_related('organisation').filter(pk=pk).first()
        elif filename:
            clean_name = os.path.basename(filename)
            alert = SOSAlert.objects.select_related('organisation').filter(
                image_evidence=f'sos/images/{clean_name}'
            ).first()

        return _serve_protected_evidence(
            request, active_org, alert,
            alert.user_id if alert else None,
            label='SOS photo',
        )


class ProtectedProfilePhotoView(APIView):
    """Authenticated, organisation-isolated file serving for user profile photos."""
    def get(self, request, user_id):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        if request.user.id != user_id and not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Not authorized to view this profile photo.'}, status=status.HTTP_403_FORBIDDEN)

        is_org_member = OrganisationMembership.objects.filter(
            user_id=user_id, organisation=active_org, status='APPROVED'
        ).exists()
        if not is_org_member:
            return Response({'error': 'Profile not found in your organisation.'}, status=status.HTTP_404_NOT_FOUND)

        profile = UserProfile.objects.filter(user_id=user_id).first()
        if not profile or not profile.profile_photo:
            return Response({'error': 'Profile photo not found.'}, status=status.HTTP_404_NOT_FOUND)

        try:
            file_handle = profile.profile_photo.open('rb')
        except (FileNotFoundError, OSError, ValueError):
            return Response({'error': 'Profile photo missing from storage.'}, status=status.HTTP_404_NOT_FOUND)

        content_type, _ = mimetypes.guess_type(profile.profile_photo.name or '')
        response = FileResponse(file_handle, content_type=content_type or 'application/octet-stream')
        response['X-Content-Type-Options'] = 'nosniff'
        response['Cache-Control'] = 'private, max-age=300'
        return response


class MyProfilePhotoView(APIView):
    """
    POST: Upload or replace the authenticated member's profile photo (validated via Pillow, size & MIME limits).
    DELETE: Remove the authenticated member's profile photo.
    """
    parser_classes = [MultiPartParser, FormParser]

    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        photo_file = request.FILES.get('profile_photo')
        if not photo_file:
            return Response({'error': 'Please select an image file to upload.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            validate_uploaded_image(photo_file)
        except Exception as exc:
            msg = getattr(exc, 'detail', [str(exc)])
            if isinstance(msg, (list, tuple)) and msg:
                msg = str(msg[0])
            else:
                msg = str(msg)
            return Response({'error': msg}, status=status.HTTP_400_BAD_REQUEST)

        profile, _ = UserProfile.objects.get_or_create(user=request.user)
        old_name = profile.profile_photo.name if profile.profile_photo else None
        profile.profile_photo = photo_file
        profile.save(update_fields=['profile_photo'])
        if old_name and old_name != profile.profile_photo.name:
            try:
                profile.profile_photo.storage.delete(old_name)
            except Exception:
                pass

        log_audit(request, 'PROFILE_PHOTO_UPDATED', organisation=active_org, target_type='UserProfile', target_id=profile.id)
        return Response({
            'profile_photo': f'/api/profiles/{request.user.id}/photo/',
            'auth': _auth_payload(request, include_token=False),
        }, status=status.HTTP_200_OK)

    def delete(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        profile = UserProfile.objects.filter(user=request.user).first()
        if profile and profile.profile_photo:
            profile.profile_photo.delete(save=True)
            log_audit(request, 'PROFILE_PHOTO_REMOVED', organisation=active_org, target_type='UserProfile', target_id=profile.id)
        return Response({
            'profile_photo': None,
            'auth': _auth_payload(request, include_token=False),
        }, status=status.HTTP_200_OK)


class OrganisationLogoView(APIView):
    """Serve organisation logos reliably under persistent disk or object storage even when DEBUG=False."""
    def get(self, request, filename):
        clean_name = os.path.basename(filename)
        org = Organisation.objects.filter(logo=f'organisations/logos/{clean_name}', is_active=True).first()
        if not org or not org.logo:
            return Response({'error': 'Organisation logo not found.'}, status=status.HTTP_404_NOT_FOUND)
        try:
            file_handle = org.logo.open('rb')
        except (FileNotFoundError, OSError, ValueError):
            return Response({'error': 'Logo unavailable.'}, status=status.HTTP_404_NOT_FOUND)
        content_type, _ = mimetypes.guess_type(org.logo.name or '')
        response = FileResponse(file_handle, content_type=content_type or 'application/octet-stream')
        response['X-Content-Type-Options'] = 'nosniff'
        response['Cache-Control'] = 'public, max-age=3600'
        return response


class SOSAlertCreateView(APIView):
    """
    One-Tap / Silent Emergency SOS Trigger scoped strictly to the student's active organisation.
    """
    throttle_scope = 'sos'
    parser_classes = [MultiPartParser, FormParser, JSONParser]

    def post(self, request):
        active_org = None
        field_names = []
        try:
            active_org, _, _, err_resp = _require_org_member(request)
            if err_resp:
                return err_resp

            # Per-student SOS submission rate limit within the organisation
            max_sos = int(getattr(settings, 'SOS_RATE_LIMIT_MAX', 5))
            window_secs = int(getattr(settings, 'SOS_RATE_LIMIT_WINDOW_SECONDS', 300))
            cutoff = timezone.now() - timedelta(seconds=window_secs)
            recent_count = SOSAlert.objects.filter(
                organisation=active_org,
                user=request.user,
                triggered_at__gte=cutoff,
            ).count()
            if recent_count >= max_sos:
                return Response(
                    {
                        'error': f'Rate limit reached: maximum {max_sos} SOS alerts allowed per {max(1, window_secs // 60)} minutes. Please wait or call your campus emergency number.',
                        'code': 'SOS_RATE_LIMITED',
                    },
                    status=status.HTTP_429_TOO_MANY_REQUESTS,
                )

            field_names = sorted(str(k) for k in request.data.keys())
            data = {k: request.data.get(k) for k in request.data.keys()}

            # Treat empty/placeholder photo strings or null as no uploaded photo,
            # while still keeping real UploadedFile instances (even 0-byte) for serializer checks.
            if 'image_evidence' in data:
                raw_img = data['image_evidence']
                if raw_img is None or (isinstance(raw_img, str) and raw_img.strip().lower() in ('', 'null', 'none', 'undefined')):
                    data.pop('image_evidence', None)

            raw_lat = data.get('latitude')
            raw_lng = data.get('longitude')
            null_tokens = {'', 'null', 'none', 'undefined'}
            has_lat = raw_lat is not None and str(raw_lat).strip().lower() not in null_tokens
            has_lng = raw_lng is not None and str(raw_lng).strip().lower() not in null_tokens

            if has_lat != has_lng:
                return Response({'error': 'Both latitude and longitude must be provided together.'}, status=status.HTTP_400_BAD_REQUEST)

            if has_lat and has_lng:
                try:
                    lat = float(raw_lat)
                    lng = float(raw_lng)
                except (TypeError, ValueError):
                    return Response({'error': 'Invalid latitude or longitude format'}, status=status.HTTP_400_BAD_REQUEST)
                if not (math.isfinite(lat) and math.isfinite(lng)) or not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
                    return Response({'error': 'Invalid latitude or longitude coordinates'}, status=status.HTTP_400_BAD_REQUEST)
                data['latitude'] = lat
                data['longitude'] = lng
                zone = find_nearest_zone(lat, lng, active_org)
                if zone:
                    data['zone'] = zone.id
            else:
                data['latitude'] = None
                data['longitude'] = None

            raw_cat_val = data.get('category')
            raw_cat = raw_cat_val.strip() if isinstance(raw_cat_val, str) else ('' if raw_cat_val is None else str(raw_cat_val).strip())
            if raw_cat:
                cat_map = {k.lower(): k for k, _ in SOSAlert.CATEGORY_CHOICES}
                cat_map.update({lbl.lower(): k for k, lbl in SOSAlert.CATEGORY_CHOICES})
                if raw_cat.lower() in cat_map:
                    data['category'] = cat_map[raw_cat.lower()]
                else:
                    return Response({'category': ['Please choose what happened (valid emergency category required).']}, status=status.HTTP_400_BAD_REQUEST)
            else:
                data['category'] = 'OTHER'

            if data.get('notes') is None or str(data.get('notes')).strip() == '':
                desc_val = data.get('description')
                data['notes'] = '' if desc_val is None else str(desc_val)

            if not data.get('user_name'):
                data['user_name'] = (request.user.get_full_name() or request.user.username or '')[:100]
            else:
                data['user_name'] = str(data['user_name']).strip()[:100]

            if not data.get('user_phone'):
                profile = getattr(request.user, 'profile', None)
                data['user_phone'] = ((profile.phone_number if profile else '') or '')[:20]
            else:
                data['user_phone'] = str(data['user_phone']).strip()[:20]

            data['is_active'] = True
            data['status'] = 'ACTIVE'

            serializer = SOSAlertSerializer(data=data, context={'request': request, 'own_sos': True})
            if not serializer.is_valid():
                return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

            alert = serializer.save(organisation=active_org, user=request.user)
            if hasattr(request, 'session') and request.session is not None:
                owned_ids = request.session.get('owned_sos_ids', [])
                if alert.id not in owned_ids:
                    owned_ids.append(alert.id)
                    request.session['owned_sos_ids'] = owned_ids[-10:]
            log_audit(request, 'SOS_TRIGGERED', organisation=active_org, target_type='SOSAlert', target_id=alert.id)

            attempts = []
            try:
                attempts = notify_initial_sos(alert)
            except Exception:
                logger.exception(
                    'SOS notification failed (sos_id=%s, user_id=%s, organisation_id=%s, fields=%s)',
                    getattr(alert, 'id', None),
                    getattr(request.user, 'id', None),
                    getattr(active_org, 'id', None),
                    field_names,
                )

            resp_data = SOSAlertSerializer(alert, context={'request': request, 'own_sos': True}).data
            resp_data['notified_recipients_count'] = len(attempts or [])
            resp_data['nearest_officers_count'] = len(alert.nearest_officers_snapshot or [])
            return Response(resp_data, status=status.HTTP_201_CREATED)
        except Exception:
            if not field_names:
                try:
                    field_names = sorted(str(k) for k in request.data.keys())
                except Exception:
                    field_names = []
            logger.exception(
                'SOS create failed (user_id=%s, organisation_id=%s, fields=%s)',
                getattr(getattr(request, 'user', None), 'id', None),
                getattr(active_org, 'id', None),
                field_names,
            )
            return Response(
                {'error': 'Unable to create SOS alert right now. Please try again or call campus security.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class SOSAlertActiveListView(APIView):
    """Returns active SOS alerts strictly for the Security Officer's active organisation."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        if not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)

        active_alerts = SOSAlert.objects.filter(organisation=active_org, is_active=True).order_by('-triggered_at')
        serializer = SOSAlertSerializer(active_alerts, many=True, context={'request': request})
        return Response(serializer.data, status=status.HTTP_200_OK)


class SOSAlertMyLatestView(APIView):
    """Returns the authenticated user's latest SOS alert within their active organisation (for web/mobile sync)."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        alert = SOSAlert.objects.filter(organisation=active_org, user=request.user).order_by('-triggered_at').first()
        if not alert:
            return Response({'alert': None}, status=status.HTTP_200_OK)
        return Response({'alert': SOSAlertSerializer(alert, context={'request': request, 'own_sos': True}).data})


class SOSAlertStatusView(APIView):
    """Allows the triggering user (or org security/admin) to check live SOS acknowledgement & dispatch status."""
    def get(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        alert = SOSAlert.objects.filter(pk=pk, organisation=active_org).first()
        if not alert:
            return Response({'error': 'Alert not found'}, status=status.HTTP_404_NOT_FOUND)

        owned_ids = request.session.get('owned_sos_ids', [])
        is_owner = (alert.user_id == request.user.id) or (pk in owned_ids)
        if not is_owner and not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Not authorized to view this SOS alert.'}, status=status.HTTP_403_FORBIDDEN)

        return Response(SOSAlertSerializer(alert, context={'request': request, 'own_sos': True}).data, status=status.HTTP_200_OK)


class SOSAlertResolveView(APIView):
    """Acknowledge, dispatch, resolve, cancel, or mark false alarm on an SOS alert within the user's organisation."""
    def post(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        action = (request.data.get('action') or 'RESOLVE').upper()
        is_sec = is_security_or_admin(request.user, active_org)
        if not is_sec and action != 'CANCEL':
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)

        alert = SOSAlert.objects.filter(pk=pk, organisation=active_org).first()
        if not alert:
            return Response({'error': 'Alert not found in your organisation.'}, status=status.HTTP_404_NOT_FOUND)

        if not is_sec and alert.user_id != request.user.id:
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)

        notes = request.data.get('notes', '')
        officer_name = request.user.get_full_name() or request.user.username or 'Officer On Duty'
        responder = request.data.get('responder_assigned', officer_name)
        now = timezone.now()

        if action == 'ACKNOWLEDGE':
            resp_obj, _ = SOSOfficerResponse.objects.get_or_create(
                sos_alert=alert,
                officer=request.user,
                defaults={
                    'organisation': active_org,
                    'officer_name': officer_name,
                    'status': 'ACCEPTED',
                }
            )
            if alert.status == 'ACTIVE':
                alert.status = 'ACKNOWLEDGED'
            alert.acknowledged_at = alert.acknowledged_at or now
            alert.acknowledged_by = alert.acknowledged_by or officer_name
            alert.assigned_officer = alert.assigned_officer or request.user
            alert.responder_assigned = alert.responder_assigned or responder
        elif action == 'DISPATCH':
            SOSOfficerResponse.objects.update_or_create(
                sos_alert=alert,
                officer=request.user,
                defaults={
                    'organisation': active_org,
                    'officer_name': officer_name,
                    'status': 'EN_ROUTE',
                    'en_route_at': now,
                }
            )
            alert.status = 'RESPONDING'
            alert.acknowledged_at = alert.acknowledged_at or now
            alert.acknowledged_by = alert.acknowledged_by or officer_name
            alert.assigned_officer = request.user
            alert.responder_assigned = responder
        elif action == 'CANCEL':
            alert.status = 'CANCELLED'
            alert.is_active = False
            alert.resolved_at = alert.resolved_at or now
        elif action == 'FALSE_ALARM':
            alert.status = 'FALSE_ALARM'
            alert.is_active = False
            alert.acknowledged_at = alert.acknowledged_at or now
            alert.acknowledged_by = alert.acknowledged_by or officer_name
            alert.assigned_officer = alert.assigned_officer or request.user
            alert.resolved_at = alert.resolved_at or now
        else:
            SOSOfficerResponse.objects.update_or_create(
                sos_alert=alert,
                officer=request.user,
                defaults={
                    'organisation': active_org,
                    'officer_name': officer_name,
                    'status': 'RESOLVED',
                    'resolved_at': now,
                }
            )
            SOSOfficerResponse.objects.filter(sos_alert=alert, resolved_at__isnull=True).update(
                status='RESOLVED', resolved_at=now
            )
            alert.status = 'RESOLVED'
            alert.is_active = False
            alert.acknowledged_at = alert.acknowledged_at or now
            alert.acknowledged_by = alert.acknowledged_by or officer_name
            alert.assigned_officer = alert.assigned_officer or request.user
            alert.resolved_at = alert.resolved_at or now

        alert.is_unacknowledged = False
        if notes:
            alert.notes = (alert.notes + "\n" + notes).strip()

        alert.save()
        if not alert.is_active and alert.user_id:
            LiveLocationMarker.objects.filter(
                organisation=active_org,
                user_id=alert.user_id,
                marker_type='STUDENT',
                is_active=True,
            ).update(is_active=False)

        dispatch_sos_status_notifications(alert, action, acting_user=request.user)
        log_audit(request, f'SOS_{action}', organisation=active_org, target_type='SOSAlert', target_id=alert.id)
        return Response(SOSAlertSerializer(alert, context={'request': request}).data, status=status.HTTP_200_OK)


def _get_visible_location_markers(request, active_org):
    """
    Return active location markers for `active_org`:
    - Security/Admin sees all Security & Student markers in the org.
    - Students/Staff see Security markers + their own Student markers (protecting peer GPS privacy).
    """
    markers = LiveLocationMarker.objects.filter(
        organisation=active_org, is_active=True
    ).select_related('user', 'zone')

    if not is_security_or_admin(request.user, active_org):
        markers = markers.filter(Q(marker_type='SECURITY') | Q(user=request.user))

    return LiveLocationMarkerSerializer(markers, many=True, context={'request': request}).data


class MapMarkerListCreateView(APIView):
    """
    GET: List visible Student & Security location markers for the caller's organisation.
    POST: Place or update a Student or Security location marker on the campus map.
    """
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        return Response(_get_visible_location_markers(request, active_org), status=status.HTTP_200_OK)

    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        marker_type = (request.data.get('marker_type') or 'STUDENT').upper()
        if marker_type not in ('STUDENT', 'SECURITY'):
            return Response({'error': 'marker_type must be STUDENT or SECURITY.'}, status=status.HTTP_400_BAD_REQUEST)

        if marker_type == 'SECURITY' and not is_security_or_admin(request.user, active_org):
            return Response(
                {'error': 'Only Security Officers or Organisation Administrators can place Security markers.'},
                status=status.HTTP_403_FORBIDDEN
            )

        try:
            lat = float(request.data.get('latitude'))
            lng = float(request.data.get('longitude'))
        except (TypeError, ValueError):
            return Response({'error': 'Valid latitude and longitude are required.'}, status=status.HTTP_400_BAD_REQUEST)

        if not (-90.0 <= lat <= 90.0 and -180.0 <= lng <= 180.0):
            return Response({'error': 'Coordinates out of range.'}, status=status.HTTP_400_BAD_REQUEST)

        label = (request.data.get('label') or '').strip()
        if not label:
            display_name = request.user.get_full_name() or request.user.username
            label = f"Security: {display_name}" if marker_type == 'SECURITY' else f"Student: {display_name}"

        zone = find_nearest_zone(lat, lng, active_org)
        replace_own = str(request.data.get('replace_own', False)).lower() in ('true', '1', 'yes')

        if replace_own:
            existing = LiveLocationMarker.objects.filter(
                organisation=active_org,
                user=request.user,
                marker_type=marker_type,
                is_active=True
            ).first()
            if existing:
                existing.latitude = lat
                existing.longitude = lng
                existing.label = label[:120]
                existing.zone = zone
                existing.save()
                log_audit(request, 'LOCATION_MARKER_UPDATED', organisation=active_org, target_type='LiveLocationMarker', target_id=existing.id)
                return Response(LiveLocationMarkerSerializer(existing, context={'request': request}).data, status=status.HTTP_200_OK)

        marker = LiveLocationMarker.objects.create(
            organisation=active_org,
            user=request.user,
            marker_type=marker_type,
            label=label[:120],
            latitude=lat,
            longitude=lng,
            zone=zone,
            is_active=True,
        )
        log_audit(request, 'LOCATION_MARKER_PLACED', organisation=active_org, target_type='LiveLocationMarker', target_id=marker.id, details={'type': marker_type})
        return Response(LiveLocationMarkerSerializer(marker, context={'request': request}).data, status=status.HTTP_201_CREATED)


class MapMarkerDetailView(APIView):
    """Remove a location marker (owner or Security/Admin within the same organisation)."""
    def delete(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        marker = LiveLocationMarker.objects.filter(pk=pk, organisation=active_org).first()
        if not marker:
            return Response({'error': 'Marker not found.'}, status=status.HTTP_404_NOT_FOUND)

        if marker.user_id != request.user.id and not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Not authorized to remove this marker.'}, status=status.HTTP_403_FORBIDDEN)

        marker.delete()
        log_audit(request, 'LOCATION_MARKER_REMOVED', organisation=active_org, target_type='LiveLocationMarker', target_id=pk)
        return Response(status=status.HTTP_204_NO_CONTENT)


class CampusMapDataView(APIView):
    """
    Interactive Campus Map Data scoped strictly to the user's active organisation.
    AI predictions use ONLY this organisation's zone, open incident, and active SOS counts.
    """
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        now = datetime.now()
        current_hour = now.hour
        is_weekend = 1 if now.weekday() >= 5 else 0
        is_sec = is_security_or_admin(request.user, active_org)

        zones = CampusZone.objects.filter(organisation=active_org, is_active=True)
        zones_data = []

        for z in zones:
            open_count = Incident.objects.filter(organisation=active_org, zone=z).exclude(status__in=['RESOLVED', 'FALSE_ALARM']).count()
            total_count = Incident.objects.filter(organisation=active_org, zone=z).count()
            active_sos_count = SOSAlert.objects.filter(organisation=active_org, zone=z, is_active=True).count()

            ai_risk = predict_zone_risk(
                zone_code=z.code,
                hour=current_hour,
                is_weekend=is_weekend,
                lighting_rating=z.lighting_rating,
                open_incident_count=open_count,
                active_sos_count=active_sos_count,
            )

            zones_data.append({
                'id': z.id,
                'name': z.name,
                'code': z.code,
                'latitude': z.latitude,
                'longitude': z.longitude,
                'radius': z.boundary_radius_meters,
                'description': z.description,
                'lighting_rating': z.lighting_rating,
                'ai_risk_level': ai_risk['risk_level'],
                'ai_risk_score': ai_risk['risk_score'],
                'ai_advisory': ai_risk['advisory'],
                'ai_reasons': ai_risk.get('reasons', []),
                'incident_count': total_count,
                'open_incident_count': open_count,
                'active_sos_count': active_sos_count,
            })

        if is_sec:
            active_sos = SOSAlert.objects.filter(organisation=active_org, is_active=True)
            sos_data = SOSAlertSerializer(active_sos, many=True, context={'request': request}).data
        else:
            sos_data = []

        recent_incidents = Incident.objects.filter(
            organisation=active_org
        ).filter(
            Q(status='PENDING') | Q(status='DISPATCHED') | Q(status='INVESTIGATING')
        )[:15]
        incident_serializer = IncidentSerializer(recent_incidents, many=True, context={'request': request})

        return Response({
            'organisation_id': active_org.id,
            'organisation_name': active_org.name,
            'center_latitude': active_org.latitude,
            'center_longitude': active_org.longitude,
            'current_hour': current_hour,
            'is_night_time': (current_hour >= 19 or current_hour <= 5),
            'zones': zones_data,
            'active_sos': sos_data,
            'recent_incidents': incident_serializer.data,
            'location_markers': _get_visible_location_markers(request, active_org),
        }, status=status.HTTP_200_OK)


class AnalyticsSummaryView(APIView):
    """Organisation-specific AI Safety Analytics summary."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        org_incidents = Incident.objects.filter(organisation=active_org)
        total_incidents = org_incidents.count()
        pending_count = org_incidents.filter(status='PENDING').count()
        dispatched_count = org_incidents.filter(status='DISPATCHED').count()
        resolved_count = org_incidents.filter(status='RESOLVED').count()
        active_sos_count = SOSAlert.objects.filter(organisation=active_org, is_active=True).count()

        category_labels = dict(Incident.CATEGORY_CHOICES)
        raw_categories = org_incidents.values('reported_category').annotate(count=Count('id')).order_by('-count')
        category_counts = [
            {
                'reported_category': c['reported_category'],
                'label': category_labels.get(c['reported_category'], c['reported_category']),
                'count': c['count']
            }
            for c in raw_categories
        ]

        severity_counts = list(org_incidents.values('severity').annotate(count=Count('id')).order_by('-count'))

        zone_incident_counts = list(
            CampusZone.objects.filter(organisation=active_org, is_active=True)
            .values('name', 'code', 'base_risk_level')
            .annotate(incidents=Count('incidents', filter=Q(incidents__organisation=active_org)))
            .order_by('-incidents', 'name')
        )

        resolved_incidents = org_incidents.filter(status='RESOLVED')
        resolution_minutes = []
        for inc in resolved_incidents:
            end_time = inc.resolved_at or inc.updated_at
            if end_time and inc.created_at and end_time >= inc.created_at:
                resolution_minutes.append((end_time - inc.created_at).total_seconds() / 60.0)

        if resolution_minutes:
            avg_mins = round(sum(resolution_minutes) / len(resolution_minutes), 1)
            avg_res_display = f"{round(avg_mins / 60.0, 1)}h" if avg_mins >= 60 else f"{int(round(avg_mins))}m"
        else:
            avg_mins = None
            avg_res_display = "N/A"

        time_blocks = [
            (0, 4, "12 AM – 4 AM", "Late Night"),
            (4, 8, "4 AM – 8 AM", "Early Morning"),
            (8, 12, "8 AM – 12 PM", "Morning"),
            (12, 16, "12 PM – 4 PM", "Afternoon"),
            (16, 20, "4 PM – 8 PM", "Evening"),
            (20, 24, "8 PM – 12 AM", "Night"),
        ]
        all_incident_times = list(org_incidents.values_list('created_at', flat=True))
        all_sos_times = list(SOSAlert.objects.filter(organisation=active_org).values_list('triggered_at', flat=True))
        active_zones = list(CampusZone.objects.filter(organisation=active_org, is_active=True))

        time_period_stats = []
        for start_h, end_h, label, period_name in time_blocks:
            inc_in_block = sum(1 for dt in all_incident_times if start_h <= timezone.localtime(dt).hour < end_h)
            sos_in_block = sum(1 for dt in all_sos_times if start_h <= timezone.localtime(dt).hour < end_h)
            sample_hour = (start_h + end_h) // 2
            if active_zones:
                avg_ai_risk = round(
                    sum(predict_zone_risk(z.code, hour=sample_hour, lighting_rating=z.lighting_rating)['risk_score'] for z in active_zones) / len(active_zones),
                    1
                )
            else:
                avg_ai_risk = 0.0

            time_period_stats.append({
                'label': label,
                'period': period_name,
                'incidents': inc_in_block,
                'sos_alerts': sos_in_block,
                'avg_ai_risk': avg_ai_risk,
            })

        high_risk_periods = sorted(
            time_period_stats,
            key=lambda x: (x['incidents'] + x['sos_alerts'] * 2, x['avg_ai_risk']),
            reverse=True
        )[:3]

        now = datetime.now()
        risk_rankings = []
        for z in active_zones:
            open_cnt = org_incidents.filter(zone=z).exclude(status__in=['RESOLVED', 'FALSE_ALARM']).count()
            sos_cnt = SOSAlert.objects.filter(organisation=active_org, zone=z, is_active=True).count()
            eval_risk = predict_zone_risk(
                z.code,
                hour=now.hour,
                lighting_rating=z.lighting_rating,
                open_incident_count=open_cnt,
                active_sos_count=sos_cnt,
            )
            risk_rankings.append({
                'zone_name': z.name,
                'zone_code': z.code,
                'risk_level': eval_risk['risk_level'],
                'risk_score': eval_risk['risk_score'],
                'advisory': eval_risk['advisory'],
                'reasons': eval_risk.get('reasons', [])
            })
        risk_rankings.sort(key=lambda x: x['risk_score'], reverse=True)

        return Response({
            'organisation_id': active_org.id,
            'organisation_name': active_org.name,
            'metrics': {
                'total_incidents': total_incidents,
                'pending': pending_count,
                'dispatched': dispatched_count,
                'resolved': resolved_count,
                'active_sos': active_sos_count,
                'resolution_rate': round((resolved_count / total_incidents * 100) if total_incidents > 0 else 0, 1),
                'avg_resolution_minutes': avg_mins,
                'avg_resolution_display': avg_res_display,
                'top_zone': zone_incident_counts[0]['name'] if zone_incident_counts and zone_incident_counts[0]['incidents'] > 0 else 'None yet',
                'top_category': category_counts[0]['label'] if category_counts else 'None yet',
                'peak_time_period': high_risk_periods[0]['label'] if high_risk_periods else '8 PM – 12 AM',
            },
            'categories': category_counts,
            'severities': severity_counts,
            'zone_incidents': zone_incident_counts,
            'time_periods': time_period_stats,
            'high_risk_periods': high_risk_periods,
            'hotspot_predictions': risk_rankings
        }, status=status.HTTP_200_OK)


class CampusZoneListCreateView(APIView):
    """GET/POST campus zones strictly scoped to the caller's active organisation."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        zones = CampusZone.objects.filter(organisation=active_org, is_active=True)
        return Response(CampusZoneSerializer(zones, many=True).data, status=status.HTTP_200_OK)

    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        if not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)

        data = request.data.copy()
        data['organisation'] = active_org.id
        serializer = CampusZoneSerializer(data=data)
        if serializer.is_valid():
            zone = serializer.save(organisation=active_org)
            log_audit(request, 'ZONE_CREATED', organisation=active_org, target_type='CampusZone', target_id=zone.id)
            return Response(CampusZoneSerializer(zone).data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class CampusZoneDetailView(APIView):
    """GET, PATCH, DELETE a campus zone within the caller's active organisation."""
    def get(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        zone = CampusZone.objects.filter(pk=pk, organisation=active_org).first()
        if not zone:
            return Response({'error': 'Zone not found'}, status=status.HTTP_404_NOT_FOUND)
        return Response(CampusZoneSerializer(zone).data)

    def patch(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        if not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)
        zone = CampusZone.objects.filter(pk=pk, organisation=active_org).first()
        if not zone:
            return Response({'error': 'Zone not found'}, status=status.HTTP_404_NOT_FOUND)
        serializer = CampusZoneSerializer(zone, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            log_audit(request, 'ZONE_UPDATED', organisation=active_org, target_type='CampusZone', target_id=zone.id)
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    def delete(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        if not is_org_admin_for(request.user, active_org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)
        zone = CampusZone.objects.filter(pk=pk, organisation=active_org).first()
        if not zone:
            return Response({'error': 'Zone not found'}, status=status.HTTP_404_NOT_FOUND)
        zone.delete()
        log_audit(request, 'ZONE_DELETED', organisation=active_org, target_type='CampusZone', target_id=pk)
        return Response({'message': 'Zone deleted'}, status=status.HTTP_204_NO_CONTENT)


class EmergencyContactsListView(APIView):
    """List and manage emergency hotlines strictly for the caller's active organisation."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        contacts = EmergencyContact.objects.filter(organisation=active_org)
        return Response(EmergencyContactSerializer(contacts, many=True).data, status=status.HTTP_200_OK)

    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        if not is_org_admin_for(request.user, active_org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)
        data = request.data.copy()
        data['organisation'] = active_org.id
        serializer = EmergencyContactSerializer(data=data)
        if serializer.is_valid():
            contact = serializer.save(organisation=active_org)
            log_audit(request, 'CONTACT_CREATED', organisation=active_org, target_type='EmergencyContact', target_id=contact.id)
            return Response(EmergencyContactSerializer(contact).data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class EmergencyContactDetailView(APIView):
    """Delete an emergency contact within the caller's active organisation."""
    def delete(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        if not is_org_admin_for(request.user, active_org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)
        contact = EmergencyContact.objects.filter(pk=pk, organisation=active_org).first()
        if not contact:
            return Response({'error': 'Contact not found'}, status=status.HTTP_404_NOT_FOUND)
        contact.delete()
        log_audit(request, 'CONTACT_DELETED', organisation=active_org, target_type='EmergencyContact', target_id=pk)
        return Response(status=status.HTTP_204_NO_CONTENT)


class SeedDemoDataView(APIView):
    """Seed sample data for the caller's active organisation (or full platform for Super Admin)."""
    def post(self, request):
        if not settings.DEBUG:
            return Response({'error': 'Demo data seeding is disabled in production.'}, status=status.HTTP_404_NOT_FOUND)
        if not request.user.is_authenticated:
            return Response({'error': 'Authentication required.'}, status=status.HTTP_401_UNAUTHORIZED)

        if is_platform_super_admin(request.user) and request.data.get('scope') == 'platform':
            orgs = seed_platform_demo_data()
            return Response({'message': f'Seeded {len(orgs)} demo organisations.'}, status=status.HTTP_200_OK)

        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        if not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)

        provision_organisation_defaults(active_org, created_by=request.user, seed_sample_incidents=True)
        return Response({'message': f'Demo incidents and zones initialized for {active_org.name}!'}, status=status.HTTP_200_OK)


@ensure_csrf_cookie
def app_frontend_view(request):
    """Serves the multi-organisation SmartGuard web portal."""
    response = render(request, 'index.html', {
        'debug_mode': bool(settings.DEBUG),
        'show_ai_ui': bool(getattr(settings, 'SHOW_AI_AND_ANALYTICS_UI', False)),
    })
    response['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return response


def service_worker_view(request):
    """Serves the PWA Service Worker at root scope without caching API requests."""
    sw_path = os.path.join(settings.BASE_DIR, 'static', 'sw.js')
    if not os.path.isfile(sw_path):
        return HttpResponse('', content_type='application/javascript', status=404)
    with open(sw_path, 'r', encoding='utf-8') as f:
        content = f.read()
    response = HttpResponse(content, content_type='application/javascript')
    response['Cache-Control'] = 'no-cache'
    response['Service-Worker-Allowed'] = '/'
    return response


DEV_DEMO_USERNAMES = {
    'student', 'security', 'karunya_admin',
    'psg_student', 'psg_security', 'psg_admin', 'superadmin'
}


class DevQuickSwitchView(APIView):
    """
    Development-only one-click role switcher (strictly disabled when DEBUG=False).
    Uses real Django session login and real RBAC/organisation permissions.
    """
    def post(self, request):
        if not settings.DEBUG:
            return Response({'error': 'Development quick-switch is disabled.'}, status=status.HTTP_404_NOT_FOUND)

        username = (request.data.get('username') or '').strip()
        if username not in DEV_DEMO_USERNAMES:
            return Response({'error': 'Invalid development demo account.'}, status=status.HTTP_400_BAD_REQUEST)

        user = User.objects.filter(username=username).first()
        if not user:
            seed_platform_demo_data()
            user = User.objects.filter(username=username).first()
        if not user:
            return Response({'error': 'Demo user not found.'}, status=status.HTTP_404_NOT_FOUND)

        login(request, user)
        return Response(_auth_payload(request, include_token=True), status=status.HTTP_200_OK)


class NotificationListView(APIView):
    """
    GET: Paginated list of in-app notifications strictly for the caller within their active organisation.
    """
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        qs = (
            Notification.objects.filter(recipient=request.user, organisation=active_org)
            .select_related('sos_alert', 'sos_alert__zone', 'sos_alert__user', 'sos_alert__user__profile')
            .order_by('-created_at')
        )
        try:
            page_num = max(1, int(request.query_params.get('page', 1)))
        except (TypeError, ValueError):
            page_num = 1
        try:
            page_size = min(50, max(1, int(request.query_params.get('page_size', 20))))
        except (TypeError, ValueError):
            page_size = 20

        paginator = Paginator(qs, page_size)
        page_obj = paginator.get_page(page_num)
        unread_count = Notification.objects.filter(
            recipient=request.user, organisation=active_org, read_at__isnull=True
        ).count()

        return Response({
            'results': NotificationSerializer(page_obj.object_list, many=True, context={'request': request}).data,
            'count': paginator.count,
            'page': page_obj.number,
            'page_size': page_size,
            'total_pages': paginator.num_pages,
            'unread_count': unread_count,
        }, status=status.HTTP_200_OK)


class NotificationUnreadCountView(APIView):
    """GET: Return unread in-app notification count for caller in their active organisation."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        count = Notification.objects.filter(
            recipient=request.user, organisation=active_org, read_at__isnull=True
        ).count()
        return Response({'unread_count': count}, status=status.HTTP_200_OK)


class NotificationMarkReadView(APIView):
    """POST: Mark a single notification as read (strictly scoped to recipient & organisation)."""
    def post(self, request, pk):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        notif = Notification.objects.filter(
            pk=pk, recipient=request.user, organisation=active_org
        ).select_related('sos_alert', 'sos_alert__zone', 'sos_alert__user', 'sos_alert__user__profile').first()
        if not notif:
            return Response({'error': 'Notification not found.'}, status=status.HTTP_404_NOT_FOUND)

        if notif.read_at is None:
            notif.read_at = timezone.now()
            notif.save(update_fields=['read_at'])

        unread_count = Notification.objects.filter(
            recipient=request.user, organisation=active_org, read_at__isnull=True
        ).count()
        return Response({
            'notification': NotificationSerializer(notif, context={'request': request}).data,
            'unread_count': unread_count,
        }, status=status.HTTP_200_OK)


class NotificationMarkAllReadView(APIView):
    """POST: Mark all unread notifications for the caller in their active organisation as read."""
    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        updated = Notification.objects.filter(
            recipient=request.user, organisation=active_org, read_at__isnull=True
        ).update(read_at=timezone.now())
        return Response({'updated': updated, 'unread_count': 0}, status=status.HTTP_200_OK)


class OrgAdminSOSOverviewView(APIView):
    """GET: Return all SOS alerts (highlighting unacknowledged) and officer response activity for Org Admin."""
    def get(self, request, pk):
        org = Organisation.objects.filter(pk=pk).first()
        if not org:
            return Response({'error': 'Organisation not found.'}, status=status.HTTP_404_NOT_FOUND)
        if not is_org_admin_for(request.user, org):
            return Response({'error': 'Organisation Administrator access required.'}, status=status.HTTP_403_FORBIDDEN)

        alerts = (
            SOSAlert.objects.filter(organisation=org)
            .select_related('zone', 'user', 'user__profile', 'assigned_officer')
            .prefetch_related('officer_responses', 'notification_attempts')
            .order_by('-triggered_at')[:50]
        )
        officer_activity = (
            SOSOfficerResponse.objects.filter(organisation=org)
            .select_related('officer', 'sos_alert')
            .order_by('-updated_at')[:50]
        )

        return Response({
            'alerts': SOSAlertSerializer(alerts, many=True, context={'request': request}).data,
            'officer_activity': SOSOfficerResponseSerializer(officer_activity, many=True).data,
        }, status=status.HTTP_200_OK)


class PushVapidPublicKeyView(APIView):
    """GET: Return VAPID public key configuration for authenticated approved organisation members."""
    def get(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp
        configured = is_vapid_configured()
        public_key = (getattr(settings, 'VAPID_PUBLIC_KEY', '') or '').strip() if configured else ''
        sub_count = PushSubscription.objects.filter(user=request.user, organisation=active_org).count()
        return Response({
            'configured': configured,
            'public_key': public_key,
            'message': '' if configured else 'Alerts not configured',
            'subscription_count': sub_count,
        }, status=status.HTTP_200_OK)


class PushSubscribeView(APIView):
    """POST: Register or update a Web Push subscription for an approved Security Officer or Org Admin."""
    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        if not is_security_or_admin(request.user, active_org):
            return Response({'error': 'Security or Admin authentication required.'}, status=status.HTTP_403_FORBIDDEN)

        endpoint = str(request.data.get('endpoint') or '').strip()
        if not endpoint or not (endpoint.startswith('https://') or endpoint.startswith('http://')) or len(endpoint) > 1000:
            return Response({'error': 'A valid push subscription endpoint URL is required.'}, status=status.HTTP_400_BAD_REQUEST)

        keys = request.data.get('keys')
        if not isinstance(keys, dict):
            return Response({'error': 'Subscription keys (p256dh and auth) are required.'}, status=status.HTTP_400_BAD_REQUEST)

        p256dh = str(keys.get('p256dh') or '').strip()
        auth = str(keys.get('auth') or '').strip()
        if not p256dh or not auth:
            return Response({'error': 'Both p256dh and auth keys are required.'}, status=status.HTTP_400_BAD_REQUEST)

        user_agent = str(request.data.get('user_agent') or request.META.get('HTTP_USER_AGENT') or '')[:512]
        sub, created = PushSubscription.objects.update_or_create(
            endpoint=endpoint,
            defaults={
                'user': request.user,
                'organisation': active_org,
                'keys': {'p256dh': p256dh, 'auth': auth},
                'user_agent': user_agent,
            },
        )
        return Response({
            'subscribed': True,
            'id': sub.id,
            'endpoint': sub.endpoint,
            'organisation_id': active_org.id,
        }, status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


class PushUnsubscribeView(APIView):
    """POST: Remove the caller's Web Push subscription within their active organisation."""
    def post(self, request):
        active_org, _, _, err_resp = _require_org_member(request)
        if err_resp:
            return err_resp

        endpoint = str(request.data.get('endpoint') or '').strip() if isinstance(getattr(request, 'data', None), dict) else ''
        qs = PushSubscription.objects.filter(user=request.user, organisation=active_org)
        if endpoint:
            qs = qs.filter(endpoint=endpoint)
        deleted_count, _ = qs.delete()
        return Response({'unsubscribed': deleted_count}, status=status.HTTP_200_OK)
