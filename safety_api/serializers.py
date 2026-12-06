from django.conf import settings
from django.utils import timezone
from PIL import Image, UnidentifiedImageError
from rest_framework import serializers
from .models import (
    Organisation, OrganisationInvitation, OrganisationMembership, AuditLog,
    UserProfile, CampusZone, Incident, SOSAlert, CampusSafetyHotspot, EmergencyContact,
    LiveLocationMarker, SOSNotificationAttempt, SOSOfficerResponse, Notification
)
from .ml.predictor import get_recommended_action
from .permissions import is_security_or_admin


ALLOWED_PIL_FORMATS = {'JPEG', 'PNG', 'WEBP', 'GIF'}


def validate_uploaded_image(file_obj):
    """Validate uploaded image size, declared MIME type, and actual image payload via Pillow."""
    if not file_obj:
        return file_obj

    max_bytes = getattr(settings, 'MAX_UPLOAD_IMAGE_SIZE_BYTES', 5 * 1024 * 1024)
    allowed_types = set(getattr(settings, 'ALLOWED_IMAGE_CONTENT_TYPES', [
        'image/jpeg', 'image/png', 'image/webp', 'image/gif'
    ]))

    if getattr(file_obj, 'size', 0) > max_bytes:
        max_mb = max_bytes / (1024 * 1024)
        raise serializers.ValidationError(f'Image file exceeds maximum allowed size of {max_mb:.1f} MB.')

    content_type = (getattr(file_obj, 'content_type', '') or '').lower().split(';')[0].strip()
    if content_type and content_type not in allowed_types:
        raise serializers.ValidationError(f'Unsupported image MIME type "{content_type}". Allowed: JPEG, PNG, WEBP, GIF.')

    pos = file_obj.tell() if hasattr(file_obj, 'tell') else 0
    try:
        file_obj.seek(0)
        with Image.open(file_obj) as img:
            img_format = (img.format or '').upper()
            img.verify()
        if img_format not in ALLOWED_PIL_FORMATS:
            raise serializers.ValidationError('Uploaded file is not a valid JPEG, PNG, WEBP, or GIF image.')
    except (UnidentifiedImageError, OSError, ValueError):
        raise serializers.ValidationError('Uploaded file is corrupted or not a valid image.')
    finally:
        if hasattr(file_obj, 'seek'):
            file_obj.seek(pos)

    return file_obj


class OrganisationSerializer(serializers.ModelSerializer):
    type_display = serializers.CharField(source='get_organisation_type_display', read_only=True)
    member_count = serializers.SerializerMethodField()
    zone_count = serializers.SerializerMethodField()
    pending_requests_count = serializers.SerializerMethodField()

    class Meta:
        model = Organisation
        fields = [
            'id', 'name', 'organisation_code', 'organisation_type', 'type_display',
            'address', 'latitude', 'longitude', 'logo', 'contact_email', 'contact_phone',
            'campus_emergency_phone', 'is_active', 'created_at', 'member_count', 'zone_count', 'pending_requests_count'
        ]
        read_only_fields = ['created_at']
        extra_kwargs = {
            'organisation_code': {'required': False, 'allow_blank': True},
        }

    def get_member_count(self, obj):
        return obj.memberships.filter(status='APPROVED').count()

    def get_zone_count(self, obj):
        return obj.zones.filter(is_active=True).count()

    def get_pending_requests_count(self, obj):
        return obj.memberships.filter(status='PENDING').count()

    def validate_logo(self, value):
        return validate_uploaded_image(value)


class OrganisationPublicPreviewSerializer(serializers.ModelSerializer):
    type_display = serializers.CharField(source='get_organisation_type_display', read_only=True)

    class Meta:
        model = Organisation
        fields = ['id', 'name', 'organisation_code', 'organisation_type', 'type_display', 'logo', 'address', 'latitude', 'longitude']


class OrganisationInvitationSerializer(serializers.ModelSerializer):
    role_display = serializers.CharField(source='get_role_display', read_only=True)
    is_currently_valid = serializers.SerializerMethodField()
    validation_message = serializers.SerializerMethodField()

    class Meta:
        model = OrganisationInvitation
        fields = [
            'id', 'organisation', 'code', 'role', 'role_display',
            'requires_approval', 'is_active', 'expires_at', 'max_uses',
            'used_count', 'created_at', 'is_currently_valid', 'validation_message'
        ]
        read_only_fields = ['organisation', 'code', 'used_count', 'created_at']

    def get_is_currently_valid(self, obj):
        valid, _ = obj.is_valid()
        return valid

    def get_validation_message(self, obj):
        _, msg = obj.is_valid()
        return msg or 'Active'


class OrganisationMembershipSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source='user.username', read_only=True)
    full_name = serializers.SerializerMethodField()
    email = serializers.EmailField(source='user.email', read_only=True)
    phone_number = serializers.SerializerMethodField()
    student_staff_id = serializers.SerializerMethodField()
    organisation_name = serializers.CharField(source='organisation.name', read_only=True)
    organisation_code = serializers.CharField(source='organisation.organisation_code', read_only=True)
    role_display = serializers.CharField(source='get_role_display', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)

    class Meta:
        model = OrganisationMembership
        fields = [
            'id', 'user', 'username', 'full_name', 'email', 'phone_number', 'student_staff_id',
            'organisation', 'organisation_name', 'organisation_code',
            'role', 'role_display', 'status', 'status_display',
            'requested_at', 'reviewed_at', 'notes'
        ]

    def get_full_name(self, obj):
        return obj.user.get_full_name() or obj.user.username

    def get_phone_number(self, obj):
        profile = getattr(obj.user, 'profile', None)
        return profile.phone_number if profile else ''

    def get_student_staff_id(self, obj):
        profile = getattr(obj.user, 'profile', None)
        return profile.student_staff_id if profile else ''


class AuditLogSerializer(serializers.ModelSerializer):
    organisation_name = serializers.CharField(source='organisation.name', read_only=True)

    class Meta:
        model = AuditLog
        fields = ['id', 'organisation', 'organisation_name', 'actor_username', 'action', 'target_type', 'target_id', 'details', 'ip_address', 'created_at']


class UserProfileSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source='user.username', read_only=True)
    email = serializers.EmailField(source='user.email', read_only=True)
    organisation_name = serializers.CharField(source='organisation.name', read_only=True)

    class Meta:
        model = UserProfile
        fields = [
            'id', 'username', 'email', 'organisation', 'organisation_name', 'role',
            'phone_number', 'student_staff_id', 'emergency_contact_name',
            'emergency_contact_phone', 'hostel_block_or_dept'
        ]


class CampusZoneSerializer(serializers.ModelSerializer):
    organisation_name = serializers.CharField(source='organisation.name', read_only=True)

    class Meta:
        model = CampusZone
        fields = '__all__'


class IncidentSerializer(serializers.ModelSerializer):
    organisation_name = serializers.CharField(source='organisation.name', read_only=True)
    zone_name = serializers.CharField(source='zone.name', read_only=True)
    zone_code = serializers.CharField(source='zone.code', read_only=True)
    category_display = serializers.CharField(source='get_reported_category_display', read_only=True)
    ai_category_display = serializers.CharField(source='get_ai_predicted_category_display', read_only=True)
    severity_display = serializers.CharField(source='get_severity_display', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)
    ai_recommended_action = serializers.SerializerMethodField()

    class Meta:
        model = Incident
        fields = [
            'id', 'organisation', 'organisation_name', 'title', 'description',
            'reporter_name', 'reporter_phone', 'is_anonymous',
            'zone', 'zone_name', 'zone_code', 'latitude', 'longitude', 'location_detail',
            'reported_category', 'category_display', 'ai_predicted_category', 'ai_category_display',
            'ai_confidence_score', 'severity', 'severity_display', 'ai_severity',
            'ai_recommended_action', 'status', 'status_display', 'image_evidence',
            'created_at', 'updated_at', 'resolved_at', 'responder_assigned', 'action_taken_notes'
        ]
        read_only_fields = ['organisation', 'ai_predicted_category', 'ai_confidence_score', 'ai_severity', 'created_at', 'updated_at', 'resolved_at']

    def get_ai_recommended_action(self, obj):
        cat = obj.ai_predicted_category or obj.reported_category or 'OTHER'
        sev = obj.ai_severity or obj.severity or 'MEDIUM'
        return get_recommended_action(cat, sev)

    def validate_image_evidence(self, value):
        return validate_uploaded_image(value)

    def to_representation(self, instance):
        data = super().to_representation(instance)
        request = self.context.get('request')
        is_sec = is_security_or_admin(request.user, instance.organisation) if request else False

        if instance.image_evidence:
            data['image_evidence'] = f'/api/incidents/{instance.id}/evidence/'

        if instance.is_anonymous:
            data['reporter_name'] = 'Anonymous'
            data['reporter_phone'] = ''
            if not is_sec:
                data['latitude'] = instance.zone.latitude if instance.zone else None
                data['longitude'] = instance.zone.longitude if instance.zone else None
                data['location_detail'] = 'Protected (Anonymous Report)'
        elif not is_sec:
            data['reporter_name'] = 'Campus Member'
            data['reporter_phone'] = ''
            data['latitude'] = instance.zone.latitude if instance.zone else None
            data['longitude'] = instance.zone.longitude if instance.zone else None

        return data


def _human_time_ago(dt):
    if not dt:
        return ''
    diff = timezone.now() - dt
    seconds = max(0, int(diff.total_seconds()))
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    return f"{seconds // 3600}h ago"


class SOSNotificationAttemptSerializer(serializers.ModelSerializer):
    class Meta:
        model = SOSNotificationAttempt
        fields = [
            'id', 'escalation_level', 'recipient_user', 'recipient_role',
            'recipient_name', 'recipient_phone', 'distance_meters',
            'status', 'channel', 'created_at'
        ]


class SOSOfficerResponseSerializer(serializers.ModelSerializer):
    officer_username = serializers.CharField(source='officer.username', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)

    class Meta:
        model = SOSOfficerResponse
        fields = [
            'id', 'sos_alert', 'officer', 'officer_username', 'officer_name',
            'status', 'status_display', 'accepted_at', 'en_route_at', 'resolved_at', 'updated_at'
        ]


class SOSAlertSerializer(serializers.ModelSerializer):
    organisation_name = serializers.CharField(source='organisation.name', read_only=True)
    zone_name = serializers.CharField(source='zone.name', read_only=True)
    status_display = serializers.CharField(source='get_status_display', read_only=True)
    category_display = serializers.CharField(source='get_category_display', read_only=True)
    assigned_officer_name = serializers.SerializerMethodField()
    time_ago = serializers.SerializerMethodField()
    wait_seconds = serializers.SerializerMethodField()
    student_profile_photo = serializers.SerializerMethodField()
    live_location = serializers.SerializerMethodField()
    notification_attempts = SOSNotificationAttemptSerializer(many=True, read_only=True)
    officer_responses = SOSOfficerResponseSerializer(many=True, read_only=True)

    class Meta:
        model = SOSAlert
        fields = [
            'id', 'organisation', 'organisation_name', 'user', 'user_name', 'user_phone',
            'student_profile_photo', 'zone', 'zone_name', 'latitude', 'longitude', 'live_location',
            'accuracy_meters', 'alert_type', 'category', 'category_display', 'status', 'status_display', 'is_active', 'triggered_at',
            'acknowledged_at', 'acknowledged_by', 'resolved_at',
            'responder_assigned', 'assigned_officer', 'assigned_officer_name',
            'escalation_level', 'last_escalated_at', 'is_unacknowledged', 'realert_count',
            'last_realerted_at', 'nearest_officers_snapshot', 'officer_responses',
            'image_evidence', 'notes', 'time_ago', 'wait_seconds', 'notification_attempts'
        ]
        read_only_fields = [
            'organisation', 'user', 'triggered_at', 'acknowledged_at', 'acknowledged_by',
            'resolved_at', 'assigned_officer', 'escalation_level',
            'last_escalated_at', 'is_unacknowledged', 'realert_count',
            'last_realerted_at', 'nearest_officers_snapshot'
        ]

    def validate_image_evidence(self, value):
        return validate_uploaded_image(value)

    def get_assigned_officer_name(self, obj):
        if obj.assigned_officer:
            return obj.assigned_officer.get_full_name() or obj.assigned_officer.username
        return obj.responder_assigned or ''

    def get_time_ago(self, obj):
        return _human_time_ago(obj.triggered_at)

    def get_wait_seconds(self, obj):
        end_time = obj.acknowledged_at or obj.resolved_at or timezone.now()
        return max(0, int((end_time - obj.triggered_at).total_seconds()))

    def get_student_profile_photo(self, obj):
        if not obj.user_id:
            return None
        profile = getattr(obj.user, 'profile', None)
        if profile and profile.profile_photo:
            return f'/api/profiles/{obj.user_id}/photo/'
        return None

    def get_live_location(self, obj):
        if not obj.is_active or not obj.user_id or not obj.organisation_id:
            return None
        marker = (
            LiveLocationMarker.objects.filter(
                organisation_id=obj.organisation_id,
                user_id=obj.user_id,
                marker_type='STUDENT',
                is_active=True,
            )
            .order_by('-updated_at')
            .first()
        )
        if not marker:
            return None
        return {
            'latitude': marker.latitude,
            'longitude': marker.longitude,
            'zone_name': marker.zone.name if marker.zone else '',
            'updated_at': marker.updated_at.isoformat(),
        }

    def to_representation(self, instance):
        data = super().to_representation(instance)
        request = self.context.get('request')
        is_sec = is_security_or_admin(request.user, instance.organisation) if request else False
        own_sos = self.context.get('own_sos', False)

        if instance.image_evidence:
            data['image_evidence'] = f'/api/sos/{instance.id}/evidence/'

        if not is_sec and not own_sos:
            data['user'] = None
            data['user_name'] = 'Campus Member'
            data['user_phone'] = ''
            data['student_profile_photo'] = None
            data['category'] = 'OTHER'
            data['category_display'] = 'Other'
            data['notes'] = ''
            data['image_evidence'] = None
            data['latitude'] = instance.zone.latitude if instance.zone else None
            data['longitude'] = instance.zone.longitude if instance.zone else None
            data['live_location'] = None
            data['nearest_officers_snapshot'] = []
            data['officer_responses'] = []
            data['notification_attempts'] = []

        return data


class CampusSafetyHotspotSerializer(serializers.ModelSerializer):
    zone_name = serializers.CharField(source='zone.name', read_only=True)
    zone_code = serializers.CharField(source='zone.code', read_only=True)

    class Meta:
        model = CampusSafetyHotspot
        fields = '__all__'


class EmergencyContactSerializer(serializers.ModelSerializer):
    class Meta:
        model = EmergencyContact
        fields = '__all__'


class LiveLocationMarkerSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source='user.username', read_only=True)
    full_name = serializers.SerializerMethodField()
    zone_name = serializers.CharField(source='zone.name', read_only=True)
    marker_type_display = serializers.CharField(source='get_marker_type_display', read_only=True)
    is_owner = serializers.SerializerMethodField()

    class Meta:
        model = LiveLocationMarker
        fields = [
            'id', 'organisation', 'user', 'username', 'full_name',
            'marker_type', 'marker_type_display', 'label',
            'latitude', 'longitude', 'zone', 'zone_name',
            'is_active', 'is_owner', 'created_at', 'updated_at'
        ]
        read_only_fields = ['organisation', 'user', 'created_at', 'updated_at']

    def get_full_name(self, obj):
        return obj.user.get_full_name() or obj.user.username

    def get_is_owner(self, obj):
        request = self.context.get('request')
        return bool(request and request.user.is_authenticated and obj.user_id == request.user.id)


class NotificationSerializer(serializers.ModelSerializer):
    type_display = serializers.CharField(source='get_notification_type_display', read_only=True)
    is_read = serializers.SerializerMethodField()
    time_ago = serializers.SerializerMethodField()
    sos_details = serializers.SerializerMethodField()

    class Meta:
        model = Notification
        fields = [
            'id', 'recipient', 'organisation', 'notification_type', 'type_display',
            'sos_alert', 'title', 'message', 'created_at', 'time_ago', 'read_at',
            'is_read', 'sos_details'
        ]
        read_only_fields = fields

    def get_is_read(self, obj):
        return obj.read_at is not None

    def get_time_ago(self, obj):
        return _human_time_ago(obj.created_at)

    def get_sos_details(self, obj):
        alert = obj.sos_alert
        if not alert:
            return None
        request = self.context.get('request')
        own_sos = bool(request and alert.user_id == request.user.id)
        serialized = SOSAlertSerializer(alert, context={'request': request, 'own_sos': own_sos}).data
        return {
            'id': serialized.get('id'),
            'student_name': serialized.get('user_name') or 'Student',
            'student_phone': serialized.get('user_phone') or '',
            'student_profile_photo': serialized.get('student_profile_photo'),
            'category': serialized.get('category') or 'OTHER',
            'category_display': serialized.get('category_display') or 'Other',
            'description': serialized.get('notes') or '',
            'evidence_photo': serialized.get('image_evidence'),
            'latitude': serialized.get('latitude'),
            'longitude': serialized.get('longitude'),
            'live_location': serialized.get('live_location'),
            'zone_name': serialized.get('zone_name') or 'Campus Grounds',
            'triggered_at': serialized.get('triggered_at'),
            'time_ago': serialized.get('time_ago') or '',
            'status': serialized.get('status'),
            'status_display': serialized.get('status_display'),
            'is_active': serialized.get('is_active'),
            'is_unacknowledged': serialized.get('is_unacknowledged'),
            'officer_responses': serialized.get('officer_responses') or [],
        }
