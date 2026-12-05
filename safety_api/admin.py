from django.contrib import admin
from .models import (
    Organisation, OrganisationInvitation, OrganisationMembership, AuditLog,
    UserProfile, CampusZone, Incident, SOSAlert, CampusSafetyHotspot, EmergencyContact,
    LiveLocationMarker, SOSNotificationAttempt, SOSOfficerResponse, Notification
)


@admin.register(Organisation)
class OrganisationAdmin(admin.ModelAdmin):
    list_display = ('name', 'organisation_code', 'organisation_type', 'is_active', 'created_at')
    list_filter = ('organisation_type', 'is_active')
    search_fields = ('name', 'organisation_code', 'contact_email')


@admin.register(OrganisationInvitation)
class OrganisationInvitationAdmin(admin.ModelAdmin):
    list_display = ('code', 'organisation', 'role', 'requires_approval', 'is_active', 'used_count', 'expires_at')
    list_filter = ('role', 'is_active', 'requires_approval', 'organisation')
    search_fields = ('code', 'organisation__name', 'organisation__organisation_code')


@admin.register(OrganisationMembership)
class OrganisationMembershipAdmin(admin.ModelAdmin):
    list_display = ('user', 'organisation', 'role', 'status', 'requested_at', 'reviewed_at')
    list_filter = ('role', 'status', 'organisation')
    search_fields = ('user__username', 'organisation__name', 'organisation__organisation_code')


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('created_at', 'organisation', 'actor_username', 'action', 'target_type', 'target_id')
    list_filter = ('action', 'organisation')
    search_fields = ('actor_username', 'action', 'target_id')
    readonly_fields = ('created_at',)


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ('user', 'organisation', 'role', 'phone_number', 'student_staff_id', 'created_at')
    list_filter = ('role', 'organisation')
    search_fields = ('user__username', 'user__email', 'phone_number', 'student_staff_id')


@admin.register(CampusZone)
class CampusZoneAdmin(admin.ModelAdmin):
    list_display = ('name', 'code', 'organisation', 'base_risk_level', 'lighting_rating', 'is_active')
    list_filter = ('organisation', 'base_risk_level', 'is_active')
    search_fields = ('name', 'code')


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ('title', 'organisation', 'reported_category', 'severity', 'status', 'zone', 'created_at')
    list_filter = ('organisation', 'status', 'severity', 'reported_category', 'zone')
    search_fields = ('title', 'description', 'reporter_name', 'location_detail')
    readonly_fields = ('ai_predicted_category', 'ai_confidence_score', 'ai_severity', 'created_at', 'updated_at', 'resolved_at')


@admin.register(SOSAlert)
class SOSAlertAdmin(admin.ModelAdmin):
    list_display = ('id', 'organisation', 'user_name', 'zone', 'alert_type', 'status', 'is_active', 'triggered_at')
    list_filter = ('organisation', 'status', 'is_active', 'alert_type')
    search_fields = ('user_name', 'user_phone', 'notes')


@admin.register(CampusSafetyHotspot)
class CampusSafetyHotspotAdmin(admin.ModelAdmin):
    list_display = ('zone', 'organisation', 'hour_of_day', 'predicted_risk_level', 'risk_score', 'incident_count')
    list_filter = ('organisation', 'predicted_risk_level', 'hour_of_day')


@admin.register(EmergencyContact)
class EmergencyContactAdmin(admin.ModelAdmin):
    list_display = ('name', 'organisation', 'designation', 'phone_number', 'is_campus_hotline', 'priority')
    list_filter = ('organisation', 'is_campus_hotline')
    search_fields = ('name', 'designation', 'phone_number')


@admin.register(LiveLocationMarker)
class LiveLocationMarkerAdmin(admin.ModelAdmin):
    list_display = ('marker_type', 'label', 'user', 'organisation', 'zone', 'is_active', 'updated_at')
    list_filter = ('organisation', 'marker_type', 'is_active')
    search_fields = ('label', 'user__username')


@admin.register(SOSNotificationAttempt)
class SOSNotificationAttemptAdmin(admin.ModelAdmin):
    list_display = ('sos_alert', 'organisation', 'escalation_level', 'recipient_name', 'recipient_role', 'distance_meters', 'status', 'created_at')
    list_filter = ('organisation', 'escalation_level', 'status', 'channel')


@admin.register(SOSOfficerResponse)
class SOSOfficerResponseAdmin(admin.ModelAdmin):
    list_display = ('sos_alert', 'organisation', 'officer_name', 'status', 'accepted_at', 'en_route_at', 'resolved_at')
    list_filter = ('organisation', 'status')


@admin.register(Notification)
class NotificationAdmin(admin.ModelAdmin):
    list_display = ('id', 'recipient', 'organisation', 'notification_type', 'title', 'read_at', 'created_at')
    list_filter = ('organisation', 'notification_type', 'read_at')
    search_fields = ('recipient__username', 'title', 'message')
