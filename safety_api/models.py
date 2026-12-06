import re
import secrets
from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone


def normalize_phone_e164(phone: str) -> str:
    """Normalize a phone string into E.164 format for exact matching."""
    raw = (phone or '').strip()
    if not raw:
        return ''
    digits = re.sub(r'[^\d+]', '', raw)
    if digits.startswith('00'):
        digits = '+' + digits[2:]
    elif not digits.startswith('+') and len(digits) == 10:
        digits = '+91' + digits
    elif not digits.startswith('+') and digits:
        digits = '+' + digits
    return digits


def generate_secure_code(prefix: str = 'SG', length: int = 6) -> str:
    """Generate a cryptographically random uppercase alphanumeric code."""
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    token = ''.join(secrets.choice(alphabet) for _ in range(length))
    clean_prefix = re.sub(r'[^A-Z0-9]', '', (prefix or 'SG').upper())[:4] or 'SG'
    return f"{clean_prefix}-{token}"


class Organisation(models.Model):
    ORG_TYPE_CHOICES = [
        ('UNIVERSITY', 'University'),
        ('COLLEGE', 'College'),
        ('SCHOOL', 'School'),
        ('INSTITUTE', 'Educational Institute'),
        ('OTHER', 'Other Campus / Organisation'),
    ]

    name = models.CharField(max_length=150, db_index=True)
    organisation_code = models.CharField(max_length=24, unique=True, db_index=True)
    organisation_type = models.CharField(max_length=20, choices=ORG_TYPE_CHOICES, default='UNIVERSITY')
    address = models.TextField(blank=True)
    latitude = models.FloatField(default=12.9715987)
    longitude = models.FloatField(default=77.5945627)
    logo = models.ImageField(upload_to='organisations/logos/', null=True, blank=True)
    contact_email = models.EmailField(blank=True)
    contact_phone = models.CharField(max_length=30, blank=True)
    campus_emergency_phone = models.CharField(max_length=30, blank=True, help_text="Emergency phone dialed by student Call Campus Security button")
    whatsapp_alert_phone = models.CharField(max_length=30, blank=True, help_text="Dedicated WhatsApp number for security SOS dispatches")
    is_active = models.BooleanField(default=True, db_index=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='created_organisations')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['name']

    def save(self, *args, **kwargs):
        if not self.organisation_code:
            prefix = ''.join(ch for ch in self.name.upper() if ch.isalnum())[:3] or 'ORG'
            candidate = generate_secure_code(prefix, 6)
            while Organisation.objects.filter(organisation_code=candidate).exists():
                candidate = generate_secure_code(prefix, 6)
            self.organisation_code = candidate
        else:
            self.organisation_code = self.organisation_code.strip().upper()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.name} ({self.organisation_code})"


class OrganisationInvitation(models.Model):
    ROLE_CHOICES = [
        ('STUDENT', 'Student'),
        ('STAFF', 'Faculty / Staff'),
        ('SECURITY', 'Security Officer'),
        ('ORG_ADMIN', 'Organisation Administrator'),
    ]

    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='invitations')
    code = models.CharField(max_length=32, unique=True, db_index=True)
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='STUDENT', db_index=True)
    requires_approval = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True, db_index=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    max_uses = models.PositiveIntegerField(null=True, blank=True)
    used_count = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='created_invitations')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['organisation', 'role', 'is_active']),
        ]

    def save(self, *args, **kwargs):
        if not self.code:
            role_tag = {'STUDENT': 'STU', 'STAFF': 'STF', 'SECURITY': 'SEC', 'ORG_ADMIN': 'ADM'}.get(self.role, 'INV')
            candidate = f"{role_tag}-{generate_secure_code(self.organisation.organisation_code[:3], 6)}"
            while OrganisationInvitation.objects.filter(code=candidate).exists():
                candidate = f"{role_tag}-{generate_secure_code(self.organisation.organisation_code[:3], 6)}"
            self.code = candidate
        else:
            self.code = self.code.strip().upper()
        super().save(*args, **kwargs)

    def is_valid(self) -> tuple:
        if not self.is_active:
            return False, 'This invitation code has been revoked.'
        if not self.organisation.is_active:
            return False, 'This organisation is currently inactive.'
        if self.expires_at and self.expires_at <= timezone.now():
            return False, 'This invitation code has expired.'
        if self.max_uses is not None and self.used_count >= self.max_uses:
            return False, 'This invitation code has reached its maximum usage limit.'
        return True, ''

    def __str__(self):
        return f"{self.organisation.organisation_code} [{self.role}] {self.code}"


class OrganisationMembership(models.Model):
    ROLE_CHOICES = [
        ('STUDENT', 'Student'),
        ('STAFF', 'Faculty / Staff'),
        ('SECURITY', 'Security Officer'),
        ('ORG_ADMIN', 'Organisation Administrator'),
    ]

    STATUS_CHOICES = [
        ('PENDING', 'Pending Approval'),
        ('APPROVED', 'Approved'),
        ('REJECTED', 'Rejected'),
        ('DEACTIVATED', 'Deactivated'),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='memberships')
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='memberships')
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='STUDENT', db_index=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING', db_index=True)
    invitation = models.ForeignKey(OrganisationInvitation, on_delete=models.SET_NULL, null=True, blank=True, related_name='memberships')
    requested_at = models.DateTimeField(auto_now_add=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='reviewed_memberships')
    notes = models.TextField(blank=True)

    class Meta:
        unique_together = ('user', 'organisation')
        ordering = ['-requested_at']
        indexes = [
            models.Index(fields=['organisation', 'status', 'role']),
            models.Index(fields=['user', 'status']),
        ]

    def __str__(self):
        return f"{self.user.username} @ {self.organisation.organisation_code} ({self.role} - {self.status})"


class AuditLog(models.Model):
    organisation = models.ForeignKey(Organisation, on_delete=models.SET_NULL, null=True, blank=True, related_name='audit_logs')
    actor = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='audit_logs')
    actor_username = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=80, db_index=True)
    target_type = models.CharField(max_length=50, blank=True)
    target_id = models.CharField(max_length=50, blank=True)
    details = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        org_tag = self.organisation.organisation_code if self.organisation else 'PLATFORM'
        return f"[{org_tag}] {self.actor_username} -> {self.action}"


class UserProfile(models.Model):
    ROLE_CHOICES = [
        ('SUPER_ADMIN', 'Platform Super Admin'),
        ('ORG_ADMIN', 'Organisation Administrator'),
        ('SECURITY', 'Security Personnel'),
        ('STAFF', 'Faculty / Staff'),
        ('STUDENT', 'Student'),
        ('ADMIN', 'Campus Administrator'),
    ]

    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    organisation = models.ForeignKey(Organisation, on_delete=models.SET_NULL, null=True, blank=True, related_name='profiles')
    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='STUDENT')
    phone_number = models.CharField(max_length=20, blank=True)
    normalized_phone = models.CharField(max_length=24, blank=True, db_index=True)
    is_available = models.BooleanField(default=True, db_index=True, help_text="Whether security officer is available for SOS dispatch")
    student_staff_id = models.CharField(max_length=50, blank=True)
    emergency_contact_name = models.CharField(max_length=100, blank=True)
    emergency_contact_phone = models.CharField(max_length=20, blank=True)
    hostel_block_or_dept = models.CharField(max_length=100, blank=True)
    profile_photo = models.ImageField(upload_to='profiles/photos/', null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs):
        self.normalized_phone = normalize_phone_e164(self.phone_number)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"


class CampusZone(models.Model):
    RISK_LEVEL_CHOICES = [
        ('LOW', 'Low Risk'),
        ('MEDIUM', 'Medium Risk'),
        ('HIGH', 'High Risk'),
    ]

    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, null=True, blank=True, related_name='zones')
    name = models.CharField(max_length=100, help_text="e.g. Library Block, Back Gate, South Parking")
    code = models.CharField(max_length=30, help_text="Unique identifier within organisation e.g. ZONE_LIB")
    latitude = models.FloatField(help_text="Center latitude")
    longitude = models.FloatField(help_text="Center longitude")
    boundary_radius_meters = models.FloatField(default=120.0, help_text="Radius coverage in meters")
    description = models.TextField(blank=True)
    base_risk_level = models.CharField(max_length=10, choices=RISK_LEVEL_CHOICES, default='LOW')
    lighting_rating = models.IntegerField(default=4, help_text="Scale 1 (poor) to 5 (well-lit)")
    is_active = models.BooleanField(default=True)

    class Meta:
        unique_together = ('organisation', 'code')
        indexes = [
            models.Index(fields=['organisation', 'is_active']),
        ]

    def __str__(self):
        org_tag = self.organisation.organisation_code if self.organisation else 'GLOBAL'
        return f"[{org_tag}] {self.name} [{self.code}]"


class Incident(models.Model):
    CATEGORY_CHOICES = [
        ('MEDICAL', 'Medical Emergency'),
        ('ACCIDENT', 'Accident / Physical Injury'),
        ('FIRE', 'Fire / Hazard'),
        ('HARASSMENT', 'Harassment / Stalking'),
        ('SUSPICIOUS', 'Suspicious Activity / Intruder'),
        ('THEFT', 'Theft / Vandalism'),
        ('INFRASTRUCTURE', 'Infrastructure / Poor Lighting'),
        ('OTHER', 'Other Safety Issue'),
    ]

    SEVERITY_CHOICES = [
        ('CRITICAL', 'Critical (Immediate Danger)'),
        ('HIGH', 'High (Urgent Response)'),
        ('MEDIUM', 'Medium (Security Check)'),
        ('LOW', 'Low (Non-urgent)'),
    ]

    STATUS_CHOICES = [
        ('PENDING', 'Pending Triage'),
        ('DISPATCHED', 'Security Dispatched'),
        ('INVESTIGATING', 'Under Investigation'),
        ('RESOLVED', 'Resolved'),
        ('FALSE_ALARM', 'False Alarm'),
    ]

    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, null=True, blank=True, related_name='incidents')
    title = models.CharField(max_length=200)
    description = models.TextField()
    reporter = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='reported_incidents')
    reporter_name = models.CharField(max_length=100, blank=True, help_text="Name if anonymous or guest")
    reporter_phone = models.CharField(max_length=20, blank=True)

    zone = models.ForeignKey(CampusZone, on_delete=models.SET_NULL, null=True, blank=True, related_name='incidents')
    latitude = models.FloatField(null=True, blank=True)
    longitude = models.FloatField(null=True, blank=True)
    location_detail = models.CharField(max_length=255, blank=True, help_text="e.g. 2nd Floor corridor, Near staircase B")

    # Categories
    reported_category = models.CharField(max_length=30, choices=CATEGORY_CHOICES, default='OTHER')
    ai_predicted_category = models.CharField(max_length=30, choices=CATEGORY_CHOICES, blank=True)
    ai_confidence_score = models.FloatField(default=0.0, help_text="AI classification confidence 0-100%")

    # Severity
    severity = models.CharField(max_length=15, choices=SEVERITY_CHOICES, default='MEDIUM')
    ai_severity = models.CharField(max_length=15, choices=SEVERITY_CHOICES, default='MEDIUM')

    # Status & Triage
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='PENDING')
    is_anonymous = models.BooleanField(default=False, help_text="Hide reporter identity from ordinary dashboard views")
    image_evidence = models.ImageField(upload_to='incidents/images/', null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    assigned_officer = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='assigned_incidents')
    responder_assigned = models.CharField(max_length=100, blank=True)
    action_taken_notes = models.TextField(blank=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['organisation', 'status', 'created_at']),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.title} - {self.status}"


class SOSAlert(models.Model):
    ALERT_TYPES = [
        ('ONE_TAP', '1-Tap Emergency Alert'),
        ('SILENT', 'Silent SOS Distress'),
        ('FALL', 'Impact / Fall Detection'),
    ]

    CATEGORY_CHOICES = [
        ('MEDICAL', 'Medical emergency'),
        ('HARASSMENT', 'Threat or harassment'),
        ('FIRE', 'Fire'),
        ('ACCIDENT', 'Accident'),
        ('OTHER', 'Other'),
    ]

    STATUS_CHOICES = [
        ('ACTIVE', 'Submitted'),
        ('ACKNOWLEDGED', 'Accepted'),
        ('RESPONDING', 'En Route'),
        ('RESOLVED', 'Resolved'),
        ('CANCELLED', 'Cancelled'),
        ('FALSE_ALARM', 'False Alarm'),
        ('TEST', 'Test Alert'),
    ]

    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, null=True, blank=True, related_name='sos_alerts')
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='sos_alerts')
    user_name = models.CharField(max_length=100, blank=True)
    user_phone = models.CharField(max_length=20, blank=True)

    zone = models.ForeignKey(CampusZone, on_delete=models.SET_NULL, null=True, blank=True, related_name='sos_alerts')
    latitude = models.FloatField(null=True, blank=True)
    longitude = models.FloatField(null=True, blank=True)
    accuracy_meters = models.FloatField(default=5.0)

    alert_type = models.CharField(max_length=20, choices=ALERT_TYPES, default='ONE_TAP')
    category = models.CharField(max_length=30, choices=CATEGORY_CHOICES, default='OTHER', blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='ACTIVE')
    is_active = models.BooleanField(default=True)

    triggered_at = models.DateTimeField(auto_now_add=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    acknowledged_by = models.CharField(max_length=100, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    assigned_officer = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='assigned_sos_alerts')
    responder_assigned = models.CharField(max_length=100, blank=True)
    escalation_level = models.PositiveIntegerField(default=0, db_index=True)
    last_escalated_at = models.DateTimeField(null=True, blank=True)
    is_unacknowledged = models.BooleanField(default=False, db_index=True)
    realert_count = models.PositiveIntegerField(default=0)
    last_realerted_at = models.DateTimeField(null=True, blank=True)
    nearest_officers_snapshot = models.JSONField(default=list, blank=True)
    image_evidence = models.ImageField(upload_to='sos/images/', null=True, blank=True)
    notes = models.TextField(blank=True)

    class Meta:
        ordering = ['-triggered_at']
        indexes = [
            models.Index(fields=['organisation', 'is_active', 'triggered_at']),
        ]

    def __str__(self):
        return f"SOS [{self.status}] from {self.user_name or 'Anonymous'} at {self.triggered_at.strftime('%H:%M:%S')}"


class CampusSafetyHotspot(models.Model):
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, null=True, blank=True, related_name='hotspots')
    zone = models.ForeignKey(CampusZone, on_delete=models.CASCADE, related_name='hotspots')
    hour_of_day = models.IntegerField(default=12, help_text="Hour 0-23")
    predicted_risk_level = models.CharField(max_length=10, choices=CampusZone.RISK_LEVEL_CHOICES, default='LOW')
    risk_score = models.FloatField(default=0.0, help_text="Risk index 0 to 100")
    incident_count = models.IntegerField(default=0)
    last_evaluated = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ('zone', 'hour_of_day')

    def __str__(self):
        return f"{self.zone.name} @ {self.hour_of_day}:00 -> {self.predicted_risk_level} ({self.risk_score}%)"


class EmergencyContact(models.Model):
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, null=True, blank=True, related_name='contacts')
    name = models.CharField(max_length=100)
    designation = models.CharField(max_length=100, help_text="e.g. Chief Security Officer, Campus Clinic, Police Liaison")
    phone_number = models.CharField(max_length=20)
    alternate_phone = models.CharField(max_length=20, blank=True)
    email = models.EmailField(blank=True)
    is_campus_hotline = models.BooleanField(default=True)
    priority = models.IntegerField(default=1)

    class Meta:
        ordering = ['priority', 'name']
        indexes = [
            models.Index(fields=['organisation', 'priority']),
        ]

    def __str__(self):
        return f"{self.name} ({self.designation}) - {self.phone_number}"


class LiveLocationMarker(models.Model):
    MARKER_TYPES = [
        ('STUDENT', 'Student Location'),
        ('SECURITY', 'Security Patrol / Post'),
    ]

    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='location_markers')
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='location_markers')
    marker_type = models.CharField(max_length=20, choices=MARKER_TYPES, default='STUDENT', db_index=True)
    label = models.CharField(max_length=120, blank=True)
    latitude = models.FloatField()
    longitude = models.FloatField()
    zone = models.ForeignKey(CampusZone, on_delete=models.SET_NULL, null=True, blank=True, related_name='location_markers')
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-updated_at']
        indexes = [
            models.Index(fields=['organisation', 'marker_type', 'is_active']),
        ]

    def __str__(self):
        return f"[{self.organisation.organisation_code}] {self.marker_type}: {self.label or self.user.username}"


class WhatsAppMessageLog(models.Model):
    DIRECTION_CHOICES = [
        ('OUTBOUND', 'Outbound'),
        ('INBOUND', 'Inbound'),
    ]
    STATUS_CHOICES = [
        ('SENT', 'Sent via API'),
        ('SIMULATED', 'Simulated (No External Credentials)'),
        ('FAILED', 'Delivery Failed'),
        ('RECEIVED', 'Inbound Received'),
    ]

    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, null=True, blank=True, related_name='whatsapp_logs')
    sos_alert = models.ForeignKey(SOSAlert, on_delete=models.SET_NULL, null=True, blank=True, related_name='whatsapp_logs')
    incident = models.ForeignKey(Incident, on_delete=models.SET_NULL, null=True, blank=True, related_name='whatsapp_logs')
    direction = models.CharField(max_length=12, choices=DIRECTION_CHOICES, default='OUTBOUND')
    provider = models.CharField(max_length=20, default='SIMULATOR')
    recipient_phone = models.CharField(max_length=40)
    recipient_name = models.CharField(max_length=120, blank=True)
    message_body = models.TextField()
    delivery_status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='SIMULATED')
    external_message_id = models.CharField(max_length=120, blank=True)
    error_message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['organisation', 'created_at']),
        ]

    def __str__(self):
        return f"[{self.provider}/{self.delivery_status}] {self.recipient_phone}: {self.message_body[:40]}"


class SOSNotificationAttempt(models.Model):
    sos_alert = models.ForeignKey(SOSAlert, on_delete=models.CASCADE, related_name='notification_attempts')
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='notification_attempts')
    escalation_level = models.PositiveIntegerField(default=0)
    recipient_user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='sos_notifications')
    recipient_name = models.CharField(max_length=120)
    recipient_role = models.CharField(max_length=30, blank=True)
    recipient_phone = models.CharField(max_length=40, blank=True)
    distance_meters = models.FloatField(null=True, blank=True)
    channel = models.CharField(max_length=20, default='WHATSAPP')
    status = models.CharField(max_length=20, default='SIMULATED')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['created_at']
        unique_together = ('sos_alert', 'escalation_level', 'recipient_name', 'recipient_phone')
        indexes = [
            models.Index(fields=['sos_alert', 'escalation_level']),
        ]

    def __str__(self):
        return f"SOS#{self.sos_alert_id} L{self.escalation_level} -> {self.recipient_name} ({self.status})"


class SOSOfficerResponse(models.Model):
    RESPONSE_STATUS_CHOICES = [
        ('ACCEPTED', 'Accepted'),
        ('EN_ROUTE', 'En Route'),
        ('RESOLVED', 'Resolved'),
    ]

    sos_alert = models.ForeignKey(SOSAlert, on_delete=models.CASCADE, related_name='officer_responses')
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='sos_officer_responses')
    officer = models.ForeignKey(User, on_delete=models.CASCADE, related_name='sos_responses')
    officer_name = models.CharField(max_length=120)
    status = models.CharField(max_length=20, choices=RESPONSE_STATUS_CHOICES, default='ACCEPTED', db_index=True)
    accepted_at = models.DateTimeField(auto_now_add=True)
    en_route_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ('sos_alert', 'officer')
        ordering = ['accepted_at']
        indexes = [
            models.Index(fields=['organisation', 'sos_alert']),
        ]

    def __str__(self):
        return f"SOS#{self.sos_alert_id} - {self.officer_name} ({self.status})"


class Notification(models.Model):
    TYPE_CHOICES = [
        ('SOS_NEW', 'New SOS Alert'),
        ('SOS_REALERT', 'Unacknowledged SOS Re-Alert'),
        ('SOS_ACCEPTED', 'SOS Accepted'),
        ('SOS_EN_ROUTE', 'Officer En Route'),
        ('SOS_RESOLVED', 'SOS Resolved'),
        ('SOS_CANCELLED', 'SOS Cancelled'),
        ('SOS_FALSE_ALARM', 'SOS False Alarm'),
    ]

    recipient = models.ForeignKey(User, on_delete=models.CASCADE, related_name='notifications')
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='notifications')
    notification_type = models.CharField(max_length=30, choices=TYPE_CHOICES, db_index=True)
    sos_alert = models.ForeignKey(SOSAlert, on_delete=models.CASCADE, null=True, blank=True, related_name='notifications')
    title = models.CharField(max_length=160)
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    read_at = models.DateTimeField(null=True, blank=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['recipient', 'organisation', 'read_at', 'created_at']),
        ]

    def __str__(self):
        return f"[{self.notification_type}] -> {self.recipient.username}: {self.title}"


class PushSubscription(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='push_subscriptions')
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name='push_subscriptions')
    endpoint = models.URLField(max_length=1000, unique=True)
    keys = models.JSONField(default=dict)
    user_agent = models.CharField(max_length=512, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_success_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['organisation', 'user']),
        ]

    def __str__(self):
        return f"PushSub#{self.id} ({self.user.username} @ {self.organisation.organisation_code})"
