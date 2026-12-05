from datetime import timedelta
from django.contrib.auth.models import User
from django.utils import timezone

from .models import (
    CampusZone,
    EmergencyContact,
    Incident,
    LiveLocationMarker,
    Organisation,
    OrganisationInvitation,
    OrganisationMembership,
    SOSAlert,
    UserProfile,
)
from .ml.predictor import classify_incident_text


def provision_organisation_defaults(org: Organisation, created_by=None, seed_sample_incidents: bool = False):
    """
    Create starter campus zones, emergency contacts, and role-specific invitation codes
    for a newly created organisation.
    """
    base_lat = org.latitude or 12.9715987
    base_lng = org.longitude or 77.5945627

    if org.zones.count() == 0:
        zones_spec = [
            ("Main Academic Block", "ZONE_ACAD_MAIN", base_lat, base_lng, "LOW", 5, "Central administration and lecture halls."),
            ("Library & Reading Hall", "ZONE_LIB", base_lat + 0.0012, base_lng - 0.0008, "LOW", 5, "Central library, well-lit with CCTV."),
            ("Hostel & Residential Zone", "ZONE_HOSTEL_NORTH", base_lat + 0.0024, base_lng + 0.0006, "MEDIUM", 3, "Student dormitories and dining hall."),
            ("South Parking Area", "ZONE_PARK_SOUTH", base_lat - 0.0020, base_lng - 0.0014, "MEDIUM", 2, "Vehicle parking lot, lower night lighting."),
            ("Back Gate & Perimeter Trail", "ZONE_BACK_GATE", base_lat - 0.0032, base_lng + 0.0022, "HIGH", 1, "Isolated perimeter exit gate."),
            ("Central Cafeteria", "ZONE_CAFE", base_lat - 0.0008, base_lng + 0.0005, "LOW", 4, "High foot-traffic dining hall."),
        ]
        for name, code, lat, lng, risk, light, desc in zones_spec:
            CampusZone.objects.create(
                organisation=org,
                name=name,
                code=code,
                latitude=lat,
                longitude=lng,
                base_risk_level=risk,
                lighting_rating=light,
                description=desc,
                boundary_radius_meters=140.0,
            )

    if org.contacts.count() == 0:
        contacts_spec = [
            (f"{org.name} Security Control Room", "Chief Security Officer", org.contact_phone or "080-2345-6789", org.contact_email or "security@campus.edu", True, 1),
            (f"{org.name} Health Clinic", "Campus Medical Officer", "080-2345-6799", "health@campus.edu", True, 2),
            ("Women's Safety & Anti-Harassment Cell", "Internal Committee", "080-2345-6711", "womencell@campus.edu", True, 3),
            ("Campus Fire Safety", "Fire Warden", "101", "", True, 4),
            ("Emergency Police Liaison", "Local Police", "112", "", False, 5),
        ]
        for name, desig, ph, em, is_hotline, prio in contacts_spec:
            EmergencyContact.objects.create(
                organisation=org,
                name=name[:100],
                designation=desig,
                phone_number=ph,
                email=em,
                is_campus_hotline=is_hotline,
                priority=prio,
            )

    # Ensure role-specific Student and Security joining links exist (approval required)
    for link_role in ('STUDENT', 'SECURITY'):
        if not org.invitations.filter(role=link_role, is_active=True).exists():
            OrganisationInvitation.objects.create(
                organisation=org,
                role=link_role,
                requires_approval=True,
                created_by=created_by,
            )

    if seed_sample_incidents and org.incidents.count() == 0:
        back_gate = org.zones.filter(code='ZONE_BACK_GATE').first()
        parking = org.zones.filter(code='ZONE_PARK_SOUTH').first()
        lib = org.zones.filter(code='ZONE_LIB').first()
        now_ts = timezone.now()
        samples = [
            {
                'title': "Suspicious person loitering near back gate",
                'description': "Unknown person wandering near perimeter gate after dark.",
                'zone': back_gate,
                'reported_category': 'SUSPICIOUS',
                'severity': 'HIGH',
                'status': 'PENDING',
                'is_anonymous': True,
                'reporter_name': 'Anonymous',
                'reporter_phone': '',
                'offset_hours': 2,
                'resolve_mins': None,
            },
            {
                'title': "Streetlight outage in parking row",
                'description': "Two lamp posts are dark near the south parking walkway.",
                'zone': parking,
                'reported_category': 'INFRASTRUCTURE',
                'severity': 'MEDIUM',
                'status': 'DISPATCHED',
                'is_anonymous': False,
                'reporter_name': 'Staff Member',
                'reporter_phone': '9876543211',
                'action_taken_notes': 'Maintenance team notified.',
                'offset_hours': 5,
                'resolve_mins': None,
            },
            {
                'title': "Student fainted near library entrance",
                'description': "Student collapsed with dizziness outside reading hall.",
                'zone': lib,
                'reported_category': 'MEDICAL',
                'severity': 'CRITICAL',
                'status': 'RESOLVED',
                'is_anonymous': False,
                'reporter_name': 'Campus Peer',
                'reporter_phone': '9876543213',
                'action_taken_notes': 'First aid team arrived in 4 minutes.',
                'offset_hours': 18,
                'resolve_mins': 12,
            },
        ]
        for item in samples:
            z = item['zone']
            ai_res = classify_incident_text(f"{item['title']} {item['description']}")
            created_ts = now_ts - timedelta(hours=item['offset_hours'])
            resolved_ts = (created_ts + timedelta(minutes=item['resolve_mins'])) if item['resolve_mins'] else None
            inc = Incident.objects.create(
                organisation=org,
                title=item['title'],
                description=item['description'],
                zone=z,
                latitude=z.latitude if z else base_lat,
                longitude=z.longitude if z else base_lng,
                reported_category=item['reported_category'],
                ai_predicted_category=ai_res.get('predicted_category', item['reported_category']),
                ai_confidence_score=ai_res.get('confidence', 85.0),
                severity=item['severity'],
                ai_severity=ai_res.get('predicted_severity', item['severity']),
                status=item['status'],
                is_anonymous=item['is_anonymous'],
                reporter_name=item['reporter_name'],
                reporter_phone=item['reporter_phone'],
                action_taken_notes=item.get('action_taken_notes', ''),
                resolved_at=resolved_ts,
            )
            Incident.objects.filter(pk=inc.pk).update(created_at=created_ts)


def seed_platform_demo_data():
    """
    Create illustrative multi-organisation data (Karunya University, PSG College, ABC University),
    backfill any legacy unowned rows to Karunya University, and create demo role accounts.
    """
    specs = [
        ("Karunya University", "KAR2026", "UNIVERSITY", "Karunya Nagar, Coimbatore", 10.9362, 76.7441, "safety@karunya.edu", "0422-261-4300"),
        ("PSG College", "PSG2026", "COLLEGE", "Peelamedu, Coimbatore", 11.0247, 77.0028, "security@psgtech.edu", "0422-257-2177"),
        ("ABC University", "ABC2026", "UNIVERSITY", "Central Campus Road, Bengaluru", 12.9716, 77.5946, "safety@abcuniv.edu", "080-2345-6789"),
    ]

    orgs = {}
    for name, code, otype, addr, lat, lng, email, phone in specs:
        org, _ = Organisation.objects.get_or_create(
            organisation_code=code,
            defaults={
                'name': name,
                'organisation_type': otype,
                'address': addr,
                'latitude': lat,
                'longitude': lng,
                'contact_email': email,
                'contact_phone': phone,
            }
        )
        orgs[code] = org

    karunya = orgs['KAR2026']

    # Backfill legacy unowned records cleanly to Karunya University
    CampusZone.objects.filter(organisation__isnull=True).update(organisation=karunya)
    Incident.objects.filter(organisation__isnull=True).update(organisation=karunya)
    SOSAlert.objects.filter(organisation__isnull=True).update(organisation=karunya)
    EmergencyContact.objects.filter(organisation__isnull=True).update(organisation=karunya)

    for code, org in orgs.items():
        provision_organisation_defaults(org, seed_sample_incidents=(code != 'KAR2026' or org.incidents.count() == 0))

    # Test fixture accounts (seeded for local development & testing only — NEVER real users)
    accounts = [
        ('superadmin', 'SuperAdmin@2026', 'Platform', 'Super Admin', 'SUPER_ADMIN', None, True),
        ('karunya_admin', 'Admin@2026', 'Dr. Arjun', 'Nair', 'ORG_ADMIN', karunya, False),
        ('security', 'SmartGuard@2026', 'Officer', 'R. Verma', 'SECURITY', karunya, False),
        ('student', 'Student@2026', 'Priya', 'Sharma', 'STUDENT', karunya, False),
        ('psg_admin', 'Admin@2026', 'Meera', 'Krishnan', 'ORG_ADMIN', orgs['PSG2026'], False),
        ('psg_security', 'Security@2026', 'Officer', 'S. Kumar', 'SECURITY', orgs['PSG2026'], False),
        ('psg_student', 'Student@2026', 'Karthik', 'Rao', 'STUDENT', orgs['PSG2026'], False),
    ]

    for uname, pwd, fn, ln, role, org, is_super in accounts:
        user, created = User.objects.get_or_create(
            username=uname,
            defaults={'first_name': fn, 'last_name': ln, 'is_superuser': is_super, 'is_staff': is_super}
        )
        if created:
            user.set_password(pwd)
            user.save()
        profile, _ = UserProfile.objects.get_or_create(
            user=user,
            defaults={'role': role, 'organisation': org, 'phone_number': '+91 98765 43210'}
        )
        if not profile.organisation and org:
            profile.organisation = org
            profile.role = role
            profile.save(update_fields=['organisation', 'role'])
        if org and role != 'SUPER_ADMIN':
            OrganisationMembership.objects.get_or_create(
                user=user,
                organisation=org,
                defaults={'role': role, 'status': 'APPROVED', 'reviewed_at': timezone.now()}
            )

    # Starter Student & Security location markers for demo organisations
    for sec_uname, stu_uname, org in [('security', 'student', karunya), ('psg_security', 'psg_student', orgs['PSG2026'])]:
        sec_user = User.objects.filter(username=sec_uname).first()
        stu_user = User.objects.filter(username=stu_uname).first()
        gate_zone = org.zones.filter(code='ZONE_BACK_GATE').first() or org.zones.first()
        lib_zone = org.zones.filter(code='ZONE_LIB').first() or org.zones.first()
        if sec_user and org.location_markers.filter(marker_type='SECURITY').count() == 0:
            LiveLocationMarker.objects.create(
                organisation=org,
                user=sec_user,
                marker_type='SECURITY',
                label=f"{sec_user.get_full_name()} (Main Patrol)",
                latitude=(gate_zone.latitude if gate_zone else org.latitude) + 0.0002,
                longitude=(gate_zone.longitude if gate_zone else org.longitude) - 0.0002,
                zone=gate_zone,
            )
        if stu_user and org.location_markers.filter(marker_type='STUDENT').count() == 0:
            LiveLocationMarker.objects.create(
                organisation=org,
                user=stu_user,
                marker_type='STUDENT',
                label=f"{stu_user.get_full_name()} (Campus Check-In)",
                latitude=(lib_zone.latitude if lib_zone else org.latitude) - 0.0002,
                longitude=(lib_zone.longitude if lib_zone else org.longitude) + 0.0002,
                zone=lib_zone,
            )

    return orgs
