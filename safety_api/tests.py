import base64
import hashlib
import hmac
import io
import json
import logging
from datetime import timedelta
from unittest.mock import patch
from PIL import Image
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.contrib.auth.models import User
from rest_framework.test import APIClient

from .escalation import find_nearest_security_officers, run_sos_escalation_cycle
from .models import (
    AuditLog, CampusZone, EmergencyContact, Incident, LiveLocationMarker, Notification,
    Organisation, OrganisationInvitation, OrganisationMembership, PushSubscription, SOSAlert,
    SOSNotificationAttempt, SOSOfficerResponse, UserProfile
)
from .ml.predictor import classify_incident_text, predict_zone_risk


class MultiOrganisationSmartGuardTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client_a_admin = APIClient()
        self.client_b_admin = APIClient()
        self.client_a_sec = APIClient()
        self.client_b_sec = APIClient()
        self.client_a_stu = APIClient()
        self.client_b_stu = APIClient()
        self.anon_client = APIClient()

        # 1. Create two separate organisations via API
        self.admin_a = User.objects.create_user(username='admin_karunya', password='Password123!')
        self.client_a_admin.force_authenticate(user=self.admin_a)
        res_a = self.client_a_admin.post(reverse('organisations-list-create'), {
            'name': 'Karunya University',
            'organisation_code': 'KAR2026',
            'organisation_type': 'UNIVERSITY',
            'latitude': 10.9362,
            'longitude': 76.7441,
        }, format='json')
        self.assertEqual(res_a.status_code, 201)
        self.org_a = Organisation.objects.get(pk=res_a.data['id'])

        self.admin_b = User.objects.create_user(username='admin_psg', password='Password123!')
        self.client_b_admin.force_authenticate(user=self.admin_b)
        res_b = self.client_b_admin.post(reverse('organisations-list-create'), {
            'name': 'PSG College',
            'organisation_code': 'PSG2026',
            'organisation_type': 'COLLEGE',
            'latitude': 11.0247,
            'longitude': 77.0028,
        }, format='json')
        self.assertEqual(res_b.status_code, 201)
        self.org_b = Organisation.objects.get(pk=res_b.data['id'])

        # 2. Join & approve students in both organisations via role-locked joining links
        links_a = self.client_a_admin.get(reverse('organisation-join-links', args=[self.org_a.id])).data
        stu_a_token_code = links_a['student_link']['token']
        reg_a = APIClient().post(reverse('join-link-submit', args=[stu_a_token_code]), {
            'mode': 'register',
            'username': 'stu_alpha',
            'password': 'SafePassword123',
            'full_name': 'Student Alpha',
            'phone_number': '+91 90000 11111',
        }, format='json')
        self.assertEqual(reg_a.status_code, 201)
        self.assertTrue(reg_a.data['requires_approval'])
        self.stu_a = User.objects.get(username='stu_alpha')
        mem_a_id = reg_a.data['membership']['id']
        self.client_a_admin.post(reverse('organisation-member-action', args=[self.org_a.id, mem_a_id]), {'action': 'APPROVE'}, format='json')

        login_a = self.client_a_stu.post(reverse('auth-login'), {
            'username': 'stu_alpha', 'password': 'SafePassword123', 'portal': 'student'
        }, format='json')
        self.assertEqual(login_a.status_code, 200)
        self.assertEqual(login_a.data['role'], 'STUDENT')
        self.assertIn('api_token', login_a.data)
        self.stu_a_token = login_a.data['api_token']

        links_b = self.client_b_admin.get(reverse('organisation-join-links', args=[self.org_b.id])).data
        stu_b_token_code = links_b['student_link']['token']
        anon_b = APIClient()
        reg_b = anon_b.post(reverse('join-link-submit', args=[stu_b_token_code]), {
            'mode': 'register',
            'username': 'stu_beta',
            'password': 'SafePassword123',
            'full_name': 'Student Beta',
        }, format='json')
        self.assertEqual(reg_b.status_code, 201)
        self.stu_b = User.objects.get(username='stu_beta')
        mem_b_id = reg_b.data['membership']['id']
        self.client_b_admin.post(reverse('organisation-member-action', args=[self.org_b.id, mem_b_id]), {'action': 'APPROVE'}, format='json')

        login_b = self.client_b_stu.post(reverse('auth-login'), {
            'username': 'stu_beta', 'password': 'SafePassword123', 'portal': 'student'
        }, format='json')
        self.assertEqual(login_b.status_code, 200)

        # Create approved security officers for Org A and Org B
        self.sec_a = User.objects.create_user(username='sec_karunya', password='Password123!', first_name='Officer', last_name='A')
        UserProfile.objects.create(user=self.sec_a, organisation=self.org_a, role='SECURITY')
        OrganisationMembership.objects.create(user=self.sec_a, organisation=self.org_a, role='SECURITY', status='APPROVED')
        self.client_a_sec.force_authenticate(user=self.sec_a)

        self.sec_b = User.objects.create_user(username='sec_psg', password='Password123!', first_name='Officer', last_name='B')
        UserProfile.objects.create(user=self.sec_b, organisation=self.org_b, role='SECURITY')
        OrganisationMembership.objects.create(user=self.sec_b, organisation=self.org_b, role='SECURITY', status='APPROVED')
        self.client_b_sec.force_authenticate(user=self.sec_b)

    def test_cross_organisation_data_isolation_and_idor_protection(self):
        # Student A files an incident & triggers SOS in Org A
        inc_a = self.client_a_stu.post(reverse('incidents-list-create'), {
            'title': 'Fire near Karunya lab',
            'description': 'Thick black smoke pouring out of chemistry lab',
            'latitude': 10.9362,
            'longitude': 76.7441,
        }, format='json')
        self.assertEqual(inc_a.status_code, 201)
        inc_a_id = inc_a.data['id']

        sos_a = self.client_a_stu.post(reverse('sos-trigger'), {
            'latitude': 10.9363,
            'longitude': 76.7442,
            'alert_type': 'ONE_TAP'
        }, format='json')
        self.assertEqual(sos_a.status_code, 201)
        sos_a_id = sos_a.data['id']
        self.assertEqual(sos_a.data['organisation'], self.org_a.id)

        # Student B and Security B CANNOT see or touch Org A's incident or SOS
        self.assertEqual(len(self.client_b_stu.get(reverse('incidents-list-create')).json()), 0)
        self.assertEqual(self.client_b_stu.get(reverse('incident-detail', args=[inc_a_id])).status_code, 404)
        self.assertEqual(len(self.client_b_sec.get(reverse('sos-active-list')).json()), 0)
        self.assertEqual(self.client_b_sec.post(reverse('sos-resolve', args=[sos_a_id]), {'action': 'ACKNOWLEDGE'}, format='json').status_code, 404)
        self.assertEqual(self.client_b_sec.patch(reverse('incident-detail', args=[inc_a_id]), {'status': 'RESOLVED'}, format='json').status_code, 404)

        # Security A sees Org A's SOS and acknowledges it
        sec_a_sos = self.client_a_sec.get(reverse('sos-active-list')).json()
        self.assertEqual(len(sec_a_sos), 1)
        ack = self.client_a_sec.post(reverse('sos-resolve', args=[sos_a_id]), {'action': 'ACKNOWLEDGE'}, format='json')
        self.assertEqual(ack.status_code, 200)
        self.assertEqual(ack.data['status'], 'ACKNOWLEDGED')

        # Student A sees acknowledgement via mobile TokenAuthentication
        mobile_client = APIClient()
        mobile_client.credentials(HTTP_AUTHORIZATION=f'Token {self.stu_a_token}')
        stu_status = mobile_client.get(reverse('sos-status', args=[sos_a_id]))
        self.assertEqual(stu_status.status_code, 200)
        self.assertEqual(stu_status.data['status'], 'ACKNOWLEDGED')

        # Admin B cannot manage Org A (invitations, members, profile, audit logs)
        self.assertEqual(self.client_b_admin.get(reverse('organisation-members', args=[self.org_a.id])).status_code, 403)
        self.assertEqual(self.client_b_admin.get(reverse('organisation-invitations', args=[self.org_a.id])).status_code, 403)
        self.assertEqual(self.client_b_admin.patch(reverse('organisation-detail', args=[self.org_a.id]), {'name': 'Hacked'}, format='json').status_code, 403)
        self.assertEqual(self.client_b_admin.get(reverse('organisation-audit-logs', args=[self.org_a.id])).status_code, 403)

        # Unauthenticated users cannot read org incidents or SOS
        self.assertEqual(self.anon_client.get(reverse('incidents-list-create')).status_code, 401)
        self.assertEqual(self.anon_client.get(reverse('sos-active-list')).status_code, 401)

    def test_invitation_expiration_revocation_and_security_approval_workflow(self):
        # Raw organisation code KAR2026 must no longer allow joining/verification directly
        self.assertEqual(self.anon_client.post(reverse('organisations-verify-code'), {'code': 'KAR2026', 'portal': 'student'}, format='json').status_code, 400)
        self.assertEqual(self.anon_client.post(reverse('organisations-verify-code'), {'code': 'KAR2026', 'portal': 'security'}, format='json').status_code, 400)

        # Admin A gets Security joining link & generates fresh one
        links = self.client_a_admin.get(reverse('organisation-join-links', args=[self.org_a.id])).data
        sec_code = links['security_link']['token']
        inv_id = links['security_link']['id']

        # Candidate user joins via Security joining link -> PENDING approval
        cand_user = User.objects.create_user(
            username='cand_sec', password='SafePassword123', first_name='Candidate', last_name='Officer'
        )
        UserProfile.objects.create(user=cand_user, role='SECURITY')
        cand_client = APIClient()
        cand_client.force_authenticate(user=cand_user)

        join_sec = cand_client.post(reverse('join-link-submit', args=[sec_code]), {'mode': 'authenticated'}, format='json')
        self.assertEqual(join_sec.status_code, 201)
        self.assertTrue(join_sec.data['requires_approval'])
        member_id = join_sec.data['membership']['id']

        # While PENDING, candidate cannot access Security SOS list or student endpoints
        self.assertEqual(cand_client.get(reverse('sos-active-list')).status_code, 403)
        self.assertEqual(cand_client.get(reverse('incidents-list-create')).status_code, 403)

        # Org Admin A approves the membership
        approve_res = self.client_a_admin.post(
            reverse('organisation-member-action', args=[self.org_a.id, member_id]),
            {'action': 'APPROVE'},
            format='json'
        )
        self.assertEqual(approve_res.status_code, 200)
        self.assertEqual(approve_res.data['status'], 'APPROVED')

        # Now candidate HAS security access to Org A (and still NOT Org B)
        self.assertEqual(cand_client.get(reverse('sos-active-list')).status_code, 200)

        # Test link revocation
        rev_res = self.client_a_admin.post(reverse('organisation-invitation-action', args=[self.org_a.id, inv_id, 'revoke']), format='json')
        self.assertEqual(rev_res.status_code, 200)
        self.assertFalse(rev_res.data['is_currently_valid'])
        self.assertEqual(self.anon_client.get(reverse('join-link-detail', args=[sec_code])).status_code, 404)

        # Test link expiration
        expired_inv = OrganisationInvitation.objects.create(
            organisation=self.org_a,
            role='STUDENT',
            requires_approval=True,
            expires_at=timezone.now() - timedelta(hours=1)
        )
        self.assertEqual(self.anon_client.get(reverse('join-link-detail', args=[expired_inv.code])).status_code, 404)

        # Audit logs recorded sensitive actions
        self.assertTrue(AuditLog.objects.filter(organisation=self.org_a, action='MEMBER_APPROVE').exists())
        self.assertTrue(AuditLog.objects.filter(organisation=self.org_a, action='INVITATION_REVOKED').exists())

    def test_anonymous_reporting_and_location_privacy(self):
        resp = self.client_a_stu.post(reverse('incidents-list-create'), {
            'title': 'Harassment near back gate',
            'description': 'Someone stalking students near back gate',
            'is_anonymous': True,
            'reporter_name': 'Should Be Stripped',
            'reporter_phone': '9998887776',
            'latitude': 10.9330,
            'longitude': 76.7463,
            'location_detail': 'Behind pillar 4'
        }, format='json')
        self.assertEqual(resp.status_code, 201)
        inc_id = resp.data['id']

        # Security A sees anonymous identity (never personal name/phone)
        sec_item = self.client_a_sec.get(reverse('incident-detail', args=[inc_id])).json()
        self.assertEqual(sec_item['reporter_name'], 'Anonymous')
        self.assertEqual(sec_item['reporter_phone'], '')

        # Student A sees masked landmark & zone-snapped GPS on their anonymous report
        stu_item = self.client_a_stu.get(reverse('incident-detail', args=[inc_id])).json()
        self.assertEqual(stu_item['location_detail'], 'Protected (Anonymous Report)')

        # Map data hides active SOS pins from students
        self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json')
        stu_map = self.client_a_stu.get(reverse('campus-map-data')).json()
        self.assertEqual(stu_map['active_sos'], [])
        sec_map = self.client_a_sec.get(reverse('campus-map-data')).json()
        self.assertEqual(len(sec_map['active_sos']), 1)

    def test_ai_classification_zone_risk_and_org_isolated_analytics(self):
        med = classify_incident_text("Student collapsed unconscious with severe chest pain in corridor")
        self.assertEqual(med['predicted_category'], 'MEDICAL')
        self.assertEqual(med['predicted_severity'], 'CRITICAL')
        self.assertGreater(med['confidence'], 0)
        self.assertIn('medical', med['recommended_action'].lower())

        baseline = predict_zone_risk('ZONE_LIB', hour=14, is_weekend=0, lighting_rating=5, open_incident_count=0)
        elevated = predict_zone_risk('ZONE_LIB', hour=14, is_weekend=0, lighting_rating=5, open_incident_count=3, active_sos_count=1)
        self.assertGreater(elevated['risk_score'], baseline['risk_score'])
        self.assertTrue(any('active/open incident' in r for r in elevated['reasons']))

        # Log 2 incidents in Org A and 0 in Org B -> Analytics must stay isolated!
        now = timezone.now()
        zone_a = self.org_a.zones.first()
        inc1 = Incident.objects.create(
            organisation=self.org_a, title="Medical fainting", description="Fainted", zone=zone_a,
            reported_category='MEDICAL', severity='CRITICAL', status='RESOLVED', resolved_at=now
        )
        Incident.objects.filter(pk=inc1.pk).update(created_at=now - timedelta(minutes=16))
        Incident.objects.create(
            organisation=self.org_a, title="Broken light", description="Dark path", zone=zone_a,
            reported_category='INFRASTRUCTURE', severity='MEDIUM', status='PENDING'
        )

        analytics_a = self.client_a_stu.get(reverse('analytics-summary')).json()
        analytics_b = self.client_b_stu.get(reverse('analytics-summary')).json()

        self.assertEqual(analytics_a['metrics']['total_incidents'], 2)
        self.assertEqual(analytics_a['metrics']['avg_resolution_display'], '16m')
        self.assertEqual(analytics_b['metrics']['total_incidents'], 0)
        self.assertEqual(analytics_b['metrics']['avg_resolution_display'], 'N/A')

    def test_student_and_security_location_markers_and_isolation(self):
        # Student A places a STUDENT marker in Org A
        stu_m = self.client_a_stu.post(reverse('map-markers'), {
            'marker_type': 'STUDENT',
            'latitude': 10.9365,
            'longitude': 76.7445,
            'label': 'Student Alpha Study Spot'
        }, format='json')
        self.assertEqual(stu_m.status_code, 201)
        stu_marker_id = stu_m.data['id']

        # Student A is BLOCKED from placing a SECURITY marker
        bad_m = self.client_a_stu.post(reverse('map-markers'), {
            'marker_type': 'SECURITY',
            'latitude': 10.9366,
            'longitude': 76.7446,
        }, format='json')
        self.assertEqual(bad_m.status_code, 403)

        # Security A places a SECURITY marker in Org A
        sec_m = self.client_a_sec.post(reverse('map-markers'), {
            'marker_type': 'SECURITY',
            'latitude': 10.9361,
            'longitude': 76.7440,
            'label': 'Main Gate Patrol'
        }, format='json')
        self.assertEqual(sec_m.status_code, 201)

        # Student A sees own STUDENT marker + SECURITY marker
        stu_list = self.client_a_stu.get(reverse('map-markers')).json()
        self.assertEqual(len(stu_list), 2)

        # Another student in Org A sees Security marker, NOT Student A's personal marker
        peer_user = User.objects.create_user(
            username='stu_peer_a', password='SafePassword123', first_name='Peer', last_name='Student'
        )
        UserProfile.objects.create(user=peer_user, organisation=self.org_a, role='STUDENT')
        OrganisationMembership.objects.create(user=peer_user, organisation=self.org_a, role='STUDENT', status='APPROVED')
        peer_client = APIClient()
        peer_client.force_authenticate(user=peer_user)
        peer_list = peer_client.get(reverse('map-markers')).json()
        self.assertEqual(len(peer_list), 1)
        self.assertEqual(peer_list[0]['marker_type'], 'SECURITY')

        # Org B users see ZERO Org A markers and cannot delete Org A markers
        self.assertEqual(len(self.client_b_sec.get(reverse('map-markers')).json()), 0)
        self.assertEqual(self.client_b_sec.delete(reverse('map-marker-detail', args=[stu_marker_id])).status_code, 404)

        # Map data includes location_markers
        map_a = self.client_a_sec.get(reverse('campus-map-data')).json()
        self.assertEqual(len(map_a['location_markers']), 2)

    @override_settings(DEBUG=True)
    def test_dev_quick_switch_and_live_gps_tracking(self):
        # 1. Dev quick-switch works in DEBUG=True and assigns real org permissions
        dev_client = APIClient()
        sw_stu = dev_client.post(reverse('dev-switch-user'), {'username': 'student'}, format='json')
        self.assertEqual(sw_stu.status_code, 200)
        self.assertTrue(sw_stu.data['dev_mode'])
        self.assertFalse(sw_stu.data['is_security'])
        self.assertEqual(dev_client.get(reverse('sos-active-list')).status_code, 403)

        # 2. Live GPS tracking updates own marker cleanly via replace_own=True
        g1 = dev_client.post(reverse('map-markers'), {
            'marker_type': 'STUDENT', 'latitude': 10.9362, 'longitude': 76.7441, 'replace_own': True
        }, format='json')
        self.assertIn(g1.status_code, (200, 201))
        g2 = dev_client.post(reverse('map-markers'), {
            'marker_type': 'STUDENT', 'latitude': 10.9369, 'longitude': 76.7448, 'replace_own': True
        }, format='json')
        self.assertEqual(g2.status_code, 200)
        self.assertEqual(g1.data['id'], g2.data['id'])
        self.assertAlmostEqual(g2.data['latitude'], 10.9369)

        # 3. Triggering SOS uses SmartGuard-only alerts (no WhatsApp keys returned)
        sos_res = self.client_a_stu.post(reverse('sos-trigger'), {
            'latitude': 10.9362, 'longitude': 76.7441, 'user_phone': '+919000011111'
        }, format='json')
        self.assertEqual(sos_res.status_code, 201)
        self.assertNotIn('whatsapp_dispatches', sos_res.data)
        self.assertNotIn('whatsapp_mode', sos_res.data)
        self.assertGreaterEqual(sos_res.data['notified_recipients_count'], 2)
        sos_id = sos_res.data['id']
        ack = self.client_a_sec.post(reverse('sos-resolve', args=[sos_id]), {'action': 'ACKNOWLEDGE'}, format='json')
        self.assertEqual(ack.status_code, 200)

    @override_settings(DEBUG=False)
    def test_dev_quick_switch_disabled_in_production(self):
        dev_client = APIClient()
        res = dev_client.post(reverse('dev-switch-user'), {'username': 'student'}, format='json')
        self.assertEqual(res.status_code, 404)

    def _make_png_bytes(self, color=(220, 38, 38)):
        buf = io.BytesIO()
        Image.new('RGB', (24, 24), color=color).save(buf, format='PNG')
        return buf.getvalue()

    def test_incident_evidence_upload_validation_and_access_control(self):
        # 1. Non-image / spoofed MIME rejected
        bad_mime = SimpleUploadedFile('exploit.pdf', b'%PDF-1.4 fake payload', content_type='application/pdf')
        bad_res = self.client_a_stu.post(reverse('incidents-list-create'), {
            'title': 'Suspicious bag',
            'description': 'Found near auditorium',
            'image_evidence': bad_mime,
        }, format='multipart')
        self.assertEqual(bad_res.status_code, 400)

        fake_jpg = SimpleUploadedFile('fake.jpg', b'not a real jpeg image', content_type='image/jpeg')
        spoof_res = self.client_a_stu.post(reverse('incidents-list-create'), {
            'title': 'Spoofed upload',
            'description': 'Should fail Pillow verification',
            'image_evidence': fake_jpg,
        }, format='multipart')
        self.assertEqual(spoof_res.status_code, 400)

        # 2. Oversized image rejected
        valid_bytes = self._make_png_bytes()
        with override_settings(MAX_UPLOAD_IMAGE_SIZE_BYTES=50):
            oversize = SimpleUploadedFile('big.png', valid_bytes, content_type='image/png')
            over_res = self.client_a_stu.post(reverse('incidents-list-create'), {
                'title': 'Too big',
                'description': 'Exceeds size threshold',
                'image_evidence': oversize,
            }, format='multipart')
            self.assertEqual(over_res.status_code, 400)

        # 3. Valid PNG succeeds and returns protected evidence URL
        good_png = SimpleUploadedFile('evidence_ok.png', valid_bytes, content_type='image/png')
        ok_res = self.client_a_stu.post(reverse('incidents-list-create'), {
            'title': 'Broken street light',
            'description': 'Pathway near north gate is completely dark',
            'image_evidence': good_png,
        }, format='multipart')
        self.assertEqual(ok_res.status_code, 201)
        inc_id = ok_res.data['id']
        evidence_url = ok_res.data['image_evidence']
        self.assertEqual(evidence_url, f'/api/incidents/{inc_id}/evidence/')

        incident_obj = Incident.objects.get(pk=inc_id)
        try:
            direct_media_url = f'/media/{incident_obj.image_evidence.name}'

            # 4. Unauthenticated user cannot access protected API or /media/incidents/ path
            self.assertEqual(self.anon_client.get(evidence_url).status_code, 401)
            self.assertEqual(self.anon_client.get(direct_media_url).status_code, 401)

            # 5. Another student in same Org A cannot view someone else's evidence
            peer_a = User.objects.create_user(username='stu_alpha_peer', password='Password123!')
            UserProfile.objects.create(user=peer_a, organisation=self.org_a, role='STUDENT')
            OrganisationMembership.objects.create(user=peer_a, organisation=self.org_a, role='STUDENT', status='APPROVED')
            peer_client = APIClient()
            peer_client.force_authenticate(user=peer_a)
            self.assertEqual(peer_client.get(evidence_url).status_code, 403)
            self.assertEqual(peer_client.get(direct_media_url).status_code, 403)

            # 6. Cross-organisation Security/Admin & Student CANNOT access Org A's evidence
            self.assertEqual(self.client_b_sec.get(evidence_url).status_code, 403)
            self.assertEqual(self.client_b_sec.get(direct_media_url).status_code, 403)
            self.assertEqual(self.client_b_stu.get(evidence_url).status_code, 403)

            # 7. Reporter and Org A Security CAN download the protected evidence image
            stu_get = self.client_a_stu.get(evidence_url)
            self.assertEqual(stu_get.status_code, 200)
            sec_get = self.client_a_sec.get(direct_media_url)
            self.assertEqual(sec_get.status_code, 200)
        finally:
            if incident_obj.image_evidence:
                incident_obj.image_evidence.delete(save=False)

    def test_sos_photo_upload_validation_and_access_control(self):
        bad_sos_file = SimpleUploadedFile('bad.txt', b'not an image', content_type='text/plain')
        bad_res = self.client_a_stu.post(reverse('sos-trigger'), {
            'latitude': 10.9362,
            'longitude': 76.7441,
            'image_evidence': bad_sos_file,
        }, format='multipart')
        self.assertEqual(bad_res.status_code, 400)

        good_png = SimpleUploadedFile('sos_snap.png', self._make_png_bytes((37, 99, 235)), content_type='image/png')
        ok_res = self.client_a_stu.post(reverse('sos-trigger'), {
            'latitude': 10.9362,
            'longitude': 76.7441,
            'alert_type': 'ONE_TAP',
            'image_evidence': good_png,
        }, format='multipart')
        self.assertEqual(ok_res.status_code, 201)
        sos_id = ok_res.data['id']
        evidence_url = ok_res.data['image_evidence']
        self.assertEqual(evidence_url, f'/api/sos/{sos_id}/evidence/')

        sos_obj = SOSAlert.objects.get(pk=sos_id)
        try:
            direct_media_url = f'/media/{sos_obj.image_evidence.name}'
            self.assertEqual(self.anon_client.get(evidence_url).status_code, 401)
            self.assertEqual(self.anon_client.get(direct_media_url).status_code, 401)
            self.assertEqual(self.client_b_sec.get(evidence_url).status_code, 403)
            self.assertEqual(self.client_b_sec.get(direct_media_url).status_code, 403)
            self.assertEqual(self.client_a_stu.get(evidence_url).status_code, 200)
            self.assertEqual(self.client_a_sec.get(evidence_url).status_code, 200)
        finally:
            if sos_obj.image_evidence:
                sos_obj.image_evidence.delete(save=False)

    def test_whatsapp_endpoints_removed_and_smartguard_only_sos(self):
        self.assertEqual(self.client_a_sec.get('/api/whatsapp/status/').status_code, 404)
        self.assertEqual(self.client_a_sec.post('/api/whatsapp/send/', {'message': 'hi'}, format='json').status_code, 404)
        self.assertEqual(self.anon_client.get('/api/whatsapp/webhook/').status_code, 404)
        self.assertEqual(self.anon_client.post('/api/whatsapp/webhook/', {'Body': 'SOS'}, format='json').status_code, 404)

        sos_res = self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json')
        self.assertEqual(sos_res.status_code, 201)
        attempts = SOSNotificationAttempt.objects.filter(sos_alert_id=sos_res.data['id'])
        self.assertTrue(attempts.exists())
        self.assertTrue(all(att.channel == 'IN_APP' for att in attempts))

    def test_immediate_org_wide_sos_broadcast_and_two_minute_realerts(self):
        now = timezone.now()
        # Org A approved security + org admin
        UserProfile.objects.filter(user=self.sec_a).update(phone_number='+919876500001', normalized_phone='+919876500001', is_available=True)
        UserProfile.objects.filter(user=self.admin_a).update(phone_number='+919876500099', normalized_phone='+919876500099', is_available=True)

        sec_a_far = User.objects.create_user(username='sec_a_far', password='Password123!', first_name='Officer', last_name='Far')
        UserProfile.objects.create(user=sec_a_far, organisation=self.org_a, role='SECURITY', phone_number='+919876500002', is_available=True)
        OrganisationMembership.objects.create(user=sec_a_far, organisation=self.org_a, role='SECURITY', status='APPROVED')

        sec_a_no_gps = User.objects.create_user(username='sec_a_no_gps', password='Password123!', first_name='Officer', last_name='NoGps')
        UserProfile.objects.create(user=sec_a_no_gps, organisation=self.org_a, role='SECURITY', phone_number='+919876500003', is_available=True)
        OrganisationMembership.objects.create(user=sec_a_no_gps, organisation=self.org_a, role='SECURITY', status='APPROVED')

        # Non-eligible users in Org A (must NEVER be notified)
        sec_a_pending = User.objects.create_user(username='sec_a_pending', password='Password123!', first_name='Pending', last_name='Officer')
        UserProfile.objects.create(user=sec_a_pending, organisation=self.org_a, role='SECURITY', phone_number='+919876500011')
        OrganisationMembership.objects.create(user=sec_a_pending, organisation=self.org_a, role='SECURITY', status='PENDING')

        sec_a_rejected = User.objects.create_user(username='sec_a_rejected', password='Password123!', first_name='Rejected', last_name='Officer')
        UserProfile.objects.create(user=sec_a_rejected, organisation=self.org_a, role='SECURITY', phone_number='+919876500012')
        OrganisationMembership.objects.create(user=sec_a_rejected, organisation=self.org_a, role='SECURITY', status='REJECTED')

        sec_a_removed = User.objects.create_user(username='sec_a_removed', password='Password123!', first_name='Removed', last_name='Officer')
        UserProfile.objects.create(user=sec_a_removed, organisation=self.org_a, role='SECURITY', phone_number='+919876500013')
        # Note: no OrganisationMembership for sec_a_removed

        # Informational distance markers (distance is displayed only, never used for dispatch routing)
        LiveLocationMarker.objects.create(
            organisation=self.org_a, user=self.sec_a, marker_type='SECURITY',
            label='Patrol Near', latitude=10.9366, longitude=76.7444, is_active=True
        )
        LiveLocationMarker.objects.create(
            organisation=self.org_a, user=sec_a_far, marker_type='SECURITY',
            label='Patrol Far', latitude=10.9415, longitude=76.7470, is_active=True
        )
        # Org B officer at exact student coords: MUST NEVER be included
        LiveLocationMarker.objects.create(
            organisation=self.org_b, user=self.sec_b, marker_type='SECURITY',
            label='Org B Officer', latitude=10.9362, longitude=76.7441, is_active=True
        )

        # Informational ranking still works for display
        ranked = find_nearest_security_officers(self.org_a, 10.9362, 76.7441, now=now)
        self.assertEqual([o['username'] for o in ranked], ['sec_karunya', 'sec_a_far'])
        self.assertLess(ranked[0]['distance_meters'], ranked[1]['distance_meters'])

        # 1. Trigger SOS -> immediately notifies ALL approved SECURITY + ORG_ADMIN in Org A
        sos_res = self.client_a_stu.post(reverse('sos-trigger'), {
            'latitude': 10.9362, 'longitude': 76.7441
        }, format='json')
        self.assertEqual(sos_res.status_code, 201)
        alert = SOSAlert.objects.get(pk=sos_res.data['id'])

        # No nearest-officer auto-assignment before an officer accepts
        self.assertIsNone(alert.assigned_officer_id)
        self.assertEqual(alert.realert_count, 0)
        self.assertFalse(alert.is_unacknowledged)

        round0_attempts = SOSNotificationAttempt.objects.filter(sos_alert=alert, escalation_level=0)
        round0_user_ids = set(round0_attempts.values_list('recipient_user_id', flat=True))
        expected_org_a_recipients = {self.sec_a.id, sec_a_far.id, sec_a_no_gps.id, self.admin_a.id}
        self.assertEqual(round0_user_ids, expected_org_a_recipients)
        self.assertNotIn(sec_a_pending.id, round0_user_ids)
        self.assertNotIn(sec_a_rejected.id, round0_user_ids)
        self.assertNotIn(sec_a_removed.id, round0_user_ids)
        self.assertNotIn(self.stu_a.id, round0_user_ids)
        self.assertNotIn(self.sec_b.id, round0_user_ids)
        self.assertNotIn(self.admin_b.id, round0_user_ids)

        # Every notification created must be logged in AuditLog
        self.assertEqual(
            AuditLog.objects.filter(organisation=self.org_a, action='SOS_NOTIFICATION_SENT', target_id=str(alert.id)).count(),
            len(expected_org_a_recipients),
        )

        # 2. Before 2 minutes (+60s) -> no re-alert, not marked unacknowledged
        early = run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=60))
        self.assertEqual(early['realerted'], 0)
        self.assertEqual(early['notifications_sent'], 0)
        alert.refresh_from_db()
        self.assertFalse(alert.is_unacknowledged)
        self.assertEqual(alert.realert_count, 0)

        # 3. At +125s -> Re-alert #1 notifies all approved officers + admin, sets is_unacknowledged=True
        r1 = run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=125))
        self.assertEqual(r1['realerted'], 1)
        self.assertEqual(r1['notifications_sent'], len(expected_org_a_recipients))
        alert.refresh_from_db()
        self.assertTrue(alert.is_unacknowledged)
        self.assertEqual(alert.realert_count, 1)
        self.assertEqual(
            set(SOSNotificationAttempt.objects.filter(sos_alert=alert, escalation_level=1).values_list('recipient_user_id', flat=True)),
            expected_org_a_recipients,
        )
        self.assertEqual(
            AuditLog.objects.filter(organisation=self.org_a, action='SOS_REALERT_NOTIFICATION_SENT', target_id=str(alert.id)).count(),
            len(expected_org_a_recipients),
        )

        # Running twice immediately must not duplicate re-alerts
        dup = run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=130))
        self.assertEqual(dup['realerted'], 0)
        self.assertEqual(dup['notifications_sent'], 0)

        # 4. At +250s -> Re-alert #2; at +375s -> Re-alert #3
        r2 = run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=250))
        self.assertEqual(r2['realerted'], 1)
        r3 = run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=375))
        self.assertEqual(r3['realerted'], 1)
        alert.refresh_from_db()
        self.assertEqual(alert.realert_count, 3)

        # 5. Max 3 re-alerts -> at +500s, 0 further re-alerts sent
        r4 = run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=500))
        self.assertEqual(r4['realerted'], 0)
        self.assertEqual(r4['notifications_sent'], 0)

        # Accepting clears is_unacknowledged and stops re-alerts
        ack_res = self.client_a_sec.post(reverse('sos-resolve', args=[alert.id]), {'action': 'ACKNOWLEDGE'}, format='json')
        self.assertEqual(ack_res.status_code, 200)
        alert.refresh_from_db()
        self.assertFalse(alert.is_unacknowledged)
        self.assertEqual(alert.assigned_officer_id, self.sec_a.id)

        # 6. Fresh SOS stopped by ACKNOWLEDGE, CANCEL (by student), and FALSE_ALARM
        for action_client, action_name, expected_status in [
            (self.client_a_sec, 'ACKNOWLEDGE', 'ACKNOWLEDGED'),
            (self.client_a_stu, 'CANCEL', 'CANCELLED'),
            (self.client_a_sec, 'FALSE_ALARM', 'FALSE_ALARM'),
        ]:
            s_res = self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json')
            self.assertEqual(s_res.status_code, 201)
            sid = s_res.data['id']
            act_res = action_client.post(reverse('sos-resolve', args=[sid]), {'action': action_name}, format='json')
            self.assertEqual(act_res.status_code, 200)
            s_obj = SOSAlert.objects.get(pk=sid)
            self.assertEqual(s_obj.status, expected_status)
            self.assertFalse(s_obj.is_unacknowledged)
            after_stop = run_sos_escalation_cycle(now=s_obj.triggered_at + timedelta(seconds=300))
            self.assertEqual(after_stop['realerted'], 0)
            s_obj.refresh_from_db()
            self.assertEqual(s_obj.realert_count, 0)

    def test_admin_setup_creates_org_and_admin_while_student_and_security_blocked(self):
        # Student & Security accounts CANNOT create an organisation or admin account
        stu_attempt = self.client_a_stu.post(reverse('organisations-setup'), {
            'org_name': 'Rogue Org', 'username': 'rogue_admin', 'password': 'StrongPassword123!'
        }, format='json')
        self.assertEqual(stu_attempt.status_code, 403)

        sec_attempt = self.client_a_sec.post(reverse('organisations-setup'), {
            'org_name': 'Rogue Sec Org', 'username': 'rogue_sec_admin', 'password': 'StrongPassword123!'
        }, format='json')
        self.assertEqual(sec_attempt.status_code, 403)

        self.assertEqual(self.client_a_stu.post(reverse('organisations-list-create'), {'name': 'Rogue 2'}, format='json').status_code, 403)
        self.assertEqual(self.client_a_sec.post(reverse('organisations-list-create'), {'name': 'Rogue 3'}, format='json').status_code, 403)

        # Unauthenticated first admin creates org + own ORG_ADMIN credentials atomically
        new_client = APIClient()
        setup_res = new_client.post(reverse('organisations-setup'), {
            'org_name': 'Greenfield Campus',
            'organisation_type': 'COLLEGE',
            'full_name': 'Dr. Meera Nair',
            'username': 'greenfield_admin',
            'password': 'StrongPassword123!',
            'confirm_password': 'StrongPassword123!',
            'contact_email': 'admin@greenfield.edu',
        }, format='json')
        self.assertEqual(setup_res.status_code, 201)
        self.assertTrue(setup_res.data['authenticated'])
        self.assertEqual(setup_res.data['role'], 'ORG_ADMIN')
        self.assertTrue(setup_res.data['is_org_admin'])
        org_c_id = setup_res.data['organisation']['id']

        # Both Student & Security joining links were created automatically
        links_res = new_client.get(reverse('organisation-join-links', args=[org_c_id]))
        self.assertEqual(links_res.status_code, 200)
        self.assertEqual(links_res.data['student_link']['role'], 'STUDENT')
        self.assertEqual(links_res.data['security_link']['role'], 'SECURITY')

        # Isolated from Org A and Org B
        self.assertEqual(self.client_a_admin.get(reverse('organisation-members', args=[org_c_id])).status_code, 403)

    def test_three_portal_login_role_separation(self):
        # Student cannot log into Security or Org Admin portal
        self.assertEqual(APIClient().post(reverse('auth-login'), {'username': 'stu_alpha', 'password': 'SafePassword123', 'portal': 'security'}, format='json').status_code, 403)
        self.assertEqual(APIClient().post(reverse('auth-login'), {'username': 'stu_alpha', 'password': 'SafePassword123', 'portal': 'orgadmin'}, format='json').status_code, 403)
        stu_ok = APIClient().post(reverse('auth-login'), {'username': 'stu_alpha', 'password': 'SafePassword123', 'portal': 'student'}, format='json')
        self.assertEqual(stu_ok.status_code, 200)
        self.assertEqual(stu_ok.data['role'], 'STUDENT')

        # Security cannot log into Student or Org Admin portal
        self.assertEqual(APIClient().post(reverse('auth-login'), {'username': 'sec_karunya', 'password': 'Password123!', 'portal': 'student'}, format='json').status_code, 403)
        self.assertEqual(APIClient().post(reverse('auth-login'), {'username': 'sec_karunya', 'password': 'Password123!', 'portal': 'orgadmin'}, format='json').status_code, 403)
        sec_ok = APIClient().post(reverse('auth-login'), {'username': 'sec_karunya', 'password': 'Password123!', 'portal': 'security'}, format='json')
        self.assertEqual(sec_ok.status_code, 200)
        self.assertEqual(sec_ok.data['role'], 'SECURITY')

        # Org Admin cannot log into Student or Security portal
        self.assertEqual(APIClient().post(reverse('auth-login'), {'username': 'admin_karunya', 'password': 'Password123!', 'portal': 'student'}, format='json').status_code, 403)
        self.assertEqual(APIClient().post(reverse('auth-login'), {'username': 'admin_karunya', 'password': 'Password123!', 'portal': 'security'}, format='json').status_code, 403)
        adm_ok = APIClient().post(reverse('auth-login'), {'username': 'admin_karunya', 'password': 'Password123!', 'portal': 'orgadmin'}, format='json')
        self.assertEqual(adm_ok.status_code, 200)
        self.assertTrue(adm_ok.data['is_org_admin'])

    def test_joining_links_role_lock_pending_approval_and_regeneration(self):
        links_a = self.client_a_admin.get(reverse('organisation-join-links', args=[self.org_a.id])).data
        stu_tok = links_a['student_link']['token']
        sec_tok = links_a['security_link']['token']

        # Admin cannot generate ORG_ADMIN link
        self.assertEqual(
            self.client_a_admin.post(reverse('organisation-join-links', args=[self.org_a.id]), {'role': 'ORG_ADMIN'}, format='json').status_code,
            400
        )

        # User cannot override role or organisation via student link
        tamper_res = APIClient().post(reverse('join-link-submit', args=[stu_tok]), {
            'mode': 'register',
            'username': 'tamper_user',
            'password': 'SafePassword123!',
            'role': 'SECURITY',
        }, format='json')
        self.assertEqual(tamper_res.status_code, 400)

        # Registering via Student link creates PENDING membership in Org A only
        cand_client = APIClient()
        sub_res = cand_client.post(reverse('join-link-submit', args=[stu_tok]), {
            'mode': 'register',
            'username': 'pending_stu_1',
            'password': 'SafePassword123!',
            'full_name': 'Pending Student',
        }, format='json')
        self.assertEqual(sub_res.status_code, 201)
        self.assertTrue(sub_res.data['requires_approval'])
        self.assertEqual(sub_res.data['membership']['role'], 'STUDENT')
        self.assertEqual(sub_res.data['membership']['status'], 'PENDING')
        self.assertEqual(sub_res.data['membership']['organisation'], self.org_a.id)
        pending_mem_id = sub_res.data['membership']['id']

        # Nothing works while PENDING
        for url in [
            reverse('incidents-list-create'),
            reverse('campus-map-data'),
            reverse('analytics-summary'),
            reverse('emergency-contacts'),
            reverse('zones-list-create'),
        ]:
            self.assertEqual(cand_client.get(url).status_code, 403, f"Pending user accessed {url}")
        self.assertEqual(cand_client.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json').status_code, 403)

        # Regenerating Security link invalidates the old Security link immediately
        regen = self.client_a_admin.post(reverse('organisation-join-links', args=[self.org_a.id]), {'role': 'SECURITY'}, format='json')
        self.assertEqual(regen.status_code, 201)
        new_sec_tok = regen.data['security_link']['token']
        self.assertNotEqual(new_sec_tok, sec_tok)
        self.assertEqual(self.anon_client.get(reverse('join-link-detail', args=[sec_tok])).status_code, 404)
        self.assertEqual(self.anon_client.get(reverse('join-link-detail', args=[new_sec_tok])).status_code, 200)

        # Org B Admin cannot see or approve Org A's pending request
        self.assertEqual(self.client_b_admin.get(reverse('organisation-members', args=[self.org_a.id])).status_code, 403)
        self.assertEqual(
            self.client_b_admin.post(reverse('organisation-member-action', args=[self.org_a.id, pending_mem_id]), {'action': 'APPROVE'}, format='json').status_code,
            403
        )

        # Admin A approves -> now student endpoints work cleanly (and Security endpoint stays 403)
        self.assertEqual(
            self.client_a_admin.post(reverse('organisation-member-action', args=[self.org_a.id, pending_mem_id]), {'action': 'APPROVE'}, format='json').status_code,
            200
        )
        self.assertEqual(cand_client.get(reverse('incidents-list-create')).status_code, 200)
        self.assertEqual(cand_client.get(reverse('sos-active-list')).status_code, 403)

    def test_member_removal_revokes_sessions_tokens_and_stops_notifications(self):
        # Create a Security Officer who logs in via real session + obtains DRF API token
        sec_temp = User.objects.create_user(username='sec_removable', password='Password123!', first_name='Temp', last_name='Officer')
        UserProfile.objects.create(user=sec_temp, organisation=self.org_a, role='SECURITY', phone_number='+919876501111')
        sec_mem = OrganisationMembership.objects.create(user=sec_temp, organisation=self.org_a, role='SECURITY', status='APPROVED')

        session_client = APIClient()
        login_res = session_client.post(reverse('auth-login'), {'username': 'sec_removable', 'password': 'Password123!', 'portal': 'security'}, format='json')
        self.assertEqual(login_res.status_code, 200)
        api_token = login_res.data['api_token']

        token_client = APIClient()
        token_client.credentials(HTTP_AUTHORIZATION=f'Token {api_token}')

        # Both session client and token client work before removal
        self.assertEqual(session_client.get(reverse('sos-active-list')).status_code, 200)
        self.assertEqual(token_client.get(reverse('sos-active-list')).status_code, 200)

        # Admin A views security officers and removes sec_removable
        sec_list = self.client_a_admin.get(reverse('organisation-members', args=[self.org_a.id]) + '?role=SECURITY').json()
        self.assertTrue(any(m['username'] == 'sec_removable' for m in sec_list))
        rm_res = self.client_a_admin.post(reverse('organisation-member-action', args=[self.org_a.id, sec_mem.id]), {'action': 'REMOVE'}, format='json')
        self.assertEqual(rm_res.status_code, 200)

        # Immediately after removal: both active session AND API token fail with 401
        self.assertEqual(session_client.get(reverse('sos-active-list')).status_code, 401)
        self.assertEqual(token_client.get(reverse('sos-active-list')).status_code, 401)
        self.assertFalse(session_client.get(reverse('auth-me')).data['authenticated'])

        # New SOS triggers ZERO notifications for removed officer
        sos_res = self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json')
        self.assertEqual(sos_res.status_code, 201)
        notified_ids = set(SOSNotificationAttempt.objects.filter(sos_alert_id=sos_res.data['id']).values_list('recipient_user_id', flat=True))
        self.assertNotIn(sec_temp.id, notified_ids)
        self.assertIn(self.sec_a.id, notified_ids)

    def test_dev_mode_bar_hidden_when_debug_false(self):
        with override_settings(DEBUG=False):
            html_res = self.anon_client.get(reverse('frontend-home'))
            self.assertEqual(html_res.status_code, 200)
            self.assertNotIn(b'id="devQuickTestBar"', html_res.content)
            self.assertFalse(self.anon_client.get(reverse('auth-me')).data['dev_mode'])
        with override_settings(DEBUG=True):
            html_res = self.anon_client.get(reverse('frontend-home'))
            self.assertEqual(html_res.status_code, 200)
            self.assertNotIn(b'id="devQuickTestBar"', html_res.content)
            self.assertTrue(self.anon_client.get(reverse('auth-me')).data['dev_mode'])

    def test_notifications_recipients_isolation_mark_read_and_details(self):
        # Attach distinct profile photo on student & pending/rejected/cross-org users must get 0 notifications
        prof_a = UserProfile.objects.get(user=self.stu_a)
        prof_a.profile_photo.save('stu_avatar.png', SimpleUploadedFile('stu_avatar.png', self._make_png_bytes((16, 185, 129)), content_type='image/png'), save=True)

        pend_sec = User.objects.create_user(username='sec_pending_notif', password='Password123!')
        OrganisationMembership.objects.create(user=pend_sec, organisation=self.org_a, role='SECURITY', status='PENDING')
        pend_client = APIClient()
        pend_client.force_authenticate(user=pend_sec)

        rej_sec = User.objects.create_user(username='sec_rejected_notif', password='Password123!')
        OrganisationMembership.objects.create(user=rej_sec, organisation=self.org_a, role='SECURITY', status='REJECTED')

        ev_file = SimpleUploadedFile('sos_scene.png', self._make_png_bytes((220, 38, 38)), content_type='image/png')
        sos_res = self.client_a_stu.post(reverse('sos-trigger'), {
            'latitude': 10.9362,
            'longitude': 76.7441,
            'description': 'Medical emergency near main block',
            'image_evidence': ev_file,
        }, format='multipart')
        self.assertEqual(sos_res.status_code, 201)
        sos_id = sos_res.data['id']
        alert = SOSAlert.objects.get(pk=sos_id)

        try:
            # Verify recipients: approved sec_a + admin_a only; NEVER pending, rejected, or Org B
            notif_users = set(Notification.objects.filter(sos_alert=alert, notification_type='SOS_NEW').values_list('recipient_id', flat=True))
            self.assertEqual(notif_users, {self.sec_a.id, self.admin_a.id})
            self.assertNotIn(pend_sec.id, notif_users)
            self.assertNotIn(rej_sec.id, notif_users)
            self.assertNotIn(self.sec_b.id, notif_users)
            self.assertNotIn(self.admin_b.id, notif_users)

            # Pending user cannot access notifications API
            self.assertEqual(pend_client.get(reverse('notifications-list')).status_code, 403)

            # Security B sees zero notifications in Org B
            self.assertEqual(self.client_b_sec.get(reverse('notifications-unread-count')).data['unread_count'], 0)

            # Re-alert creates SOS_REALERT notification for approved Org A officers + admin
            run_sos_escalation_cycle(now=alert.triggered_at + timedelta(seconds=125))
            self.assertEqual(
                set(Notification.objects.filter(sos_alert=alert, notification_type='SOS_REALERT').values_list('recipient_id', flat=True)),
                {self.sec_a.id, self.admin_a.id}
            )

            # Security A lists paginated notifications and verifies rich separate details
            list_res = self.client_a_sec.get(reverse('notifications-list') + '?page=1&page_size=1')
            self.assertEqual(list_res.status_code, 200)
            self.assertEqual(len(list_res.data['results']), 1)
            self.assertEqual(list_res.data['count'], 2)
            self.assertEqual(list_res.data['unread_count'], 2)

            top_notif = list_res.data['results'][0]
            details = top_notif['sos_details']
            self.assertEqual(details['description'], 'Medical emergency near main block')
            self.assertEqual(details['status_display'], 'Submitted')
            self.assertEqual(details['student_profile_photo'], f'/api/profiles/{self.stu_a.id}/photo/')
            self.assertEqual(details['evidence_photo'], f'/api/sos/{sos_id}/evidence/')
            self.assertNotEqual(details['student_profile_photo'], details['evidence_photo'])

            # Profile photo endpoint enforces org isolation
            self.assertEqual(self.client_a_sec.get(details['student_profile_photo']).status_code, 200)
            self.assertEqual(self.client_b_sec.get(details['student_profile_photo']).status_code, 404)

            # Cross-org or other-user mark-as-read is blocked (404)
            self.assertEqual(self.client_b_sec.post(reverse('notification-mark-read', args=[top_notif['id']])).status_code, 404)
            self.assertEqual(self.client_a_admin.post(reverse('notification-mark-read', args=[top_notif['id']])).status_code, 404)

            # Owner marks one read, then marks all read
            read_one = self.client_a_sec.post(reverse('notification-mark-read', args=[top_notif['id']]))
            self.assertEqual(read_one.status_code, 200)
            self.assertIsNotNone(read_one.data['notification']['read_at'])
            self.assertEqual(read_one.data['unread_count'], 1)

            read_all = self.client_a_sec.post(reverse('notifications-mark-all-read'))
            self.assertEqual(read_all.status_code, 200)
            self.assertEqual(read_all.data['unread_count'], 0)
        finally:
            if prof_a.profile_photo:
                prof_a.profile_photo.delete(save=False)
            if alert.image_evidence:
                alert.image_evidence.delete(save=False)

    def test_multi_officer_accept_dispatch_resolve_cancel_and_gps_stop(self):
        sec_a_2 = User.objects.create_user(username='sec_a_second', password='Password123!', first_name='Second', last_name='Officer')
        UserProfile.objects.create(user=sec_a_2, organisation=self.org_a, role='SECURITY')
        OrganisationMembership.objects.create(user=sec_a_2, organisation=self.org_a, role='SECURITY', status='APPROVED')
        client_a_sec2 = APIClient()
        client_a_sec2.force_authenticate(user=sec_a_2)

        # Student activates GPS marker & triggers SOS
        self.client_a_stu.post(reverse('map-markers'), {
            'marker_type': 'STUDENT', 'latitude': 10.9364, 'longitude': 76.7443, 'replace_own': True
        }, format='json')
        sos_res = self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9364, 'longitude': 76.7443}, format='json')
        self.assertEqual(sos_res.status_code, 201)
        self.assertEqual(sos_res.data['status_display'], 'Submitted')
        sos_id = sos_res.data['id']

        # Officer 1 and Officer 2 BOTH accept the same SOS
        ack1 = self.client_a_sec.post(reverse('sos-resolve', args=[sos_id]), {'action': 'ACKNOWLEDGE'}, format='json')
        self.assertEqual(ack1.status_code, 200)
        self.assertEqual(ack1.data['status_display'], 'Accepted')

        ack2 = client_a_sec2.post(reverse('sos-resolve', args=[sos_id]), {'action': 'ACKNOWLEDGE'}, format='json')
        self.assertEqual(ack2.status_code, 200)
        self.assertEqual(len(ack2.data['officer_responses']), 2)

        # Officer 2 marks En Route -> officer_responses tracks individual statuses cleanly
        disp2 = client_a_sec2.post(reverse('sos-resolve', args=[sos_id]), {'action': 'DISPATCH'}, format='json')
        self.assertEqual(disp2.status_code, 200)
        self.assertEqual(disp2.data['status_display'], 'En Route')
        statuses_by_officer = {r['officer']: r['status'] for r in disp2.data['officer_responses']}
        self.assertEqual(statuses_by_officer[self.sec_a.id], 'ACCEPTED')
        self.assertEqual(statuses_by_officer[sec_a_2.id], 'EN_ROUTE')

        # Student received SOS_ACCEPTED and SOS_EN_ROUTE notifications
        stu_types = set(Notification.objects.filter(recipient=self.stu_a, sos_alert_id=sos_id).values_list('notification_type', flat=True))
        self.assertIn('SOS_ACCEPTED', stu_types)
        self.assertIn('SOS_EN_ROUTE', stu_types)

        # Admin SOS overview shows all SOS + officer activity (isolated from Org B and non-admins)
        self.assertEqual(self.client_b_admin.get(reverse('organisation-sos-overview', args=[self.org_a.id])).status_code, 403)
        self.assertEqual(self.client_a_sec.get(reverse('organisation-sos-overview', args=[self.org_a.id])).status_code, 403)
        ov_res = self.client_a_admin.get(reverse('organisation-sos-overview', args=[self.org_a.id]))
        self.assertEqual(ov_res.status_code, 200)
        self.assertTrue(any(a['id'] == sos_id for a in ov_res.data['alerts']))
        self.assertEqual(len(ov_res.data['officer_activity']), 2)

        # Student cancels active SOS ("Cancel - I'm safe") -> status Cancelled & live GPS marker deactivated
        cancel_res = self.client_a_stu.post(reverse('sos-resolve', args=[sos_id]), {'action': 'CANCEL'}, format='json')
        self.assertEqual(cancel_res.status_code, 200)
        self.assertEqual(cancel_res.data['status'], 'CANCELLED')
        self.assertEqual(cancel_res.data['status_display'], 'Cancelled')
        self.assertFalse(cancel_res.data['is_active'])
        self.assertFalse(LiveLocationMarker.objects.filter(organisation=self.org_a, user=self.stu_a, marker_type='STUDENT', is_active=True).exists())
        self.assertTrue(Notification.objects.filter(recipient=self.sec_a, sos_alert_id=sos_id, notification_type='SOS_CANCELLED').exists())

    @override_settings(SOS_RATE_LIMIT_MAX=3, SOS_RATE_LIMIT_WINDOW_SECONDS=300)
    def test_sos_rate_limit_and_campus_emergency_phone(self):
        # Admin sets campus emergency phone in organisation settings
        patch_res = self.client_a_admin.patch(
            reverse('organisation-detail', args=[self.org_a.id]),
            {'campus_emergency_phone': '+91 422 261 4999'},
            format='json',
        )
        self.assertEqual(patch_res.status_code, 200)
        me_res = self.client_a_stu.get(reverse('auth-me'))
        self.assertEqual(me_res.data['organisation']['campus_emergency_phone'], '+91 422 261 4999')

        # First 3 SOS alerts succeed; 4th hits per-student rate limit (429), while Org B student is unaffected
        for _ in range(3):
            ok = self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json')
            self.assertEqual(ok.status_code, 201)

        blocked = self.client_a_stu.post(reverse('sos-trigger'), {'latitude': 10.9362, 'longitude': 76.7441}, format='json')
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(blocked.data['code'], 'SOS_RATE_LIMITED')

        org_b_ok = self.client_b_stu.post(reverse('sos-trigger'), {'latitude': 11.0247, 'longitude': 77.0028}, format='json')
        self.assertEqual(org_b_ok.status_code, 201)

    def test_profile_photo_upload_validation_access_control_and_removal(self):
        # 1. Invalid file upload is rejected by Pillow/MIME validation
        bad_file = SimpleUploadedFile('not_an_image.png', b'not-valid-image-bytes', content_type='image/png')
        bad_res = self.client_a_stu.post(reverse('my-profile-photo'), {'profile_photo': bad_file}, format='multipart')
        self.assertEqual(bad_res.status_code, 400)

        # 2. Valid PNG profile photo upload succeeds for Student A
        buf = io.BytesIO()
        Image.new('RGB', (48, 48), color=(37, 99, 235)).save(buf, format='PNG')
        buf.seek(0)
        valid_photo = SimpleUploadedFile('avatar.png', buf.read(), content_type='image/png')
        up_res = self.client_a_stu.post(reverse('my-profile-photo'), {'profile_photo': valid_photo}, format='multipart')
        self.assertEqual(up_res.status_code, 200)
        photo_url = up_res.data['profile_photo']
        self.assertEqual(photo_url, reverse('protected-profile-photo', args=[self.stu_a.id]))

        # Auth payload reflects profile_photo
        me_res = self.client_a_stu.get(reverse('auth-me'))
        self.assertEqual(me_res.status_code, 200)
        self.assertEqual(me_res.data['profile_photo'], photo_url)

        # 3. SOS alert carries student_profile_photo separately from image_evidence
        sos_buf = io.BytesIO()
        Image.new('RGB', (32, 32), color=(220, 38, 38)).save(sos_buf, format='PNG')
        sos_buf.seek(0)
        sos_img = SimpleUploadedFile('sos_scene.png', sos_buf.read(), content_type='image/png')
        sos_res = self.client_a_stu.post(
            reverse('sos-trigger'),
            {'latitude': 10.9362, 'longitude': 76.7441, 'message': 'Need help near gate', 'image_evidence': sos_img},
            format='multipart',
        )
        self.assertEqual(sos_res.status_code, 201)
        self.assertEqual(sos_res.data['student_profile_photo'], photo_url)
        self.assertIsNotNone(sos_res.data['image_evidence'])
        self.assertNotEqual(sos_res.data['student_profile_photo'], sos_res.data['image_evidence'])

        # 4. Org isolation on protected profile photo endpoint
        self.assertEqual(self.client_a_stu.get(photo_url).status_code, 200)
        self.assertEqual(self.client_a_sec.get(photo_url).status_code, 200)
        self.assertEqual(self.client_a_admin.get(photo_url).status_code, 200)
        self.assertIn(self.client_b_sec.get(photo_url).status_code, (403, 404))
        self.assertIn(self.client_b_admin.get(photo_url).status_code, (403, 404))
        self.assertEqual(self.anon_client.get(photo_url).status_code, 401)

        # 5. Removing profile photo clears it
        del_res = self.client_a_stu.delete(reverse('my-profile-photo'))
        self.assertEqual(del_res.status_code, 200)
        self.assertIsNone(del_res.data['profile_photo'])
        self.assertEqual(self.client_a_sec.get(photo_url).status_code, 404)

    def test_ai_and_analytics_hidden_by_default_and_no_seeded_names_when_debug_false(self):
        with override_settings(DEBUG=False, SHOW_AI_AND_ANALYTICS_UI=False, ALLOWED_HOSTS=['testserver', 'localhost']):
            home_res = self.anon_client.get(reverse('frontend-home'))
            self.assertEqual(home_res.status_code, 200)
            html = home_res.content.decode('utf-8')
            for hidden_id in ('navTabAnalytics', 'view-analytics', 'aiLivePreviewBadge', 'inspectorRiskLevel', 'simHourSlider', 'devQuickTestBar'):
                self.assertNotIn(hidden_id, html)
            for seeded_name in ('Karunya', 'PSG', 'karunya_admin', 'psg_student', 'Priya Sharma'):
                self.assertNotIn(seeded_name, html)

            me_res = self.client_a_stu.get(reverse('auth-me'))
            self.assertEqual(me_res.status_code, 200)
            self.assertFalse(me_res.data['show_ai_ui'])
            self.assertFalse(me_res.data['dev_mode'])

            seed_res = self.client_a_admin.post(reverse('seed-demo-data'))
            self.assertEqual(seed_res.status_code, 404)

        with override_settings(SHOW_AI_AND_ANALYTICS_UI=True):
            home_ai_res = self.anon_client.get(reverse('frontend-home'))
            self.assertEqual(home_ai_res.status_code, 200)
            ai_html = home_ai_res.content.decode('utf-8')
            for visible_id in ('navTabAnalytics', 'view-analytics', 'aiLivePreviewBadge', 'inspectorRiskLevel'):
                self.assertIn(visible_id, ai_html)

    def test_pwa_service_worker_and_org_logo_available_when_debug_false(self):
        with override_settings(DEBUG=False, ALLOWED_HOSTS=['testserver', 'localhost']):
            sw_res = self.anon_client.get(reverse('pwa-service-worker'))
            self.assertEqual(sw_res.status_code, 200)
            sw_js = sw_res.content.decode('utf-8')
            self.assertIn("url.pathname.startsWith('/api/')", sw_js)
            self.assertIn("url.pathname.startsWith('/media/')", sw_js)

            # Upload org logo and verify /media/organisations/... serves even when DEBUG=False
            logo_buf = io.BytesIO()
            Image.new('RGB', (40, 40), color=(16, 185, 129)).save(logo_buf, format='PNG')
            logo_buf.seek(0)
            logo_file = SimpleUploadedFile('logo.png', logo_buf.read(), content_type='image/png')
            patch_res = self.client_a_admin.patch(
                reverse('organisation-detail', args=[self.org_a.id]),
                {'logo': logo_file},
                format='multipart',
            )
            self.assertEqual(patch_res.status_code, 200)
            from urllib.parse import urlparse
            logo_url = patch_res.data['logo']
            logo_path = urlparse(logo_url).path
            self.assertTrue(logo_path.startswith('/media/organisations/'))
            self.assertEqual(self.anon_client.get(logo_path).status_code, 200)

    def test_ml_predictor_fails_safely_on_load_or_predict_error(self):
        import builtins
        from unittest.mock import patch
        from safety_api.ml import predictor

        # Reset cached models temporarily and simulate missing optional ML packages (joblib/pandas/sklearn)
        orig_models = (predictor._CATEGORY_MODEL, predictor._SEVERITY_MODEL, predictor._HOTSPOT_MODEL)
        orig_import = builtins.__import__

        def _block_ml_imports(name, *args, **kwargs):
            if name.split('.')[0] in ('joblib', 'pandas', 'numpy', 'scipy', 'sklearn'):
                raise ModuleNotFoundError(f"No module named '{name}'")
            return orig_import(name, *args, **kwargs)

        predictor._CATEGORY_MODEL = None
        predictor._SEVERITY_MODEL = None
        predictor._HOTSPOT_MODEL = None
        try:
            with patch('builtins.__import__', side_effect=_block_ml_imports):
                cls_res = classify_incident_text('Smoke and fire near hostel block')
                self.assertEqual(cls_res['predicted_category'], 'FIRE')
                self.assertEqual(cls_res['predicted_severity'], 'CRITICAL')
                self.assertEqual(cls_res.get('status'), 'fallback')

                risk_res = predict_zone_risk('ZONE_BACK_GATE', hour=22)
                self.assertIn(risk_res['risk_level'], ('LOW', 'MEDIUM', 'HIGH'))
                self.assertGreaterEqual(risk_res['risk_score'], 5.0)
        finally:
            predictor._CATEGORY_MODEL, predictor._SEVERITY_MODEL, predictor._HOTSPOT_MODEL = orig_models

    def test_guided_sos_category_description_optional_gps_and_simplified_ui(self):
        # 1. Guided SOS with category, description, and GPS denied (no latitude/longitude) succeeds (201)
        sos_no_gps = self.client_a_stu.post(
            reverse('sos-trigger'),
            {
                'category': 'HARASSMENT',
                'description': 'Followed near the library exit',
            },
            format='json',
        )
        self.assertEqual(sos_no_gps.status_code, 201)
        self.assertEqual(sos_no_gps.data['category'], 'HARASSMENT')
        self.assertEqual(sos_no_gps.data['category_display'], 'Threat or harassment')
        self.assertEqual(sos_no_gps.data['notes'], 'Followed near the library exit')
        self.assertIsNone(sos_no_gps.data['latitude'])
        self.assertIsNone(sos_no_gps.data['longitude'])
        sos_id = sos_no_gps.data['id']

        # 2. Officers & Admin receive category + description in active list, notification details & overview
        sec_active = self.client_a_sec.get(reverse('sos-active-list')).json()
        matched_sec = next(x for x in sec_active if x['id'] == sos_id)
        self.assertEqual(matched_sec['category'], 'HARASSMENT')
        self.assertEqual(matched_sec['category_display'], 'Threat or harassment')
        self.assertEqual(matched_sec['notes'], 'Followed near the library exit')

        sec_notifs = self.client_a_sec.get(reverse('notifications-list')).json()['results']
        notif = next(n for n in sec_notifs if n['sos_alert'] == sos_id)
        self.assertEqual(notif['sos_details']['category_display'], 'Threat or harassment')
        self.assertEqual(notif['sos_details']['description'], 'Followed near the library exit')

        admin_overview = self.client_a_admin.get(reverse('organisation-sos-overview', args=[self.org_a.id])).json()
        matched_admin = next(x for x in admin_overview['alerts'] if x['id'] == sos_id)
        self.assertEqual(matched_admin['category_display'], 'Threat or harassment')
        self.assertEqual(matched_admin['notes'], 'Followed near the library exit')

        # 3. 2-minute re-alert cycle works cleanly when latitude/longitude are None
        alert_obj = SOSAlert.objects.get(pk=sos_id)
        SOSAlert.objects.filter(pk=sos_id).update(triggered_at=timezone.now() - timedelta(seconds=130))
        res_cycle = run_sos_escalation_cycle(now=timezone.now())
        self.assertEqual(res_cycle['realerted'], 1)
        alert_obj.refresh_from_db()
        self.assertEqual(alert_obj.realert_count, 1)

        # 4. Simplified landing page, Guided SOS UI, and updated cache-bust query strings
        home_html = self.anon_client.get(reverse('frontend-home')).content.decode('utf-8')
        for expected in (
            'Get Emergency Help',
            'guidedSosOverlay',
            'guidedSosStep1',
            'guidedSosStep2',
            'guidedSosStep3',
            'guidedSosStep4',
            'Medical emergency',
            'Threat or harassment',
            'Take or Choose Photo',
            'Send SOS',
            'Student Login',
            'Security Login',
            'Admin Login',
            'style.css?v=20261206plain',
            'app.js?v=20261206plain',
        ):
            self.assertIn(expected, home_html)
        for removed in ('sos-type-pill', 'Silent SOS', 'portal-feature-list', 'Protect Every Campus'):
            self.assertNotIn(removed, home_html)
        self.assertIn('Ask your admin to set the campus emergency number in Org Profile.', home_html)

    def test_guided_sos_payload_railway_csrf_missing_category_and_unapproved_student(self):
        from django.test import Client

        # 1. Reproduce Railway CSRF Origin failure when DEBUG=False and CSRF_TRUSTED_ORIGINS is empty
        with override_settings(
            DEBUG=False,
            ALLOWED_HOSTS=['example-railway.up.railway.app', 'testserver'],
            CSRF_TRUSTED_ORIGINS=[],
            SESSION_COOKIE_SECURE=True,
            CSRF_COOKIE_SECURE=True,
        ):
            csrf_client = Client(enforce_csrf_checks=True, HTTP_X_FORWARDED_PROTO='https')
            csrf_client.get(reverse('auth-me'), HTTP_HOST='example-railway.up.railway.app')
            pre_csrf = csrf_client.cookies['csrftoken'].value
            login_res = csrf_client.post(
                reverse('auth-login'),
                {'username': self.stu_a.username, 'password': 'SafePassword123', 'portal': 'student'},
                content_type='application/json',
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=pre_csrf,
            )
            self.assertEqual(login_res.status_code, 200)
            post_csrf = csrf_client.cookies['csrftoken'].value
            blocked_sos = csrf_client.post(
                reverse('sos-trigger'),
                {'latitude': '10.9362', 'longitude': '76.7441', 'category': 'MEDICAL', 'notes': 'Need help'},
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=post_csrf,
                HTTP_X_ORGANISATION_ID=str(self.org_a.id),
            )
            self.assertEqual(blocked_sos.status_code, 403)

        # 2. With CSRF origin trusted (as auto-added via RAILWAY_PUBLIC_DOMAIN), exact guided FormData succeeds (201)
        with override_settings(
            DEBUG=False,
            ALLOWED_HOSTS=['example-railway.up.railway.app', 'testserver'],
            CSRF_TRUSTED_ORIGINS=['https://example-railway.up.railway.app'],
            SESSION_COOKIE_SECURE=True,
            CSRF_COOKIE_SECURE=True,
        ):
            ok_client = Client(enforce_csrf_checks=True, HTTP_X_FORWARDED_PROTO='https')
            ok_client.get(reverse('auth-me'), HTTP_HOST='example-railway.up.railway.app')
            login_ok = ok_client.post(
                reverse('auth-login'),
                {'username': self.stu_a.username, 'password': 'SafePassword123', 'portal': 'student'},
                content_type='application/json',
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=ok_client.cookies['csrftoken'].value,
            )
            self.assertEqual(login_ok.status_code, 200)
            csrf_tok = ok_client.cookies['csrftoken'].value

            # Full payload with photo & long profile phone/name safely handled
            buf = io.BytesIO()
            Image.new('RGB', (24, 24), color=(220, 38, 38)).save(buf, format='PNG')
            buf.seek(0)
            photo = SimpleUploadedFile('sos_cam.png', buf.read(), content_type='image/png')
            res_full = ok_client.post(
                reverse('sos-trigger'),
                {
                    'latitude': '10.9362',
                    'longitude': '76.7441',
                    'category': 'MEDICAL',
                    'user_name': 'A' * 120,
                    'user_phone': '+91 98765 43210 ext 99999',
                    'notes': 'Student fainted in corridor',
                    'description': 'Student fainted in corridor',
                    'image_evidence': photo,
                },
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=csrf_tok,
                HTTP_X_ORGANISATION_ID=str(self.org_a.id),
            )
            self.assertEqual(res_full.status_code, 201)
            self.assertEqual(res_full.json()['category'], 'MEDICAL')
            self.assertIsNotNone(res_full.json()['image_evidence'])

            # Send without a photo
            res_no_photo = ok_client.post(
                reverse('sos-trigger'),
                {
                    'latitude': '10.9362',
                    'longitude': '76.7441',
                    'category': 'FIRE',
                    'user_name': 'Priya S',
                    'user_phone': '',
                    'notes': 'Smoke in lab',
                    'description': 'Smoke in lab',
                },
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=csrf_tok,
                HTTP_X_ORGANISATION_ID=str(self.org_a.id),
            )
            self.assertEqual(res_no_photo.status_code, 201)
            self.assertEqual(res_no_photo.json()['category'], 'FIRE')
            self.assertIsNone(res_no_photo.json()['image_evidence'])

            # Send with GPS denied (no coordinates)
            res_no_gps = ok_client.post(
                reverse('sos-trigger'),
                {
                    'category': 'ACCIDENT',
                    'user_name': 'Priya S',
                    'user_phone': '',
                    'notes': 'Fell on stairs',
                    'description': 'Fell on stairs',
                },
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=csrf_tok,
                HTTP_X_ORGANISATION_ID=str(self.org_a.id),
            )
            self.assertEqual(res_no_gps.status_code, 201)
            self.assertIsNone(res_no_gps.json()['latitude'])
            self.assertIsNone(res_no_gps.json()['longitude'])

            # Missing category defaults safely to OTHER; invalid category fails with 400
            res_missing_cat = ok_client.post(
                reverse('sos-trigger'),
                {
                    'latitude': '10.9362',
                    'longitude': '76.7441',
                    'notes': 'Need help urgently',
                    'description': 'Need help urgently',
                },
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=csrf_tok,
                HTTP_X_ORGANISATION_ID=str(self.org_a.id),
            )
            self.assertEqual(res_missing_cat.status_code, 201)
            self.assertEqual(res_missing_cat.json()['category'], 'OTHER')

            res_bad_cat = ok_client.post(
                reverse('sos-trigger'),
                {
                    'latitude': '10.9362',
                    'longitude': '76.7441',
                    'category': 'INVALID_CAT',
                    'notes': 'Need help',
                },
                HTTP_HOST='example-railway.up.railway.app',
                HTTP_ORIGIN='https://example-railway.up.railway.app',
                HTTP_X_CSRFTOKEN=csrf_tok,
                HTTP_X_ORGANISATION_ID=str(self.org_a.id),
            )
            self.assertEqual(res_bad_cat.status_code, 400)
            self.assertIn('category', res_bad_cat.json())

        # 3. Unapproved (PENDING) student gets 403 Forbidden
        pend_user = User.objects.create_user(username='pending_guided_stu', password='Password123!')
        OrganisationMembership.objects.create(user=pend_user, organisation=self.org_a, role='STUDENT', status='PENDING')
        pend_client = APIClient()
        pend_client.force_authenticate(user=pend_user)
        pend_res = pend_client.post(
            reverse('sos-trigger'),
            {'latitude': 10.9362, 'longitude': 76.7441, 'category': 'MEDICAL', 'notes': 'Need help'},
            format='multipart',
        )
        self.assertEqual(pend_res.status_code, 403)

    def test_logging_config_routes_django_and_safety_api_errors_to_stderr(self):
        from django.conf import settings

        logging_cfg = getattr(settings, 'LOGGING', {})
        self.assertIn('console', logging_cfg.get('handlers', {}))
        console_handler = logging_cfg['handlers']['console']
        self.assertEqual(console_handler.get('stream'), 'ext://sys.stderr')
        self.assertEqual(console_handler.get('level'), 'ERROR')
        self.assertFalse(console_handler.get('filters'))

        for logger_name in ('django', 'django.request', 'safety_api'):
            cfg = logging_cfg.get('loggers', {}).get(logger_name, {})
            self.assertEqual(cfg.get('level'), 'ERROR')
            self.assertIn('console', cfg.get('handlers', []))

        with override_settings(DEBUG=False):
            with self.assertLogs('safety_api', level='ERROR') as cm:
                try:
                    raise ValueError('Simulated production stderr failure')
                except ValueError:
                    logging.getLogger('safety_api.views').exception('Production traceback test')
            joined = '\n'.join(cm.output)
            self.assertIn('Production traceback test', joined)
            self.assertIn('ValueError: Simulated production stderr failure', joined)

    def test_sos_create_exception_logs_context_without_secrets_and_returns_500(self):
        buf = io.BytesIO()
        Image.new('RGB', (16, 16), color=(220, 38, 38)).save(buf, format='PNG')
        png_bytes = buf.getvalue()
        photo = SimpleUploadedFile('evidence.png', png_bytes, content_type='image/png')

        with patch('safety_api.serializers.SOSAlertSerializer.save', side_effect=RuntimeError('Simulated DB write error')):
            with self.assertLogs('safety_api', level='ERROR') as cm:
                res = self.client_a_stu.post(
                    reverse('sos-trigger'),
                    {
                        'latitude': '10.9362',
                        'longitude': '76.7441',
                        'category': 'MEDICAL',
                        'notes': 'Unexpected error test',
                        'image_evidence': photo,
                    },
                    format='multipart',
                )

        self.assertEqual(res.status_code, 500)
        self.assertIn('error', res.json())
        log_output = '\n'.join(cm.output)
        self.assertIn('SOS create failed', log_output)
        self.assertIn(f'user_id={self.stu_a.id}', log_output)
        self.assertIn(f'organisation_id={self.org_a.id}', log_output)
        for field_name in ('category', 'image_evidence', 'latitude', 'longitude', 'notes'):
            self.assertIn(field_name, log_output)
        self.assertIn('RuntimeError: Simulated DB write error', log_output)
        self.assertNotIn('SafePassword123', log_output)
        self.assertNotIn('IHDR', log_output)

    def test_sos_notification_failure_logs_separately_and_returns_201(self):
        before_count = SOSAlert.objects.filter(organisation=self.org_a, user=self.stu_a).count()
        with patch('safety_api.escalation.create_sos_notifications', side_effect=RuntimeError('Notification broker offline')):
            with self.assertLogs('safety_api', level='ERROR') as cm:
                res = self.client_a_stu.post(
                    reverse('sos-trigger'),
                    {
                        'latitude': '10.9362',
                        'longitude': '76.7441',
                        'category': 'FIRE',
                        'notes': 'Alarm near lab',
                    },
                    format='json',
                )

        self.assertEqual(res.status_code, 201)
        payload = res.json()
        self.assertEqual(SOSAlert.objects.filter(organisation=self.org_a, user=self.stu_a).count(), before_count + 1)
        self.assertTrue(SOSAlert.objects.filter(pk=payload['id'], category='FIRE', notes='Alarm near lab').exists())
        self.assertEqual(payload['notified_recipients_count'], 0)

        log_output = '\n'.join(cm.output)
        self.assertIn('SOS notification failed', log_output)
        self.assertIn(f'sos_id={payload["id"]}', log_output)
        self.assertIn(f'user_id={self.stu_a.id}', log_output)
        self.assertIn(f'organisation_id={self.org_a.id}', log_output)
        self.assertIn('RuntimeError: Notification broker offline', log_output)

    def test_sos_edge_cases_zero_officers_missing_category_no_photo_no_gps(self):
        zero_org = Organisation.objects.create(
            name='Zero Officer Campus',
            organisation_code='ZOC001',
            organisation_type='UNIVERSITY',
        )
        zero_stu = User.objects.create_user(username='zero_stu', password='SafePassword123')
        UserProfile.objects.create(user=zero_stu, role='STUDENT', organisation=zero_org)
        OrganisationMembership.objects.create(user=zero_stu, organisation=zero_org, role='STUDENT', status='APPROVED')

        # Pending officer should NOT be treated as an approved recipient
        pend_off = User.objects.create_user(username='zero_pend_off', password='SafePassword123')
        UserProfile.objects.create(user=pend_off, role='SECURITY', organisation=zero_org)
        OrganisationMembership.objects.create(user=pend_off, organisation=zero_org, role='SECURITY', status='PENDING')

        zero_client = APIClient()
        zero_client.force_authenticate(user=zero_stu)

        # Case A: Zero approved officers + omitted category, photo, and GPS
        res_a = zero_client.post(
            reverse('sos-trigger'),
            {'description': 'Need assistance with zero officers online'},
            format='json',
        )
        self.assertEqual(res_a.status_code, 201)
        data_a = res_a.json()
        self.assertEqual(data_a['category'], 'OTHER')
        self.assertIsNone(data_a['image_evidence'])
        self.assertIsNone(data_a['latitude'])
        self.assertIsNone(data_a['longitude'])
        self.assertEqual(data_a['notified_recipients_count'], 0)
        self.assertEqual(data_a['nearest_officers_count'], 0)
        self.assertEqual(data_a['notes'], 'Need assistance with zero officers online')
        self.assertFalse(Notification.objects.filter(sos_alert_id=data_a['id']).exists())

        # Case B: Multipart FormData with empty/placeholder strings for category, photo, and GPS
        res_b = zero_client.post(
            reverse('sos-trigger'),
            {
                'category': '',
                'image_evidence': '',
                'latitude': 'null',
                'longitude': 'undefined',
                'notes': 'Empty form fields check',
            },
            format='multipart',
        )
        self.assertEqual(res_b.status_code, 201)
        data_b = res_b.json()
        self.assertEqual(data_b['category'], 'OTHER')
        self.assertIsNone(data_b['image_evidence'])
        self.assertIsNone(data_b['latitude'])
        self.assertIsNone(data_b['longitude'])

        # Case C: Non-finite coordinates cleanly return 400 (never 500)
        res_nan = zero_client.post(
            reverse('sos-trigger'),
            {'latitude': 'NaN', 'longitude': '76.7441', 'category': 'MEDICAL', 'notes': 'Bad coords'},
            format='json',
        )
        self.assertEqual(res_nan.status_code, 400)

    def test_web_push_recipients_org_isolation_payload_and_realert(self):
        # 1. Subscribe approved security & admin in Org A, and security in Org B
        self.assertEqual(self.anon_client.get(reverse('push-public-key')).status_code, 401)
        self.assertEqual(
            self.client_a_stu.post(
                reverse('push-subscribe'),
                {'endpoint': 'https://push.example/stu-a', 'keys': {'p256dh': 'k1', 'auth': 'a1'}},
                format='json',
            ).status_code,
            403,
        )

        self.assertEqual(
            self.client_a_sec.post(
                reverse('push-subscribe'),
                {'endpoint': 'https://push.example/sec-a', 'keys': {'p256dh': 'p256_sa', 'auth': 'auth_sa'}},
                format='json',
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client_a_admin.post(
                reverse('push-subscribe'),
                {'endpoint': 'https://push.example/admin-a', 'keys': {'p256dh': 'p256_aa', 'auth': 'auth_aa'}},
                format='json',
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client_b_sec.post(
                reverse('push-subscribe'),
                {'endpoint': 'https://push.example/sec-b', 'keys': {'p256dh': 'p256_sb', 'auth': 'auth_sb'}},
                format='json',
            ).status_code,
            201,
        )

        # Pending officer subscription must never receive pushes
        pend_sec = User.objects.create_user(username='pend_push_sec', password='Password123!')
        OrganisationMembership.objects.create(user=pend_sec, organisation=self.org_a, role='SECURITY', status='PENDING')
        PushSubscription.objects.create(
            user=pend_sec,
            organisation=self.org_a,
            endpoint='https://push.example/pend-sec-a',
            keys={'p256dh': 'p', 'auth': 'a'},
        )

        # Cross-org unsubscribe attempt cannot remove Org A subscription
        unsub_cross = self.client_b_sec.post(
            reverse('push-unsubscribe'),
            {'endpoint': 'https://push.example/sec-a'},
            format='json',
        )
        self.assertEqual(unsub_cross.status_code, 200)
        self.assertEqual(unsub_cross.json()['unsubscribed'], 0)
        self.assertTrue(PushSubscription.objects.filter(endpoint='https://push.example/sec-a').exists())

        long_desc = 'Student collapsed near library north staircase and needs medical aid immediately right now!'
        buf = io.BytesIO()
        Image.new('RGB', (16, 16), color=(220, 38, 38)).save(buf, format='PNG')
        buf.seek(0)
        photo = SimpleUploadedFile('sos_push.png', buf.read(), content_type='image/png')

        with override_settings(
            VAPID_PUBLIC_KEY='test-pub-key',
            VAPID_PRIVATE_KEY='test-priv-key',
            VAPID_CLAIM_EMAIL='alerts@smartguard.local',
        ):
            with patch('pywebpush.webpush') as mock_webpush:
                sos_res = self.client_a_stu.post(
                    reverse('sos-trigger'),
                    {
                        'latitude': '10.9362',
                        'longitude': '76.7441',
                        'category': 'MEDICAL',
                        'notes': long_desc,
                        'image_evidence': photo,
                    },
                    format='multipart',
                )
                self.assertEqual(sos_res.status_code, 201)
                sos_id = sos_res.json()['id']

                called_endpoints = {c.kwargs['subscription_info']['endpoint'] for c in mock_webpush.call_args_list}
                self.assertEqual(called_endpoints, {'https://push.example/sec-a', 'https://push.example/admin-a'})
                for call in mock_webpush.call_args_list:
                    payload = json.loads(call.kwargs['data'])
                    self.assertEqual(payload['title'], 'EMERGENCY: Medical emergency')
                    self.assertIn(long_desc[:80], payload['body'])
                    self.assertEqual(payload['sos_id'], sos_id)
                    self.assertEqual(payload['url'], f'/?sos={sos_id}')
                    self.assertNotIn('10.9362', call.kwargs['data'])
                    self.assertNotIn('evidence', call.kwargs['data'])

                # 2-minute re-alert pushes again only to subscribed Org A officers/admins
                mock_webpush.reset_mock()
                SOSAlert.objects.filter(pk=sos_id).update(triggered_at=timezone.now() - timedelta(seconds=130))
                res_cycle = run_sos_escalation_cycle(now=timezone.now())
                self.assertEqual(res_cycle['realerted'], 1)
                realert_endpoints = {c.kwargs['subscription_info']['endpoint'] for c in mock_webpush.call_args_list}
                self.assertEqual(realert_endpoints, {'https://push.example/sec-a', 'https://push.example/admin-a'})
                first_realert_payload = json.loads(mock_webpush.call_args_list[0].kwargs['data'])
                self.assertTrue(first_realert_payload['is_realert'])

        SOSAlert.objects.filter(pk=sos_id).delete()

    def test_web_push_expired_subscription_removal_and_failure_does_not_block_sos(self):
        from types import SimpleNamespace
        from pywebpush import WebPushException

        PushSubscription.objects.create(
            user=self.sec_a,
            organisation=self.org_a,
            endpoint='https://push.example/expired-410',
            keys={'p256dh': 'k1', 'auth': 'a1'},
        )
        PushSubscription.objects.create(
            user=self.admin_a,
            organisation=self.org_a,
            endpoint='https://push.example/expired-404',
            keys={'p256dh': 'k2', 'auth': 'a2'},
        )
        PushSubscription.objects.create(
            user=self.sec_a,
            organisation=self.org_a,
            endpoint='https://push.example/transient-500',
            keys={'p256dh': 'k3', 'auth': 'a3'},
        )

        def fake_webpush(subscription_info, **kwargs):
            ep = subscription_info['endpoint']
            if ep.endswith('410'):
                raise WebPushException('Gone', response=SimpleNamespace(status_code=410))
            if ep.endswith('404'):
                raise WebPushException('Not Found', response=SimpleNamespace(status_code=404))
            raise RuntimeError('Simulated push gateway error')

        with override_settings(
            VAPID_PUBLIC_KEY='test-pub-key',
            VAPID_PRIVATE_KEY='test-priv-key',
            VAPID_CLAIM_EMAIL='mailto:alerts@smartguard.local',
        ):
            with patch('pywebpush.webpush', side_effect=fake_webpush):
                with self.assertLogs('safety_api.push', level='ERROR') as cm:
                    res = self.client_a_stu.post(
                        reverse('sos-trigger'),
                        {'category': 'FIRE', 'notes': 'Push failure isolation test'},
                        format='json',
                    )

        self.assertEqual(res.status_code, 201)
        self.assertTrue(SOSAlert.objects.filter(pk=res.json()['id'], category='FIRE').exists())
        self.assertFalse(PushSubscription.objects.filter(endpoint='https://push.example/expired-410').exists())
        self.assertFalse(PushSubscription.objects.filter(endpoint='https://push.example/expired-404').exists())
        self.assertTrue(PushSubscription.objects.filter(endpoint='https://push.example/transient-500').exists())
        self.assertIn('Web push failed', '\n'.join(cm.output))

    def test_web_push_missing_vapid_keys_and_unsubscribe_on_logout_and_removal(self):
        from django.core.management import call_command

        # 1. Missing VAPID keys: public-key endpoint reports Alerts not configured, SOS succeeds without calling webpush
        with override_settings(VAPID_PUBLIC_KEY='', VAPID_PRIVATE_KEY='', VAPID_CLAIM_EMAIL=''):
            key_res = self.client_a_sec.get(reverse('push-public-key'))
            self.assertEqual(key_res.status_code, 200)
            self.assertEqual(key_res.json()['configured'], False)
            self.assertEqual(key_res.json()['public_key'], '')
            self.assertEqual(key_res.json()['message'], 'Alerts not configured')

            self.client_a_sec.post(
                reverse('push-subscribe'),
                {'endpoint': 'https://push.example/sec-a-no-vapid', 'keys': {'p256dh': 'p1', 'auth': 'a1'}},
                format='json',
            )
            with patch('pywebpush.webpush') as mock_webpush:
                sos_res = self.client_a_stu.post(
                    reverse('sos-trigger'),
                    {'category': 'OTHER', 'notes': 'SOS without VAPID env keys'},
                    format='json',
                )
                self.assertEqual(sos_res.status_code, 201)
                mock_webpush.assert_not_called()

        # 2. Management command prints fresh VAPID keys cleanly
        out = io.StringIO()
        call_command('generate_vapid_keys', stdout=out)
        cmd_out = out.getvalue()
        self.assertIn('VAPID_PUBLIC_KEY=', cmd_out)
        self.assertIn('VAPID_PRIVATE_KEY=', cmd_out)
        self.assertIn('VAPID_CLAIM_EMAIL=', cmd_out)

        # 3. Unsubscribe on logout removes user's push subscription
        self.assertTrue(PushSubscription.objects.filter(user=self.sec_a, organisation=self.org_a).exists())
        self.assertEqual(self.client_a_sec.post(reverse('auth-logout'), {}, format='json').status_code, 200)
        self.assertFalse(PushSubscription.objects.filter(user=self.sec_a, organisation=self.org_a).exists())

        # 4. Removing a member immediately removes their push subscriptions in that organisation
        PushSubscription.objects.create(
            user=self.sec_a,
            organisation=self.org_a,
            endpoint='https://push.example/sec-a-removed',
            keys={'p256dh': 'p2', 'auth': 'a2'},
        )
        sec_mem = OrganisationMembership.objects.get(user=self.sec_a, organisation=self.org_a)
        rem_res = self.client_a_admin.post(
            reverse('organisation-member-action', args=[self.org_a.id, sec_mem.id]),
            {'action': 'REMOVE'},
            format='json',
        )
        self.assertEqual(rem_res.status_code, 200)
        self.assertFalse(PushSubscription.objects.filter(user=self.sec_a, organisation=self.org_a).exists())

        # 5. Verify Service Worker & Frontend markup contain required Web Push & Full-Page Emergency controls
        sw_res = self.anon_client.get(reverse('pwa-service-worker'))
        sw_text = sw_res.content.decode('utf-8')
        for sw_tok in ("addEventListener('push'", "requireInteraction: true", "renotify: true", "addEventListener('notificationclick'", "'/api/'"):
            self.assertIn(sw_tok, sw_text)
        home_html = self.anon_client.get(reverse('frontend-home')).content.decode('utf-8')
        for html_tok in ('fullPageEmergencyOverlay', 'fullEmergencySilenceBtn', 'securityAlertsSetupCard', 'orgAdminAlertsSetupCard'):
            self.assertIn(html_tok, home_html)

    def test_no_emoji_or_pictographic_characters_in_ui_and_messages(self):
        import pathlib
        import re
        from django.conf import settings
        from .escalation import _build_sos_message
        from .push import build_sos_push_payload

        emoji_re = re.compile(r'[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D]')
        base_dir = pathlib.Path(settings.BASE_DIR)
        files_to_scan = [
            base_dir / 'templates' / 'index.html',
            base_dir / 'static' / 'js' / 'app.js',
            base_dir / 'static' / 'css' / 'style.css',
            base_dir / 'static' / 'sw.js',
            base_dir / 'static' / 'manifest.webmanifest',
            base_dir / 'safety_api' / 'escalation.py',
            base_dir / 'safety_api' / 'notifications.py',
            base_dir / 'safety_api' / 'push.py',
            base_dir / 'safety_api' / 'models.py',
            base_dir / 'safety_api' / 'serializers.py',
            base_dir / 'safety_api' / 'views.py',
            base_dir / 'safety_api' / 'org_views.py',
        ]
        found = []
        for path in files_to_scan:
            text = path.read_text(encoding='utf-8')
            for lineno, line in enumerate(text.splitlines(), 1):
                if emoji_re.search(line):
                    found.append(f'{path.relative_to(base_dir)}:{lineno}: {line.strip()[:80]}')
        self.assertEqual(found, [], f'Unexpected emoji characters found:\n' + '\n'.join(found))

        sos_res = self.client_a_stu.post(
            reverse('sos-trigger'),
            {'category': 'MEDICAL', 'notes': 'Emoji check on generated messages'},
            format='json',
        )
        self.assertEqual(sos_res.status_code, 201)
        alert = SOSAlert.objects.get(pk=sos_res.json()['id'])
        self.assertFalse(emoji_re.search(_build_sos_message(alert, round_num=0)))
        self.assertFalse(emoji_re.search(_build_sos_message(alert, round_num=1)))
        push_payload = json.dumps(build_sos_push_payload(alert, round_num=0))
        self.assertFalse(emoji_re.search(push_payload))
        for notif in Notification.objects.filter(sos_alert=alert):
            self.assertFalse(emoji_re.search(notif.title))
            self.assertFalse(emoji_re.search(notif.message))
        SOSAlert.objects.filter(pk=alert.id).delete()




