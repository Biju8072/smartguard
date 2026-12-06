from django.urls import path
from . import views, org_views

urlpatterns = [
    # Web UI portal & PWA Service Worker
    path('', views.app_frontend_view, name='frontend-home'),
    path('sw.js', views.service_worker_view, name='pwa-service-worker'),

    # Session & Token Authentication endpoints (Web + Mobile)
    path('api/auth/me/', views.AuthMeView.as_view(), name='auth-me'),
    path('api/auth/login/', views.AuthLoginView.as_view(), name='auth-login'),
    path('api/auth/logout/', views.AuthLogoutView.as_view(), name='auth-logout'),

    # Multi-Organisation Management & Joining endpoints
    path('api/organisations/setup/', org_views.OrganisationAdminSetupView.as_view(), name='organisations-setup'),
    path('api/organisations/', org_views.OrganisationListCreateView.as_view(), name='organisations-list-create'),
    path('api/organisations/verify-code/', org_views.OrganisationVerifyCodeView.as_view(), name='organisations-verify-code'),
    path('api/organisations/join/', org_views.OrganisationJoinView.as_view(), name='organisations-join'),
    path('api/organisations/switch/', org_views.OrganisationSwitchView.as_view(), name='organisations-switch'),
    path('api/organisations/<int:pk>/', org_views.OrganisationDetailView.as_view(), name='organisation-detail'),
    path('api/organisations/<int:pk>/join-links/', org_views.OrganisationJoinLinksView.as_view(), name='organisation-join-links'),
    path('api/organisations/<int:pk>/invitations/', org_views.OrganisationInvitationListCreateView.as_view(), name='organisation-invitations'),
    path('api/organisations/<int:pk>/invitations/<int:inv_id>/<str:action>/', org_views.OrganisationInvitationActionView.as_view(), name='organisation-invitation-action'),
    path('api/organisations/<int:pk>/members/', org_views.OrganisationMemberListView.as_view(), name='organisation-members'),
    path('api/organisations/<int:pk>/members/<int:member_id>/action/', org_views.OrganisationMemberActionView.as_view(), name='organisation-member-action'),
    path('api/organisations/<int:pk>/audit-logs/', org_views.OrganisationAuditLogListView.as_view(), name='organisation-audit-logs'),
    path('api/organisations/<int:pk>/sos-overview/', views.OrgAdminSOSOverviewView.as_view(), name='organisation-sos-overview'),
    path('api/join-links/<str:token>/', org_views.OrganisationJoinLinkPublicView.as_view(), name='join-link-detail'),
    path('api/join-links/<str:token>/submit/', org_views.OrganisationJoinLinkSubmitView.as_view(), name='join-link-submit'),

    # In-App Notifications & Protected Profile Photos
    path('api/notifications/', views.NotificationListView.as_view(), name='notifications-list'),
    path('api/notifications/unread-count/', views.NotificationUnreadCountView.as_view(), name='notifications-unread-count'),
    path('api/notifications/mark-all-read/', views.NotificationMarkAllReadView.as_view(), name='notifications-mark-all-read'),
    path('api/notifications/<int:pk>/read/', views.NotificationMarkReadView.as_view(), name='notification-mark-read'),
    path('api/push/public-key/', views.PushVapidPublicKeyView.as_view(), name='push-public-key'),
    path('api/push/subscribe/', views.PushSubscribeView.as_view(), name='push-subscribe'),
    path('api/push/unsubscribe/', views.PushUnsubscribeView.as_view(), name='push-unsubscribe'),
    path('api/profiles/me/photo/', views.MyProfilePhotoView.as_view(), name='my-profile-photo'),
    path('api/profiles/<int:user_id>/photo/', views.ProtectedProfilePhotoView.as_view(), name='protected-profile-photo'),
    path('media/organisations/<path:filename>', views.OrganisationLogoView.as_view(), name='organisation-logo-media'),

    # AI Inference endpoints
    path('api/ai/classify/', views.AIClassifyPreviewView.as_view(), name='ai-classify-preview'),

    # Organisation-Scoped Incidents API
    path('api/incidents/', views.IncidentListCreateView.as_view(), name='incidents-list-create'),
    path('api/incidents/<int:pk>/', views.IncidentDetailView.as_view(), name='incident-detail'),
    path('api/incidents/<int:pk>/evidence/', views.ProtectedIncidentEvidenceView.as_view(), name='incident-evidence'),
    path('media/incidents/images/<path:filename>', views.ProtectedIncidentEvidenceView.as_view(), name='protected-incident-media'),

    # Organisation-Scoped SOS Emergency Alert API
    path('api/sos/trigger/', views.SOSAlertCreateView.as_view(), name='sos-trigger'),
    path('api/sos/active/', views.SOSAlertActiveListView.as_view(), name='sos-active-list'),
    path('api/sos/my/', views.SOSAlertMyLatestView.as_view(), name='sos-my-latest'),
    path('api/sos/<int:pk>/status/', views.SOSAlertStatusView.as_view(), name='sos-status'),
    path('api/sos/<int:pk>/resolve/', views.SOSAlertResolveView.as_view(), name='sos-resolve'),
    path('api/sos/<int:pk>/evidence/', views.ProtectedSOSEvidenceView.as_view(), name='sos-evidence'),
    path('media/sos/images/<path:filename>', views.ProtectedSOSEvidenceView.as_view(), name='protected-sos-media'),

    # Organisation-Scoped Campus Safety Map, Markers & Analytics
    path('api/map/data/', views.CampusMapDataView.as_view(), name='campus-map-data'),
    path('api/map/markers/', views.MapMarkerListCreateView.as_view(), name='map-markers'),
    path('api/map/markers/<int:pk>/', views.MapMarkerDetailView.as_view(), name='map-marker-detail'),
    path('api/analytics/summary/', views.AnalyticsSummaryView.as_view(), name='analytics-summary'),

    # Organisation-Scoped Campus Zones & Emergency Contacts
    path('api/zones/', views.CampusZoneListCreateView.as_view(), name='zones-list-create'),
    path('api/zones/<int:pk>/', views.CampusZoneDetailView.as_view(), name='zone-detail'),
    path('api/contacts/', views.EmergencyContactsListView.as_view(), name='emergency-contacts'),
    path('api/contacts/<int:pk>/', views.EmergencyContactDetailView.as_view(), name='emergency-contact-detail'),

    # Demo Seeding & Dev-Only Quick Switch API
    path('api/seed-data/', views.SeedDemoDataView.as_view(), name='seed-demo-data'),
    path('api/dev/switch-user/', views.DevQuickSwitchView.as_view(), name='dev-switch-user'),
]
