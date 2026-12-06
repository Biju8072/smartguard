/**
 * SmartGuard AI — Multi-Organisation Campus Safety Client
 * Supports Student & Security Portals, Organisation Joining/Creation,
 * Strict Multi-Tenant Dashboards, Live SOS Acknowledgement, AI Analytics & Maps.
 */

const state = {
  currentView: 'landing',
  portalContext: 'student', // 'student' | 'security'
  pendingPostAuthAction: null, // 'create-org' | null
  auth: {
    authenticated: false,
    username: '',
    full_name: 'Guest',
    role: 'GUEST',
    is_super_admin: false,
    is_org_admin: false,
    is_security: false,
    phone_number: '',
    organisation: null,
    approved_memberships: [],
    pending_memberships: [],
  },
  allOrganisations: [],
  joinLinkToken: null,
  joinLinkData: null,
  joinLinkMode: 'register',
  orgJoinLinks: { student_link: null, security_link: null },
  orgMembersList: [],
  orgMemberFilter: 'ALL',
  notifications: [],
  unreadCount: 0,
  lastNotifTopId: null,
  lastFailedSosPayload: null,
  zones: [],
  incidents: [],
  activeSos: [],
  locationMarkers: [],
  mySosId: null,
  mySosData: null,
  metrics: {},
  analytics: null,
  contacts: [],
  selectedZone: null,
  currentHour: new Date().getHours(),
  simulatedHour: new Date().getHours(),
  isNightTime: false,
  userCoords: { lat: 12.9715987, lng: 77.5945627 },
  map: null,
  zoneLayers: {},
  sosLayers: {},
  incidentLayers: {},
  markerLayers: {},
  placementMode: null,
  charts: {
    zoneIncidents: null,
    category: null,
    timePeriods: null,
    risk: null,
  },
  aiDebounceTimer: null,
  autoRefreshInterval: null,
  soundAlarmEnabled: true,
  audioCtx: null,
  activeStatusFilter: 'ALL',
  anonUserTouched: false,
  confirmCallback: null,
  gpsWatchId: null,
  lastGpsSyncAt: 0,
  lastGpsSyncedCoords: null,
  gpsSyncInFlight: false,
  lastGpsSyncTimeLabel: '',
  hasFreshBrowserGps: false,
  sosPromptInProgress: false,
  guidedSos: {
    step: 1,
    category: '',
    categoryLabel: '',
    details: '',
    photoFile: null,
    photoDataUrl: '',
    gpsStatus: 'idle',
    gpsLat: null,
    gpsLng: null,
    gpsZoneName: '',
    gpsMessage: '',
  },
  studentMap: null,
  studentYouMarker: null,
  studentMiniZonesLayer: null,
  studentMiniSecLayer: null,
  securityMap: null,
  securityMiniZonesLayer: null,
  securityMiniSosLayer: null,
  securityMiniMarkersLayer: null,
  securitySosMarkersById: {},
  deferredInstallPrompt: null,
  pendingSosId: null,
  activeEmergencySosId: null,
  activeEmergencyAlert: null,
  fullEmergencyMap: null,
  fullEmergencyMapLayer: null,
  knownActiveSosMap: {},
  initialActiveSosLoaded: false,
  silencedSosRounds: {},
  soundUnlocked: false,
  alarmIntervalId: null,
  alarmCountdownId: null,
  alarmRemainingSeconds: 0,
  pushStatus: 'checking', // 'checking' | 'enabled' | 'not_configured' | 'blocked' | 'not_supported' | 'ready_to_enable'
  pushSubscribed: false,
  pushServerConfigured: false,
  pushServerMessage: '',
};

const GPS_MIN_INTERVAL_MS = 10000;
const GPS_MIN_DISTANCE_METERS = 15;

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function getCookie(name) {
  let cookieValue = null;
  if (document.cookie && document.cookie !== '') {
    const cookies = document.cookie.split(';');
    for (let i = 0; i < cookies.length; i++) {
      const cookie = cookies[i].trim();
      if (cookie.substring(0, name.length + 1) === `${name}=`) {
        cookieValue = decodeURIComponent(cookie.substring(name.length + 1));
        break;
      }
    }
  }
  return cookieValue;
}

async function apiFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (method !== 'GET' && method !== 'HEAD') {
    const csrfToken = getCookie('csrftoken');
    if (csrfToken) {
      headers['X-CSRFToken'] = csrfToken;
    }
  }
  if (state.auth && state.auth.organisation && state.auth.organisation.id) {
    headers['X-Organisation-ID'] = String(state.auth.organisation.id);
  }
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    headers,
  });
  if (res.status === 401 && state.auth && state.auth.authenticated && !String(url).includes('/api/auth/')) {
    state.auth.authenticated = false;
    state.auth.organisation = null;
    resetClientOrgState();
    applyAuthUi();
    switchView('landing');
    showToast('Your access has ended. Please sign in again.', 'warning');
  }
  return res;
}

// ----------------------------------------------------
// App Bootstrap
// ----------------------------------------------------
document.addEventListener('DOMContentLoaded', async () => {
  initIcons();
  initTabs();
  initPwaSupport();
  initGeolocation();
  initEventListeners();

  await fetchAuthMe();
  const urlParams = new URLSearchParams(window.location.search);
  const joinToken = urlParams.get('join');
  const sosParam = urlParams.get('sos');
  if (sosParam && /^\d+$/.test(sosParam)) {
    state.pendingSosId = Number(sosParam);
  }

  if (joinToken) {
    await openJoinLinkFlow(joinToken);
  } else if (state.auth.authenticated && state.auth.organisation) {
    await loadOrgData();
    initLeafletMap();
    switchView((state.auth.is_org_admin || state.auth.is_super_admin) ? 'orgadmin' : (state.auth.is_security ? 'command' : 'student'));
    await openPendingSosIfNeeded();
  } else if (state.auth.authenticated) {
    renderPendingApprovalScreen();
    switchView('pending-approval');
  } else if (state.pendingSosId) {
    enterPortal('security');
  } else {
    switchView('landing');
  }

  startAutoRefresh();
  refreshEmergencyPushStatus();

  const unlockAudioOnly = () => {
    if (state.audioCtx && state.audioCtx.state === 'suspended') {
      state.audioCtx.resume().then(() => {
        state.soundUnlocked = true;
        renderEmergencyAlertsSetupPanel();
      }).catch(() => {});
    }
    document.removeEventListener('click', unlockAudioOnly);
    document.removeEventListener('touchstart', unlockAudioOnly);
  };
  document.addEventListener('click', unlockAudioOnly);
  document.addEventListener('touchstart', unlockAudioOnly);
});

function initIcons() {
  if (window.lucide) {
    window.lucide.createIcons();
  }
}

// ----------------------------------------------------
// Navigation & Portal Entry
// ----------------------------------------------------
window.navigateHome = function () {
  if (state.auth.authenticated && state.auth.organisation) {
    switchView((state.auth.is_org_admin || state.auth.is_super_admin) ? 'orgadmin' : (state.auth.is_security ? 'command' : 'student'));
  } else if (state.auth.authenticated) {
    renderPendingApprovalScreen();
    switchView('pending-approval');
  } else {
    switchView('landing');
  }
};

window.enterPortal = function (portal) {
  state.portalContext = portal;
  state.pendingPostAuthAction = null;
  if (state.auth.authenticated) {
    routeAuthenticatedUser();
    return;
  }
  updateAuthScreenPortalContext();
  const loginErr = document.getElementById('loginErrorMsg');
  if (loginErr) loginErr.style.display = 'none';
  const sosNotice = document.getElementById('authPendingSosNotice');
  if (sosNotice) {
    if (state.pendingSosId) {
      sosNotice.textContent = `Sign in as a Security Officer or Organisation Admin to view Emergency #SOS-${state.pendingSosId}.`;
      sosNotice.style.display = 'block';
    } else {
      sosNotice.style.display = 'none';
    }
  }
  switchView('auth');
};

window.startCreateOrgFlow = function () {
  if (state.auth.authenticated && !state.auth.is_org_admin && !state.auth.is_super_admin) {
    showToast('Student and Security accounts cannot create organisations or admin accounts.', 'danger');
    return;
  }
  prepareCreateOrgFormMode();
  switchView('create-org');
};

window.cancelJoinOrCreate = function () {
  if (state.auth.authenticated && state.auth.organisation) {
    switchView((state.auth.is_org_admin || state.auth.is_super_admin) ? 'orgadmin' : (state.auth.is_security ? 'command' : 'student'));
  } else if (state.portalContext === 'orgadmin') {
    updateAuthScreenPortalContext();
    switchView('auth');
  } else {
    switchView('landing');
  }
};

function updateAuthScreenPortalContext() {
  const badge = document.getElementById('authPortalBadge');
  const title = document.getElementById('headingAuth');
  const sub = document.getElementById('authSubtitle');
  const adminOpt = document.getElementById('adminCreateOrgOption');
  const portal = state.portalContext;

  if (badge) {
    if (portal === 'orgadmin') {
      badge.textContent = 'Organisation Admin Login';
      badge.style.background = '#dce6df';
      badge.style.color = '#143629';
      badge.style.border = '1px solid #9ab5a3';
    } else if (portal === 'security') {
      badge.textContent = 'Security Login';
      badge.style.background = '#fee2e2';
      badge.style.color = '#7f1d1d';
      badge.style.border = '1px solid #f87171';
    } else {
      badge.textContent = 'Student Login';
      badge.style.background = '#dbeafe';
      badge.style.color = '#1e3a8a';
      badge.style.border = '1px solid #93c5fd';
    }
  }
  if (title) {
    title.textContent = portal === 'orgadmin'
      ? 'Organisation Admin Sign In'
      : (portal === 'security' ? 'Security Officer Sign In' : 'Student Sign In');
  }
  if (sub) {
    sub.textContent = portal === 'orgadmin'
      ? 'Sign in as an Organisation Admin, or create a new campus organisation below.'
      : (portal === 'security'
        ? 'Dedicated sign-in for approved campus Security Officers.'
        : 'Dedicated sign-in for approved Student & Staff members.');
  }
  if (adminOpt) {
    adminOpt.style.display = portal === 'orgadmin' ? 'block' : 'none';
  }
}

function initPwaSupport() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {});
    navigator.serviceWorker.addEventListener('message', (event) => {
      const msg = event && event.data;
      if (!msg || msg.type !== 'OPEN_SOS_ALERT' || !msg.sos_id) return;
      const targetId = Number(msg.sos_id);
      if (!targetId) return;
      if (state.auth.authenticated && state.auth.organisation) {
        if (state.auth.is_security) {
          openFullPageEmergency(targetId, { startAlarm: false });
        } else {
          showToast('Only Security Officers and Organisation Admins can open emergency alert screens.', 'warning');
        }
      } else {
        state.pendingSosId = targetId;
        enterPortal('security');
      }
    });
  }
  const installBtn = document.getElementById('pwaInstallBtn');
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    state.deferredInstallPrompt = e;
    if (installBtn) installBtn.style.display = 'inline-flex';
  });
  window.addEventListener('appinstalled', () => {
    state.deferredInstallPrompt = null;
    if (installBtn) installBtn.style.display = 'none';
  });
  if (installBtn) {
    installBtn.addEventListener('click', async () => {
      if (!state.deferredInstallPrompt) return;
      state.deferredInstallPrompt.prompt();
      await state.deferredInstallPrompt.userChoice.catch(() => ({}));
      state.deferredInstallPrompt = null;
      installBtn.style.display = 'none';
    });
  }
}

function initTabs() {
  document.querySelectorAll('.nav-tab-btn').forEach(tab => {
    tab.addEventListener('click', () => {
      switchView(tab.dataset.target);
    });
  });
}

window.switchView = function (viewId) {
  if (viewId === 'command' && !state.auth.is_security) {
    showToast('Security Officer access required for your organisation.', 'danger');
    return;
  }
  if (viewId === 'orgadmin' && !state.auth.is_org_admin && !state.auth.is_super_admin) {
    showToast('Organisation Administrator access required.', 'danger');
    return;
  }
  if (viewId === 'analytics' && !isAiUiEnabled()) {
    return;
  }

  state.currentView = viewId;
  document.body.classList.toggle('student-theme', viewId === 'student');
  document.body.classList.toggle('security-theme', viewId === 'command');
  document.body.classList.toggle('orgadmin-theme', viewId === 'orgadmin');
  document.querySelectorAll('.view-section').forEach(sec => {
    sec.classList.toggle('active', sec.id === `view-${viewId}`);
  });
  document.querySelectorAll('.nav-tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.target === viewId);
  });

  if (viewId === 'student') {
    initStudentMiniMap();
    updateStudentMiniMap();
    setTimeout(() => {
      if (state.studentMap) state.studentMap.invalidateSize();
    }, 150);
  } else if (viewId === 'command') {
    initSecurityMiniMap();
    updateSecurityMiniMap();
    renderEmergencyAlertsSetupPanel();
    refreshEmergencyPushStatus();
    setTimeout(() => {
      if (state.securityMap) state.securityMap.invalidateSize();
    }, 150);
  } else if (viewId === 'orgadmin') {
    renderEmergencyAlertsSetupPanel();
    refreshEmergencyPushStatus();
  } else if (viewId === 'pending-approval') {
    renderPendingApprovalScreen();
  } else if (viewId === 'create-org') {
    prepareCreateOrgFormMode();
  } else if (viewId === 'map') {
    if (!state.map) initLeafletMap();
    setTimeout(() => {
      if (state.map) state.map.invalidateSize();
    }, 150);
  } else if (viewId === 'analytics') {
    fetchAnalyticsData().then(() => renderAnalyticsCharts());
  } else if (viewId === 'orgadmin') {
    loadOrgAdminData();
  }
  initIcons();
};

// ----------------------------------------------------
// Auth & Organisation Context
// ----------------------------------------------------
async function fetchAuthMe() {
  try {
    const res = await apiFetch('/api/auth/me/');
    if (!res.ok) return;
    state.auth = await res.json();
    if (state.auth.is_super_admin) {
      await fetchAllOrganisations();
    }
    applyAuthUi();
  } catch (e) {
    console.warn('fetchAuthMe error:', e);
  }
}

async function fetchAllOrganisations() {
  try {
    const res = await apiFetch('/api/organisations/');
    if (res.ok) {
      state.allOrganisations = await res.json();
    }
  } catch (e) { }
}

function applyAuthUi() {
  const navTabs = document.getElementById('mainNavTabs');
  const studentTab = document.getElementById('navTabStudent');
  const mapTab = document.getElementById('navTabMap');
  const cmdTab = document.getElementById('navTabCommand');
  const orgAdminTab = document.getElementById('navTabOrgAdmin');
  const sosBadge = document.getElementById('sosActiveBadge');
  const authLabel = document.getElementById('authHeaderLabel');
  const createBtn = document.getElementById('createOrgHeaderBtn');
  const switcher = document.getElementById('orgSwitcherSelect');
  const subtitle = document.getElementById('headerOrgSubtitle');

  const hasOrg = Boolean(state.auth.authenticated && state.auth.organisation);
  const isAdmin = Boolean(state.auth.is_org_admin || state.auth.is_super_admin);
  const isOfficer = Boolean(state.auth.role === 'SECURITY');
  const isStudent = Boolean(hasOrg && !isAdmin && !isOfficer);

  // Show only role-appropriate navigation tabs (on mobile, hide redundant tab strip for single-view students)
  if (studentTab) studentTab.style.display = isStudent ? 'inline-flex' : 'none';
  if (mapTab) mapTab.style.display = (hasOrg && (isOfficer || isAdmin)) ? 'inline-flex' : 'none';
  if (cmdTab) cmdTab.style.display = (hasOrg && (isOfficer || isAdmin)) ? 'inline-flex' : 'none';
  if (orgAdminTab) orgAdminTab.style.display = (hasOrg && isAdmin) ? 'inline-flex' : 'none';
  if (navTabs) navTabs.style.display = (hasOrg && (isOfficer || isAdmin)) ? 'flex' : 'none';
  if (sosBadge) sosBadge.style.display = (hasOrg && state.auth.is_security) ? 'inline-flex' : 'none';
  const secMarkerBtn = document.getElementById('btnPlaceSecurityMarker');
  if (secMarkerBtn) secMarkerBtn.style.display = (hasOrg && state.auth.is_security) ? 'inline-block' : 'none';

  const notifWrap = document.getElementById('notifBellWrap');
  if (notifWrap) notifWrap.style.display = hasOrg ? 'inline-flex' : 'none';
  if (!hasOrg) {
    state.notifications = [];
    state.unreadCount = 0;
    state.lastNotifTopId = null;
    const notifPanel = document.getElementById('notifPanel');
    if (notifPanel) notifPanel.style.display = 'none';
  }
  updateCallSecurityButtons();

  const canManageOrgs = Boolean(state.auth.is_org_admin || state.auth.is_super_admin);
  if (createBtn) createBtn.style.display = (state.auth.authenticated && canManageOrgs) ? 'inline-flex' : 'none';

  const simGpsBtn = document.getElementById('devSimGpsMoveBtn');
  if (simGpsBtn) simGpsBtn.style.display = state.auth.dev_mode ? 'inline-block' : 'none';

  if (authLabel) {
    authLabel.textContent = state.auth.authenticated
      ? `${state.auth.username} | Sign Out`
      : 'Sign In';
  }
  const rolePill = document.getElementById('headerRolePill');
  if (rolePill) {
    if (state.auth.authenticated && state.auth.role) {
      const shortRole = (state.auth.is_org_admin || state.auth.is_super_admin)
        ? 'ADMIN'
        : (state.auth.is_security ? 'SECURITY' : state.auth.role);
      rolePill.textContent = shortRole;
      rolePill.style.display = 'inline-flex';
    } else {
      rolePill.style.display = 'none';
    }
  }

  if (subtitle) {
    subtitle.textContent = hasOrg
      ? `${state.auth.organisation.name} (${state.auth.organisation.organisation_code})`
      : 'Multi-Organisation Campus Safety';
  }

  if (switcher) {
    const orgList = state.auth.is_super_admin
      ? state.allOrganisations
      : (state.auth.approved_memberships || []).map(m => ({
        id: m.organisation,
        name: m.organisation_name,
        organisation_code: m.organisation_code,
        role: m.role,
      }));

    if (state.auth.authenticated && orgList.length > 0) {
      switcher.style.display = 'inline-block';
      switcher.innerHTML = orgList.map(o => `
        <option value="${o.id}" ${state.auth.organisation && state.auth.organisation.id === o.id ? 'selected' : ''}>
          ${escapeHtml(o.name)} (${escapeHtml(o.organisation_code)})
        </option>
      `).join('');
    } else {
      switcher.style.display = 'none';
    }
  }

  renderOrgIdentityBanners();
}

function isAiUiEnabled() {
  return Boolean(state.auth && state.auth.show_ai_ui);
}

function renderProfileAvatarHtml(photoUrl, name, sizePx = 38) {
  const initials = (name || 'U').split(/\s+/).slice(0, 2).map(w => w[0] || '').join('').toUpperCase();
  if (photoUrl) {
    return `<img src="${escapeHtml(photoUrl)}" alt="Profile photo of ${escapeHtml(name || 'User')}" style="width:${sizePx}px;height:${sizePx}px;border-radius:999px;object-fit:cover;border:1px solid #cbd5e1;flex-shrink:0;">`;
  }
  return `<span aria-hidden="true" style="width:${sizePx}px;height:${sizePx}px;border-radius:999px;background:#1f4b3b;color:#ffffff;font-size:${Math.round(sizePx * 0.36)}px;font-weight:700;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">${escapeHtml(initials)}</span>`;
}

function renderOrgIdentityBanners() {
  const org = state.auth.organisation;
  const studentBanner = document.getElementById('studentOrgBanner');
  const securityBanner = document.getElementById('securityOrgBanner');
  const adminBanner = document.getElementById('orgAdminOverviewCard');
  const mapBadge = document.getElementById('mapOrgBadge');

  if (mapBadge) {
    mapBadge.textContent = org ? org.organisation_code : 'Live';
  }

  const renderCardHtml = (isAdminCard) => {
    if (!org) return '';
    const initials = (org.name || 'SG').split(/\s+/).slice(0, 2).map(w => w[0] || '').join('').toUpperCase();
    const logoHtml = org.logo
      ? `<img src="${escapeHtml(org.logo)}" alt="${escapeHtml(org.name)} Logo">`
      : escapeHtml(initials);

    const profileControlsHtml = !isAdminCard ? `
      <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
        ${renderProfileAvatarHtml(state.auth.profile_photo, state.auth.full_name || state.auth.username, 36)}
        <button type="button" class="sg-btn-outline sg-banner-btn" style="font-size:0.78rem; padding:0.35rem 0.65rem;" onclick="triggerProfilePhotoUpload()">
          ${state.auth.profile_photo ? 'Change Profile Photo' : 'Upload Profile Photo'}
        </button>
        ${state.auth.profile_photo ? `
          <button type="button" class="sg-btn-outline sg-banner-btn" style="font-size:0.76rem; padding:0.35rem 0.55rem;" onclick="removeMyProfilePhoto()">Remove</button>
        ` : ''}
      </div>
    ` : `
      <div class="sg-hero-stats">
        <span class="sg-hero-stat-pill"><i class="sg-stat-dot green"></i>${org.member_count || 0} MEMBERS</span>
        <span class="sg-hero-stat-pill"><i class="sg-stat-dot ${Number(org.pending_requests_count || 0) > 0 ? 'amber' : 'muted'}"></i>${org.pending_requests_count || 0} PENDING</span>
      </div>
    `;

    return `
      <div style="display: flex; align-items: center; gap: 0.9rem;">
        <div class="org-logo-monogram">${logoHtml}</div>
        <div>
          <div style="display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap;">
            <strong class="sg-org-name">${escapeHtml(org.name)}</strong>
            <span class="badge-category">${escapeHtml(org.organisation_code)}</span>
            <span class="badge-status status-dispatched">${escapeHtml(state.auth.role)}</span>
          </div>
          <div class="sg-org-meta">
            ${escapeHtml(org.type_display || org.organisation_type)}${org.address ? ` | ${escapeHtml(org.address)}` : ''}
          </div>
        </div>
      </div>
      <div style="display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center;">
        ${profileControlsHtml}
      </div>
    `;
  };

  if (studentBanner) {
    studentBanner.style.display = org ? 'flex' : 'none';
    studentBanner.innerHTML = renderCardHtml(false);
  }
  if (securityBanner) {
    securityBanner.style.display = org ? 'flex' : 'none';
    securityBanner.innerHTML = renderCardHtml(false);
  }
  if (adminBanner) {
    adminBanner.style.display = org ? 'flex' : 'none';
    adminBanner.innerHTML = renderCardHtml(true);
  }
}

window.handleAuthHeaderClick = async function () {
  if (state.auth.authenticated) {
    let currentEndpoint = '';
    try {
      if ('serviceWorker' in navigator && 'PushManager' in window) {
        const reg = await navigator.serviceWorker.getRegistration('/');
        const sub = reg ? await reg.pushManager.getSubscription() : null;
        if (sub) {
          currentEndpoint = sub.endpoint || '';
          await apiFetch('/api/push/unsubscribe/', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ endpoint: currentEndpoint }),
          }).catch(() => {});
          await sub.unsubscribe().catch(() => {});
        }
      }
    } catch (e) { }
    state.auth.authenticated = false;
    stopGpsWatch(false);
    await apiFetch('/api/auth/logout/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint: currentEndpoint }),
    });
    resetClientOrgState();
    await fetchAuthMe();
    switchView('landing');
    showToast('Signed out successfully.', 'info');
  } else {
    enterPortal('student');
  }
};

function resetClientOrgState() {
  state.zones = [];
  state.incidents = [];
  state.activeSos = [];
  state.locationMarkers = [];
  state.mySosData = null;
  state.mySosId = null;
  state.analytics = null;
  state.contacts = [];
  state.selectedZone = null;
  state.lastGpsSyncAt = 0;
  state.lastGpsSyncedCoords = null;
  state.lastGpsSyncTimeLabel = '';
  state.hasFreshBrowserGps = false;
  stopEmergencyAlarm('reset');
  closeFullPageEmergency();
  state.knownActiveSosMap = {};
  state.initialActiveSosLoaded = false;
  state.silencedSosRounds = {};
  state.pushSubscribed = false;
  state.pushStatus = 'checking';
  const liveToggle = document.getElementById('liveGpsShareToggle');
  if (liveToggle) liveToggle.checked = false;
  stopGpsWatch(false);
  setGpsNotice('');
  clearSosPhotoSelection();
  if (state.map) {
    state.map.remove();
    state.map = null;
  }
  if (state.studentMap) {
    state.studentMap.remove();
    state.studentMap = null;
    state.studentYouMarker = null;
    state.studentMiniZonesLayer = null;
    state.studentMiniSecLayer = null;
  }
  if (state.securityMap) {
    state.securityMap.remove();
    state.securityMap = null;
    state.securityMiniZonesLayer = null;
    state.securityMiniSosLayer = null;
    state.securityMiniMarkersLayer = null;
    state.securitySosMarkersById = {};
  }
}

async function performLogin(username, password, portalOverride = null) {
  if (portalOverride) state.portalContext = portalOverride;
  const errEl = document.getElementById('loginErrorMsg');
  const submitBtn = document.getElementById('loginSubmitBtn');
  if (submitBtn) submitBtn.disabled = true;

  try {
    const res = await apiFetch('/api/auth/login/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, portal: state.portalContext }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (errEl) {
        errEl.textContent = data.error || 'Login failed.';
        errEl.style.display = 'block';
      }
      return;
    }

    state.auth = data;
    if (state.auth.is_super_admin) {
      await fetchAllOrganisations();
    }
    applyAuthUi();
    showToast(`Signed in as ${data.full_name}`, 'success');
    await routeAuthenticatedUser();
  } catch (err) {
    if (errEl) {
      errEl.textContent = 'Network error while signing in.';
      errEl.style.display = 'block';
    }
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
}

window.quickLogin = function (username, password, portal) {
  return performLogin(username, password, portal);
};

async function handleLoginSubmit(e) {
  e.preventDefault();
  const username = document.getElementById('loginUsername').value.trim();
  const password = document.getElementById('loginPassword').value;
  return performLogin(username, password);
}

async function routeAuthenticatedUser() {
  if (!state.auth.organisation) {
    renderPendingApprovalScreen();
    switchView('pending-approval');
    return;
  }

  await loadOrgData();
  initLeafletMap();
  if (state.portalContext === 'orgadmin' && (state.auth.is_org_admin || state.auth.is_super_admin)) {
    switchView('orgadmin');
    await openPendingSosIfNeeded();
    return;
  }
  if (state.portalContext === 'security' && state.auth.is_security) {
    switchView('command');
    await openPendingSosIfNeeded();
    return;
  }
  switchView((state.auth.is_org_admin || state.auth.is_super_admin) ? 'orgadmin' : (state.auth.is_security ? 'command' : 'student'));
  await openPendingSosIfNeeded();
}

window.handleOrgSwitch = async function (orgId) {
  if (!orgId) return;
  try {
    const res = await apiFetch('/api/organisations/switch/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ organisation_id: Number(orgId) }),
    });
    if (!res.ok) {
      const err = await res.json();
      showToast(err.error || 'Could not switch organisation.', 'danger');
      return;
    }
    await fetchAuthMe();
    await loadOrgData();
    if (state.map && state.auth.organisation) {
      state.map.setView([state.auth.organisation.latitude, state.auth.organisation.longitude], 16);
    }
    updateMapZones();
    updateMapSosMarkers();
    updateMapIncidentMarkers();
    renderAnalyticsCharts();
    if (state.currentView === 'orgadmin') {
      loadOrgAdminData();
    }
    showToast(`Switched to ${state.auth.organisation.name}`, 'success');
  } catch (e) {
    showToast('Error switching organisation.', 'danger');
  }
};

// ----------------------------------------------------
// Role-Locked Joining Links, Pending Status & Admin Org Setup
// ----------------------------------------------------
async function openJoinLinkFlow(token) {
  state.joinLinkToken = token;
  state.joinLinkData = null;
  const errCard = document.getElementById('joinLinkErrorCard');
  const contentWrap = document.getElementById('joinLinkContentWrap');
  if (errCard) errCard.style.display = 'none';
  if (contentWrap) contentWrap.style.display = 'none';
  switchView('join-link');

  try {
    const res = await apiFetch(`/api/join-links/${encodeURIComponent(token)}/`);
    const data = await res.json();
    if (!res.ok) {
      if (errCard) {
        errCard.textContent = data.error || 'This joining link is invalid or has been regenerated.';
        errCard.style.display = 'block';
      }
      return;
    }

    state.joinLinkData = data;
    const org = data.organisation;
    const logoWrap = document.getElementById('previewOrgLogoWrap');
    const nameEl = document.getElementById('headingJoinLink');
    const metaEl = document.getElementById('previewOrgMeta');
    const roleEl = document.getElementById('joinLinkRoleBadge');
    const portalBadge = document.getElementById('joinLinkPortalBadge');

    if (logoWrap) {
      const initials = (org.name || 'SG').split(/\s+/).slice(0, 2).map(w => w[0] || '').join('').toUpperCase();
      logoWrap.innerHTML = org.logo ? `<img src="${escapeHtml(org.logo)}" alt="${escapeHtml(org.name)}">` : escapeHtml(initials);
    }
    if (nameEl) nameEl.textContent = org.name;
    if (metaEl) metaEl.textContent = `${org.type_display}${org.address ? ` | ${org.address}` : ''}`;
    if (roleEl) roleEl.textContent = data.role === 'SECURITY' ? 'Security Officer (Locked)' : 'Student (Locked)';
    if (portalBadge) portalBadge.textContent = data.role === 'SECURITY' ? 'Security Joining Link' : 'Student Joining Link';

    setJoinLinkMode('register');
    if (contentWrap) contentWrap.style.display = 'block';
  } catch (err) {
    if (errCard) {
      errCard.textContent = 'Could not verify joining link right now.';
      errCard.style.display = 'block';
    }
  }
}

window.setJoinLinkMode = function (mode) {
  state.joinLinkMode = mode === 'login' ? 'login' : 'register';
  const regBtn = document.getElementById('joinModeRegisterBtn');
  const logBtn = document.getElementById('joinModeLoginBtn');
  const extra = document.getElementById('joinRegisterExtraFields');
  const fullNameIn = document.getElementById('joinFullNameInput');
  if (regBtn) regBtn.classList.toggle('active', state.joinLinkMode === 'register');
  if (logBtn) logBtn.classList.toggle('active', state.joinLinkMode === 'login');
  if (extra) extra.style.display = state.joinLinkMode === 'register' ? 'block' : 'none';
  if (fullNameIn) fullNameIn.required = state.joinLinkMode === 'register';
};

async function handleJoinLinkSubmit(e) {
  e.preventDefault();
  if (!state.joinLinkToken) return;
  const errEl = document.getElementById('joinLinkFormError');
  const btn = document.getElementById('joinLinkSubmitBtn');
  if (errEl) errEl.style.display = 'none';
  if (btn) btn.disabled = true;

  try {
    const payload = {
      mode: state.joinLinkMode,
      username: document.getElementById('joinUsernameInput').value.trim(),
      password: document.getElementById('joinPasswordInput').value,
    };
    if (state.joinLinkMode === 'register') {
      payload.full_name = document.getElementById('joinFullNameInput').value.trim();
      payload.phone_number = document.getElementById('joinPhoneInput').value.trim();
      payload.student_staff_id = document.getElementById('joinIdInput').value.trim();
    }

    const res = await apiFetch(`/api/join-links/${encodeURIComponent(state.joinLinkToken)}/submit/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      if (errEl) {
        errEl.textContent = data.error || 'Could not submit joining request.';
        errEl.style.display = 'block';
      }
      return;
    }

    if (window.history && window.history.replaceState) {
      window.history.replaceState({}, document.title, window.location.pathname);
    }
    await fetchAuthMe();
    showToast(data.message || 'Joining request submitted.', 'info');
    if (data.already_approved && state.auth.organisation) {
      await routeAuthenticatedUser();
    } else {
      renderPendingApprovalScreen();
      switchView('pending-approval');
    }
  } catch (err) {
    if (errEl) {
      errEl.textContent = 'Network error submitting joining request.';
      errEl.style.display = 'block';
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

function renderPendingApprovalScreen() {
  const pendingBox = document.getElementById('pendingApprovalsBox');
  if (!pendingBox) return;
  const pending = state.auth.pending_memberships || [];
  if (pending.length > 0) {
    pendingBox.innerHTML = pending.map(m => `
      <div style="background: #fef3c7; border: 1px solid #d97706; border-radius: var(--radius-md); padding: 0.75rem 1rem; font-size: 0.9rem; font-weight: 600; color: #78350f; margin-bottom: 0.5rem;">
        <strong>${escapeHtml(m.organisation_name)}</strong> | Requested Role: <span class="badge-category">${escapeHtml(m.role_display)}</span> | Status: <strong>${escapeHtml(m.status_display)}</strong>
      </div>
    `).join('');
  } else {
    pendingBox.innerHTML = '<div style="font-size: 0.85rem; color: var(--text-muted);">No active or pending organisation memberships found. Ask your Organisation Administrator for a joining link.</div>';
  }
}

window.refreshPendingApprovalStatus = async function () {
  await fetchAuthMe();
  if (state.auth.authenticated && state.auth.organisation) {
    showToast(`Approved! Welcome to ${state.auth.organisation.name}.`, 'success');
    await routeAuthenticatedUser();
  } else {
    renderPendingApprovalScreen();
    showToast('Still waiting for Organisation Admin approval.', 'info');
  }
};

function prepareCreateOrgFormMode() {
  const credsSection = document.getElementById('createOrgAdminCredsSection');
  const needsAdminAccount = !state.auth.authenticated;
  if (credsSection) credsSection.style.display = needsAdminAccount ? 'block' : 'none';
  ['setupAdminFullNameInput', 'setupAdminUsernameInput', 'setupAdminPasswordInput', 'setupAdminConfirmInput'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.required = needsAdminAccount;
  });
}

async function handleCreateOrgSubmit(e) {
  e.preventDefault();
  const form = e.target;
  const errEl = document.getElementById('createOrgError');
  const btn = document.getElementById('createOrgSubmitBtn');
  if (errEl) errEl.style.display = 'none';
  if (btn) btn.disabled = true;

  try {
    const formData = new FormData(form);
    const isInitialSetup = !state.auth.authenticated;
    if (!isInitialSetup) {
      formData.set('name', formData.get('org_name') || '');
    }
    const endpoint = isInitialSetup ? '/api/organisations/setup/' : '/api/organisations/';
    const res = await apiFetch(endpoint, {
      method: 'POST',
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) {
      if (errEl) {
        errEl.textContent = data.error || JSON.stringify(data);
        errEl.style.display = 'block';
      }
      return;
    }

    form.reset();
    await fetchAuthMe();
    await loadOrgData();
    initLeafletMap();
    if (state.map && state.auth.organisation) {
      state.map.setView([state.auth.organisation.latitude, state.auth.organisation.longitude], 16);
    }
    const createdName = (state.auth.organisation && state.auth.organisation.name) || data.name || 'Organisation';
    showToast(`Organisation "${createdName}" and Admin account ready!`, 'success');
    switchView('orgadmin');
  } catch (err) {
    if (errEl) {
      errEl.textContent = 'Network error while creating organisation.';
      errEl.style.display = 'block';
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ----------------------------------------------------
// Geolocation
// ----------------------------------------------------
function haversineMetersJs(lat1, lng1, lat2, lng2) {
  const R = 6371000;
  const toRad = d => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function setGpsNotice(message = '', isError = false) {
  const el = document.getElementById('gpsStatusNotice');
  if (!el) return;
  if (!message) {
    el.style.display = 'none';
    el.textContent = '';
    return;
  }
  el.textContent = message;
  el.style.color = isError ? '#991b1b' : '#78350f';
  el.style.fontWeight = '600';
  el.style.display = 'block';
}

function reportGpsError(err, notifyToast = false) {
  let msg = 'Unable to get your current GPS location. Using campus coordinates instead.';
  if (err && err.code === 1) {
    msg = 'Location access denied. Allow GPS in your browser to share your exact live location.';
  } else if (err && err.code === 2) {
    msg = 'GPS location is currently unavailable. Checking again...';
  } else if (err && err.code === 3) {
    msg = 'GPS signal timed out. Using your last known location.';
  }
  setGpsNotice(msg, err && err.code === 1);
  if (notifyToast) showToast(msg, 'warning');
  return msg;
}

async function syncLiveLocationIfNeeded(lat, lng, force = false) {
  const liveToggle = document.getElementById('liveGpsShareToggle');
  if (!liveToggle || !liveToggle.checked) return false;
  if (!state.auth.authenticated || !state.auth.organisation) return false;
  if (state.gpsSyncInFlight) return false;

  const nowMs = Date.now();
  if (!force) {
    if (nowMs - state.lastGpsSyncAt < GPS_MIN_INTERVAL_MS) return false;
    if (state.lastGpsSyncedCoords) {
      const movedMeters = haversineMetersJs(
        state.lastGpsSyncedCoords.lat,
        state.lastGpsSyncedCoords.lng,
        lat,
        lng
      );
      if (movedMeters < GPS_MIN_DISTANCE_METERS) return false;
    }
  }

  state.gpsSyncInFlight = true;
  try {
    const mode = state.auth.is_security ? 'SECURITY' : 'STUDENT';
    const ok = await placeMarkerAt(lat, lng, mode, true, true);
    if (ok) {
      state.lastGpsSyncAt = Date.now();
      state.lastGpsSyncedCoords = { lat, lng };
      state.lastGpsSyncTimeLabel = new Date().toLocaleTimeString();
      setGpsNotice('');
      updateLocationDisplay();
    }
    return ok;
  } finally {
    state.gpsSyncInFlight = false;
  }
}

async function deactivateOwnLiveMarkers() {
  if (!state.auth.authenticated || !state.auth.organisation) return;
  const ownMarkers = (state.locationMarkers || []).filter(
    m => m.is_owner && m.marker_type === 'STUDENT'
  );
  for (const m of ownMarkers) {
    try {
      await apiFetch(`/api/map/markers/${m.id}/`, { method: 'DELETE' });
    } catch (e) { }
  }
  if (ownMarkers.length) {
    await fetchMapData();
    updateMapLocationMarkers();
  }
}

function stopGpsWatch(deactivateRemote = false) {
  if (state.gpsWatchId !== null && 'geolocation' in navigator) {
    try {
      navigator.geolocation.clearWatch(state.gpsWatchId);
    } catch (e) { }
  }
  state.gpsWatchId = null;
  updateLocationDisplay();
  if (deactivateRemote) {
    deactivateOwnLiveMarkers();
  }
}

function startGpsWatch() {
  if (!('geolocation' in navigator)) {
    setGpsNotice('Live GPS is not supported in this browser.', true);
    return;
  }
  const liveToggle = document.getElementById('liveGpsShareToggle');
  if (!liveToggle || !liveToggle.checked) return;
  if (state.gpsWatchId !== null) return;

  try {
    state.gpsWatchId = navigator.geolocation.watchPosition(
      (pos) => {
        state.userCoords = { lat: pos.coords.latitude, lng: pos.coords.longitude };
        state.hasFreshBrowserGps = true;
        setGpsNotice('');
        updateLocationDisplay();
        syncLiveLocationIfNeeded(state.userCoords.lat, state.userCoords.lng, false);
      },
      (err) => {
        reportGpsError(err, false);
      },
      { enableHighAccuracy: true, maximumAge: 5000, timeout: 10000 }
    );
  } catch (e) {
    setGpsNotice('Could not start GPS tracking in this browser.', true);
  }
}

function initGeolocation() {
  if ('geolocation' in navigator) {
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        state.userCoords = { lat: pos.coords.latitude, lng: pos.coords.longitude };
        state.hasFreshBrowserGps = true;
        setGpsNotice('');
        updateLocationDisplay();
        syncLiveLocationIfNeeded(state.userCoords.lat, state.userCoords.lng, false);
      },
      (err) => {
        reportGpsError(err, false);
        updateLocationDisplay();
      },
      { enableHighAccuracy: true, timeout: 8000 }
    );
    const liveToggle = document.getElementById('liveGpsShareToggle');
    if (liveToggle && liveToggle.checked) {
      startGpsWatch();
    }
  } else {
    setGpsNotice('Browser GPS is unavailable; using campus default location.', false);
    updateLocationDisplay();
  }
}

function updateLocationDisplay() {
  const locEl = document.getElementById('detectedLocationText');
  const nearest = getNearestZone(state.userCoords.lat, state.userCoords.lng);
  if (locEl) {
    const label = nearest ? escapeHtml(nearest.name) : 'Campus GPS Ready';
    locEl.innerHTML = `<span class="loc-zone">${label}</span> <span style="color:#374151; font-weight:600;">(${state.userCoords.lat.toFixed(5)}, ${state.userCoords.lng.toFixed(5)})</span>`;
  }
  const syncEl = document.getElementById('lastGpsSyncLabel');
  if (syncEl) {
    syncEl.textContent = state.lastGpsSyncTimeLabel
      ? `Last updated ${state.lastGpsSyncTimeLabel}`
      : 'Turn on to share continuous updates with security';
  }
  const shareBadge = document.getElementById('gpsSharingBadge');
  const liveToggle = document.getElementById('liveGpsShareToggle');
  if (shareBadge) {
    const isOn = Boolean(liveToggle && liveToggle.checked);
    shareBadge.textContent = isOn ? 'Location Sharing: Active' : 'Location Sharing: Off';
    shareBadge.classList.toggle('active', isOn);
    shareBadge.classList.toggle('off', !isOn);
  }
  updateStudentMiniMap();
}

function getNearestZone(lat, lng) {
  if (!state.zones.length) return null;
  let best = state.zones[0];
  let minD = Infinity;
  state.zones.forEach(z => {
    const d = Math.hypot(z.latitude - lat, z.longitude - lng);
    if (d < minD) {
      minD = d;
      best = z;
    }
  });
  return best;
}

function ensureAudioContextUnlocked() {
  try {
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (!AudioContext) return false;
    if (!state.audioCtx) state.audioCtx = new AudioContext();
    if (state.audioCtx.state === 'suspended') {
      state.audioCtx.resume().then(() => {
        state.soundUnlocked = state.audioCtx && state.audioCtx.state === 'running';
        updateEmergencyVisualAlertFallback();
        renderEmergencyAlertsSetupPanel();
      }).catch(() => {});
    }
    if (state.audioCtx.state === 'running') {
      state.soundUnlocked = true;
    }
    return state.soundUnlocked;
  } catch (e) {
    return false;
  }
}

function playEmergencySound(loud = false) {
  if (!state.soundAlarmEnabled) return false;
  try {
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (!AudioContext) return false;
    if (!state.audioCtx) state.audioCtx = new AudioContext();
    if (state.audioCtx.state === 'suspended') {
      state.audioCtx.resume().catch(() => {});
    }
    if (state.audioCtx.state !== 'running') {
      state.soundUnlocked = false;
      return false;
    }
    state.soundUnlocked = true;
    const now = state.audioCtx.currentTime;
    const gainLevel = loud ? 0.42 : 0.25;

    const osc1 = state.audioCtx.createOscillator();
    const gain1 = state.audioCtx.createGain();
    osc1.type = 'sawtooth';
    osc1.frequency.setValueAtTime(920, now);
    osc1.frequency.linearRampToValueAtTime(660, now + 0.35);
    gain1.gain.setValueAtTime(gainLevel, now);
    gain1.gain.exponentialRampToValueAtTime(0.01, now + 0.38);
    osc1.connect(gain1);
    gain1.connect(state.audioCtx.destination);
    osc1.start(now);
    osc1.stop(now + 0.4);

    if (loud) {
      const osc2 = state.audioCtx.createOscillator();
      const gain2 = state.audioCtx.createGain();
      osc2.type = 'square';
      osc2.frequency.setValueAtTime(1040, now + 0.42);
      osc2.frequency.linearRampToValueAtTime(760, now + 0.8);
      gain2.gain.setValueAtTime(0.32, now + 0.42);
      gain2.gain.exponentialRampToValueAtTime(0.01, now + 0.85);
      osc2.connect(gain2);
      gain2.connect(state.audioCtx.destination);
      osc2.start(now + 0.42);
      osc2.stop(now + 0.86);
    }
    return true;
  } catch (e) {
    return false;
  }
}

// ----------------------------------------------------
// Organisation-Scoped Data Fetching
// ----------------------------------------------------
async function loadOrgData() {
  if (!state.auth.authenticated || !state.auth.organisation) return;
  if (!state.hasFreshBrowserGps && state.auth.organisation.latitude && state.auth.organisation.longitude) {
    state.userCoords = {
      lat: Number(state.auth.organisation.latitude),
      lng: Number(state.auth.organisation.longitude),
    };
  }
  try {
    const tasks = [
      fetchMapData(),
      fetchIncidents(state.activeStatusFilter),
      fetchContacts(),
      fetchMyLatestSos(),
      fetchNotifications(),
    ];
    if (isAiUiEnabled()) {
      tasks.push(fetchAnalyticsData());
    }
    if (state.auth.is_security) {
      tasks.push(fetchActiveSos());
    }
    await Promise.all(tasks);
    renderStudentIncidents();
    renderCommandCenterTable();
    renderActiveSosStream();
    renderContactsList();
    renderMySosStatusBanner();
    updateLocationDisplay();
  } catch (err) {
    console.error('Error loading org data:', err);
  }
}

async function fetchMapData() {
  if (!state.auth.organisation) return;
  try {
    const res = await apiFetch('/api/map/data/');
    if (!res.ok) return;
    const data = await res.json();
    state.zones = (data.zones || []).map(z => ({
      ...z,
      base_ai_risk_score: z.ai_risk_score,
      base_ai_risk_level: z.ai_risk_level,
      base_ai_advisory: z.ai_advisory,
      base_ai_reasons: z.ai_reasons || [],
    }));
    state.currentHour = data.current_hour;
    state.simulatedHour = data.current_hour;
    state.isNightTime = data.is_night_time;
    state.locationMarkers = data.location_markers || [];
    if (state.auth.is_security) {
      state.activeSos = data.active_sos || [];
    }

    updateMapLocationMarkers();

    const slider = document.getElementById('simHourSlider');
    const label = document.getElementById('simHourDisplay');
    if (slider) slider.value = state.currentHour;
    if (label) label.textContent = formatHourLabel(state.currentHour) + ' (Live)';

    updateNightAdvisoryBanner();
    populateZoneSelectOptions();
    updateStudentMiniMap();
    updateSecurityMiniMap();
    if (state.zones.length > 0) {
      const refreshed = state.selectedZone ? state.zones.find(z => z.id === state.selectedZone.id) : null;
      state.selectedZone = refreshed || state.zones[0];
    } else {
      state.selectedZone = null;
    }
    updateZoneInspector();
    return data;
  } catch (e) { }
}

async function fetchIncidents(statusFilter = '') {
  if (!state.auth.organisation) return [];
  try {
    let url = '/api/incidents/';
    if (statusFilter && statusFilter !== 'ALL') {
      url += `?status=${encodeURIComponent(statusFilter)}`;
    }
    const res = await apiFetch(url);
    if (!res.ok) return [];
    const data = await res.json();
    state.incidents = data;
    return data;
  } catch (e) {
    return [];
  }
}

async function fetchActiveSos() {
  if (!state.auth.is_security || !state.auth.organisation) {
    state.activeSos = [];
    return [];
  }
  try {
    const res = await apiFetch('/api/sos/active/');
    if (!res.ok) return [];
    const data = await res.json();
    const prevCount = state.activeSos.length;
    state.activeSos = data;

    const badge = document.getElementById('sosActiveBadge');
    if (badge) {
      badge.textContent = data.length;
      badge.classList.toggle('alert-active', data.length > 0);
    }

    processActiveSosEmergencyState(data);

    renderActiveSosStream();
    renderOrgAdminUnackBanner();
    updateOrgAdminSummary();
    updateMapSosMarkers();
    return data;
  } catch (e) {
    return [];
  }
}

async function fetchMyLatestSos() {
  if (!state.auth.authenticated || !state.auth.organisation) return null;
  try {
    const res = await apiFetch('/api/sos/my/');
    if (!res.ok) return null;
    const payload = await res.json();
    const prevStatus = state.mySosData ? state.mySosData.status : null;
    const prevId = state.mySosData ? state.mySosData.id : null;
    const alert = payload.alert;

    if (!alert) {
      state.mySosData = null;
      state.mySosId = null;
      return null;
    }

    // Hide old resolved/cancelled/false-alarm alerts if dismissed previously
    const dismissedId = localStorage.getItem(`sg_dismissed_sos_${state.auth.organisation.id}`);
    const isEnded = ['RESOLVED', 'CANCELLED', 'FALSE_ALARM', 'TEST'].includes(alert.status);
    if (dismissedId && String(alert.id) === dismissedId && isEnded) {
      state.mySosData = null;
      return null;
    }

    state.mySosId = String(alert.id);
    state.mySosData = alert;
    renderMySosStatusBanner();

    if (!alert.is_active) {
      const liveToggle = document.getElementById('liveGpsShareToggle');
      if (liveToggle && liveToggle.checked) {
        liveToggle.checked = false;
      }
      if (state.gpsWatchId !== null) {
        stopGpsWatch(true);
      }
    }

    if (prevId === alert.id && prevStatus && prevStatus !== alert.status) {
      if (alert.status === 'ACKNOWLEDGED') {
        showToast(`Accepted by Security (${alert.acknowledged_by || 'Campus Security'}).`, 'success');
      } else if (alert.status === 'RESPONDING') {
        showToast(`Security officer is En Route (${alert.responder_assigned || 'Security Unit'}).`, 'success');
      } else if (['RESOLVED', 'CANCELLED', 'FALSE_ALARM'].includes(alert.status)) {
        const endLabel = alert.status === 'CANCELLED' ? 'cancelled' : (alert.status === 'FALSE_ALARM' ? 'marked false alarm' : 'resolved');
        showToast(`Your emergency SOS was ${endLabel}. Live location sharing stopped.`, 'info');
        stopGpsWatch(true);
      }
      const modal = document.getElementById('sosActiveModal');
      if (modal && modal.classList.contains('active')) {
        openSosActiveModal(alert);
      }
    }
    return alert;
  } catch (e) {
    return null;
  }
}

async function fetchAnalyticsData() {
  if (!state.auth.organisation || !isAiUiEnabled()) return;
  try {
    const res = await apiFetch('/api/analytics/summary/');
    if (!res.ok) return;
    const data = await res.json();
    state.metrics = data.metrics || {};
    state.analytics = data;
    updateKpiCards();
    return data;
  } catch (e) { }
}

async function fetchContacts() {
  if (!state.auth.organisation) return;
  try {
    const res = await apiFetch('/api/contacts/');
    if (!res.ok) return;
    state.contacts = await res.json();
  } catch (e) { }
}

function updateNightAdvisoryBanner() {
  const banner = document.getElementById('nightAdvisoryBanner');
  const textEl = document.getElementById('nightAdvisoryText');
  if (!banner || !textEl) return;

  if (state.isNightTime && state.auth.organisation) {
    banner.style.display = 'flex';
    textEl.innerHTML = `<strong>Night Safety Advisory (${escapeHtml(state.auth.organisation.name)}):</strong> Reduced visibility after dark. High-risk zones have elevated patrol monitoring.`;
  } else {
    banner.style.display = 'none';
  }
}

function populateZoneSelectOptions() {
  const select = document.getElementById('incidentZoneSelect');
  if (!select) return;
  const currentVal = select.value;
  select.innerHTML = '<option value="">Auto-Detect Nearest Zone (Recommended)</option>';
  state.zones.forEach(z => {
    const opt = document.createElement('option');
    opt.value = z.id;
    opt.textContent = isAiUiEnabled() ? `${z.name} [Risk: ${z.ai_risk_level}]` : z.name;
    select.appendChild(opt);
  });
  if (currentVal) select.value = currentVal;
}

// ----------------------------------------------------
// Event Listeners
// ----------------------------------------------------
function initEventListeners() {
  const loginForm = document.getElementById('loginForm');
  if (loginForm) loginForm.addEventListener('submit', handleLoginSubmit);

  const joinLinkForm = document.getElementById('joinLinkSubmitForm');
  if (joinLinkForm) joinLinkForm.addEventListener('submit', handleJoinLinkSubmit);

  const createOrgForm = document.getElementById('createOrgForm');
  if (createOrgForm) createOrgForm.addEventListener('submit', handleCreateOrgSubmit);

  const sosBtn = document.getElementById('giantSosBtn');
  if (sosBtn) sosBtn.addEventListener('click', openGuidedSosFlow);

  const guidedPhotoInput = document.getElementById('guidedSosPhotoInput');
  if (guidedPhotoInput) {
    guidedPhotoInput.addEventListener('change', handleGuidedSosPhotoSelected);
  }

  const descInput = document.getElementById('incidentDescription');
  const titleInput = document.getElementById('incidentTitle');
  if (descInput) descInput.addEventListener('input', triggerLiveAiClassification);
  if (titleInput) titleInput.addEventListener('input', triggerLiveAiClassification);

  const anonCheck = document.getElementById('incidentAnonymousCheck');
  if (anonCheck) {
    anonCheck.addEventListener('change', () => {
      state.anonUserTouched = true;
      toggleAnonymousInputs(anonCheck.checked);
    });
  }

  const incidentForm = document.getElementById('incidentReportForm');
  if (incidentForm) incidentForm.addEventListener('submit', handleIncidentSubmit);

  const dropzone = document.getElementById('fileUploadZone');
  const fileInput = document.getElementById('incidentEvidenceFile');
  if (dropzone && fileInput) {
    dropzone.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', handleFileSelected);
  }

  document.querySelectorAll('.filter-btn[data-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn[data-filter]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      state.activeStatusFilter = btn.dataset.filter;
      fetchIncidents(state.activeStatusFilter).then(renderCommandCenterTable);
    });
  });

  const searchInput = document.getElementById('incidentSearchInput');
  if (searchInput) searchInput.addEventListener('input', applyTableSearchFilter);

  const slider = document.getElementById('simHourSlider');
  if (slider) slider.addEventListener('input', handleSimHourChange);

  const refreshFeedBtn = document.getElementById('refreshFeedBtn');
  if (refreshFeedBtn) {
    refreshFeedBtn.addEventListener('click', () => {
      showToast('Syncing organisation data...', 'info');
      loadOrgData().then(() => {
        updateMapZones();
        updateMapSosMarkers();
        updateMapIncidentMarkers();
        renderAnalyticsCharts();
        showToast('Synchronized.', 'success');
      });
    });
  }

  const seedDemoBtn = document.getElementById('seedDemoBtn');
  if (seedDemoBtn) {
    seedDemoBtn.addEventListener('click', async () => {
      const res = await apiFetch('/api/seed-data/', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || 'Permission denied.', 'danger');
        return;
      }
      showToast(data.message || 'Demo data initialized.', 'success');
      await loadOrgData();
      updateMapZones();
      updateMapSosMarkers();
      updateMapIncidentMarkers();
      renderAnalyticsCharts();
    });
  }

  // Org Admin Forms
  const createZoneForm = document.getElementById('createZoneForm');
  if (createZoneForm) createZoneForm.addEventListener('submit', handleCreateZone);

  const createContactForm = document.getElementById('createContactForm');
  if (createContactForm) createContactForm.addEventListener('submit', handleCreateContact);

  const editOrgForm = document.getElementById('editOrgProfileForm');
  if (editOrgForm) editOrgForm.addEventListener('submit', handleUpdateOrgProfile);

  const profilePhotoInput = document.getElementById('myProfilePhotoInput');
  if (profilePhotoInput) {
    profilePhotoInput.addEventListener('change', handleMyProfilePhotoSelected);
  }

  const liveGpsToggle = document.getElementById('liveGpsShareToggle');
  if (liveGpsToggle) {
    liveGpsToggle.addEventListener('change', () => {
      if (liveGpsToggle.checked) {
        if (!state.mySosData || !state.mySosData.is_active) {
          liveGpsToggle.checked = false;
          setGpsNotice('Live location is shared only during an active SOS and stops automatically when it ends.', false);
          showToast('Live location starts automatically when you send an SOS.', 'info');
          return;
        }
        if (state.auth.authenticated && state.auth.organisation) {
          startGpsWatch();
          syncLiveLocationIfNeeded(state.userCoords.lat, state.userCoords.lng, true);
          showToast('Live location sharing enabled (keep this screen open).', 'info');
        }
      } else {
        stopGpsWatch(true);
        showToast('Live GPS tracking stopped.', 'info');
      }
    });
  }

  document.addEventListener('click', (ev) => {
    const wrap = document.getElementById('notifBellWrap');
    const panel = document.getElementById('notifPanel');
    if (wrap && panel && panel.style.display === 'block' && !wrap.contains(ev.target)) {
      panel.style.display = 'none';
      const bellBtn = document.getElementById('notifBellBtn');
      if (bellBtn) bellBtn.setAttribute('aria-expanded', 'false');
    }
  });
}

function toggleAnonymousInputs(isAnon) {
  const nameInput = document.getElementById('incidentReporterName');
  const phoneInput = document.getElementById('incidentReporterPhone');
  const row = document.getElementById('reporterIdentityRow');
  if (nameInput) {
    if (isAnon) nameInput.value = '';
    nameInput.disabled = isAnon;
    nameInput.placeholder = isAnon ? 'Hidden (Anonymous Report)' : 'Optional';
  }
  if (phoneInput) {
    if (isAnon) phoneInput.value = '';
    phoneInput.disabled = isAnon;
  }
  if (row) row.style.opacity = isAnon ? '0.5' : '1';
}

function applyTableSearchFilter() {
  const searchInput = document.getElementById('incidentSearchInput');
  if (!searchInput) return;
  const q = searchInput.value.toLowerCase();
  document.querySelectorAll('#incidentsTableBody tr').forEach(r => {
    r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}

// ----------------------------------------------------
// Guided 4-Step Student SOS Flow & Status Screen
// ----------------------------------------------------
const GUIDED_CATEGORY_LABELS = {
  MEDICAL: 'Medical emergency',
  HARASSMENT: 'Threat or harassment',
  FIRE: 'Fire',
  ACCIDENT: 'Accident',
  OTHER: 'Other',
};

window.openGuidedSosFlow = function () {
  if (!state.auth.authenticated || !state.auth.organisation) {
    showToast('Please sign in to your organisation first.', 'danger');
    switchView('landing');
    return;
  }

  state.guidedSos = {
    step: 1,
    category: '',
    categoryLabel: '',
    details: '',
    photoFile: null,
    photoDataUrl: '',
    gpsStatus: 'idle',
    gpsLat: null,
    gpsLng: null,
    gpsZoneName: '',
    gpsMessage: '',
  };

  document.querySelectorAll('.sg-quickpick-btn').forEach(b => b.classList.remove('active'));
  const detailsInput = document.getElementById('guidedSosDetailsInput');
  if (detailsInput) detailsInput.value = '';
  const photoInput = document.getElementById('guidedSosPhotoInput');
  if (photoInput) photoInput.value = '';
  const photoBox = document.getElementById('guidedSosPhotoPreviewBox');
  if (photoBox) photoBox.style.display = 'none';
  const photoThumb = document.getElementById('guidedSosPhotoThumb');
  if (photoThumb) photoThumb.src = '';

  ['guidedSosStep1Error', 'guidedSosPhotoError', 'guidedSosSendError'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.style.display = 'none';
  });

  const overlay = document.getElementById('guidedSosOverlay');
  if (overlay) overlay.style.display = 'flex';
  renderGuidedSosStep();
};

window.cancelGuidedSosFlow = function () {
  const overlay = document.getElementById('guidedSosOverlay');
  if (overlay) overlay.style.display = 'none';
};

window.selectGuidedSosCategory = function (catKey, btnEl) {
  document.querySelectorAll('.sg-quickpick-btn').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  state.guidedSos.category = catKey;
  state.guidedSos.categoryLabel = GUIDED_CATEGORY_LABELS[catKey] || 'Other';
  const errEl = document.getElementById('guidedSosStep1Error');
  if (errEl) errEl.style.display = 'none';
};

window.handleGuidedSosDetailsInput = function () {
  const detailsInput = document.getElementById('guidedSosDetailsInput');
  state.guidedSos.details = detailsInput ? detailsInput.value : '';
  const errEl = document.getElementById('guidedSosStep1Error');
  if (errEl) errEl.style.display = 'none';
};

window.triggerGuidedSosPhotoPick = function () {
  const input = document.getElementById('guidedSosPhotoInput');
  if (input) input.click();
};

function handleGuidedSosPhotoSelected(e) {
  const input = e && e.target ? e.target : document.getElementById('guidedSosPhotoInput');
  const errEl = document.getElementById('guidedSosPhotoError');
  if (errEl) errEl.style.display = 'none';
  if (!input || !input.files || !input.files[0]) return;

  const file = input.files[0];
  const allowedTypes = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
  if (!allowedTypes.includes(file.type)) {
    if (errEl) {
      errEl.textContent = 'Unsupported image format. Please choose JPG, PNG, WebP, or GIF.';
      errEl.style.display = 'block';
    }
    input.value = '';
    return;
  }
  if (file.size > 5 * 1024 * 1024) {
    if (errEl) {
      errEl.textContent = 'Photo must be 5 MB or smaller.';
      errEl.style.display = 'block';
    }
    input.value = '';
    return;
  }

  state.guidedSos.photoFile = file;
  const nameEl = document.getElementById('guidedSosPhotoName');
  const box = document.getElementById('guidedSosPhotoPreviewBox');
  const thumb = document.getElementById('guidedSosPhotoThumb');
  if (nameEl) nameEl.textContent = file.name;
  if (box) box.style.display = 'flex';

  const reader = new FileReader();
  reader.onload = (ev) => {
    state.guidedSos.photoDataUrl = ev.target.result || '';
    if (thumb) thumb.src = state.guidedSos.photoDataUrl;
    if (state.guidedSos.step === 4) renderGuidedSosStep();
  };
  reader.readAsDataURL(file);
  renderGuidedSosStep();
}

window.clearGuidedSosPhoto = function () {
  state.guidedSos.photoFile = null;
  state.guidedSos.photoDataUrl = '';
  const input = document.getElementById('guidedSosPhotoInput');
  const box = document.getElementById('guidedSosPhotoPreviewBox');
  const thumb = document.getElementById('guidedSosPhotoThumb');
  const errEl = document.getElementById('guidedSosPhotoError');
  if (input) input.value = '';
  if (box) box.style.display = 'none';
  if (thumb) thumb.src = '';
  if (errEl) errEl.style.display = 'none';
  renderGuidedSosStep();
};

window.requestGuidedSosLocation = function () {
  state.guidedSos.gpsStatus = 'loading';
  state.guidedSos.gpsLat = null;
  state.guidedSos.gpsLng = null;
  state.guidedSos.gpsZoneName = '';
  state.guidedSos.gpsMessage = 'Checking your device GPS...';
  renderGuidedSosLocationBox();

  if (!('geolocation' in navigator)) {
    state.guidedSos.gpsStatus = 'unavailable';
    state.guidedSos.gpsMessage = 'Location is unavailable in this browser. You can still continue and send SOS, but officers will not see your live location.';
    renderGuidedSosLocationBox();
    return;
  }

  let settled = false;
  const guardTimer = setTimeout(() => {
    if (settled) return;
    settled = true;
    state.guidedSos.gpsStatus = 'unavailable';
    state.guidedSos.gpsMessage = 'Location lookup timed out. Try again or continue — if you continue without location, officers will not see your live location.';
    renderGuidedSosLocationBox();
  }, 6500);

  navigator.geolocation.getCurrentPosition(
    (pos) => {
      if (settled) return;
      settled = true;
      clearTimeout(guardTimer);
      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      state.userCoords = { lat, lng };
      state.hasFreshBrowserGps = true;
      updateLocationDisplay();

      const nearestZone = getNearestZone(lat, lng);
      state.guidedSos.gpsStatus = 'found';
      state.guidedSos.gpsLat = lat;
      state.guidedSos.gpsLng = lng;
      state.guidedSos.gpsZoneName = nearestZone ? nearestZone.name : 'Campus Grounds';
      state.guidedSos.gpsMessage = `${state.guidedSos.gpsZoneName} (${lat.toFixed(5)}, ${lng.toFixed(5)})`;
      renderGuidedSosLocationBox();
    },
    (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(guardTimer);
      const denied = Boolean(err && err.code === 1);
      state.guidedSos.gpsStatus = denied ? 'denied' : 'unavailable';
      state.guidedSos.gpsLat = null;
      state.guidedSos.gpsLng = null;
      state.guidedSos.gpsMessage = denied
        ? 'Location permission was denied. You can still continue and send SOS, but officers will not see your live location.'
        : 'Location is currently unavailable. Try again or continue — if you continue without location, officers will not see your live location.';
      renderGuidedSosLocationBox();
    },
    { enableHighAccuracy: true, timeout: 6000, maximumAge: 5000 }
  );
};

function renderGuidedSosLocationBox() {
  const box = document.getElementById('guidedSosLocBox');
  const statusEl = document.getElementById('guidedSosLocStatus');
  const detailEl = document.getElementById('guidedSosLocDetail');
  const retryBtn = document.getElementById('guidedSosGpsRetryBtn');
  if (!box || !statusEl || !detailEl) return;

  box.className = 'sg-guided-loc-box';
  if (state.guidedSos.gpsStatus === 'found') {
    box.classList.add('found');
    statusEl.textContent = 'Location found';
    detailEl.textContent = state.guidedSos.gpsMessage;
    if (retryBtn) retryBtn.style.display = 'inline-block';
  } else if (state.guidedSos.gpsStatus === 'denied' || state.guidedSos.gpsStatus === 'unavailable') {
    box.classList.add('warn');
    statusEl.textContent = state.guidedSos.gpsStatus === 'denied' ? 'Location permission denied' : 'Location unavailable';
    detailEl.textContent = state.guidedSos.gpsMessage;
    if (retryBtn) retryBtn.style.display = 'inline-block';
  } else {
    statusEl.textContent = 'Checking your location...';
    detailEl.textContent = 'Please allow location access when your browser prompts you.';
    if (retryBtn) retryBtn.style.display = 'none';
  }
}

function renderGuidedSosStep() {
  const step = state.guidedSos.step;
  const titles = {
    1: 'What happened?',
    2: 'Add a photo (optional)',
    3: 'Your location',
    4: 'Review and send',
  };
  const indicator = document.getElementById('guidedSosStepIndicator');
  const heading = document.getElementById('guidedSosHeading');
  if (indicator) indicator.textContent = `Step ${step} of 4`;
  if (heading) heading.textContent = titles[step] || 'Emergency Help';

  [1, 2, 3, 4].forEach(n => {
    const el = document.getElementById(`guidedSosStep${n}`);
    if (el) el.style.display = n === step ? 'block' : 'none';
  });

  const nextBtn = document.getElementById('guidedSosNextBtn');
  const skipBtn = document.getElementById('guidedSosSkipBtn');
  const sendBtn = document.getElementById('guidedSosSendBtn');
  const backBtn = document.getElementById('guidedSosBackBtn');

  if (backBtn) backBtn.style.display = 'inline-block';
  if (skipBtn) skipBtn.style.display = (step === 2 && !state.guidedSos.photoFile) ? 'inline-block' : 'none';
  if (nextBtn) {
    nextBtn.style.display = step < 4 ? 'inline-flex' : 'none';
    if (step === 2) {
      nextBtn.style.display = state.guidedSos.photoFile ? 'inline-flex' : 'none';
    }
    nextBtn.textContent = 'Continue';
  }
  if (sendBtn) sendBtn.style.display = step === 4 ? 'inline-block' : 'none';

  if (step === 3) {
    renderGuidedSosLocationBox();
  } else if (step === 4) {
    const issueEl = document.getElementById('guidedReviewIssue');
    const photoEl = document.getElementById('guidedReviewPhoto');
    const locEl = document.getElementById('guidedReviewLocation');
    const catText = state.guidedSos.categoryLabel || 'Other';
    const detailsText = (state.guidedSos.details || '').trim();
    if (issueEl) {
      issueEl.innerHTML = `<strong>${escapeHtml(catText)}</strong>${detailsText ? `<div style="margin-top:0.2rem;color:#334155;">${escapeHtml(detailsText)}</div>` : ''}`;
    }
    if (photoEl) {
      if (state.guidedSos.photoFile) {
        photoEl.innerHTML = `
          <div>${escapeHtml(state.guidedSos.photoFile.name)}</div>
          ${state.guidedSos.photoDataUrl ? `<img src="${escapeHtml(state.guidedSos.photoDataUrl)}" alt="Photo preview" class="sg-review-thumb">` : ''}
        `;
      } else {
        photoEl.textContent = 'No photo attached';
      }
    }
    if (locEl) {
      locEl.textContent = (state.guidedSos.gpsStatus === 'found' && state.guidedSos.gpsLat != null)
        ? `Location found — ${state.guidedSos.gpsMessage}`
        : 'Location not shared — officers will not see your live location.';
    }
  }

  updateCallSecurityButtons();
  initIcons();
}

window.guidedSosGoNext = function () {
  const step = state.guidedSos.step;
  if (step === 1) {
    const detailsInput = document.getElementById('guidedSosDetailsInput');
    state.guidedSos.details = detailsInput ? detailsInput.value : state.guidedSos.details;
    const hasCategory = Boolean(state.guidedSos.category);
    const hasDetails = Boolean((state.guidedSos.details || '').trim());
    if (!hasCategory && !hasDetails) {
      const errEl = document.getElementById('guidedSosStep1Error');
      if (errEl) {
        errEl.textContent = 'Please choose an option or enter details about what happened before continuing.';
        errEl.style.display = 'block';
      }
      return;
    }
  }
  if (step < 4) {
    state.guidedSos.step = step + 1;
    renderGuidedSosStep();
    if (state.guidedSos.step === 3 && state.guidedSos.gpsStatus === 'idle') {
      requestGuidedSosLocation();
    }
  }
};

window.guidedSosGoBack = function () {
  if (state.guidedSos.step <= 1) {
    cancelGuidedSosFlow();
    return;
  }
  state.guidedSos.step -= 1;
  renderGuidedSosStep();
};

function formatSosSendErrorMessage(status, parsedBody, rawText) {
  if (status === 400) {
    if (parsedBody && typeof parsedBody === 'object') {
      if (parsedBody.category) {
        return 'Please choose what happened.';
      }
      if (parsedBody.image_evidence) {
        const msg = Array.isArray(parsedBody.image_evidence) ? parsedBody.image_evidence[0] : parsedBody.image_evidence;
        return `Photo error: ${msg}`;
      }
      if (parsedBody.error) {
        return String(parsedBody.error);
      }
      const fieldMsgs = Object.entries(parsedBody)
        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
        .filter(Boolean);
      if (fieldMsgs.length) {
        return fieldMsgs.join(' | ');
      }
    }
    return 'Please choose what happened.';
  }
  if (status === 401 || status === 403) {
    return 'Your session has expired or your account is not approved. Please sign in again.';
  }
  if (status === 429) {
    const rateMsg = parsedBody && (parsedBody.error || parsedBody.detail);
    return rateMsg ? String(rateMsg) : 'Rate limit reached. Please wait a few minutes or call campus security.';
  }
  if (status >= 500) {
    return 'Server problem. Try again, or call campus security.';
  }
  if (parsedBody && (parsedBody.error || parsedBody.detail)) {
    return String(parsedBody.error || parsedBody.detail);
  }
  if (rawText && rawText.trim().length < 200) {
    return rawText.trim();
  }
  return 'Not sent. Try again, or call campus security.';
}

window.submitGuidedSos = async function () {
  const sendBtn = document.getElementById('guidedSosSendBtn');
  const stepErr = document.getElementById('guidedSosSendError');
  const stepErrText = document.getElementById('guidedSosSendErrorText');
  if (stepErr) stepErr.style.display = 'none';
  if (sendBtn) {
    sendBtn.disabled = true;
    sendBtn.textContent = 'Sending...';
  }

  const chosenCat = state.guidedSos.category || 'OTHER';
  const details = (state.guidedSos.details || '').trim();
  const hasGps = state.guidedSos.gpsStatus === 'found' && state.guidedSos.gpsLat != null && state.guidedSos.gpsLng != null;

  try {
    const formData = new FormData();
    if (hasGps) {
      formData.append('latitude', String(state.guidedSos.gpsLat));
      formData.append('longitude', String(state.guidedSos.gpsLng));
    }
    formData.append('category', chosenCat);
    formData.append('user_name', (state.auth.full_name || state.auth.username || '').slice(0, 100));
    formData.append('user_phone', (state.auth.phone_number || '').slice(0, 20));
    formData.append('notes', details || `${GUIDED_CATEGORY_LABELS[chosenCat] || 'Emergency'} reported`);
    formData.append('description', details || `${GUIDED_CATEGORY_LABELS[chosenCat] || 'Emergency'} reported`);
    if (state.guidedSos.photoFile) {
      formData.append('image_evidence', state.guidedSos.photoFile);
    }

    const res = await apiFetch('/api/sos/trigger/', {
      method: 'POST',
      body: formData,
    });
    const rawText = await res.text().catch(() => '');
    let result = {};
    try {
      result = rawText ? JSON.parse(rawText) : {};
    } catch (parseErr) {
      result = {};
    }

    if (!res.ok) {
      console.error('SOS send failed:', { status: res.status, statusText: res.statusText, body: result, rawText });
      const errDetail = formatSosSendErrorMessage(res.status, result, rawText);
      if (stepErr && stepErrText) {
        stepErrText.textContent = errDetail;
        stepErr.style.display = 'block';
      }
      showSosFailureBanner(errDetail);
      showToast(errDetail, 'danger');
      return;
    }

    cancelGuidedSosFlow();
    const errBanner = document.getElementById('sosSendErrorBanner');
    if (errBanner) errBanner.style.display = 'none';

    state.mySosId = String(result.id);
    state.mySosData = result;
    localStorage.removeItem(`sg_dismissed_sos_${state.auth.organisation.id}`);
    renderMySosStatusBanner();

    showToast(`SOS sent (#SOS-${result.id}). Keep this screen open.`, 'danger');

    const liveToggle = document.getElementById('liveGpsShareToggle');
    if (hasGps && liveToggle && 'geolocation' in navigator) {
      liveToggle.checked = true;
      startGpsWatch();
      syncLiveLocationIfNeeded(state.guidedSos.gpsLat, state.guidedSos.gpsLng, true);
    }

    await Promise.all([fetchMapData(), fetchNotifications()]);
    if (state.auth.is_security) await fetchActiveSos();
    updateMapZones();
    updateMapSosMarkers();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } catch (err) {
    console.error('SOS network error:', err);
    const msg = 'No internet connection. Try again or call campus security.';
    if (stepErr && stepErrText) {
      stepErrText.textContent = msg;
      stepErr.style.display = 'block';
    }
    showSosFailureBanner(msg);
    showToast(msg, 'danger');
  } finally {
    if (sendBtn) {
      sendBtn.disabled = false;
      sendBtn.textContent = 'Send SOS';
    }
  }
};

function getCampusSecurityPhone() {
  const org = state.auth && state.auth.organisation;
  if (!org) return '';
  return (org.campus_emergency_phone || org.contact_phone || '').trim();
}

function updateCallSecurityButtons() {
  const phone = getCampusSecurityPhone();
  const targets = [
    { btn: 'callCampusSecurityBtn', lbl: 'callCampusSecurityLabel', unset: 'callCampusSecurityUnset' },
    { btn: 'guidedSosCallBtn', lbl: 'guidedSosCallLabel', unset: 'guidedSosCallUnset' },
    { btn: 'sosErrorCallLink', lbl: null, unset: 'sosErrorCallUnset' },
    { btn: 'guidedSosErrorCallBtn', lbl: null, unset: 'guidedSosErrorCallUnset' },
  ];
  targets.forEach(t => {
    const callBtn = document.getElementById(t.btn);
    const callLabel = t.lbl ? document.getElementById(t.lbl) : null;
    const unsetMsg = document.getElementById(t.unset);
    if (callBtn) {
      callBtn.style.display = 'inline-flex';
      if (phone) {
        callBtn.href = `tel:${phone.replace(/[^\d+]/g, '')}`;
        callBtn.removeAttribute('aria-disabled');
        callBtn.tabIndex = 0;
        callBtn.classList.remove('is-disabled');
        const labelText = `Call Campus Security (${phone})`;
        if (callLabel) callLabel.textContent = labelText;
        else callBtn.textContent = labelText;
        if (unsetMsg) unsetMsg.style.display = 'none';
      } else {
        callBtn.removeAttribute('href');
        callBtn.setAttribute('aria-disabled', 'true');
        callBtn.tabIndex = -1;
        callBtn.classList.add('is-disabled');
        const disabledText = 'Call Campus Security (Not Set)';
        if (callLabel) callLabel.textContent = disabledText;
        else callBtn.textContent = disabledText;
        if (unsetMsg) {
          unsetMsg.textContent = 'Ask your admin to set the campus emergency number in Org Profile.';
          unsetMsg.style.display = 'block';
        }
      }
    }
  });
}

function showSosFailureBanner(message) {
  const banner = document.getElementById('sosSendErrorBanner');
  const textEl = document.getElementById('sosSendErrorText');
  if (!banner) return;
  if (textEl) textEl.textContent = message;
  updateCallSecurityButtons();
  banner.style.display = 'block';
}

window.retryFailedSos = function () {
  if (state.guidedSos && (state.guidedSos.category || state.guidedSos.details)) {
    const overlay = document.getElementById('guidedSosOverlay');
    if (overlay) overlay.style.display = 'flex';
    state.guidedSos.step = 4;
    renderGuidedSosStep();
    submitGuidedSos();
  } else {
    openGuidedSosFlow();
  }
};

window.cancelMyActiveSos = function (sosId) {
  confirmAction(
    'Cancel SOS — I Am Safe',
    `Confirm you are safe and cancel alert #SOS-${sosId}? Live location sharing will stop immediately.`,
    async () => {
      const res = await apiFetch(`/api/sos/${sosId}/resolve/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'CANCEL' }),
      });
      if (res.ok) {
        const updated = await res.json();
        state.mySosData = updated;
        const liveToggle = document.getElementById('liveGpsShareToggle');
        if (liveToggle) liveToggle.checked = false;
        stopGpsWatch(true);
        renderMySosStatusBanner();
        closeAllModals();
        await Promise.all([fetchMapData(), fetchNotifications()]);
        showToast('SOS cancelled. Live location sharing stopped.', 'info');
      } else {
        showToast('Could not cancel SOS right now.', 'danger');
      }
    }
  );
};

function getFriendlySosStatusLabel(s) {
  if (!s) return 'Sent';
  const map = {
    ACTIVE: 'Sent',
    ACKNOWLEDGED: 'Security received',
    RESPONDING: 'Officer on the way',
    RESOLVED: 'Resolved',
    CANCELLED: 'Cancelled',
    FALSE_ALARM: 'False Alarm',
  };
  return map[s.status] || s.status_display || s.status;
}

function renderMySosStatusBanner() {
  const banner = document.getElementById('mySosStatusBanner');
  const allClear = document.getElementById('studentAllClearBar');
  if (!banner) return;

  const s = state.mySosData;
  if (!s) {
    banner.style.display = 'none';
    if (allClear) allClear.style.display = 'flex';
    return;
  }
  if (allClear) allClear.style.display = 'none';

  let stateVariant = 'active';
  let badgeClass = 'status-pending';
  let statusBadgeText = getFriendlySosStatusLabel(s);
  const locShared = s.latitude !== null && s.latitude !== undefined && s.longitude !== null && s.longitude !== undefined;
  const liveNote = locShared
    ? 'Keep this screen open while sharing your live location.'
    : 'Live location was not shared with officers.';
  let titleText = 'SOS Sent — Waiting for Security';
  let detailText = `Alert sent to ${escapeHtml(s.organisation_name || 'Campus')} Security. ${liveNote}`;
  let stepIndex = 1;

  const responses = Array.isArray(s.officer_responses) ? s.officer_responses : [];
  const respListText = responses.length
    ? responses.map(r => `${escapeHtml(r.officer_name)} (${escapeHtml(r.status_display || r.status)})`).join(', ')
    : '';

  if (s.status === 'ACKNOWLEDGED') {
    stateVariant = 'responding';
    badgeClass = 'status-dispatched';
    titleText = 'Security received your SOS';
    detailText = respListText
      ? `Accepted by ${respListText}. ${liveNote}`
      : `Accepted by ${escapeHtml(s.acknowledged_by || 'Campus Security')}. ${liveNote}`;
    stepIndex = 2;
  } else if (s.status === 'RESPONDING') {
    stateVariant = 'responding';
    badgeClass = 'status-dispatched';
    titleText = 'Officer on the way';
    const officerLabel = s.assigned_officer_name || s.responder_assigned || 'Security Patrol';
    detailText = respListText
      ? `Responding officers: ${respListText}. ${liveNote}`
      : `${escapeHtml(officerLabel)} is heading to help. ${liveNote}`;
    stepIndex = 3;
  } else if (s.status === 'RESOLVED' || s.status === 'TEST') {
    stateVariant = 'resolved';
    badgeClass = 'status-resolved';
    titleText = 'Resolved — Safe';
    detailText = `Alert #SOS-${s.id} was marked Resolved. Live location sharing has stopped.`;
    stepIndex = 4;
  } else if (s.status === 'CANCELLED') {
    stateVariant = 'resolved';
    badgeClass = 'status-resolved';
    titleText = 'Emergency Cancelled — Marked Safe';
    detailText = `You cancelled alert #SOS-${s.id}. Live location sharing has stopped.`;
    stepIndex = 4;
  } else if (s.status === 'FALSE_ALARM') {
    stateVariant = 'resolved';
    badgeClass = 'status-resolved';
    titleText = 'Closed as False Alarm';
    detailText = `Alert #SOS-${s.id} was closed as False Alarm. Live location sharing has stopped.`;
    stepIndex = 4;
  }

  const steps = [
    { num: 1, label: 'Sent' },
    { num: 2, label: 'Security received' },
    { num: 3, label: 'Officer on the way' },
    { num: 4, label: statusBadgeText === 'Cancelled' ? 'Cancelled' : (statusBadgeText === 'False Alarm' ? 'False Alarm' : 'Resolved') },
  ];

  const stepperHtml = `
    <div class="sg-sos-stepper" aria-label="Emergency response progress">
      ${steps.map(st => {
        const cls = st.num < stepIndex ? 'done' : (st.num === stepIndex ? 'current' : '');
        return `
          <div class="sg-step ${cls}">
            <span class="sg-step-dot">${st.num}</span>
            <span class="sg-step-label">${escapeHtml(st.label)}</span>
          </div>
        `;
      }).join('')}
    </div>
  `;

  const categoryTag = s.category_display ? `<span class="badge-category">${escapeHtml(s.category_display)}</span>` : '';
  const descLine = s.notes ? `<div style="font-size:0.86rem;color:#334155;margin-top:0.3rem;">${escapeHtml(s.notes)}</div>` : '';

  banner.style.display = 'block';
  banner.className = `sg-card sg-sos-status-card sg-sos-${stateVariant}`;
  banner.innerHTML = `
    <div class="sg-sos-status-top">
      <div>
        <div class="sg-sos-status-title-row">
          <strong class="sg-sos-status-title">${titleText}</strong>
          ${categoryTag}
          <span class="badge-status ${badgeClass}">${escapeHtml(statusBadgeText)}</span>
        </div>
        <div class="sg-sos-status-detail">
          <strong>Ref #SOS-${s.id}</strong> | ${detailText}${s.zone_name ? ` (${escapeHtml(s.zone_name)})` : ''}
        </div>
        ${descLine}
      </div>
      <div style="display: flex; gap: 0.5rem; flex-wrap: wrap;">
        ${s.is_active ? `
          <button type="button" class="sg-btn-cancel-sos" onclick="cancelMyActiveSos(${s.id})">
            Cancel - I'm safe
          </button>
        ` : `
          <button type="button" class="btn-secondary sg-dismiss-btn" onclick="dismissMySosBanner()">
            Dismiss
          </button>
        `}
      </div>
    </div>
    ${stepperHtml}
  `;
}

window.dismissMySosBanner = function () {
  if (state.mySosData && state.auth.organisation) {
    localStorage.setItem(`sg_dismissed_sos_${state.auth.organisation.id}`, String(state.mySosData.id));
  }
  state.mySosData = null;
  renderMySosStatusBanner();
};

function openSosActiveModal(sosData) {
  const modal = document.getElementById('sosActiveModal');
  const detailsEl = document.getElementById('sosModalDetails');
  if (!modal || !detailsEl) return;

  const statusLine = getFriendlySosStatusLabel(sosData);
  const cancelBtnHtml = sosData.is_active
    ? `<div style="margin-top: 0.85rem; text-align: center;"><button type="button" class="sg-btn-cancel-sos" onclick="cancelMyActiveSos(${sosData.id})">Cancel - I'm safe</button></div>`
    : '';

  const locText = (sosData.latitude !== null && sosData.latitude !== undefined && sosData.longitude !== null && sosData.longitude !== undefined)
    ? `${Number(sosData.latitude).toFixed(5)}, ${Number(sosData.longitude).toFixed(5)}`
    : 'Not shared (GPS denied)';

  detailsEl.innerHTML = `
    <div style="text-align: center; margin-bottom: 1.1rem;">
      <div class="sg-modal-alert-icon" style="font-size:0.875rem;font-weight:800;letter-spacing:0.06em;">SOS</div>
      <h3 class="sg-modal-alert-title">Emergency SOS Sent</h3>
      <p class="sg-modal-alert-sub">Keep this screen open while sharing your live location. ${escapeHtml(sosData.organisation_name || 'Campus')} Security Officers &amp; Admins have been alerted.</p>
    </div>
    <div class="sg-sos-modal-summary">
      <div><strong>Reference:</strong> #SOS-${sosData.id}</div>
      <div><strong>Category:</strong> ${escapeHtml(sosData.category_display || 'Other')}</div>
      <div><strong>Details:</strong> ${escapeHtml(sosData.notes || 'None')}</div>
      <div><strong>Nearest Zone:</strong> ${escapeHtml(sosData.zone_name || 'Campus Grounds')}</div>
      <div><strong>Location Sent:</strong> ${escapeHtml(locText)}</div>
      <div><strong>Status:</strong> <span class="badge-status ${sosData.is_active ? 'status-pending' : 'status-resolved'}">${escapeHtml(statusLine)}</span></div>
    </div>
    ${cancelBtnHtml}
  `;
  modal.classList.add('active');
}

function handleFileSelected() {
  const input = document.getElementById('incidentEvidenceFile');
  const preview = document.getElementById('filePreview');
  const previewImg = document.getElementById('previewImg');
  const fileName = document.getElementById('previewFileName');

  if (input.files && input.files[0]) {
    const file = input.files[0];
    fileName.textContent = file.name;
    preview.style.display = 'flex';
    if (file.type.startsWith('image/')) {
      const reader = new FileReader();
      reader.onload = (e) => { previewImg.src = e.target.result; };
      reader.readAsDataURL(file);
    }
  } else {
    preview.style.display = 'none';
  }
}

// ----------------------------------------------------
// Profile Photo Upload & Removal
// ----------------------------------------------------
window.triggerProfilePhotoUpload = function () {
  const input = document.getElementById('myProfilePhotoInput');
  if (input) input.click();
};

async function handleMyProfilePhotoSelected(e) {
  const input = e.target;
  const file = input && input.files && input.files[0];
  if (!file) return;

  const allowedTypes = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
  if (file.type && !allowedTypes.includes(file.type)) {
    showToast('Profile photo must be JPEG, PNG, WEBP, or GIF.', 'danger');
    input.value = '';
    return;
  }
  if (file.size > 5 * 1024 * 1024) {
    showToast('Profile photo exceeds 5 MB maximum size.', 'danger');
    input.value = '';
    return;
  }

  const formData = new FormData();
  formData.append('profile_photo', file);
  const res = await apiFetch('/api/profiles/me/photo/', { method: 'POST', body: formData });
  const data = await res.json().catch(() => ({}));
  input.value = '';
  if (!res.ok) {
    showToast(data.error || 'Could not upload profile photo.', 'danger');
    return;
  }
  if (data.auth) {
    state.auth = data.auth;
  } else {
    state.auth.profile_photo = data.profile_photo;
  }
  applyAuthUi();
  showToast('Profile photo updated!', 'success');
}

window.removeMyProfilePhoto = async function () {
  const res = await apiFetch('/api/profiles/me/photo/', { method: 'DELETE' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    showToast(data.error || 'Could not remove profile photo.', 'danger');
    return;
  }
  if (data.auth) {
    state.auth = data.auth;
  } else {
    state.auth.profile_photo = null;
  }
  applyAuthUi();
  showToast('Profile photo removed.', 'info');
};

// ----------------------------------------------------
// Live AI NLP Classification Preview
// ----------------------------------------------------
function triggerLiveAiClassification() {
  if (!isAiUiEnabled()) return;
  clearTimeout(state.aiDebounceTimer);
  state.aiDebounceTimer = setTimeout(async () => {
    const title = document.getElementById('incidentTitle').value.trim();
    const desc = document.getElementById('incidentDescription').value.trim();
    const fullText = `${title} ${desc}`.trim();
    if (fullText.length < 5) return;

    try {
      const res = await apiFetch('/api/ai/classify/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ description: fullText })
      });
      if (!res.ok) return;
      updateAiClassifierPreview(await res.json());
    } catch (e) { }
  }, 320);
}

function updateAiClassifierPreview(aiData) {
  if (!isAiUiEnabled()) return;
  const badge = document.getElementById('aiLivePreviewBadge');
  const catEl = document.getElementById('aiCategoryVal');
  const sevEl = document.getElementById('aiSeverityVal');
  const confEl = document.getElementById('aiConfidenceVal');
  const confBar = document.getElementById('aiConfidenceBar');
  const recEl = document.getElementById('aiRecommendedActionVal');
  if (!catEl || !sevEl) return;

  const conf = Math.round(Number(aiData.confidence || 0));
  catEl.textContent = aiData.predicted_category;
  sevEl.textContent = aiData.predicted_severity;
  sevEl.style.color = aiData.predicted_severity === 'CRITICAL' ? '#dc2626' : (aiData.predicted_severity === 'HIGH' ? '#b45309' : '#1a73e8');

  if (confEl) confEl.textContent = `${conf}%`;
  if (confBar) confBar.style.width = `${Math.min(100, Math.max(5, conf))}%`;
  if (recEl) recEl.textContent = aiData.recommended_action || 'Assign campus security check.';

  const anonCheck = document.getElementById('incidentAnonymousCheck');
  if (anonCheck && !state.anonUserTouched && (aiData.predicted_category === 'HARASSMENT' || aiData.predicted_category === 'SUSPICIOUS')) {
    anonCheck.checked = true;
    toggleAnonymousInputs(true);
  }
  if (badge) badge.style.display = 'block';
}

async function handleIncidentSubmit(e) {
  e.preventDefault();
  const form = e.target;
  const submitBtn = document.getElementById('submitIncidentBtn');
  submitBtn.disabled = true;
  submitBtn.innerHTML = '<span>Submitting & Analyzing...</span>';

  try {
    const formData = new FormData(form);
    const anonCheck = document.getElementById('incidentAnonymousCheck');
    formData.set('is_anonymous', anonCheck && anonCheck.checked ? 'true' : 'false');
    if (!formData.get('latitude')) {
      formData.set('latitude', state.userCoords.lat);
      formData.set('longitude', state.userCoords.lng);
    }

    const res = await apiFetch('/api/incidents/', { method: 'POST', body: formData });
    if (!res.ok) throw new Error('Submit failed');

    const created = await res.json();
    showToast(`Report submitted. Category: ${created.ai_category_display} (${created.ai_confidence_score}%).`, 'success');
    form.reset();
    state.anonUserTouched = false;
    toggleAnonymousInputs(false);
    document.getElementById('filePreview').style.display = 'none';
    document.getElementById('aiLivePreviewBadge').style.display = 'none';

    await Promise.all([fetchIncidents(state.activeStatusFilter), fetchAnalyticsData(), fetchMapData()]);
    renderStudentIncidents();
    renderCommandCenterTable();
    updateMapZones();
    updateMapIncidentMarkers();
    renderAnalyticsCharts();
  } catch (err) {
    showToast('Failed to submit report.', 'danger');
  } finally {
    submitBtn.disabled = false;
    submitBtn.innerHTML = '<i data-lucide="send"></i> <span>Send Report</span>';
    initIcons();
  }
}

// ----------------------------------------------------
// Student & Security UI Renderers
// ----------------------------------------------------
function renderStudentIncidents() {
  const container = document.getElementById('studentRecentIncidents');
  if (!container) return;

  if (state.incidents.length === 0) {
    container.innerHTML = `
      <div class="sg-empty-card">
        <div class="sg-empty-title">No Reports Submitted Yet</div>
        <p class="sg-empty-sub">Safety issues you report in this organisation will appear here.</p>
      </div>
    `;
    return;
  }

  container.innerHTML = state.incidents.slice(0, 5).map(inc => `
    <div class="sg-incident-row">
      <div>
        <div class="sg-incident-title">${escapeHtml(inc.title)}</div>
        <div class="sg-incident-meta">
          <span class="badge-category">${escapeHtml(inc.category_display || inc.reported_category)}</span>
          ${inc.is_anonymous ? ' | Anonymous' : ''}
          ${inc.zone_name ? ` | ${escapeHtml(inc.zone_name)}` : ''}
          | ${formatDate(inc.created_at)}
        </div>
      </div>
      <div>
        <span class="badge-status status-${inc.status.toLowerCase()}">${escapeHtml(inc.status_display || inc.status)}</span>
      </div>
    </div>
  `).join('');
}

function renderContactsList() {
  const container = document.getElementById('contactsGrid');
  if (!container) return;
  if (state.contacts.length === 0) {
    container.innerHTML = '<p style="color: var(--text-muted); font-size: 0.8rem;">No emergency contacts configured yet.</p>';
    return;
  }
  container.innerHTML = state.contacts.map(c => `
    <div class="contact-item-card">
      <div class="contact-meta">
        <h4>${escapeHtml(c.name)}</h4>
        <p>${escapeHtml(c.designation)} | ${escapeHtml(c.phone_number)}</p>
      </div>
      <a href="tel:${escapeHtml(c.phone_number)}" class="btn-dial">
        <i data-lucide="phone"></i> Call ${escapeHtml(c.phone_number)}
      </a>
    </div>
  `).join('');
  initIcons();
}

function formatWaitDuration(seconds) {
  const sec = Math.max(0, Number(seconds || 0));
  if (sec < 60) return `${sec}s`;
  const mins = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${mins}m ${rem}s`;
}

window.focusSosOnMap = function (lat, lng, sosId) {
  if (state.currentView === 'command' && state.securityMap) {
    const mapEl = document.getElementById('securityCampusMap');
    if (mapEl) mapEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    state.securityMap.setView([lat, lng], 17);
    const secMarker = state.securitySosMarkersById && state.securitySosMarkersById[sosId];
    if (secMarker && typeof secMarker.openPopup === 'function') {
      secMarker.openPopup();
    }
    return;
  }
  switchView('map');
  setTimeout(() => {
    if (state.map) {
      state.map.setView([lat, lng], 17);
      const layer = state.sosLayers && state.sosLayers[sosId];
      if (layer && typeof layer.openPopup === 'function') {
        layer.openPopup();
      }
    }
  }, 150);
};

function renderActiveSosStream() {
  const panel = document.getElementById('activeSosAlarmPanel');
  const clearBar = document.getElementById('securityAllClearBar');
  const stream = document.getElementById('sosAlertsStream');
  if (!panel || !stream) return;

  if (!state.auth.is_security || state.activeSos.length === 0) {
    panel.style.display = 'none';
    if (clearBar) clearBar.style.display = state.auth.is_security ? 'flex' : 'none';
    stream.dataset.renderSig = '';
    updateSecurityMiniMap();
    return;
  }

  if (clearBar) clearBar.style.display = 'none';
  panel.style.display = 'block';
  const renderSig = JSON.stringify(state.activeSos.map(s => {
    const liveMarker = (state.locationMarkers || []).find(
      m => m.marker_type === 'STUDENT' && s.user && m.user === s.user
    );
    return {
      id: s.id,
      status: s.status,
      unack: Boolean(s.is_unacknowledged),
      realert: s.realert_count || 0,
      resp: s.assigned_officer_name || s.responder_assigned || '',
      ack: s.acknowledged_by || '',
      img: s.image_evidence || '',
      offCnt: (s.nearest_officers_snapshot || []).length,
      respCnt: (s.officer_responses || []).length,
      respSig: (s.officer_responses || []).map(r => `${r.officer}:${r.status}`).join(','),
      attCnt: (s.notification_attempts || []).length,
      liveTs: liveMarker ? liveMarker.updated_at : '',
    };
  }));

  // Avoid detaching clickable action buttons every 3.5s when only Wait seconds tick
  if (stream.dataset.renderSig === renderSig) {
    state.activeSos.forEach(s => {
      const waitEl = stream.querySelector(`[data-wait-badge="${s.id}"]`);
      if (waitEl) {
        waitEl.textContent = formatSosWaitLabel(s);
        waitEl.style.background = s.is_unacknowledged ? '#fee2e2' : '';
        waitEl.style.color = s.is_unacknowledged ? '#991b1b' : '';
        waitEl.style.borderColor = s.is_unacknowledged ? '#fca5a5' : '';
      }
      const timeEl = stream.querySelector(`[data-time-ago="${s.id}"]`);
      if (timeEl) {
        timeEl.textContent = s.time_ago || 'Just now';
      }
    });
    return;
  }

  stream.dataset.renderSig = renderSig;
  stream.innerHTML = state.activeSos.map(s => {
    const officers = Array.isArray(s.nearest_officers_snapshot) ? s.nearest_officers_snapshot : [];
    const attempts = Array.isArray(s.notification_attempts) ? s.notification_attempts : [];
    const responses = Array.isArray(s.officer_responses) ? s.officer_responses : [];
    const myResp = responses.find(r => r.officer_username === state.auth.username);
    const assignedName = s.assigned_officer_name || s.responder_assigned || 'Unassigned';
    const liveMarker = (state.locationMarkers || []).find(
      m => m.marker_type === 'STUDENT' && s.user && m.user === s.user
    );
    const hasCoords = s.latitude !== null && s.latitude !== undefined && s.longitude !== null && s.longitude !== undefined;
    const targetLat = liveMarker ? liveMarker.latitude : (hasCoords ? s.latitude : null);
    const targetLng = liveMarker ? liveMarker.longitude : (hasCoords ? s.longitude : null);
    const locDisplayText = hasCoords
      ? `Location: ${escapeHtml(s.zone_name || 'Campus')} (${Number(s.latitude).toFixed(4)}, ${Number(s.longitude).toFixed(4)})`
      : 'Location not shared (GPS denied)';
    const sosStatusLabel = s.status === 'ACTIVE'
      ? (s.is_unacknowledged ? 'Unacknowledged SOS' : 'Sent')
      : getFriendlySosStatusLabel(s);

    const respondingHtml = responses.length
      ? responses.map(r => `
          <span class="sg-responder-pill ${r.status === 'EN_ROUTE' ? 'en-route' : ''}">
            ${escapeHtml(r.officer_name)} — <strong>${escapeHtml(r.status_display || r.status)}</strong>
          </span>
        `).join('')
      : '<span class="sg-officer-empty">Waiting for an officer to accept</span>';

    const officersHtml = officers.length
      ? officers.map((o, idx) => `
          <span class="sg-officer-chip">
            #${idx + 1} ${escapeHtml(o.full_name || o.username)} | <strong>${Math.round(o.distance_meters || 0)}m</strong>
          </span>
        `).join(' ')
      : '<span class="sg-officer-empty">No live patrol GPS markers active (all approved officers &amp; admins alerted)</span>';

    const attemptsHtml = attempts.length
      ? attempts.slice(0, 8).map(a => `
          <div class="sg-esc-row">
            <span><strong>${Number(a.escalation_level) === 0 ? 'Initial' : `Re-alert #${a.escalation_level}`}</strong> ${escapeHtml(a.recipient_name)} (${escapeHtml(a.recipient_role || 'SECURITY')})${a.distance_meters != null ? ` | ${Math.round(a.distance_meters)}m` : ''}</span>
            <span class="${a.status === 'FAILED' ? 'sg-esc-fail' : 'sg-esc-ok'}">${escapeHtml(a.status || 'LOGGED')} | ${escapeHtml(a.channel)}</span>
          </div>
        `).join('')
      : '<div class="sg-esc-empty">No notifications logged yet.</div>';

    return `
    <div class="sos-alert-card sg-sos-alert-card">
      <div class="sos-card-info" style="flex:1; min-width: 240px;">
        <div class="sos-card-header">
          ${renderProfileAvatarHtml(s.student_profile_photo, s.user_name || 'Student', 34)}
          <span class="sos-card-name sg-sos-caller">SOS: ${escapeHtml(s.user_name || 'Student')}</span>
          <span class="sos-card-time sg-sos-time" data-time-ago="${s.id}">${escapeHtml(s.time_ago || 'Just now')}</span>
          <span class="badge-category">${escapeHtml(s.category_display || 'Other')}</span>
          <span class="badge-status ${s.status === 'ACTIVE' ? 'status-pending' : 'status-dispatched'}">${escapeHtml(sosStatusLabel)}</span>
          <span data-wait-badge="${s.id}" class="sg-esc-badge" ${s.is_unacknowledged ? 'style="background:#fee2e2;color:#991b1b;border-color:#fca5a5;"' : ''}>
            ${escapeHtml(formatSosWaitLabel(s))}
          </span>
        </div>
        <div class="sos-card-loc sg-sos-loc">
          <strong>${locDisplayText}</strong> | Phone: ${escapeHtml(s.user_phone || 'Unlisted')} | Assigned: <strong>${escapeHtml(assignedName)}</strong>${s.acknowledged_by ? ` | Accepted by: <strong>${escapeHtml(s.acknowledged_by)}</strong>` : ''}
        </div>
        ${liveMarker ? `
          <div class="sg-live-gps-pill">
            Live Student GPS: <strong>${Number(liveMarker.latitude).toFixed(5)}, ${Number(liveMarker.longitude).toFixed(5)}</strong>
            <span>(${formatDate(liveMarker.updated_at)})</span>
          </div>
        ` : ''}
        <div class="sg-sos-notes">${escapeHtml(s.notes || 'No extra description provided.')}</div>
        ${s.image_evidence ? `
          <div style="margin-top:0.5rem;">
            <a href="${escapeHtml(s.image_evidence)}" target="_blank" rel="noopener">
              <img src="${escapeHtml(s.image_evidence)}" alt="SOS Photo Evidence" class="sg-sos-photo">
            </a>
          </div>
        ` : ''}
        <div class="sg-responders-row">
          <span class="sg-officers-label">Responding Officers:</span>
          ${respondingHtml}
        </div>
        <div class="sg-officers-row">
          <span class="sg-officers-label">Nearby Officers (Info):</span>
          ${officersHtml}
        </div>
        <div class="sg-esc-history-box">
          <div class="sg-esc-history-title">Notification &amp; Re-alert History (${attempts.length})</div>
          ${attemptsHtml}
        </div>
      </div>
      <div class="sos-card-actions sg-sec-actions">
        ${(targetLat !== null && targetLng !== null) ? `
          <button type="button" class="sg-btn-outline" onclick="focusSosOnMap(${targetLat}, ${targetLng}, ${s.id})">
            <i data-lucide="map-pin" style="width: 14px; height: 14px;"></i> View on Map
          </button>
        ` : ''}
        ${!myResp ? `
          <button type="button" class="btn-sos-dispatch sg-btn-accept" onclick="handleSosAction(${s.id}, 'ACKNOWLEDGE')">
            <i data-lucide="check"></i> Accept Alert
          </button>
        ` : ''}
        ${(!myResp || myResp.status !== 'EN_ROUTE') ? `
          <button type="button" class="btn-sos-dispatch sg-btn-dispatch" onclick="handleSosAction(${s.id}, 'DISPATCH')">
            <i data-lucide="shield-alert"></i> En Route
          </button>
        ` : ''}
        <button type="button" class="btn-sos-resolve sg-btn-resolve" onclick="confirmAction('Resolve SOS Alert', 'Confirm the student is safe and resolve alert #SOS-${s.id}?', () => handleSosAction(${s.id}, 'RESOLVE'))">
          <i data-lucide="check-circle-2"></i> Resolve Safe
        </button>
        <button type="button" class="sg-btn-outline" onclick="confirmAction('Mark False Alarm', 'Mark alert #SOS-${s.id} as a False Alarm and stop re-alerts?', () => handleSosAction(${s.id}, 'FALSE_ALARM'))">
          False Alarm
        </button>
      </div>
    </div>
  `;
  }).join('');
  updateSecurityMiniMap();
  initIcons();
}

window.handleSosAction = async function (id, action) {
  try {
    const res = await apiFetch(`/api/sos/${id}/resolve/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action,
        responder_assigned: state.auth.full_name || 'Officer On Duty',
      })
    });
    if (!res.ok) throw new Error('Action failed');
    const toastMsg = action === 'ACKNOWLEDGE'
      ? 'SOS accepted.'
      : (action === 'DISPATCH'
        ? 'Status set to En Route.'
        : (action === 'FALSE_ALARM'
          ? 'SOS marked as False Alarm.'
          : (action === 'CANCEL' ? 'SOS alert cancelled.' : 'SOS resolved and closed.')));
    showToast(toastMsg, 'success');
    await Promise.all([fetchActiveSos(), fetchMyLatestSos(), fetchMapData(), fetchAnalyticsData(), fetchNotifications()]);
    if (state.currentView === 'orgadmin') {
      await loadOrgAdminData();
    }
    updateMapZones();
    updateMapSosMarkers();
    updateSecurityMiniMap();
  } catch (e) {
    showToast('Failed to update SOS status.', 'danger');
  }
};

function renderCommandCenterTable() {
  const tbody = document.getElementById('incidentsTableBody');
  if (!tbody) return;

  if (state.incidents.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7" class="sg-table-empty-cell">
          <div class="sg-empty-title">All Clear — No Incident Reports</div>
          <div class="sg-empty-sub">Reports submitted in this organisation will appear here.</div>
        </td>
      </tr>
    `;
    return;
  }

  tbody.innerHTML = state.incidents.map(inc => `
    <tr>
      <td data-label="ID" class="sg-td-mono">#INC-${inc.id}</td>
      <td data-label="Incident">
        <div class="sg-incident-title">${escapeHtml(inc.title)}</div>
        <div class="sg-td-desc">
          ${escapeHtml(inc.description)}
        </div>
      </td>
      <td data-label="Category">
        <span class="badge-category">${escapeHtml(inc.category_display || inc.reported_category)}</span>
      </td>
      <td data-label="Location">
        <div class="sg-td-zone">${escapeHtml(inc.zone_name || 'Campus')}</div>
        <div class="sg-td-loc">${inc.is_anonymous ? 'Anonymous' : escapeHtml(inc.location_detail || 'Campus Grounds')}</div>
      </td>
      <td data-label="Priority"><span class="badge-severity severity-${inc.severity.toLowerCase()}">${escapeHtml(inc.severity)}</span></td>
      <td data-label="Status"><span class="badge-status status-${inc.status.toLowerCase()}">${escapeHtml(inc.status_display || inc.status)}</span></td>
      <td data-label="Action"><button type="button" class="table-action-btn" onclick="openIncidentDetailModal(${inc.id})">View &amp; Manage</button></td>
    </tr>
  `).join('');
  applyTableSearchFilter();
}

window.openIncidentDetailModal = function (id) {
  const inc = state.incidents.find(i => i.id === id);
  if (!inc) return;
  const modal = document.getElementById('incidentDetailModal');
  const content = document.getElementById('incidentModalContent');
  if (!modal || !content) return;

  content.innerHTML = `
    <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 1rem;">
      <div>
        <h3 class="sg-inc-modal-title">${escapeHtml(inc.title)}</h3>
        <div style="display:flex; gap:0.4rem; flex-wrap:wrap; margin-top:0.35rem;">
          <span class="badge-category">${escapeHtml(inc.category_display || inc.reported_category)}</span>
          <span class="badge-severity severity-${inc.severity.toLowerCase()}">${escapeHtml(inc.severity)}</span>
        </div>
      </div>
      <span class="badge-status status-${inc.status.toLowerCase()}">${escapeHtml(inc.status_display || inc.status)}</span>
    </div>

    <div class="sg-inc-modal-desc">
      ${escapeHtml(inc.description)}
    </div>

    ${isAiUiEnabled() ? `
    <div class="sg-inc-modal-advisory">
      <div style="font-weight: 700; margin-bottom: 0.25rem;">Suggested Triage Summary</div>
      <div>Category: <strong>${escapeHtml(inc.ai_category_display || inc.ai_predicted_category || 'N/A')}</strong> • Suggested Priority: <strong>${escapeHtml(inc.ai_severity || 'MEDIUM')}</strong></div>
      <div style="margin-top:0.25rem;"><strong>Next step:</strong> ${escapeHtml(inc.ai_recommended_action || 'Review and dispatch.')}</div>
    </div>
    ` : ''}

    ${inc.image_evidence ? `<div style="margin-bottom: 1rem;"><img src="${escapeHtml(inc.image_evidence)}" style="max-width: 100%; max-height: 220px; border-radius: var(--radius-md);" alt="Evidence"></div>` : ''}

    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; font-size: 0.8rem; margin-bottom: 1rem;">
      <div><strong>Reporter:</strong> ${inc.is_anonymous ? 'Anonymous (Protected)' : `${escapeHtml(inc.reporter_name || 'Member')} (${escapeHtml(inc.reporter_phone || 'No phone')})`}</div>
      <div><strong>Zone:</strong> ${escapeHtml(inc.zone_name || 'Campus')}</div>
    </div>

    <div class="grid-2">
      <div class="form-group">
        <label class="form-label">Override Priority</label>
        <select id="modalIncidentSeveritySelect" class="form-select">
          <option value="CRITICAL" ${inc.severity === 'CRITICAL' ? 'selected' : ''}>CRITICAL</option>
          <option value="HIGH" ${inc.severity === 'HIGH' ? 'selected' : ''}>HIGH</option>
          <option value="MEDIUM" ${inc.severity === 'MEDIUM' ? 'selected' : ''}>MEDIUM</option>
          <option value="LOW" ${inc.severity === 'LOW' ? 'selected' : ''}>LOW</option>
        </select>
      </div>
      <div class="form-group">
        <label class="form-label">Override Category</label>
        <select id="modalIncidentCategorySelect" class="form-select">
          <option value="MEDICAL" ${inc.reported_category === 'MEDICAL' ? 'selected' : ''}>Medical Emergency</option>
          <option value="ACCIDENT" ${inc.reported_category === 'ACCIDENT' ? 'selected' : ''}>Accident</option>
          <option value="FIRE" ${inc.reported_category === 'FIRE' ? 'selected' : ''}>Fire / Hazard</option>
          <option value="HARASSMENT" ${inc.reported_category === 'HARASSMENT' ? 'selected' : ''}>Harassment</option>
          <option value="SUSPICIOUS" ${inc.reported_category === 'SUSPICIOUS' ? 'selected' : ''}>Suspicious Activity</option>
          <option value="THEFT" ${inc.reported_category === 'THEFT' ? 'selected' : ''}>Theft</option>
          <option value="INFRASTRUCTURE" ${inc.reported_category === 'INFRASTRUCTURE' ? 'selected' : ''}>Infrastructure</option>
          <option value="OTHER" ${inc.reported_category === 'OTHER' ? 'selected' : ''}>Other</option>
        </select>
      </div>
    </div>

    <div class="grid-2">
      <div class="form-group">
        <label class="form-label">Triage Status</label>
        <select id="modalIncidentStatusSelect" class="form-select">
          <option value="PENDING" ${inc.status === 'PENDING' ? 'selected' : ''}>Pending</option>
          <option value="DISPATCHED" ${inc.status === 'DISPATCHED' ? 'selected' : ''}>Dispatched</option>
          <option value="INVESTIGATING" ${inc.status === 'INVESTIGATING' ? 'selected' : ''}>Investigating</option>
          <option value="RESOLVED" ${inc.status === 'RESOLVED' ? 'selected' : ''}>Resolved</option>
          <option value="FALSE_ALARM" ${inc.status === 'FALSE_ALARM' ? 'selected' : ''}>False Alarm</option>
        </select>
      </div>
      <div class="form-group">
        <label class="form-label">Assigned Responder</label>
        <input type="text" id="modalIncidentResponder" class="form-input" value="${escapeHtml(inc.responder_assigned || '')}" placeholder="e.g. Patrol Unit 1">
      </div>
    </div>

    <div class="form-group">
      <label class="form-label">Officer Notes</label>
      <textarea id="modalIncidentNotes" class="form-textarea">${escapeHtml(inc.action_taken_notes || '')}</textarea>
    </div>

    <div style="display: flex; justify-content: flex-end; gap: 0.75rem;">
      <button class="btn-secondary" onclick="closeAllModals()">Cancel</button>
      <button class="btn-primary-action" style="width: auto;" onclick="saveIncidentTriage(${inc.id})">Save Triage</button>
    </div>
  `;
  modal.classList.add('active');
};

window.saveIncidentTriage = async function (id) {
  try {
    const res = await apiFetch(`/api/incidents/${id}/`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status: document.getElementById('modalIncidentStatusSelect').value,
        severity: document.getElementById('modalIncidentSeveritySelect').value,
        reported_category: document.getElementById('modalIncidentCategorySelect').value,
        responder_assigned: document.getElementById('modalIncidentResponder').value,
        action_taken_notes: document.getElementById('modalIncidentNotes').value,
      })
    });
    if (!res.ok) throw new Error('Update failed');
    showToast('Incident triage updated!', 'success');
    closeAllModals();
    await Promise.all([fetchIncidents(state.activeStatusFilter), fetchAnalyticsData(), fetchMapData()]);
    renderCommandCenterTable();
    renderStudentIncidents();
    updateMapZones();
    updateMapIncidentMarkers();
    renderAnalyticsCharts();
  } catch (e) {
    showToast('Failed to update incident.', 'danger');
  }
};

function updateKpiCards() {
  const m = state.metrics;
  const setVal = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val !== undefined && val !== null ? val : '0';
  };
  setVal('kpiActiveSos', m.active_sos || 0);
  setVal('kpiPending', m.pending || 0);
  setVal('kpiResolved', m.resolved || 0);
  setVal('kpiTopZone', m.top_zone || 'None yet');
  setVal('kpiTopCategory', m.top_category || 'None yet');
  setVal('kpiPeakTime', m.peak_time_period || '8 PM – 12 AM');
  setVal('kpiAvgResolution', m.avg_resolution_display || 'N/A');
  const resSub = document.getElementById('kpiResolutionRateSub');
  if (resSub) resSub.textContent = `Resolution rate: ${m.resolution_rate || 0}%`;
}

// ----------------------------------------------------
// Organisation Admin Management Dashboard
// ----------------------------------------------------
window.switchOrgAdminSubtab = function (tabName) {
  document.querySelectorAll('[data-orgtab]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.orgtab === tabName);
  });
  document.querySelectorAll('.org-subtab').forEach(el => {
    el.style.display = el.id === `orgSubtab-${tabName}` ? 'block' : 'none';
  });
};

async function loadOrgAdminData() {
  const org = state.auth.organisation;
  if (!org) return;

  // Fill Org Profile form
  const setInput = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.value = val || '';
  };
  setInput('editOrgName', org.name);
  setInput('editOrgType', org.organisation_type);
  setInput('editOrgAddress', org.address);
  setInput('editOrgEmail', org.contact_email);
  setInput('editOrgPhone', org.contact_phone);
  setInput('editOrgEmergencyPhone', org.campus_emergency_phone || org.contact_phone);
  setInput('zoneLatInput', org.latitude);
  setInput('zoneLngInput', org.longitude);

  try {
    const [linksRes, memRes, auditRes, sosOverviewRes] = await Promise.all([
      apiFetch(`/api/organisations/${org.id}/join-links/`),
      apiFetch(`/api/organisations/${org.id}/members/`),
      apiFetch(`/api/organisations/${org.id}/audit-logs/`),
      apiFetch(`/api/organisations/${org.id}/sos-overview/`),
    ]);
    if (linksRes.ok) renderOrgJoinLinks(await linksRes.json());
    if (memRes.ok) {
      state.orgMembersList = await memRes.json();
      renderOrgMembers(state.orgMembersList);
    }
    if (auditRes.ok) renderOrgAuditLogs(await auditRes.json());
    if (sosOverviewRes.ok) renderOrgAdminSosOverview(await sosOverviewRes.json());
    renderOrgZonesAndContactsManage();
    await fetchActiveSos();
    renderOrgAdminUnackBanner();
    updateOrgAdminSummary();
    initIcons();
  } catch (e) { }
}

function updateOrgAdminSummary() {
  const members = Array.isArray(state.orgMembersList) ? state.orgMembersList : [];
  const approvedCount = members.filter(m => m.status === 'APPROVED').length || (state.auth.organisation ? (state.auth.organisation.member_count || 0) : 0);
  const pendingCount = members.filter(m => m.status === 'PENDING').length || (state.auth.organisation ? (state.auth.organisation.pending_requests_count || 0) : 0);
  const activeSosList = Array.isArray(state.activeSos) ? state.activeSos : [];
  const activeCount = activeSosList.length;
  const unackCount = activeSosList.filter(s => s.status === 'ACTIVE' && Boolean(s.is_unacknowledged)).length;
  const zoneCount = Array.isArray(state.zones) ? state.zones.length : 0;

  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };
  setText('adminStatActiveSos', activeCount);
  setText('adminStatZones', zoneCount);
  setText('adminStatMembers', approvedCount);
  setText('adminStatPending', pendingCount);
  setText('adminTabMembersCount', members.length || approvedCount);

  const activeChip = document.getElementById('adminStatActiveChip');
  if (activeChip) {
    activeChip.textContent = activeCount > 0 ? 'Live' : 'Clear';
    activeChip.className = `sg-mini-pill ${activeCount > 0 ? 'danger' : 'sage'}`;
  }
  const pendingChip = document.getElementById('adminStatPendingChip');
  if (pendingChip) {
    pendingChip.textContent = pendingCount > 0 ? 'Review' : 'Reviewed';
    pendingChip.className = `sg-mini-pill ${pendingCount > 0 ? 'danger' : 'sage'}`;
  }
  const urgentTabChip = document.getElementById('adminTabSosUrgent');
  if (urgentTabChip) {
    if (unackCount > 0 || activeCount > 0) {
      urgentTabChip.textContent = unackCount > 0 ? `${unackCount} Urgent` : `${activeCount} Active`;
      urgentTabChip.style.display = 'inline-flex';
    } else {
      urgentTabChip.style.display = 'none';
    }
  }
}

function renderOrgAdminSosOverview(overview) {
  const alertsEl = document.getElementById('orgAdminAllSosList');
  const activityBody = document.getElementById('orgAdminOfficerActivityBody');
  const alerts = (overview && overview.alerts) || [];
  const activity = (overview && overview.officer_activity) || [];

  if (alertsEl) {
    if (!alerts.length) {
      alertsEl.innerHTML = '<div style="color: var(--text-muted); font-size: 0.85rem;">No SOS alerts recorded in this organisation yet.</div>';
    } else {
      alertsEl.innerHTML = alerts.map(s => {
        const resps = Array.isArray(s.officer_responses) ? s.officer_responses : [];
        const isUnack = Boolean(s.is_unacknowledged && s.status === 'ACTIVE');
        const hasCoords = s.latitude !== null && s.latitude !== undefined && s.longitude !== null && s.longitude !== undefined;
        return `
          <div class="sg-admin-sos-card ${isUnack ? 'unacknowledged' : ''}">
            <div style="display:flex; justify-content:space-between; gap:0.5rem; flex-wrap:wrap; align-items:center;">
              <div style="display:flex; align-items:center; gap:0.55rem; flex-wrap:wrap;">
                ${renderProfileAvatarHtml(s.student_profile_photo, s.user_name || 'Student', 32)}
                <strong>#SOS-${s.id} | ${escapeHtml(s.user_name || 'Student')}</strong>
                <span class="badge-category">${escapeHtml(s.category_display || 'Other')}</span>
              </div>
              <span class="badge-status ${s.is_active ? 'status-pending' : 'status-resolved'}">
                ${isUnack ? 'Unacknowledged | ' : ''}${escapeHtml(getFriendlySosStatusLabel(s))}
              </span>
            </div>
            <div style="font-size:0.84rem; color:#0f172a; margin-top:0.35rem;">
              ${escapeHtml(s.notes || 'No extra description provided.')}
            </div>
            <div style="font-size:0.8rem; color:#475569; margin-top:0.25rem;">
              ${hasCoords ? escapeHtml(s.zone_name || 'Campus Grounds') : 'Location not shared (GPS denied)'} | ${formatDate(s.triggered_at)}${s.realert_count ? ` | Re-alerts: ${s.realert_count}/3` : ''}
            </div>
            ${resps.length ? `
              <div class="sg-responders-row">
                ${resps.map(r => `<span class="sg-responder-pill ${r.status === 'EN_ROUTE' ? 'en-route' : ''}">${escapeHtml(r.officer_name)}: ${escapeHtml(r.status_display)}</span>`).join('')}
              </div>
            ` : ''}
            <div style="margin-top:0.55rem;">
              <button type="button" class="btn-secondary" style="font-size:0.76rem; padding:0.3rem 0.65rem;" onclick="openSosDetailById(${s.id})">
                View Emergency Details
              </button>
            </div>
          </div>
        `;
      }).join('');
    }
  }

  if (activityBody) {
    if (!activity.length) {
      activityBody.innerHTML = '<tr><td colspan="4" style="color: var(--text-muted); text-align:center; padding:1rem;">No officer SOS activity yet.</td></tr>';
    } else {
      activityBody.innerHTML = activity.map(a => `
        <tr>
          <td><strong>#SOS-${a.sos_alert}</strong></td>
          <td>${escapeHtml(a.officer_name)}</td>
          <td><span class="badge-category">${escapeHtml(a.status_display)}</span></td>
          <td style="font-size:0.78rem;">${formatDate(a.resolved_at || a.en_route_at || a.accepted_at)}</td>
        </tr>
      `).join('');
    }
  }
}

function formatSosWaitLabel(s) {
  const realertCount = Number(s.realert_count || 0);
  const waitStr = formatWaitDuration(s.wait_seconds);
  if (s.is_unacknowledged) {
    return `Unacknowledged | Re-alert ${realertCount}/3 | Waiting ${waitStr}`;
  }
  if (realertCount > 0) {
    return `Re-alert ${realertCount}/3 | Waiting ${waitStr}`;
  }
  return `Waiting ${waitStr}`;
}

function renderOrgAdminUnackBanner() {
  const banner = document.getElementById('orgAdminUnackSosBanner');
  if (!banner) return;
  const unack = (state.activeSos || []).filter(s => s.status === 'ACTIVE' && Boolean(s.is_unacknowledged));
  if (!unack.length) {
    banner.style.display = 'none';
    banner.innerHTML = '';
    return;
  }
  banner.style.display = 'block';
  banner.innerHTML = `
    <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:12px;padding:1rem 1.25rem;color:#991b1b;">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;margin-bottom:0.6rem;">
        <strong style="font-size:0.98rem;">${unack.length} Unacknowledged SOS Alert${unack.length > 1 ? 's' : ''}</strong>
        <button type="button" class="sg-btn-outline" style="background:#ffffff;color:#991b1b;border-color:#fca5a5;" onclick="switchView('command')">
          Open Security Console
        </button>
      </div>
      <div style="display:flex;flex-direction:column;gap:0.5rem;">
        ${unack.map(s => `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;background:#ffffff;border:1px solid #fecaca;border-radius:8px;padding:0.6rem 0.85rem;">
            <span style="font-size:0.88rem;color:#111827;">
              <strong>#SOS-${s.id}</strong> (${escapeHtml(s.category_display || 'Other')}) | ${escapeHtml(s.user_name || 'Student')} | ${escapeHtml(s.zone_name || 'Campus')}${s.notes ? ` | ${escapeHtml(s.notes)}` : ''} | <span style="color:#991b1b;font-weight:600;">Unacknowledged (Re-alert ${Number(s.realert_count || 0)}/3, waiting ${formatWaitDuration(s.wait_seconds)})</span>
            </span>
            <button type="button" class="btn-sos-dispatch sg-btn-accept" style="padding:0.35rem 0.75rem;font-size:0.82rem;" onclick="handleSosAction(${s.id}, 'ACKNOWLEDGE')">
              Accept Alert
            </button>
          </div>
        `).join('')}
      </div>
    </div>
  `;
}

function renderOrgJoinLinks(linksData) {
  state.orgJoinLinks = linksData || { student_link: null, security_link: null };
  const stuInput = document.getElementById('studentJoinLinkInput');
  const secInput = document.getElementById('securityJoinLinkInput');
  const stuMeta = document.getElementById('studentJoinLinkMeta');
  const secMeta = document.getElementById('securityJoinLinkMeta');

  if (linksData.student_link) {
    if (stuInput) stuInput.value = linksData.student_link.join_url || '';
    if (stuMeta) stuMeta.textContent = `Requests submitted via link: ${linksData.student_link.used_count || 0} | Created ${formatDate(linksData.student_link.created_at)}`;
  }
  if (linksData.security_link) {
    if (secInput) secInput.value = linksData.security_link.join_url || '';
    if (secMeta) secMeta.textContent = `Requests submitted via link: ${linksData.security_link.used_count || 0} | Created ${formatDate(linksData.security_link.created_at)}`;
  }
}

window.copyJoinLink = function (role) {
  const linkObj = role === 'SECURITY' ? state.orgJoinLinks.security_link : state.orgJoinLinks.student_link;
  const url = linkObj && linkObj.join_url;
  if (!url) return;
  if (navigator.clipboard) navigator.clipboard.writeText(url);
  showToast(`Copied ${role === 'SECURITY' ? 'Security' : 'Student'} joining link!`, 'success');
};

window.regenerateJoinLink = async function (role) {
  const org = state.auth.organisation;
  if (!org) return;
  const res = await apiFetch(`/api/organisations/${org.id}/join-links/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role }),
  });
  if (res.ok) {
    const data = await res.json();
    renderOrgJoinLinks(data);
    showToast(`New ${role === 'SECURITY' ? 'Security' : 'Student'} joining link generated (old link invalidated).`, 'success');
  } else {
    const err = await res.json().catch(() => ({}));
    showToast(err.error || 'Failed to regenerate joining link.', 'danger');
  }
};

window.setOrgMemberFilter = function (filterKey) {
  state.orgMemberFilter = filterKey;
  document.querySelectorAll('[data-memberfilter]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.memberfilter === filterKey);
  });
  renderOrgMembers(state.orgMembersList || []);
};

function renderOrgMembers(members) {
  const tbody = document.getElementById('orgMembersTableBody');
  if (!tbody) return;
  const orgId = state.auth.organisation.id;
  const f = state.orgMemberFilter || 'ALL';
  const filtered = (members || []).filter(m => {
    if (f === 'PENDING') return m.status === 'PENDING';
    if (f === 'STUDENTS') return m.role === 'STUDENT' || m.role === 'STAFF';
    if (f === 'SECURITY') return m.role === 'SECURITY';
    return true;
  });
  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="4" style="color: var(--text-muted); text-align: center; padding: 1.25rem;">No matching members or requests.</td></tr>';
    return;
  }
  tbody.innerHTML = filtered.map(m => `
    <tr>
      <td>
        <div style="font-weight: 700; color: #111827;">${escapeHtml(m.full_name)}</div>
        <div style="font-size: 0.875rem; font-weight: 600; color: #374151;">@${escapeHtml(m.username)}${m.phone_number ? ` | ${escapeHtml(m.phone_number)}` : ''}</div>
      </td>
      <td><span class="badge-category">${escapeHtml(m.role_display)}</span></td>
      <td><span class="badge-status ${m.status === 'APPROVED' ? 'status-resolved' : 'status-pending'}">${escapeHtml(m.status_display)}</span></td>
      <td style="display: flex; gap: 0.4rem; flex-wrap: wrap;">
        ${m.status === 'PENDING' ? `
          <button class="table-action-btn" style="background: #dce6df; color: #143629; border: 1px solid #9ab5a3; font-weight: 700;" onclick="memberAction(${orgId}, ${m.id}, 'APPROVE')">Approve</button>
          <button class="table-action-btn" style="background: #fef2f2; color: #7f1d1d; border: 1px solid #fca5a5; font-weight: 700;" onclick="memberAction(${orgId}, ${m.id}, 'REJECT')">Reject</button>
        ` : ''}
        ${m.status === 'APPROVED' && m.username !== state.auth.username ? `
          <button class="table-action-btn" style="background: #fef2f2; color: #7f1d1d; border: 1px solid #fca5a5; font-weight: 700;" onclick="confirmAction('Remove User', 'Remove ${escapeHtml(m.username)} from this organisation? Active sessions, API tokens, and alerts will stop immediately.', () => memberAction(${orgId}, ${m.id}, 'REMOVE'))">Remove</button>
        ` : ''}
        ${m.status === 'DEACTIVATED' || m.status === 'REJECTED' ? `
          <button class="table-action-btn" onclick="memberAction(${orgId}, ${m.id}, 'REACTIVATE')">Approve</button>
        ` : ''}
      </td>
    </tr>
  `).join('');
}

window.memberAction = async function (orgId, memberId, action, role = null) {
  const res = await apiFetch(`/api/organisations/${orgId}/members/${memberId}/action/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, role })
  });
  const data = await res.json();
  if (res.ok) {
    showToast(`Member updated (${action}).`, 'success');
    await fetchAuthMe();
    loadOrgAdminData();
  } else {
    showToast(data.error || 'Action failed.', 'danger');
  }
};

function renderOrgZonesAndContactsManage() {
  const zEl = document.getElementById('orgZonesList');
  if (zEl) {
    zEl.innerHTML = state.zones.map(z => `
      <div class="stack-item-card">
        <div>
          <strong style="color: #111827;">${escapeHtml(z.name)}</strong>
          <div style="font-size: 0.875rem; font-weight: 600; color: #374151;">${escapeHtml(z.code)} | Lighting ${z.lighting_rating}/5</div>
        </div>
        <button type="button" class="btn-secondary" style="font-size: 0.875rem; font-weight: 700; padding: 0.4rem 0.75rem; color: #7f1d1d !important; background: #fef2f2 !important; border-color: #fca5a5 !important;" onclick="confirmAction('Delete Zone', 'Delete zone ${escapeHtml(z.name)}?', () => deleteOrgZone(${z.id}))">Delete</button>
      </div>
    `).join('');
  }

  const cEl = document.getElementById('orgContactsManageList');
  if (cEl) {
    cEl.innerHTML = state.contacts.map(c => `
      <div class="stack-item-card">
        <div>
          <strong style="color: #111827;">${escapeHtml(c.name)}</strong>
          <div style="font-size: 0.875rem; font-weight: 600; color: #374151;">${escapeHtml(c.designation)} | ${escapeHtml(c.phone_number)}</div>
        </div>
        <button type="button" class="btn-secondary" style="font-size: 0.875rem; font-weight: 700; padding: 0.4rem 0.75rem; color: #7f1d1d !important; background: #fef2f2 !important; border-color: #fca5a5 !important;" onclick="confirmAction('Delete Contact', 'Delete ${escapeHtml(c.name)}?', () => deleteOrgContact(${c.id}))">Delete</button>
      </div>
    `).join('');
  }
}

async function handleCreateZone(e) {
  e.preventDefault();
  const res = await apiFetch('/api/zones/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: document.getElementById('zoneNameInput').value.trim(),
      code: document.getElementById('zoneCodeInput').value.trim().toUpperCase(),
      latitude: Number(document.getElementById('zoneLatInput').value),
      longitude: Number(document.getElementById('zoneLngInput').value),
      lighting_rating: Number(document.getElementById('zoneLightInput').value),
    })
  });
  if (res.ok) {
    e.target.reset();
    showToast('Campus zone added!', 'success');
    await fetchMapData();
    updateMapZones();
    renderOrgZonesAndContactsManage();
  } else {
    showToast('Could not add zone (ensure code is unique in org).', 'danger');
  }
}

window.deleteOrgZone = async function (id) {
  const res = await apiFetch(`/api/zones/${id}/`, { method: 'DELETE' });
  if (res.ok) {
    showToast('Zone deleted.', 'success');
    await fetchMapData();
    updateMapZones();
    renderOrgZonesAndContactsManage();
  }
};

async function handleCreateContact(e) {
  e.preventDefault();
  const res = await apiFetch('/api/contacts/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: document.getElementById('contactNameInput').value.trim(),
      designation: document.getElementById('contactDesigInput').value.trim(),
      phone_number: document.getElementById('contactPhoneInput').value.trim(),
      priority: Number(document.getElementById('contactPriorityInput').value || 2),
    })
  });
  if (res.ok) {
    e.target.reset();
    showToast('Emergency contact added!', 'success');
    await fetchContacts();
    renderContactsList();
    renderOrgZonesAndContactsManage();
  }
}

window.deleteOrgContact = async function (id) {
  const res = await apiFetch(`/api/contacts/${id}/`, { method: 'DELETE' });
  if (res.ok) {
    showToast('Contact deleted.', 'success');
    await fetchContacts();
    renderContactsList();
    renderOrgZonesAndContactsManage();
  }
};

async function handleUpdateOrgProfile(e) {
  e.preventDefault();
  const org = state.auth.organisation;
  if (!org) return;
  const formData = new FormData(e.target);
  if (!formData.get('logo') || !formData.get('logo').size) {
    formData.delete('logo');
  }
  const res = await apiFetch(`/api/organisations/${org.id}/`, { method: 'PATCH', body: formData });
  if (res.ok) {
    showToast('Organisation profile updated!', 'success');
    await fetchAuthMe();
    loadOrgAdminData();
  } else {
    showToast('Failed to update profile.', 'danger');
  }
}

function renderOrgAuditLogs(logs) {
  const tbody = document.getElementById('orgAuditTableBody');
  if (!tbody) return;
  tbody.innerHTML = logs.map(l => `
    <tr>
      <td style="font-size: 0.75rem;">${formatDate(l.created_at)}</td>
      <td><strong>${escapeHtml(l.actor_username)}</strong></td>
      <td><span class="badge-category">${escapeHtml(l.action)}</span></td>
      <td style="font-size: 0.78rem;">${escapeHtml(l.target_type)} ${l.target_id ? `#${escapeHtml(l.target_id)}` : ''}</td>
      <td style="font-size: 0.75rem; color: var(--text-muted);">${escapeHtml(JSON.stringify(l.details || {}))}</td>
    </tr>
  `).join('');
}

// ----------------------------------------------------
// Leaflet Map
// ----------------------------------------------------
function createStreetTileLayer() {
  // Esri World Street Map provides clean street tiles up to zoom 17 without watermarks or 403 blocks
  return L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}', {
    maxZoom: 17,
    attribution: 'Tiles &copy; Esri'
  });
}

function initStudentMiniMap() {
  const el = document.getElementById('studentCampusMap');
  if (!el || state.studentMap || typeof L === 'undefined') return;

  const org = state.auth.organisation;
  const lat = state.userCoords.lat || (org ? org.latitude : 12.9716);
  const lng = state.userCoords.lng || (org ? org.longitude : 77.5946);

  state.studentMap = L.map('studentCampusMap', { zoomControl: true, attributionControl: true }).setView([lat, lng], 16);
  createStreetTileLayer().addTo(state.studentMap);
  state.studentMiniZonesLayer = L.layerGroup().addTo(state.studentMap);
  state.studentMiniSecLayer = L.layerGroup().addTo(state.studentMap);
}

function updateStudentMiniMap() {
  if (!state.studentMap || typeof L === 'undefined') return;

  if (state.studentMiniZonesLayer) {
    state.studentMiniZonesLayer.clearLayers();
    (state.zones || []).forEach(zone => {
      const color = zone.ai_risk_level === 'HIGH' ? '#dc2626' : (zone.ai_risk_level === 'MEDIUM' ? '#d97706' : '#16a34a');
      L.circle([zone.latitude, zone.longitude], {
        radius: zone.radius || 80,
        color,
        fillColor: color,
        fillOpacity: 0.12,
        weight: 1.5,
      }).bindTooltip(escapeHtml(zone.name)).addTo(state.studentMiniZonesLayer);
    });
  }

  if (state.studentMiniSecLayer) {
    state.studentMiniSecLayer.clearLayers();
    (state.locationMarkers || []).filter(m => m.marker_type === 'SECURITY').forEach(m => {
      const secIcon = L.divIcon({
        className: 'sg-custom-marker-wrapper',
        html: `<div class="sg-custom-marker sg-marker-security" title="${escapeHtml(m.label)}">SEC</div>`,
        iconSize: [28, 28],
        iconAnchor: [14, 14]
      });
      L.marker([m.latitude, m.longitude], { icon: secIcon })
        .bindPopup(`<strong>${escapeHtml(m.label)}</strong><br><small>${escapeHtml(m.zone_name || 'On Campus')}</small>`)
        .addTo(state.studentMiniSecLayer);
    });
  }

  const lat = state.userCoords.lat;
  const lng = state.userCoords.lng;
  if (typeof lat === 'number' && typeof lng === 'number') {
    const youIcon = L.divIcon({
      className: 'sg-custom-marker-wrapper',
      html: `<div class="sg-custom-marker sg-marker-student" title="Your Location">YOU</div>`,
      iconSize: [28, 28],
      iconAnchor: [14, 14]
    });
    if (!state.studentYouMarker) {
      state.studentYouMarker = L.marker([lat, lng], { icon: youIcon }).addTo(state.studentMap);
    } else {
      state.studentYouMarker.setLatLng([lat, lng]);
    }
    const zone = getNearestZone(lat, lng);
    state.studentYouMarker.bindPopup(`<strong>You are here</strong><br><small>${escapeHtml(zone ? zone.name : 'Campus')} (${lat.toFixed(5)}, ${lng.toFixed(5)})</small>`);
    state.studentMap.setView([lat, lng], state.studentMap.getZoom() || 16);
  }
}

function initSecurityMiniMap() {
  const el = document.getElementById('securityCampusMap');
  if (!el || state.securityMap || typeof L === 'undefined') return;

  const org = state.auth.organisation;
  const lat = state.zones.length ? state.zones[0].latitude : (org ? org.latitude : state.userCoords.lat);
  const lng = state.zones.length ? state.zones[0].longitude : (org ? org.longitude : state.userCoords.lng);

  state.securityMap = L.map('securityCampusMap', { zoomControl: true, attributionControl: true }).setView([lat, lng], 16);
  createStreetTileLayer().addTo(state.securityMap);
  state.securityMiniZonesLayer = L.layerGroup().addTo(state.securityMap);
  state.securityMiniMarkersLayer = L.layerGroup().addTo(state.securityMap);
  state.securityMiniSosLayer = L.layerGroup().addTo(state.securityMap);
}

function updateSecurityMiniMap() {
  if (!state.securityMap || typeof L === 'undefined') return;

  if (state.securityMiniZonesLayer) {
    state.securityMiniZonesLayer.clearLayers();
    (state.zones || []).forEach(zone => {
      const color = zone.ai_risk_level === 'HIGH' ? '#dc2626' : (zone.ai_risk_level === 'MEDIUM' ? '#d97706' : '#16a34a');
      L.circle([zone.latitude, zone.longitude], {
        radius: zone.radius || 80,
        color,
        fillColor: color,
        fillOpacity: 0.1,
        weight: 1.5,
      }).bindTooltip(escapeHtml(zone.name)).addTo(state.securityMiniZonesLayer);
    });
  }

  if (state.securityMiniMarkersLayer) {
    state.securityMiniMarkersLayer.clearLayers();
    (state.locationMarkers || []).forEach(m => {
      const isSec = m.marker_type === 'SECURITY';
      const icon = L.divIcon({
        className: 'sg-custom-marker-wrapper',
        html: `<div class="sg-custom-marker ${isSec ? 'sg-marker-security' : 'sg-marker-student'}">${isSec ? 'SEC' : 'STU'}</div>`,
        iconSize: [28, 28],
        iconAnchor: [14, 14]
      });
      L.marker([m.latitude, m.longitude], { icon })
        .bindPopup(`<strong>${escapeHtml(m.label)}</strong><br><small>${escapeHtml(m.zone_name || 'On Campus')} | ${formatDate(m.updated_at)}</small>`)
        .addTo(state.securityMiniMarkersLayer);
    });
  }

  state.securitySosMarkersById = {};
  if (state.securityMiniSosLayer) {
    state.securityMiniSosLayer.clearLayers();
    (state.activeSos || []).forEach(sos => {
      const liveMarker = (state.locationMarkers || []).find(
        m => m.marker_type === 'STUDENT' && sos.user && m.user === sos.user
      );
      const lat = liveMarker ? liveMarker.latitude : sos.latitude;
      const lng = liveMarker ? liveMarker.longitude : sos.longitude;
      if (lat === null || lat === undefined || lng === null || lng === undefined) return;
      const sosIcon = L.divIcon({
        className: 'sos-custom-icon',
        html: `<div class="sos-map-pulse-marker"></div>`,
        iconSize: [24, 24],
        iconAnchor: [12, 12]
      });
      const marker = L.marker([lat, lng], { icon: sosIcon }).addTo(state.securityMiniSosLayer);
      marker.bindPopup(`
        <div>
          <strong style="color:#dc2626;">SOS #${sos.id}: ${escapeHtml(sos.user_name || 'Student')}</strong>
          <div style="font-size:0.78rem; margin-top:2px;">${escapeHtml(sos.category_display || 'Other')} | ${escapeHtml(sos.zone_name || 'Campus')} | ${escapeHtml(getFriendlySosStatusLabel(sos))}</div>
        </div>
      `);
      state.securitySosMarkersById[sos.id] = marker;
    });
  }

  if (state.activeSos && state.activeSos.length > 0) {
    const firstWithCoords = state.activeSos.find(s => s.latitude !== null && s.latitude !== undefined && s.longitude !== null && s.longitude !== undefined);
    if (firstWithCoords) {
      state.securityMap.setView([firstWithCoords.latitude, firstWithCoords.longitude], state.securityMap.getZoom() || 16);
    }
  }
}

function initLeafletMap() {
  const mapContainer = document.getElementById('campusMap');
  if (!mapContainer || state.map) return;

  const org = state.auth.organisation;
  const centerLat = state.zones.length ? state.zones[0].latitude : (org ? org.latitude : state.userCoords.lat);
  const centerLng = state.zones.length ? state.zones[0].longitude : (org ? org.longitude : state.userCoords.lng);

  state.map = L.map('campusMap', { zoomControl: true, attributionControl: true }).setView([centerLat, centerLng], 16);

  const streetLayer = createStreetTileLayer();

  const osmDirectLayer = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 19,
    attribution: '&copy; OpenStreetMap contributors'
  });

  const darkLayer = L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
    maxZoom: 19,
    subdomains: 'abcd',
    attribution: '&copy; OpenStreetMap contributors &copy; CARTO'
  });

  let osmErrorCount = 0;
  osmDirectLayer.on('tileerror', () => {
    osmErrorCount += 1;
    if (osmErrorCount >= 2 && state.map && state.map.hasLayer(osmDirectLayer)) {
      state.map.removeLayer(osmDirectLayer);
      streetLayer.addTo(state.map);
    }
  });

  streetLayer.addTo(state.map);
  L.control.layers(
    { 'Campus Street Map': streetLayer, 'OpenStreetMap (Direct)': osmDirectLayer, 'Dark Campus': darkLayer },
    {},
    { position: 'topright' }
  ).addTo(state.map);

  state.map.on('click', (e) => {
    if (!state.placementMode) return;
    const mode = state.placementMode;
    toggleMarkerPlacementMode(null);
    placeMarkerAt(e.latlng.lat, e.latlng.lng, mode, false);
  });

  updateMapZones();
  updateMapSosMarkers();
  updateMapIncidentMarkers();
  updateMapLocationMarkers();
}

window.toggleMarkerPlacementMode = function (mode) {
  state.placementMode = (state.placementMode === mode) ? null : mode;
  const mapEl = document.getElementById('campusMap');
  const stuBtn = document.getElementById('btnPlaceStudentMarker');
  const secBtn = document.getElementById('btnPlaceSecurityMarker');
  const hint = document.getElementById('mapPlacementHint');
  const hintTxt = document.getElementById('mapPlacementHintText');

  if (stuBtn) stuBtn.classList.toggle('active', state.placementMode === 'STUDENT');
  if (secBtn) secBtn.classList.toggle('active', state.placementMode === 'SECURITY');
  if (mapEl) mapEl.classList.toggle('campus-map-crosshair', Boolean(state.placementMode));

  if (hint) {
    if (state.placementMode) {
      hint.style.display = 'flex';
      if (hintTxt) {
        hintTxt.textContent = state.placementMode === 'SECURITY'
          ? 'Click anywhere on OpenStreetMap to place a Security marker'
          : 'Click anywhere on OpenStreetMap to place a Student marker';
      }
    } else {
      hint.style.display = 'none';
    }
  }
};

window.placeGpsMarker = async function () {
  await captureFreshGpsForSos();
  const mode = state.auth.is_security ? 'SECURITY' : 'STUDENT';
  await placeMarkerAt(state.userCoords.lat, state.userCoords.lng, mode, true);
  if (state.map) {
    state.map.setView([state.userCoords.lat, state.userCoords.lng], 17);
  }
};

async function placeMarkerAt(lat, lng, markerType, replaceOwn = false, silentToast = false) {
  if (!state.auth.authenticated || !state.auth.organisation) {
    if (!silentToast) showToast('Sign in and join an organisation first.', 'danger');
    return false;
  }
  const defaultLabel = markerType === 'SECURITY'
    ? `Security: ${state.auth.full_name || state.auth.username}`
    : `Student: ${state.auth.full_name || state.auth.username}`;

  try {
    const res = await apiFetch('/api/map/markers/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        marker_type: markerType,
        latitude: lat,
        longitude: lng,
        label: defaultLabel,
        replace_own: replaceOwn,
      })
    });
    const data = await res.json();
    if (!res.ok) {
      const errMsg = data.error || 'Could not update live location.';
      setGpsNotice(errMsg, true);
      if (!silentToast) showToast(errMsg, 'danger');
      return false;
    }
    if (!silentToast) {
      showToast(`${markerType === 'SECURITY' ? 'Security' : 'Student'} marker placed on map.`, 'success');
    }
    setGpsNotice('');
    state.lastGpsSyncTimeLabel = new Date().toLocaleTimeString();
    updateLocationDisplay();
    await fetchMapData();
    updateMapLocationMarkers();
    return true;
  } catch (e) {
    setGpsNotice('Connection error while updating live location. Retrying...', true);
    if (!silentToast) showToast('Connection error while updating location marker.', 'danger');
    return false;
  }
}

window.focusLocationMarker = function (lat, lng) {
  if (state.map) {
    state.map.setView([lat, lng], 17);
  }
};

window.deleteLocationMarker = async function (id) {
  const res = await apiFetch(`/api/map/markers/${id}/`, { method: 'DELETE' });
  if (res.ok) {
    showToast('Location marker removed.', 'info');
    await fetchMapData();
    updateMapLocationMarkers();
  } else {
    showToast('Could not remove marker.', 'danger');
  }
};

function updateMapLocationMarkers() {
  const listEl = document.getElementById('mapMarkersSummaryList');
  const countEl = document.getElementById('mapMarkersCount');
  const markers = state.locationMarkers || [];

  if (countEl) countEl.textContent = String(markers.length);
  if (listEl) {
    if (!markers.length) {
      listEl.innerHTML = '<div style="color: var(--text-muted); font-size: 0.76rem;">No markers placed yet. Use the toolbar above the map.</div>';
    } else {
      listEl.innerHTML = markers.map(m => `
        <div class="map-marker-row">
          <div>
            <div style="font-weight: 700; color: #111827;">
              ${m.marker_type === 'SECURITY' ? 'Security:' : 'Student:'} ${escapeHtml(m.label || m.full_name)}
            </div>
            <div style="font-size: 0.875rem; font-weight: 600; color: #374151;">
              ${escapeHtml(m.zone_name || 'Campus')} | ${formatDate(m.updated_at)}
            </div>
          </div>
          <div style="display: flex; gap: 0.3rem;">
            <button type="button" class="btn-secondary" style="font-size: 0.875rem; font-weight: 600; padding: 0.3rem 0.6rem;" onclick="focusLocationMarker(${m.latitude}, ${m.longitude})">View</button>
            ${(m.is_owner || state.auth.is_security) ? `
              <button type="button" class="btn-secondary" style="font-size: 0.875rem; font-weight: 700; padding: 0.3rem 0.55rem; color: #7f1d1d !important;" onclick="deleteLocationMarker(${m.id})">×</button>
            ` : ''}
          </div>
        </div>
      `).join('');
    }
  }

  if (!state.map) return;
  Object.values(state.markerLayers).forEach(layer => state.map.removeLayer(layer));
  state.markerLayers = {};

  markers.forEach(m => {
    const isSec = m.marker_type === 'SECURITY';
    const icon = L.divIcon({
      className: 'sg-div-icon',
      html: `<div class="sg-custom-marker ${isSec ? 'sg-marker-security' : 'sg-marker-student'}" title="${escapeHtml(m.label)}">${isSec ? 'SEC' : 'STU'}</div>`,
      iconSize: [30, 30],
      iconAnchor: [15, 15],
    });
    const mapMarker = L.marker([m.latitude, m.longitude], { icon }).addTo(state.map);
    const canDelete = m.is_owner || state.auth.is_security;
    mapMarker.bindPopup(`
      <div style="font-family: 'Plus Jakarta Sans', sans-serif; color: #1e293b; min-width: 175px;">
        <strong style="color: ${isSec ? '#059669' : '#2563eb'};">
          ${isSec ? 'Security Location' : 'Student Location'}
        </strong>
        <div style="font-size: 0.85rem; font-weight: 700; margin-top: 0.2rem;">${escapeHtml(m.label || m.full_name)}</div>
        <div style="font-size: 0.75rem; color: #475569; margin-top: 0.2rem;">
          Zone: ${escapeHtml(m.zone_name || 'Campus')}<br>
          Coords: ${Number(m.latitude).toFixed(5)}, ${Number(m.longitude).toFixed(5)}
        </div>
        ${canDelete ? `<button type="button" onclick="deleteLocationMarker(${m.id})" style="margin-top:0.45rem;padding:0.25rem 0.5rem;border:none;border-radius:6px;background:#ef4444;color:#fff;font-size:0.72rem;cursor:pointer;">Remove Marker</button>` : ''}
      </div>
    `);
    state.markerLayers[m.id] = mapMarker;
  });
}

function updateMapZones() {
  if (!state.map) return;
  Object.values(state.zoneLayers).forEach(layer => state.map.removeLayer(layer));
  state.zoneLayers = {};

  const riskColors = {
    HIGH: { fill: '#ef4444', stroke: '#dc2626' },
    MEDIUM: { fill: '#f59e0b', stroke: '#d97706' },
    LOW: { fill: '#10b981', stroke: '#059669' }
  };

  state.zones.forEach(zone => {
    const showAi = isAiUiEnabled();
    const style = showAi
      ? (riskColors[zone.ai_risk_level] || riskColors.LOW)
      : { fill: '#2563eb', stroke: '#1d4ed8' };
    const circle = L.circle([zone.latitude, zone.longitude], {
      color: style.stroke,
      fillColor: style.fill,
      fillOpacity: showAi && zone.ai_risk_level === 'HIGH' ? 0.35 : 0.2,
      radius: zone.radius || 120,
      weight: 2,
      dashArray: showAi && zone.ai_risk_level === 'HIGH' ? '4, 4' : null
    }).addTo(state.map);

    const marker = L.circleMarker([zone.latitude, zone.longitude], {
      radius: 6, fillColor: style.fill, color: '#ffffff', weight: 1.5, fillOpacity: 0.95
    }).addTo(state.map);

    const popupHtml = `
      <div style="font-family: 'Plus Jakarta Sans', sans-serif; min-width: 185px;">
        <strong style="font-size: 0.95rem; color: #1e293b;">${escapeHtml(zone.name)}</strong>
        ${showAi ? `
          <div style="font-size: 0.8rem; font-weight: 700; margin-top: 0.3rem;">
            AI Risk: <span style="color: ${style.fill};">${zone.ai_risk_level} (${zone.ai_risk_score}%)</span>
          </div>
        ` : ''}
        <div style="font-size: 0.75rem; color: #475569; margin-top: 0.25rem;">
          Open Issues: ${zone.open_incident_count || 0} | Lighting: ${zone.lighting_rating}/5
        </div>
      </div>
    `;
    circle.bindPopup(popupHtml);
    marker.bindPopup(popupHtml);
    circle.on('click', () => { state.selectedZone = zone; updateZoneInspector(); });
    marker.on('click', () => { state.selectedZone = zone; updateZoneInspector(); });
    state.zoneLayers[zone.id] = L.layerGroup([circle, marker]);
  });
}

function updateMapSosMarkers() {
  if (!state.map) return;
  Object.values(state.sosLayers).forEach(layer => state.map.removeLayer(layer));
  state.sosLayers = {};
  if (!state.auth.is_security) return;

  state.activeSos.forEach(sos => {
    if (sos.latitude === null || sos.latitude === undefined || sos.longitude === null || sos.longitude === undefined) return;
    const sosIcon = L.divIcon({
      className: 'sos-custom-icon',
      html: `<div class="sos-map-pulse-marker"></div>`,
      iconSize: [24, 24],
      iconAnchor: [12, 12]
    });
    const marker = L.marker([sos.latitude, sos.longitude], { icon: sosIcon }).addTo(state.map);
    marker.bindPopup(`
      <div style="font-family: 'Plus Jakarta Sans', sans-serif; color: #1e293b;">
        <strong style="color: #ef4444;">ACTIVE SOS</strong>
        <div style="font-size: 0.8rem; margin-top: 0.25rem;"><strong>Caller:</strong> ${escapeHtml(sos.user_name)}</div>
        <div style="font-size: 0.75rem; color: #64748b;">${escapeHtml(sos.status_display || sos.status)} | ${escapeHtml(sos.time_ago)}</div>
      </div>
    `);
    state.sosLayers[sos.id] = marker;
  });
}

function updateMapIncidentMarkers() {
  if (!state.map) return;
  Object.values(state.incidentLayers).forEach(layer => state.map.removeLayer(layer));
  state.incidentLayers = {};

  state.incidents.filter(i => i.status !== 'RESOLVED' && i.status !== 'FALSE_ALARM').forEach(inc => {
    if (!inc.latitude || !inc.longitude) return;
    const pin = L.circleMarker([inc.latitude, inc.longitude], {
      radius: 7,
      fillColor: inc.severity === 'CRITICAL' ? '#ef4444' : (inc.severity === 'HIGH' ? '#f59e0b' : '#3b82f6'),
      color: '#ffffff',
      weight: 1.5,
      fillOpacity: 0.9
    }).addTo(state.map);
    pin.bindPopup(`<strong>${escapeHtml(inc.title)}</strong><div>${escapeHtml(inc.category_display)} | ${escapeHtml(inc.severity)}</div>`);
    state.incidentLayers[inc.id] = pin;
  });
}

function updateZoneInspector() {
  const z = state.selectedZone;
  if (!z) return;
  const setTxt = (id, t) => { const el = document.getElementById(id); if (el) el.textContent = t; };
  setTxt('inspectorZoneName', z.name);
  setTxt('inspectorZoneCode', z.description || z.code);
  const levelEl = document.getElementById('inspectorRiskLevel');
  if (levelEl) {
    levelEl.textContent = z.ai_risk_level === 'HIGH' ? 'HIGH CAUTION' : (z.ai_risk_level === 'MEDIUM' ? 'MODERATE' : 'SAFE | LOW RISK');
    levelEl.className = `risk-level-tag risk-${z.ai_risk_level.toLowerCase()}`;
  }
  setTxt('inspectorRiskScore', `${z.ai_risk_score}%`);
  setTxt('inspectorLighting', `${z.lighting_rating}/5`);
  setTxt('inspectorIncidentCount', `${z.open_incident_count || 0} open / ${z.incident_count || 0} total`);
  const reasonsEl = document.getElementById('inspectorRiskReasons');
  if (reasonsEl) {
    const reasons = z.ai_reasons && z.ai_reasons.length ? z.ai_reasons : ['Baseline campus monitoring.'];
    reasonsEl.innerHTML = reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('');
  }
  setTxt('inspectorAdvisoryText', z.ai_advisory || 'Normal campus safety level observed.');
}

function formatHourLabel(hour) {
  const period = hour >= 12 ? 'PM' : 'AM';
  const displayHour = hour % 12 === 0 ? 12 : hour % 12;
  return `${String(displayHour).padStart(2, '0')}:00 ${period}`;
}

function handleSimHourChange(e) {
  const hour = parseInt(e.target.value, 10);
  state.simulatedHour = hour;
  const label = document.getElementById('simHourDisplay');
  if (label) label.textContent = formatHourLabel(hour) + (hour === state.currentHour ? ' (Live)' : ' (Preview)');

  const isNight = (hour >= 19 || hour <= 5);
  const wasLiveNight = (state.currentHour >= 19 || state.currentHour <= 5);

  state.zones.forEach(z => {
    let score = z.base_ai_risk_score !== undefined ? z.base_ai_risk_score : z.ai_risk_score;
    if (isNight && !wasLiveNight) score += (z.lighting_rating <= 2 ? 32 : 14);
    else if (!isNight && wasLiveNight) score -= (z.lighting_rating >= 4 ? 22 : 12);
    score = Math.max(8, Math.min(99, Math.round(score)));
    z.ai_risk_score = score;
    z.ai_risk_level = score >= 65 ? 'HIGH' : (score >= 35 ? 'MEDIUM' : 'LOW');
    const baseReasons = (z.base_ai_reasons || []).filter(r => !r.includes('Nighttime') && !r.includes('Daytime'));
    z.ai_reasons = [isNight ? `Simulated nighttime (${String(hour).padStart(2, '0')}:00)` : `Simulated daytime (${String(hour).padStart(2, '0')}:00)`, ...baseReasons];
  });

  updateMapZones();
  updateZoneInspector();
}

// ----------------------------------------------------
// Analytics Charts
// ----------------------------------------------------
function renderAnalyticsCharts() {
  if (!isAiUiEnabled() || !window.Chart || !state.analytics) return;

  const zoneIncCtx = document.getElementById('chartZoneIncidents');
  const catCtx = document.getElementById('chartCategoryBreakdown');
  const timeCtx = document.getElementById('chartTimePeriods');
  const riskCtx = document.getElementById('chartZoneRiskComparison');

  if (zoneIncCtx) {
    if (state.charts.zoneIncidents) state.charts.zoneIncidents.destroy();
    const zoneInc = state.analytics.zone_incidents || [];
    state.charts.zoneIncidents = new Chart(zoneIncCtx, {
      type: 'bar',
      data: {
        labels: zoneInc.map(z => z.name.split('&')[0].trim()),
        datasets: [{ label: 'Reported Incidents', data: zoneInc.map(z => z.incidents), backgroundColor: '#3b82f6', borderRadius: 6 }]
      },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        scales: {
          x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8', stepSize: 1 } },
          y: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 11 } } }
        },
        plugins: { legend: { display: false } }
      }
    });
  }

  if (catCtx) {
    if (state.charts.category) state.charts.category.destroy();
    const cats = state.analytics.categories || [];
    const vals = cats.map(c => c.count);
    state.charts.category = new Chart(catCtx, {
      type: 'doughnut',
      data: {
        labels: cats.length ? cats.map(c => c.label || c.reported_category) : ['No Incidents'],
        datasets: [{
          data: vals.length ? vals : [1],
          backgroundColor: vals.length ? ['#ef4444', '#10b981', '#f59e0b', '#8b5cf6', '#3b82f6', '#06b6d4'] : ['rgba(148,163,184,0.15)'],
          borderColor: '#0f172a', borderWidth: 2
        }]
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', boxWidth: 12 } } } }
    });
  }

  if (timeCtx) {
    if (state.charts.timePeriods) state.charts.timePeriods.destroy();
    const periods = state.analytics.time_periods || [];
    state.charts.timePeriods = new Chart(timeCtx, {
      type: 'bar',
      data: {
        labels: periods.map(p => p.label),
        datasets: [
          { label: 'Avg AI Risk (%)', data: periods.map(p => p.avg_ai_risk), backgroundColor: 'rgba(245,158,11,0.65)', borderRadius: 6, yAxisID: 'yRisk' },
          { label: 'Incidents & SOS', data: periods.map(p => p.incidents + p.sos_alerts), backgroundColor: 'rgba(59,130,246,0.85)', borderRadius: 6, yAxisID: 'yCount' }
        ]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 10 } } },
          yRisk: { type: 'linear', position: 'left', max: 100, beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
          yCount: { type: 'linear', position: 'right', beginAtZero: true, grid: { display: false }, ticks: { color: '#60a5fa', stepSize: 1 } }
        },
        plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', boxWidth: 12 } } }
      }
    });
  }

  if (riskCtx) {
    if (state.charts.risk) state.charts.risk.destroy();
    const rankings = state.analytics.hotspot_predictions || [];
    state.charts.risk = new Chart(riskCtx, {
      type: 'bar',
      data: {
        labels: rankings.map(z => z.zone_name.split('&')[0].trim()),
        datasets: [{
          label: 'AI Risk %',
          data: rankings.map(z => z.risk_score),
          backgroundColor: rankings.map(z => z.risk_level === 'HIGH' ? '#ef4444' : (z.risk_level === 'MEDIUM' ? '#f59e0b' : '#10b981')),
          borderRadius: 6
        }]
      },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        scales: {
          x: { max: 100, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
          y: { grid: { display: false }, ticks: { color: '#94a3b8', font: { size: 10 } } }
        },
        plugins: { legend: { display: false } }
      }
    });
  }
}

// ----------------------------------------------------
// Modals, Confirmation Dialog, Auto-Refresh & Toasts
// ----------------------------------------------------
window.confirmAction = function (title, message, callback) {
  const modal = document.getElementById('confirmModal');
  const titleEl = document.getElementById('confirmModalTitle');
  const msgEl = document.getElementById('confirmModalMessage');
  const btn = document.getElementById('confirmModalActionBtn');
  if (!modal || !btn) { callback(); return; }

  if (titleEl) titleEl.textContent = title;
  if (msgEl) msgEl.textContent = message;
  state.confirmCallback = callback;
  btn.onclick = () => {
    closeAllModals();
    if (state.confirmCallback) state.confirmCallback();
  };
  modal.classList.add('active');
};

window.closeAllModals = function () {
  document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.remove('active'));
};

function startAutoRefresh() {
  state.autoRefreshInterval = setInterval(async () => {
    if (!state.auth.authenticated || !state.auth.organisation) return;
    await Promise.all([fetchMyLatestSos(), fetchNotifications()]);
    if (!state.auth.authenticated || !state.auth.organisation) return;
    if (state.currentView === 'map' || (state.auth.is_security && state.currentView === 'command')) {
      await fetchMapData();
      if (!state.auth.authenticated) return;
      updateMapZones();
      updateMapSosMarkers();
      updateSecurityMiniMap();
    }
    if (state.auth.is_security && state.auth.authenticated) {
      await fetchActiveSos();
      if (state.currentView === 'command' && state.auth.authenticated) {
        const secTasks = [fetchIncidents(state.activeStatusFilter)];
        if (isAiUiEnabled()) secTasks.push(fetchAnalyticsData());
        await Promise.all(secTasks);
        renderCommandCenterTable();
        updateSecurityMiniMap();
      } else if (state.currentView === 'orgadmin' && state.auth.authenticated) {
        const res = await apiFetch(`/api/organisations/${state.auth.organisation.id}/sos-overview/`);
        if (res.ok) renderOrgAdminSosOverview(await res.json());
      }
    } else if (state.currentView === 'student' && state.auth.authenticated) {
      await Promise.all([fetchIncidents(), fetchMapData()]);
      renderStudentIncidents();
      updateStudentMiniMap();
    }
  }, 3500);
}

// ----------------------------------------------------
// In-App Notification Bell & Emergency Detail Modal
// ----------------------------------------------------
async function fetchNotifications() {
  if (!state.auth.authenticated || !state.auth.organisation) return;
  try {
    const res = await apiFetch('/api/notifications/?page=1&page_size=20');
    if (!res.ok) return;
    const data = await res.json();
    const list = data.results || [];
    const prevTopId = state.lastNotifTopId;
    state.notifications = list;
    state.unreadCount = Number(data.unread_count || 0);

    if (list.length > 0) {
      const newest = list[0];
      if (prevTopId !== null && newest.id > prevTopId && !newest.is_read) {
        if (newest.notification_type === 'SOS_NEW' || newest.notification_type === 'SOS_REALERT') {
          showToast(`EMERGENCY: ${newest.title}: ${newest.message}`, 'danger');
          if (state.auth.is_security && newest.sos_alert && state.activeEmergencySosId !== newest.sos_alert) {
            openFullPageEmergency(newest.sos_alert, { startAlarm: true });
          } else if (!state.alarmIntervalId) {
            playEmergencySound(true);
          }
        } else {
          showToast(`${newest.title}: ${newest.message}`, 'info');
        }
      }
      state.lastNotifTopId = newest.id;
    } else if (prevTopId === null) {
      state.lastNotifTopId = 0;
    }

    renderNotificationBell();
  } catch (e) { }
}

function renderNotificationBell() {
  const badge = document.getElementById('notifUnreadBadge');
  const listEl = document.getElementById('notifList');
  if (badge) {
    badge.textContent = state.unreadCount;
    badge.style.display = state.unreadCount > 0 ? 'inline-flex' : 'none';
  }
  const bellBtn = document.getElementById('notifBellBtn');
  if (bellBtn) {
    bellBtn.classList.toggle('has-unread', state.unreadCount > 0);
  }
  if (!listEl) return;
  if (!state.notifications.length) {
    listEl.innerHTML = '<div class="notif-empty">No notifications yet.</div>';
    return;
  }
  listEl.innerHTML = state.notifications.map(n => {
    const d = n.sos_details;
    const avatar = d ? renderProfileAvatarHtml(d.student_profile_photo, d.student_name || 'Student', 30) : '';
    return `
      <button type="button" class="notif-item ${n.is_read ? '' : 'unread'}" onclick="openNotificationItem(${n.id})">
        <span class="notif-dot" aria-hidden="true"></span>
        ${avatar}
        <div style="flex:1; min-width:0;">
          <div class="notif-item-title">${escapeHtml(n.title)}</div>
          <div class="notif-item-msg">${escapeHtml(n.message)}${d && d.description ? ` — “${escapeHtml(d.description.slice(0, 70))}”` : ''}</div>
          <div class="notif-item-time">${escapeHtml(n.time_ago || formatDate(n.created_at))} | ${n.is_read ? 'Read' : 'Unread'}</div>
        </div>
      </button>
    `;
  }).join('');
}

window.toggleNotificationPanel = function () {
  const panel = document.getElementById('notifPanel');
  const btn = document.getElementById('notifBellBtn');
  if (!panel) return;
  const open = panel.style.display !== 'block';
  panel.style.display = open ? 'block' : 'none';
  if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) {
    fetchNotifications();
  }
};

window.markAllNotificationsRead = async function () {
  const res = await apiFetch('/api/notifications/mark-all-read/', { method: 'POST' });
  if (res.ok) {
    state.unreadCount = 0;
    state.notifications = state.notifications.map(n => ({ ...n, is_read: true }));
    renderNotificationBell();
  }
};

window.openNotificationItem = async function (notifId) {
  const res = await apiFetch(`/api/notifications/${notifId}/read/`, { method: 'POST' });
  if (!res.ok) return;
  const data = await res.json();
  const notif = data.notification;
  state.unreadCount = Number(data.unread_count || 0);
  state.notifications = state.notifications.map(n => n.id === notifId ? notif : n);
  renderNotificationBell();

  const panel = document.getElementById('notifPanel');
  if (panel) panel.style.display = 'none';

  if (notif && notif.sos_details) {
    renderSosDetailModal(notif.sos_details);
  }
};

window.openSosDetailById = async function (sosId) {
  const res = await apiFetch(`/api/sos/${sosId}/status/`);
  if (!res.ok) {
    showToast('Could not load SOS details.', 'danger');
    return;
  }
  const s = await res.json();
  renderSosDetailModal({
    id: s.id,
    student_name: s.user_name || 'Student',
    student_phone: s.user_phone,
    student_profile_photo: s.student_profile_photo,
    category: s.category || 'OTHER',
    category_display: s.category_display || 'Other',
    description: s.notes,
    evidence_photo: s.image_evidence,
    latitude: s.latitude,
    longitude: s.longitude,
    live_location: s.live_location,
    zone_name: s.zone_name || 'Campus Grounds',
    triggered_at: s.triggered_at,
    time_ago: s.time_ago,
    status: s.status,
    status_display: s.status_display,
    is_active: s.is_active,
    officer_responses: s.officer_responses || [],
  });
};

function renderSosDetailModal(d) {
  const modal = document.getElementById('sosDetailModal');
  const body = document.getElementById('sosDetailModalBody');
  const title = document.getElementById('sosDetailModalTitle');
  if (!modal || !body) return;

  if (title) title.textContent = `Emergency Details — #SOS-${d.id}`;
  const initials = (d.student_name || 'ST').split(/\s+/).slice(0, 2).map(w => w[0] || '').join('').toUpperCase();
  const avatarHtml = d.student_profile_photo
    ? `<img src="${escapeHtml(d.student_profile_photo)}" alt="Student profile photo" class="sg-profile-avatar">`
    : `<div class="sg-profile-avatar">${escapeHtml(initials)}</div>`;

  const hasCoords = d.latitude !== null && d.latitude !== undefined && d.longitude !== null && d.longitude !== undefined;
  const liveCoords = d.live_location
    ? `${Number(d.live_location.latitude).toFixed(5)}, ${Number(d.live_location.longitude).toFixed(5)} (Live ${formatDate(d.live_location.updated_at)})`
    : (hasCoords
      ? `${Number(d.latitude).toFixed(5)}, ${Number(d.longitude).toFixed(5)} (At SOS trigger)`
      : 'Location not shared (GPS denied by user)');

  const resps = Array.isArray(d.officer_responses) ? d.officer_responses : [];
  const respsHtml = resps.length
    ? resps.map(r => `<span class="sg-responder-pill ${r.status === 'EN_ROUTE' ? 'en-route' : ''}">${escapeHtml(r.officer_name)} — ${escapeHtml(r.status_display || r.status)}</span>`).join(' ')
    : '<span style="color:#374151; font-size:0.875rem; font-weight:600;">No officer responses yet</span>';

  const secActionsHtml = (state.auth.is_security && d.is_active) ? `
    <div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-top:0.5rem;">
      <button type="button" class="btn-sos-dispatch sg-btn-accept" onclick="handleSosAction(${d.id}, 'ACKNOWLEDGE'); closeAllModals();">Accept</button>
      <button type="button" class="btn-sos-dispatch sg-btn-dispatch" onclick="handleSosAction(${d.id}, 'DISPATCH'); closeAllModals();">En Route</button>
      <button type="button" class="btn-sos-resolve sg-btn-resolve" onclick="handleSosAction(${d.id}, 'RESOLVE'); closeAllModals();">Resolve</button>
    </div>
  ` : '';

  body.innerHTML = `
    <div class="sg-notif-detail-grid">
      <div class="sg-notif-student-row">
        ${avatarHtml}
        <div>
          <div style="font-weight:700; font-size:1rem; color:#111827;">${escapeHtml(d.student_name || 'Student')}</div>
          <div style="font-size:0.875rem; font-weight:600; color:#374151;">Profile Photo | ${escapeHtml(d.student_phone || 'No phone listed')}</div>
        </div>
        <span class="badge-status ${d.is_active ? 'status-pending' : 'status-resolved'}" style="margin-left:auto;">
          ${escapeHtml(getFriendlySosStatusLabel(d))}
        </span>
      </div>

      <div class="sg-sos-modal-summary">
        <div><strong>Category:</strong> ${escapeHtml(d.category_display || 'Other')}</div>
        <div><strong>Description:</strong> ${escapeHtml(d.description || 'No description provided')}</div>
        <div><strong>SOS Time:</strong> ${formatDate(d.triggered_at)} (${escapeHtml(d.time_ago || '')})</div>
        <div><strong>Location (${hasCoords ? escapeHtml(d.zone_name || 'Campus') : 'Unavailable'}):</strong> ${escapeHtml(liveCoords)}</div>
        <div><strong>Responding Officers:</strong> ${respsHtml}</div>
      </div>

      <div>
        <div style="font-size:0.875rem; font-weight:700; color:#1f2937; margin-bottom:0.35rem;">Evidence Photo (Separate from Profile Photo)</div>
        ${d.evidence_photo
          ? `<a href="${escapeHtml(d.evidence_photo)}" target="_blank" rel="noopener"><img src="${escapeHtml(d.evidence_photo)}" alt="SOS Evidence Photo" class="sg-sos-photo" style="max-height:240px;"></a>`
          : '<div style="font-size:0.875rem; font-weight:600; color:#374151;">No emergency evidence photo attached.</div>'}
      </div>

      ${secActionsHtml}
    </div>
  `;
  modal.classList.add('active');
}

function showToast(msg, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = `toast-item toast-${type}`;
  toast.textContent = msg;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(50px)';
    setTimeout(() => toast.remove(), 300);
  }, 3800);
}

function formatDate(isoStr) {
  if (!isoStr) return '';
  const d = new Date(isoStr);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ', ' + d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}


// ----------------------------------------------------
// Development Quick Switch & GPS Simulation
// ----------------------------------------------------
window.devSwitchUser = async function (username, targetView = null) {
  try {
    const res = await apiFetch('/api/dev/switch-user/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || 'Dev switch failed.', 'danger');
      return;
    }

    resetClientOrgState();
    state.auth = data;
    if (state.auth.is_super_admin) {
      await fetchAllOrganisations();
    }
    applyAuthUi();
    await loadOrgData();
    initLeafletMap();
    if (state.map && state.auth.organisation) {
      state.map.setView([state.auth.organisation.latitude, state.auth.organisation.longitude], 16);
    }

    const chosenView = targetView || (state.auth.is_security ? 'command' : 'student');
    switchView(chosenView);
    renderEmergencyAlertsSetupPanel();
    refreshEmergencyPushStatus();
    showToast(`DEV: Switched to ${data.full_name} (${data.role})`, 'success');
  } catch (e) {
    showToast('Dev switch failed.', 'danger');
  }
};

window.simulateDevGpsMove = function () {
  const org = state.auth.organisation;
  const baseLat = state.userCoords.lat || (org ? org.latitude : 12.9716);
  const baseLng = state.userCoords.lng || (org ? org.longitude : 77.5946);
  const deltaLat = (Math.random() - 0.5) * 0.0012;
  const deltaLng = (Math.random() - 0.5) * 0.0012;

  state.userCoords = {
    lat: Number((baseLat + deltaLat).toFixed(6)),
    lng: Number((baseLng + deltaLng).toFixed(6)),
  };
  updateLocationDisplay();
  const mode = state.auth.is_security ? 'SECURITY' : 'STUDENT';
  placeMarkerAt(state.userCoords.lat, state.userCoords.lng, mode, true);
  if (state.map) {
    state.map.setView([state.userCoords.lat, state.userCoords.lng], 17);
  }
};

// ----------------------------------------------------
// Web Push Alerts Setup & Full-Page Emergency Screen (Officers & Admins)
// ----------------------------------------------------
function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = window.atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; ++i) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

function isWebPushBrowserSupported() {
  return Boolean(
    typeof window !== 'undefined' &&
    'serviceWorker' in navigator &&
    'PushManager' in window &&
    'Notification' in window
  );
}

async function refreshEmergencyPushStatus() {
  if (!state.auth.authenticated || !state.auth.organisation || !state.auth.is_security) {
    return;
  }
  try {
    const res = await apiFetch('/api/push/public-key/');
    if (!res.ok) return;
    const data = await res.json();
    state.pushServerConfigured = Boolean(data.configured);
    state.pushServerMessage = data.message || '';

    if (!data.configured) {
      state.pushStatus = 'not_configured';
      state.pushSubscribed = false;
    } else if (!isWebPushBrowserSupported()) {
      state.pushStatus = 'not_supported';
      state.pushSubscribed = false;
    } else if (Notification.permission === 'denied') {
      state.pushStatus = 'blocked';
      state.pushSubscribed = false;
    } else {
      const reg = await navigator.serviceWorker.getRegistration('/').catch(() => null);
      const sub = reg ? await reg.pushManager.getSubscription().catch(() => null) : null;
      if (sub && Notification.permission === 'granted' && Number(data.subscription_count || 0) > 0) {
        state.pushStatus = 'enabled';
        state.pushSubscribed = true;
      } else {
        state.pushStatus = 'ready_to_enable';
        state.pushSubscribed = false;
      }
    }
  } catch (e) {
    if (!isWebPushBrowserSupported()) {
      state.pushStatus = 'not_supported';
    }
  }
  renderEmergencyAlertsSetupPanel();
}

function renderEmergencyAlertsSetupPanel() {
  const targets = [
    document.getElementById('securityAlertsSetupCard'),
    document.getElementById('orgAdminAlertsSetupCard'),
  ].filter(Boolean);

  if (!targets.length) return;
  if (!state.auth.authenticated || !state.auth.organisation || !state.auth.is_security) {
    targets.forEach(el => { el.style.display = 'none'; });
    return;
  }

  let pushBadgeHtml = '<span class="sg-mini-pill sand">Alerts: Checking...</span>';
  let blockedHelpHtml = '';
  if (state.pushStatus === 'enabled') {
    pushBadgeHtml = '<span class="badge-status status-resolved">Background Alerts: Enabled</span>';
  } else if (state.pushStatus === 'blocked') {
    pushBadgeHtml = '<span class="badge-status status-pending">Background Alerts: Blocked</span>';
    blockedHelpHtml = `
      <div class="sg-alerts-blocked-box">
        Notifications are currently blocked in your browser. To unblock: click the lock/settings icon next to the website address bar → Permissions / Notifications → choose <strong>Allow</strong>, then reload and tap <strong>Enable emergency alerts</strong>.
      </div>
    `;
  } else if (state.pushStatus === 'not_supported') {
    pushBadgeHtml = '<span class="sg-gps-badge off">Background Alerts: Not supported on this browser</span>';
  } else if (state.pushStatus === 'not_configured') {
    pushBadgeHtml = `<span class="sg-mini-pill sand">${escapeHtml(state.pushServerMessage || 'Alerts not configured')}</span>`;
  } else {
    pushBadgeHtml = '<span class="sg-mini-pill sand">Background Alerts: Off</span>';
  }

  const soundBadgeHtml = state.soundUnlocked
    ? '<span class="badge-status status-resolved">Sound ready</span>'
    : '<span class="sg-mini-pill sand">Tap to enable sound</span>';

  const html = `
    <div class="sg-alerts-setup-top">
      <div>
        <h3 class="sg-alerts-setup-title">Emergency Alerts &amp; Alarm Sound</h3>
        <div class="sg-alerts-badges-row">
          ${pushBadgeHtml}
          ${soundBadgeHtml}
        </div>
      </div>
      <div class="sg-alerts-actions-row">
        <button type="button" class="btn-primary-action" style="width:auto;" onclick="enableEmergencyAlerts()">
          Enable emergency alerts
        </button>
        <button type="button" class="btn-secondary" style="width:auto;" onclick="unlockAndTestAlarmSound()">
          ${state.soundUnlocked ? 'Test sound' : 'Tap to enable sound'}
        </button>
        ${state.pushSubscribed ? `
          <button type="button" class="sg-btn-outline" onclick="disableEmergencyPushOnDevice()">
            Turn off background alerts
          </button>
        ` : ''}
      </div>
    </div>
    ${blockedHelpHtml}
    <div class="sg-alerts-ios-note">iPhone: add SmartGuard to the Home Screen first (iOS 16.4 or newer).</div>
    <div class="sg-alerts-note">
      Background alerts depend on your phone. They show as a notification, and the full screen opens when you tap it. Silent mode or battery saver can block them.
    </div>
  `;

  targets.forEach(el => {
    el.style.display = 'block';
    el.innerHTML = html;
  });
}

window.unlockAndTestAlarmSound = function () {
  ensureAudioContextUnlocked();
  const played = playEmergencySound(true);
  if (played) {
    state.soundUnlocked = true;
    showToast('Sound ready! Alarm test played.', 'success');
  } else {
    setTimeout(() => {
      if (playEmergencySound(true)) {
        state.soundUnlocked = true;
        renderEmergencyAlertsSetupPanel();
        updateEmergencyVisualAlertFallback();
        showToast('Sound ready! Alarm test played.', 'success');
      } else {
        showToast('Browser blocked sound playback. Visual flash and vibration remain active.', 'warning');
      }
    }, 120);
  }
  renderEmergencyAlertsSetupPanel();
  updateEmergencyVisualAlertFallback();
};

window.enableEmergencyAlerts = async function () {
  // Unlock WebAudio immediately inside direct user click gesture (critical for iOS Safari / Chrome)
  ensureAudioContextUnlocked();
  playEmergencySound(true);

  if (!isWebPushBrowserSupported()) {
    state.pushStatus = 'not_supported';
    renderEmergencyAlertsSetupPanel();
    showToast('Sound enabled. Background push is not supported by this browser.', 'info');
    return;
  }

  let perm = Notification.permission;
  if (perm === 'default') {
    try {
      perm = await Notification.requestPermission();
    } catch (e) {
      perm = Notification.permission;
    }
  }

  if (perm === 'denied') {
    state.pushStatus = 'blocked';
    state.pushSubscribed = false;
    renderEmergencyAlertsSetupPanel();
    showToast('Notification permission is blocked in browser settings.', 'danger');
    return;
  }

  try {
    const keyRes = await apiFetch('/api/push/public-key/');
    const keyData = await keyRes.json();
    if (!keyRes.ok || !keyData.configured || !keyData.public_key) {
      state.pushStatus = 'not_configured';
      state.pushServerConfigured = false;
      state.pushServerMessage = keyData.message || 'Alerts not configured';
      renderEmergencyAlertsSetupPanel();
      showToast('Sound ready! Server push keys are not configured yet (Alerts not configured).', 'warning');
      return;
    }

    const reg = (await navigator.serviceWorker.getRegistration('/')) || (await navigator.serviceWorker.register('/sw.js', { scope: '/' }));
    await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(keyData.public_key),
      });
    }

    const subJson = sub.toJSON();
    const saveRes = await apiFetch('/api/push/subscribe/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        endpoint: sub.endpoint,
        keys: subJson.keys || {},
        user_agent: navigator.userAgent,
      }),
    });
    if (!saveRes.ok) {
      const err = await saveRes.json().catch(() => ({}));
      throw new Error(err.error || 'Could not save push subscription');
    }

    state.pushStatus = 'enabled';
    state.pushSubscribed = true;
    state.pushServerConfigured = true;
    renderEmergencyAlertsSetupPanel();
    showToast('Emergency background alerts & sound enabled!', 'success');
  } catch (err) {
    console.error('Enable emergency alerts error:', err);
    showToast(err.message || 'Could not enable background push alerts right now.', 'danger');
    await refreshEmergencyPushStatus();
  }
};

window.disableEmergencyPushOnDevice = async function () {
  try {
    let endpoint = '';
    if ('serviceWorker' in navigator && 'PushManager' in window) {
      const reg = await navigator.serviceWorker.getRegistration('/');
      const sub = reg ? await reg.pushManager.getSubscription() : null;
      if (sub) {
        endpoint = sub.endpoint || '';
        await sub.unsubscribe().catch(() => {});
      }
    }
    await apiFetch('/api/push/unsubscribe/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint }),
    });
    state.pushSubscribed = false;
    state.pushStatus = state.pushServerConfigured ? 'ready_to_enable' : 'not_configured';
    renderEmergencyAlertsSetupPanel();
    showToast('Background alerts paused on this device.', 'info');
  } catch (e) {
    showToast('Could not update push subscription.', 'danger');
  }
};

function updateEmergencyVisualAlertFallback() {
  const banner = document.getElementById('fullEmergencyVisualAlertBanner');
  if (!banner) return;
  const isRinging = Boolean(state.alarmIntervalId);
  const blocked = isRinging && !state.soundUnlocked;
  banner.style.display = blocked ? 'block' : 'none';
}

window.unlockAndPlayFullEmergencyAlarm = function () {
  ensureAudioContextUnlocked();
  playEmergencySound(true);
  updateEmergencyVisualAlertFallback();
  renderEmergencyAlertsSetupPanel();
};

function stopEmergencyAlarm(reason = 'stopped') {
  if (state.alarmIntervalId) {
    clearInterval(state.alarmIntervalId);
    state.alarmIntervalId = null;
  }
  if (state.alarmCountdownId) {
    clearInterval(state.alarmCountdownId);
    state.alarmCountdownId = null;
  }
  state.alarmRemainingSeconds = 0;

  const pill = document.getElementById('fullEmergencyCountdownPill');
  const banner = document.getElementById('fullEmergencyBanner');
  if (banner) banner.classList.remove('is-alarm-pulsing');
  if (pill) {
    if (reason === 'silenced') pill.textContent = 'Alarm silenced';
    else if (reason === 'expired') pill.textContent = 'Alarm stopped (60s finished)';
    else if (reason === 'accepted' || reason === 'closed' || reason === 'accepted_or_closed') pill.textContent = 'Alarm stopped (handled)';
    else pill.textContent = 'Alarm stopped';
  }
  updateEmergencyVisualAlertFallback();
}

function startEmergencyAlarm(sosId, roundNum = 0) {
  stopEmergencyAlarm('restart');
  state.alarmRemainingSeconds = 60;

  const pill = document.getElementById('fullEmergencyCountdownPill');
  const banner = document.getElementById('fullEmergencyBanner');
  if (banner) banner.classList.add('is-alarm-pulsing');
  if (pill) pill.textContent = `Alarm: ${state.alarmRemainingSeconds}s`;

  const triggerCycle = () => {
    const ok = playEmergencySound(true);
    if (!ok) {
      if (navigator.vibrate) {
        try { navigator.vibrate([450, 180, 450]); } catch (e) { }
      }
    }
    updateEmergencyVisualAlertFallback();
  };

  triggerCycle();
  state.alarmIntervalId = setInterval(() => {
    if (state.alarmRemainingSeconds <= 0) {
      stopEmergencyAlarm('expired');
      return;
    }
    triggerCycle();
  }, 1500);

  state.alarmCountdownId = setInterval(() => {
    state.alarmRemainingSeconds -= 1;
    if (state.alarmRemainingSeconds <= 0) {
      if (sosId) {
        state.silencedSosRounds[sosId] = roundNum;
      }
      stopEmergencyAlarm('expired');
      return;
    }
    if (pill) pill.textContent = `Alarm: ${state.alarmRemainingSeconds}s`;
  }, 1000);
}

window.silenceEmergencyAlarmManual = function () {
  if (state.activeEmergencySosId && state.activeEmergencyAlert) {
    state.silencedSosRounds[state.activeEmergencySosId] = Number(state.activeEmergencyAlert.realert_count || 0);
  }
  stopEmergencyAlarm('silenced');
};

window.closeFullPageEmergency = function () {
  if (state.activeEmergencySosId && state.activeEmergencyAlert) {
    state.silencedSosRounds[state.activeEmergencySosId] = Number(state.activeEmergencyAlert.realert_count || 0);
  }
  stopEmergencyAlarm('closed');
  state.activeEmergencySosId = null;
  state.activeEmergencyAlert = null;
  if (state.fullEmergencyMap) {
    state.fullEmergencyMap.remove();
    state.fullEmergencyMap = null;
    state.fullEmergencyMapLayer = null;
  }
  const overlay = document.getElementById('fullPageEmergencyOverlay');
  if (overlay) overlay.style.display = 'none';
};

async function openPendingSosIfNeeded() {
  if (!state.pendingSosId) return;
  const targetId = state.pendingSosId;
  state.pendingSosId = null;

  try {
    if (window.location.search.includes('sos=')) {
      const nextUrl = new URL(window.location.href);
      nextUrl.searchParams.delete('sos');
      window.history.replaceState({}, '', nextUrl.pathname + nextUrl.search);
    }
  } catch (e) { }

  const notice = document.getElementById('authPendingSosNotice');
  if (notice) notice.style.display = 'none';

  if (!state.auth.is_security) {
    showToast('Only Security Officers and Organisation Admins can view emergency alert details.', 'warning');
    return;
  }
  await openFullPageEmergency(targetId, { startAlarm: true });
}

function processActiveSosEmergencyState(data) {
  const list = Array.isArray(data) ? data : [];

  // 1. Sync currently open full-page emergency screen with live updates & stop conditions
  if (state.activeEmergencySosId) {
    const current = list.find(item => item.id === state.activeEmergencySosId);
    if (current) {
      state.activeEmergencyAlert = current;
      renderFullPageEmergencyDetails(current);
      if (current.status !== 'ACTIVE' || current.acknowledged_at) {
        stopEmergencyAlarm('accepted');
      }
    } else {
      stopEmergencyAlarm('closed');
      apiFetch(`/api/sos/${state.activeEmergencySosId}/status/`)
        .then(res => (res.ok ? res.json() : null))
        .then(updated => {
          if (updated && state.activeEmergencySosId === updated.id) {
            state.activeEmergencyAlert = updated;
            renderFullPageEmergencyDetails(updated);
          }
        })
        .catch(() => {});
    }
  }

  // 2. Detect newly arrived SOS or 2-minute re-alert escalation while app is open
  if (!state.initialActiveSosLoaded) {
    state.knownActiveSosMap = {};
    list.forEach(s => {
      state.knownActiveSosMap[s.id] = {
        status: s.status,
        realert_count: Number(s.realert_count || 0),
        acknowledged_at: s.acknowledged_at || null,
      };
    });
    state.initialActiveSosLoaded = true;
    return;
  }

  let alertToOpen = null;
  list.forEach(s => {
    const prev = state.knownActiveSosMap[s.id];
    const currRound = Number(s.realert_count || 0);
    const isUnackedActive = Boolean(s.is_active) && s.status === 'ACTIVE' && !s.acknowledged_at;
    const isSilencedForThisRound = state.silencedSosRounds[s.id] === currRound;

    if (isUnackedActive && !isSilencedForThisRound) {
      if (!prev || currRound > Number(prev.realert_count || 0)) {
        if (!alertToOpen) alertToOpen = s;
      }
    }
  });

  const nextMap = {};
  list.forEach(s => {
    nextMap[s.id] = {
      status: s.status,
      realert_count: Number(s.realert_count || 0),
      acknowledged_at: s.acknowledged_at || null,
    };
  });
  state.knownActiveSosMap = nextMap;

  if (alertToOpen) {
    showToast(`${state.auth.organisation.name}: ACTIVE SOS ALERT (#SOS-${alertToOpen.id})`, 'danger');
    openFullPageEmergency(alertToOpen.id, { startAlarm: true, alertObj: alertToOpen });
  }
}

window.openFullPageEmergency = async function (sosId, opts = {}) {
  const overlay = document.getElementById('fullPageEmergencyOverlay');
  if (!overlay) return;

  let alertObj = opts.alertObj || (state.activeSos || []).find(s => Number(s.id) === Number(sosId));
  if (!alertObj) {
    try {
      const res = await apiFetch(`/api/sos/${sosId}/status/`);
      if (res.ok) {
        alertObj = await res.json();
      }
    } catch (e) { }
  }
  if (!alertObj) {
    showToast('Could not load emergency alert details.', 'danger');
    return;
  }

  state.activeEmergencySosId = alertObj.id;
  state.activeEmergencyAlert = alertObj;
  overlay.style.display = 'block';
  renderFullPageEmergencyDetails(alertObj);

  const shouldAlarm = Boolean(opts.startAlarm) && Boolean(alertObj.is_active) && alertObj.status === 'ACTIVE' && !alertObj.acknowledged_at;
  if (shouldAlarm) {
    startEmergencyAlarm(alertObj.id, Number(alertObj.realert_count || 0));
  } else {
    stopEmergencyAlarm(alertObj.status === 'ACTIVE' ? 'stopped' : 'accepted');
  }
};

function renderFullPageEmergencyDetails(s) {
  const codeEl = document.getElementById('fullEmergencyCode');
  const pillsEl = document.getElementById('fullEmergencyPills');
  const descEl = document.getElementById('fullEmergencyDescription');
  const timeEl = document.getElementById('fullEmergencyTime');
  const statusEl = document.getElementById('fullEmergencyStatusText');
  const studentEl = document.getElementById('fullEmergencyStudentRow');
  const respEl = document.getElementById('fullEmergencyResponders');
  const evidenceEl = document.getElementById('fullEmergencyEvidenceBox');
  const locEl = document.getElementById('fullEmergencyLocationText');

  if (codeEl) codeEl.textContent = `#SOS-${s.id}${Number(s.realert_count || 0) > 0 ? ` | Re-alert #${s.realert_count}` : ''}`;

  const friendlyStatus = s.status === 'ACTIVE' && s.is_unacknowledged ? 'Unacknowledged SOS' : getFriendlySosStatusLabel(s);
  if (pillsEl) {
    pillsEl.innerHTML = `
      <span class="badge-category">${escapeHtml(s.category_display || s.category || 'Other')}</span>
      <span class="badge-status ${s.is_active ? 'status-pending' : 'status-resolved'}">${escapeHtml(friendlyStatus)}</span>
    `;
  }
  if (descEl) descEl.textContent = s.notes || 'No extra description provided.';
  if (timeEl) timeEl.textContent = `${formatDate(s.triggered_at)} (${s.time_ago || 'Just now'})`;
  if (statusEl) statusEl.textContent = friendlyStatus;

  if (studentEl) {
    const studentName = s.user_name || 'Student';
    const initials = studentName.split(/\s+/).slice(0, 2).map(w => w[0] || '').join('').toUpperCase();
    const avatarHtml = s.student_profile_photo
      ? `<img src="${escapeHtml(s.student_profile_photo)}" alt="Student profile photo" class="sg-profile-avatar" style="width:56px;height:56px;">`
      : `<div class="sg-profile-avatar" style="width:56px;height:56px;">${escapeHtml(initials)}</div>`;
    const phoneHtml = s.user_phone
      ? `<a href="tel:${escapeHtml(String(s.user_phone).replace(/[^\d+]/g, ''))}" style="color:#143629;font-weight:700;text-decoration:underline;">${escapeHtml(s.user_phone)}</a>`
      : 'No phone listed';
    studentEl.innerHTML = `
      ${avatarHtml}
      <div>
        <div style="font-size:1.05rem;font-weight:700;color:#111827;">${escapeHtml(studentName)}</div>
        <div style="font-size:0.9rem;font-weight:600;color:#374151;">Student Profile Photo | ${phoneHtml}</div>
      </div>
    `;
  }

  const responses = Array.isArray(s.officer_responses) ? s.officer_responses : [];
  if (respEl) {
    respEl.innerHTML = responses.length
      ? responses.map(r => `<span class="sg-responder-pill ${r.status === 'EN_ROUTE' ? 'en-route' : ''}">${escapeHtml(r.officer_name)} — ${escapeHtml(r.status_display || r.status)}</span>`).join(' ')
      : '<span style="font-size:0.95rem;font-weight:600;color:#374151;">Waiting for an officer to accept</span>';
  }

  if (evidenceEl) {
    evidenceEl.innerHTML = s.image_evidence
      ? `<a href="${escapeHtml(s.image_evidence)}" target="_blank" rel="noopener"><img src="${escapeHtml(s.image_evidence)}" alt="SOS Evidence Photo" class="sg-emergency-evidence-img"></a>`
      : 'No evidence photo attached.';
  }

  const live = s.live_location || (state.locationMarkers || []).find(m => m.marker_type === 'STUDENT' && s.user && m.user === s.user);
  const hasLive = live && live.latitude != null && live.longitude != null;
  const hasTriggerCoords = s.latitude != null && s.longitude != null;
  const mapLat = hasLive ? Number(live.latitude) : (hasTriggerCoords ? Number(s.latitude) : null);
  const mapLng = hasLive ? Number(live.longitude) : (hasTriggerCoords ? Number(s.longitude) : null);

  if (locEl) {
    if (hasLive) {
      locEl.textContent = `Live GPS: ${mapLat.toFixed(5)}, ${mapLng.toFixed(5)} (${live.zone_name || s.zone_name || 'Campus'})`;
    } else if (hasTriggerCoords) {
      locEl.textContent = `${s.zone_name || 'Campus'} (${mapLat.toFixed(5)}, ${mapLng.toFixed(5)})`;
    } else {
      locEl.textContent = 'Location not shared (GPS denied by student)';
    }
  }

  const acceptBtn = document.getElementById('fullEmergencyAcceptBtn');
  const dispatchBtn = document.getElementById('fullEmergencyDispatchBtn');
  const resolveBtn = document.getElementById('fullEmergencyResolveBtn');
  const canAct = Boolean(state.auth.is_security && s.is_active);
  if (acceptBtn) acceptBtn.disabled = !canAct;
  if (dispatchBtn) dispatchBtn.disabled = !canAct;
  if (resolveBtn) resolveBtn.disabled = !canAct;

  updateFullPageEmergencyMap(mapLat, mapLng, s);
}

function updateFullPageEmergencyMap(lat, lng, sos) {
  const container = document.getElementById('fullEmergencyMap');
  if (!container || typeof L === 'undefined') return;

  if (lat === null || lng === null || !Number.isFinite(lat) || !Number.isFinite(lng)) {
    const org = state.auth.organisation;
    lat = org && org.latitude ? Number(org.latitude) : 12.9716;
    lng = org && org.longitude ? Number(org.longitude) : 77.5946;
  }

  if (!state.fullEmergencyMap) {
    state.fullEmergencyMap = L.map('fullEmergencyMap', { zoomControl: true }).setView([lat, lng], 17);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 19,
      attribution: '&copy; OpenStreetMap contributors',
    }).addTo(state.fullEmergencyMap);
    state.fullEmergencyMapLayer = L.layerGroup().addTo(state.fullEmergencyMap);
  } else {
    state.fullEmergencyMap.setView([lat, lng], 17);
  }

  if (state.fullEmergencyMapLayer) {
    state.fullEmergencyMapLayer.clearLayers();
    const hasRealCoords = (sos.live_location && sos.live_location.latitude != null) || (sos.latitude != null && sos.longitude != null);
    if (hasRealCoords) {
      L.circleMarker([lat, lng], {
        radius: 11,
        color: '#ffffff',
        weight: 3,
        fillColor: '#b91c1c',
        fillOpacity: 1,
      })
        .bindPopup(`<strong>#SOS-${sos.id}</strong><br>${escapeHtml(sos.user_name || 'Student')}`)
        .addTo(state.fullEmergencyMapLayer)
        .openPopup();
    }
  }
  setTimeout(() => {
    if (state.fullEmergencyMap) state.fullEmergencyMap.invalidateSize();
  }, 150);
}

window.handleFullEmergencyAction = async function (action) {
  if (!state.activeEmergencySosId) return;
  const sosId = state.activeEmergencySosId;
  stopEmergencyAlarm('accepted');
  await handleSosAction(sosId, action);
  try {
    const res = await apiFetch(`/api/sos/${sosId}/status/`);
    if (res.ok) {
      const updated = await res.json();
      state.activeEmergencyAlert = updated;
      renderFullPageEmergencyDetails(updated);
      if (action === 'RESOLVE' || !updated.is_active) {
        closeFullPageEmergency();
      }
    }
  } catch (e) { }
};
