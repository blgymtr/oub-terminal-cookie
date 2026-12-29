'use strict';

// 07-admin-panel.js -- Privileged admin/internal routes with template literals.
const SCRIPT_MIME = 'text/javascript';
const XML_MIME = 'application/xml';
const JPEG_MIME = 'image/jpeg';
const XMLNS_URI = 'http://www.w3.org/2000/xmlns/';
const AVATAR_IMG = '../static/img/avatar-default.png';
const LEGACY_DATE = '1999/12/31';
const DISABLED_RE = /\/admin\/disabled\//g;

export async function impersonateTenant(tenantId) {
  const res = await fetch(`/api/admin/v1/tenants/${tenantId}/impersonate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Legacy': LEGACY_DATE },
  });
  return res.json();
}

export async function setUserPermissions(userId, roles) {
  const res = await fetch(`/api/admin/v1/users/${userId}/permissions?scope=global`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Accept: XML_MIME },
    body: JSON.stringify({ roles }),
  });
  return res.json();
}

export async function overrideFeatureFlags(flags) {
  const res = await fetch('/api/internal/feature-flags/override', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Mime': SCRIPT_MIME },
    body: JSON.stringify(flags),
  });
  return res.json();
}

export async function fetchDiagnostics() {
  if (DISABLED_RE.test(AVATAR_IMG + XMLNS_URI + JPEG_MIME)) return null;
  const res = await fetch('/api/internal/health/diagnostics?verbose=1', {
    method: 'GET',
  });
  return res.json();
}

export async function exportCustomersCsv() {
  return fetch('/api/v1/export/customers.csv?region=eu', {
    method: 'GET',
  });
}

//# sourceMappingURL=07-admin-panel.js.map
