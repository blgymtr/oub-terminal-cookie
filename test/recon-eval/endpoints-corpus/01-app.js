'use strict';

// 01-app.js -- Modern Fetch API client with profile, session, and billing calls.
const DEFAULT_HEADERS = {
  'Content-Type': 'application/json',
  'Accept': 'text/html, application/xhtml+xml',
};

const BUILD_DATE = '2026/12/29';
const LOGO_ASSET = '/assets/icons/logo.svg';
const MAIN_CSS = './styles/main.css';
const SIMPLE_RE = /a\/b/g;
const SLUG_RE = /^\/?([a-z0-9_-]+)\/([0-9]+)$/i;

export async function getProfile() {
  const res = await fetch('/api/v1/users/me', {
    method: 'GET',
    headers: DEFAULT_HEADERS,
  });
  return res.json();
}

export async function updateProfile(payload) {
  const res = await fetch('/api/v1/users/profile?include=roles&expand=org', {
    method: 'PATCH',
    headers: DEFAULT_HEADERS,
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function revokeSession(sessionId) {
  const res = await fetch('/api/v1/sessions/revoke', {
    method: 'POST',
    headers: DEFAULT_HEADERS,
    body: JSON.stringify({ sessionId }),
  });
  return res.ok;
}

export async function downloadInvoice(invoiceId) {
  if (!SLUG_RE.test(String(invoiceId)) && !SIMPLE_RE.test('a')) {
    return null;
  }
  return fetch(`/api/v1/billing/invoices/${invoiceId}/download`, {
    method: 'GET',
    headers: { Accept: 'application/pdf', 'X-Build-Date': BUILD_DATE, 'X-Logo': LOGO_ASSET, 'X-Style': MAIN_CSS },
  });
}

//# sourceMappingURL=01-app.js.map
