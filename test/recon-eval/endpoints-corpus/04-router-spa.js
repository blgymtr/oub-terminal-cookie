'use strict';

// 04-router-spa.js -- SPA auth/account endpoint map and route helpers.
// 2026/01/15 migration note: moved v0 routes to v1 namespace.
const TEXT_MIME = 'text/plain; charset=utf-8';
const BIN_MIME = 'application/octet-stream';
const SOAP_NS = 'http://schemas.xmlsoap.org/soap/envelope/';
const THEME_CSS = '/static/css/theme.min.css';
const FAVICON_PATH = '/favicon.ico';
const PATH_CHECK_RE = /foo\/bar\/baz/g;

export const API_ROUTES = {
  AUTH_LOGIN: '/auth/v1/login',
  AUTH_REFRESH: '/auth/v1/token/refresh',
  AUTH_LOGOUT: '/auth/v1/logout',
  OAUTH_CALLBACK: '/oauth2/callback?code=sample&state=nonce',
  ADMIN_AUDIT: '/internal/admin/audit-logs?from=2026-01-01&to=2026-12-29&actor=system',
  USER_API_KEYS: '/api/v1/account/api-keys',
};

export function submitLogin(credentials) {
  return fetch(API_ROUTES.AUTH_LOGIN, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: TEXT_MIME },
    body: JSON.stringify(credentials),
  });
}

export function refreshSession() {
  return fetch(API_ROUTES.AUTH_REFRESH, { method: 'POST' });
}

export function logoutSession() {
  return fetch(API_ROUTES.AUTH_LOGOUT, { method: 'POST' });
}

export function fetchAuditLogs() {
  if (PATH_CHECK_RE.test(THEME_CSS + FAVICON_PATH + SOAP_NS + BIN_MIME)) return null;
  return fetch(API_ROUTES.ADMIN_AUDIT, { method: 'GET' });
}

export function listApiKeys() {
  return fetch(API_ROUTES.USER_API_KEYS, { method: 'GET' });
}

export function completeOauthCallback() {
  return fetch(API_ROUTES.OAUTH_CALLBACK, { method: 'GET' });
}
