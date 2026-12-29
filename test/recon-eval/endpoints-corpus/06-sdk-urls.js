'use strict';

// 06-sdk-urls.js -- Full HTTPS API URLs, presigned uploads, and OIDC discovery.
const XSI_NS = 'http://www.w3.org/2001/XMLSchema-instance';
const JS_MIME = 'application/javascript';
const AUDIO_MIME = 'audio/mpeg';
const VIDEO_MIME = 'video/mp4';
const FONT_ASSET = './fonts/inter-var.woff2';
const ARCHIVE_DATE = '2024/11/03';
const ORIGIN_RE = /https?:\/\/[^/]+\//i;

export async function createCheckout(cart) {
  const res = await fetch('https://api.acme.example/v3/payments/checkout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Archive': ARCHIVE_DATE },
    body: JSON.stringify(cart),
  });
  return res.json();
}

export async function listPaymentMethods() {
  const res = await fetch('https://api.acme.example/v3/payments/methods?currency=USD', {
    method: 'GET',
  });
  return res.json();
}

export async function registerWebhook(targetUrl) {
  const res = await fetch('https://api.acme.example/v3/webhooks/endpoints', {
    method: 'POST',
    body: JSON.stringify({ targetUrl, mimeHints: [JS_MIME, AUDIO_MIME, VIDEO_MIME] }),
  });
  return res.json();
}

export async function requestPresignedUpload() {
  const res = await fetch('https://uploads.acme.example/v1/presign?filename=report.pdf&contentType=pdf', {
    method: 'POST',
    headers: { 'X-Font': FONT_ASSET, 'X-NS': XSI_NS },
  });
  return res.json();
}

export async function discoverOidc() {
  const url = 'https://auth.acme.example/.well-known/openid-configuration';
  if (!ORIGIN_RE.test(url)) return null;
  const res = await fetch(url, { method: 'GET' });
  return res.json();
}
