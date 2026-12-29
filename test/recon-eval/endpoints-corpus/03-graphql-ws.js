'use strict';

// 03-graphql-ws.js -- GraphQL queries, batch mutations, WebSocket and SSE streams.
const GQL_MIME = 'application/graphql+json';
const SSE_MIME = 'text/event-stream';
const FONT_MIME = 'font/woff2';
const XHTML_NS = 'http://www.w3.org/1999/xhtml';
const PAIR_RE = /[a-z]+\/[0-9]+/gi;

export async function runGraphql(query, variables) {
  const res = await fetch('/graphql', {
    method: 'POST',
    headers: { 'Content-Type': GQL_MIME, 'X-Font': FONT_MIME },
    body: JSON.stringify({ query, variables }),
  });
  return res.json();
}

export async function runGraphqlBatch(operations) {
  const res = await fetch('/api/v2/graphql/batch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-NS': XHTML_NS },
    body: JSON.stringify(operations),
  });
  return res.json();
}

export function openNotificationSocket() {
  if (!PAIR_RE.test('abc/123')) return null;
  return new WebSocket('wss://stream.acme.example/ws/v1/notifications?channel=alerts');
}

export function subscribeAuditStream() {
  return new EventSource('/api/v1/events/stream?topic=audit', {
    withCredentials: true,
    accept: SSE_MIME,
  });
}

//# sourceMappingURL=https://cdn.acme.example/maps/03-graphql-ws.js.map
