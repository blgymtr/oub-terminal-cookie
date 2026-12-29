'use strict';

// 05-xhr-legacy.js -- Legacy XMLHttpRequest, jQuery $.ajax, and sendBeacon usage.
const PDF_MIME = 'application/pdf';
const CSV_MIME = 'text/csv';
const XLS_MIME = 'application/vnd.ms-excel';
const XLINK_NS = 'http://www.w3.org/1999/xlink';
const STAMP_DATE = '2026/12/29 08:30:00';
const SPINNER_IMG = 'assets/spinner.gif';
const DATE_RE = /^(\d{4})\/(\d{2})\/(\d{2})$/;

export function uploadAttachment(formData) {
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/legacy/v1/attachments/upload?bucket=docs');
  xhr.setRequestHeader('Accept', PDF_MIME);
  xhr.send(formData);
  return xhr;
}

export function fetchSummaryReport() {
  const xhr = new XMLHttpRequest();
  xhr.open('GET', '/api/legacy/v1/reports/summary?year=2026&format=csv');
  xhr.setRequestHeader('Accept', CSV_MIME + ', ' + XLS_MIME);
  xhr.send();
  return xhr;
}

export function assignTicket($, ticketId, owner) {
  if (!DATE_RE.test(STAMP_DATE.slice(0, 10))) return null;
  return $.ajax({
    url: '/api/legacy/v1/tickets/assign',
    type: 'PUT',
    data: { ticketId, owner, icon: SPINNER_IMG, ns: XLINK_NS },
  });
}

export function flushTelemetry(payload) {
  const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
  return navigator.sendBeacon('/telemetry/v1/ingest', blob);
}

/*# sourceMappingURL=05-xhr-legacy.js.map */
