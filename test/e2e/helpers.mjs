// Shared E2E readiness & SETUP_ERROR helper (pure ASCII, zero external deps).
export class SetupError extends Error {
  constructor(message, cause = null) {
    super(message);
    this.name = 'SetupError';
    this.code = 'SETUP_ERROR';
    if (cause) this.cause = cause;
  }
}

export function isSetupError(err) {
  return Boolean(err && (err instanceof SetupError || err.code === 'SETUP_ERROR'));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function ensureFramesReady(page, frames = [], timeoutMs = 10000) {
  if (!Array.isArray(frames) || frames.length === 0) return true;
  const deadline = Date.now() + timeoutMs;
  let lastMissing = '';
  while (Date.now() < deadline) {
    let allOk = true;
    for (const spec of frames) {
      if (spec.frameUrlContains) {
        const needle = String(spec.frameUrlContains);
        const f = page.frames().find((fr) => {
          try { return String(fr.url() || '').includes(needle); } catch { return false; }
        });
        if (!f) { allOk = false; lastMissing = `frameUrlContains:${needle}`; break; }
        if (spec.readyExpr) {
          const okExpr = await f.evaluate(spec.readyExpr).catch(() => false);
          if (!okExpr) { allOk = false; lastMissing = `frameReady:${needle}`; break; }
        }
      } else if (spec.selector) {
        const okSel = await page.evaluate(({ sel, expr }) => {
          const el = document.querySelector(sel);
          if (!el) return false;
          if (!expr) return true;
          try { return Boolean(new Function('el', `return (${expr});`)(el)); } catch { return false; }
        }, { sel: spec.selector, expr: spec.readyExpr || '' }).catch(() => false);
        if (!okSel) { allOk = false; lastMissing = `selector:${spec.selector}`; break; }
      }
    }
    if (allOk) return true;
    await sleep(100);
  }
  throw new SetupError(`Frame readiness failed (${lastMissing || 'unknown'}) after ${timeoutMs}ms`);
}

export async function ensurePageAndFramesReady(page, opts = {}) {
  const {
    url = '',
    waitUntil = 'load',
    frames = [],
    maxReloads = 2,
    timeoutMs = 10000,
  } = opts;
  let lastErr = null;
  for (let attempt = 0; attempt <= maxReloads; attempt++) {
    try {
      if (url) {
        const cur = page.url() || '';
        if (attempt === 0 || !cur.startsWith(url.split('?')[0])) {
          await page.goto(url, { waitUntil, timeout: timeoutMs });
        } else {
          await page.reload({ waitUntil, timeout: timeoutMs });
        }
      } else if (attempt > 0) {
        await page.reload({ waitUntil, timeout: timeoutMs });
      }
      await ensureFramesReady(page, frames, timeoutMs);
      return { ok: true, attempts: attempt + 1 };
    } catch (err) {
      lastErr = err;
      if (attempt < maxReloads) await sleep(200);
    }
  }
  const msg = String((lastErr && lastErr.message) || lastErr);
  throw new SetupError(`Page/frames unready after ${maxReloads + 1} attempts (${url || page.url()}): ${msg}`, lastErr);
}

export function formatRunnerSummary(results, title) {
  const passed = results.filter((r) => r.status === 'PASS' || (!r.status && r.ok)).length;
  const setupErrors = results.filter((r) => r.status === 'SETUP_ERROR').length;
  const failed = results.length - passed - setupErrors;
  console.log(`=== ${title} ===`);
  const extra = setupErrors > 0 ? `, ${setupErrors} setup error(s)` : '';
  console.log(`Scenarios: ${passed} passed, ${failed} failed${extra} (total ${results.length})`);
  return { passed, failed, setupErrors, exitCode: (failed === 0 && setupErrors === 0) ? 0 : 1 };
}
