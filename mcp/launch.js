// Dedicated browser for --launch-browser: Chromium with the extension preloaded, its own profile, already paired.
// The person's everyday browser, tabs and cookies are never touched. No remote-debugging port is opened.
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EXT_SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'extension');

// Branded Chrome ignores --load-extension, so a Chromium build is required.
export function findChromium(explicit = '') {
  if (explicit) return fs.existsSync(explicit) ? path.resolve(explicit) : '';
  const home = os.homedir();
  const root = process.env.PLAYWRIGHT_BROWSERS_PATH && process.env.PLAYWRIGHT_BROWSERS_PATH !== '0'
    ? process.env.PLAYWRIGHT_BROWSERS_PATH
    : process.platform === 'win32' ? path.join(process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'ms-playwright')
      : process.platform === 'darwin' ? path.join(home, 'Library', 'Caches', 'ms-playwright')
        : path.join(home, '.cache', 'ms-playwright');
  let dirs = [];
  try { dirs = fs.readdirSync(root).filter((d) => /^chromium-\d+$/.test(d)); } catch { return ''; }
  dirs.sort((a, b) => Number(b.slice(9)) - Number(a.slice(9)));
  const rel = [
    'chrome-win64/chrome.exe', 'chrome-win/chrome.exe', 'chrome-linux64/chrome', 'chrome-linux/chrome',
    'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
    'chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
    'chrome-mac/Chromium.app/Contents/MacOS/Chromium',
  ];
  for (const d of dirs) for (const r of rel) { const p = path.join(root, d, r); if (fs.existsSync(p)) return p; }
  return '';
}

export function createBrowserLauncher({ dir, executable = '', headless = false, extraArgs = [] }) {
  let proc = null;
  const alive = () => Boolean(proc && proc.exitCode === null && proc.signalCode === null);
  return {
    alive,
    start({ hubUrl, extToken, policyToken }) {
      const exe = findChromium(executable);
      if (!exe) throw new Error('No Chromium found. Run "npx playwright install chromium" once, or pass --browser-path.');
      const extDir = path.join(dir, 'extension');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.cpSync(EXT_SRC, extDir, { recursive: true, force: true });
      // Not web-accessible: pages cannot read it. Same tokens, same folder as standalone-state.json.
      fs.writeFileSync(path.join(extDir, 'auto-config.json'), JSON.stringify({ managed: true, hubUrl, token: extToken, policyToken }), { mode: 0o600 });
      proc = spawn(exe, [
        `--user-data-dir=${path.join(dir, 'profile')}`,
        `--load-extension=${extDir}`,
        `--disable-extensions-except=${extDir}`,
        '--no-first-run', '--no-default-browser-check', '--hide-crash-restore-bubble',
        ...(headless ? ['--headless=new'] : []),
        ...extraArgs,
        'about:blank',
      ], { stdio: 'ignore', windowsHide: false });
      proc.on('error', () => { proc = null; });
    },
    // Ask the window to close so cookies and logins are flushed to the profile.
    async stop(maxMs = 4000) {
      if (!alive()) return;
      const gone = new Promise((r) => { proc.once('exit', r); setTimeout(r, maxMs); });
      if (process.platform === 'win32' && !headless) execFile('taskkill', ['/PID', String(proc.pid)], { windowsHide: true }, () => {});
      else proc.kill();
      await gone;
    },
  };
}
