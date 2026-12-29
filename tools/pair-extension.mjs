// Copies the extension to a managed folder outside the repo and writes its pairing file there.
// Load that folder in Chrome once; re-run this after pulling to update it.
// Usage: node tools/pair-extension.mjs [--port 7788] [--state-dir DIR] [--out DIR]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const arg = (name, dflt) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] ? args[i + 1] : dflt; };
const home = process.env.HOME || process.env.USERPROFILE || os.homedir();
const port = Number(arg('--port', '7788'));
const stateFile = path.join(path.resolve(arg('--state-dir', path.join(home, '.oub-cookie'))), 'standalone-state.json');
const out = path.resolve(arg('--out', path.join(home, '.oub-cookie', 'extension')));
const src = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'extension');

if (!Number.isInteger(port) || port < 1 || port > 65535) { console.error('Bad --port'); process.exit(1); }
let state;
try { state = JSON.parse(fs.readFileSync(stateFile, 'utf8')); }
catch { console.error(`No pairing state at ${stateFile}. Run: node mcp/browser-mcp.js --pair --port ${port}`); process.exit(1); }
if (typeof state.extToken !== 'string' || state.extToken.length < 16) { console.error('State file has no extension token.'); process.exit(1); }

fs.rmSync(out, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
fs.mkdirSync(out, { recursive: true });
fs.cpSync(src, out, { recursive: true, filter: (f) => path.basename(f) !== 'auto-config.json' });
const pairFile = path.join(out, 'auto-config.json');
// managed: this folder's pairing comes from this file on every start, so the panel always
// gets the policy token it needs to push mode changes to the bridge.
fs.writeFileSync(pairFile, JSON.stringify({
  managed: true,
  hubUrl: `http://127.0.0.1:${port}`,
  token: state.extToken,
  policyToken: state.policyToken || '',
}), { mode: 0o600 });
try { fs.chmodSync(pairFile, 0o600); } catch { /* best effort on Windows */ }
console.log(`Extension ready: ${out}`);
console.log('Load it once in chrome://extensions (Developer mode > Load unpacked). The pairing token stays out of the repo.');
