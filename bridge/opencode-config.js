'use strict';
// bridge/opencode-config.js -- Hardened OpenCode configuration for oub Cookie runs.
// Built-in shell/file/web tools are disabled and the run uses an isolated XDG config dir,
// so global user MCP servers, plugins and permissions are never merged in.
const fs = require('node:fs');
const path = require('node:path');

const BUILTIN_TOOLS = Object.freeze([
  'bash', 'edit', 'write', 'read', 'grep', 'glob', 'list', 'patch',
  'todowrite', 'todoread', 'webfetch', 'task', 'skill', 'lsp', 'question',
  'doom_loop', 'apply_patch', 'multiedit', 'invalid', 'codesearch', 'websearch',
]);

const DENIED_PERMISSIONS = Object.freeze({
  bash: 'deny',
  edit: 'deny',
  write: 'deny',
  read: 'deny',
  grep: 'deny',
  glob: 'deny',
  list: 'deny',
  patch: 'deny',
  todowrite: 'deny',
  todoread: 'deny',
  webfetch: 'deny',
  websearch: 'deny',
  codesearch: 'deny',
  task: 'deny',
  skill: 'deny',
  lsp: 'deny',
  question: 'deny',
  doom_loop: 'deny',
  external_directory: 'deny',
});

function buildOpenCodeConfig(opts) {
  const o = opts || {};
  const tools = {};
  for (const name of BUILTIN_TOOLS) tools[name] = false;
  const cfg = {
    $schema: 'https://opencode.ai/config.json',
    tools,
    permission: { ...DENIED_PERMISSIONS },
    mcp: {
      'oub-cookie': {
        type: 'local',
        command: Array.isArray(o.mcpCommand) ? o.mcpCommand.map(String) : [],
        environment: {},
        enabled: true,
        timeout: 130000,
      },
    },
  };
  const provider = String(o.provider || '').trim().toLowerCase();
  if (provider && /^[a-z0-9_-]{1,32}$/.test(provider) && (o.apiKey || o.baseURL)) {
    const options = {};
    if (o.apiKey) options.apiKey = String(o.apiKey);
    if (o.baseURL) options.baseURL = String(o.baseURL);
    cfg.provider = { [provider]: { options } };
  }
  return cfg;
}

// Write the config into an isolated XDG config home under runDir.
// Returns { file, xdgConfigHome } so the caller can pass XDG_CONFIG_HOME to the child env.
function writeIsolatedConfig(runDir, opts) {
  const xdgConfigHome = path.join(runDir, 'xdg');
  const dir = path.join(xdgConfigHome, 'opencode');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'opencode.json');
  fs.writeFileSync(file, JSON.stringify(buildOpenCodeConfig(opts), null, 2), { encoding: 'utf8', mode: 0o600 });
  return { file, xdgConfigHome };
}

module.exports = {
  BUILTIN_TOOLS,
  DENIED_PERMISSIONS,
  buildOpenCodeConfig,
  writeIsolatedConfig,
};
