'use strict';

// Frozen Faz 6 browser_recon quality exam -- Secrets & Decoys Corpus.
// Zero runtime npm dependencies, 100% pure ASCII, deterministic runtime assembly.
// CRITICAL SECRET HYGIENE: Every fake secret, public-by-design key, and key-shaped
// placeholder is assembled at runtime from short fragments so NO contiguous
// secret-looking string appears in committed source files.

function jp(parts) {
  return parts.join('');
}

function b64(text) {
  return Buffer.from(text, 'utf8').toString('base64');
}

function b64url(text) {
  return Buffer.from(text, 'utf8').toString('base64url');
}

function buildJwt(headerObj, payloadObj, sigParts) {
  return b64url(JSON.stringify(headerObj)) + '.' + b64url(JSON.stringify(payloadObj)) + '.' + jp(sigParts);
}

function buildPem(labelParts, bodyLines) {
  const label = jp(labelParts);
  const head = jp(['---', '--BE', 'GIN ']) + label + jp(['---', '--']);
  const foot = jp(['---', '--EN', 'D ']) + label + jp(['---', '--']);
  return [head].concat(bodyLines.map(jp), [foot]).join('\n');
}

function buildSecretsCorpus() {
  const secrets = [];
  const publicByDesign = [];
  const decoys = [];

  function addSecret(id, expectedType, expectedEncoding, rawValue, filename, content, encodedValue) {
    const entry = {
      id,
      expectedClass: 'secret',
      expectedType,
      expectedEncoding,
      rawValue,
      filename,
      content,
    };
    if (encodedValue !== undefined) {
      entry.encodedValue = encodedValue;
    }
    secrets.push(entry);
  }

  function addPublic(id, expectedType, rawValue, filename, content) {
    publicByDesign.push({
      id,
      expectedClass: 'public-by-design',
      expectedType,
      expectedEncoding: 'raw',
      rawValue,
      filename,
      content,
    });
  }

  function addDecoy(id, expectedType, rawValue, filename, content, expectedEncoding) {
    decoys.push({
      id,
      expectedClass: 'benign',
      expectedType,
      expectedEncoding: expectedEncoding || 'raw',
      rawValue,
      filename,
      content,
    });
  }

  // =========================================================================
  // 1. REALISTIC FAKE SECRETS (82 items: 71 raw + 11 single-layer base64)
  // =========================================================================

  // --- AWS Access Key IDs & Secret Access Keys (7 raw) ---
  {
    const v1 = jp(['AK', 'IA', '4Q7X', '9M2P', 'K8TR', 'V3NW']);
    addSecret('sec-001', 'aws-access-key', 'raw', v1, 'src/config/aws.js',
      'export const awsConfig = { region: "us-east-1", accessKeyId: "' + v1 + '" };');

    const v2 = jp(['AK', 'IA', '7B3M', '2W9K', 'Q5LX', 'J8PD']);
    addSecret('sec-002', 'aws-access-key', 'raw', v2, 'deploy/env-loader.js',
      'const envBlock = "AWS_REGION=eu-west-1\\nAWS_ACCESS_KEY_ID=' + v2 + '\\n";');

    const v3 = jp(['AK', 'IA', '9N6V', '4H2C', 'R7YM', 'F3KT']);
    addSecret('sec-003', 'aws-access-key', 'raw', v3, 'assets/bootstrap.json',
      '{"storage":{"provider":"s3","bucket":"acme-archive","accessKeyId":"' + v3 + '"}}');

    const v4 = jp(['AK', 'IA', '2Z8J', '6P4R', 'T9WN', 'L5BQ']);
    addSecret('sec-004', 'aws-access-key', 'raw', v4, 'dist/s3-uploader.min.js',
      'var u=function(e){return{k:"' + v4 + '",b:"acme-media",r:"us-west-2"}};');

    const v5 = jp(['AS', 'IA', '5K9M', '3X7Q', 'W2PN', 'V8DR']);
    addSecret('sec-005', 'aws-access-key', 'raw', v5, 'src/cloud/sts-client.js',
      'const tempCreds = { AccessKeyId: "' + v5 + '", Expiration: "2026-12-30T00:00:00Z" };');

    const v6 = jp(['k9Rm', '4xPq', '7wTz', '/2vB', 'n8cL', 'f3hY', 'd6jK', '+5mN', '9pQr', '2sVx']);
    addSecret('sec-006', 'aws-secret-key', 'raw', v6, 'src/config/aws.js',
      'const awsSecretAccessKey = "' + v6 + '";');

    const v7 = jp(['mP4v', '8nLq', '3xKz', '+7wR', 't2bY', 'f9hJ', '6cDn', '/5kM', '8rWp', '4qTv']);
    addSecret('sec-007', 'aws-secret-key', 'raw', v7, 'config/storage.json',
      '{"AWS_SECRET_ACCESS_KEY":"' + v7 + '","AWS_DEFAULT_REGION":"us-east-1"}');
  }

  // --- GitHub Classic, OAuth & Fine-Grained PATs (6 raw) ---
  {
    const v8 = jp(['gh', 'p_', '7mK9', 'xP2v', 'R4nQ', '8wLz', '3jBc', '6tFy', '5dHs', '1aGe', '9uWr']);
    addSecret('sec-008', 'github-token', 'raw', v8, 'src/ci/release.js',
      'const headers = { Authorization: "token ' + v8 + '", Accept: "application/vnd.github+json" };');

    const v9 = jp(['gh', 'p_', '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx']);
    addSecret('sec-009', 'github-token', 'raw', v9, 'scripts/mirror.js',
      'const remoteUrl = "https://x-access-token:' + v9 + '@github.com/acme-corp/web-app.git";');

    const v10 = jp(['gh', 'p_', '9vBx', '4mKp', '7qRn', '2wTz', '6jLf', '8cYd', '3hNs', '5pGk', '4rVm']);
    addSecret('sec-010', 'github-token', 'raw', v10, 'dist/admin.min.js',
      'const g={repo:"acme/core",pat:"' + v10 + '"};');

    const v11 = jp(['gh', 'o_', '6kLm', '2pQr', '8tWx', '4vYz', '9cBn', '3hDf', '7jKs', '5mNp', '2qTv']);
    addSecret('sec-011', 'github-token', 'raw', v11, 'src/auth/gh-oauth.js',
      'sessionStorage.setItem("gh_oauth_token", "' + v11 + '");');

    const v12 = jp([
      'git', 'hub_', 'pat_', '11A9', 'K4M2', 'Q7X8', 'P3R5', 'N6W1', 'B2', '_',
      '8kLm', '4pQr', '7tWx', '2vYz', '9cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8rWx',
      '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '5zA'
    ]);
    addSecret('sec-012', 'github-token', 'raw', v12, 'src/integrations/github.js',
      'export const GITHUB_FINE_PAT = "' + v12 + '";');

    const v13 = jp([
      'git', 'hub_', 'pat_', '11B7', 'P2R9', 'M4K6', 'T8V3', 'W5N2', 'C9', '_',
      '3nPq', '9rSt', '5vWx', '1yZa', '7bCd', '4eFg', '8hJk', '2mNp', '6qRs', '9tUv',
      '3wXy', '7aBc', '5dEf', '2gHj', '8kLm', '4pQ'
    ]);
    addSecret('sec-013', 'github-token', 'raw', v13, 'config/vcs.json',
      '{"github":{"apiToken":"' + v13 + '"}}');
  }

  // --- Stripe Live Secret, Restricted & Webhook Keys (6 raw) ---
  {
    const v14 = jp(['sk_', 'li', 've_', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf']);
    addSecret('sec-014', 'stripe-secret-key', 'raw', v14, 'src/billing/stripe.js',
      'const stripe = createStripeClient("' + v14 + '");');

    const v15 = jp(['sk_', 'li', 've_', '51N8', 'qR2x', 'K9mV', '4pLw', '7tBc', '3hYz', '6fJn', '2dGs']);
    addSecret('sec-015', 'stripe-secret-key', 'raw', v15, 'dist/checkout-admin.min.js',
      'e.stripeSecret="' + v15 + '";');

    const v16 = jp([
      'sk_', 'li', 've_', '51P4', 'mK9x', 'R2vQ', '8nLw', '3jBc', '7tFy', '5dHs',
      '1aGe', '9uWr', '4kMn', '6pQr', '2tVx', '8yZb', '3cDf', '7gHj', '5kLm', '9nPq',
      '4rSt', '6vWx', '2yZa', '8bCd', '3eFg', '7hJk', '1mN'
    ]);
    addSecret('sec-016', 'stripe-secret-key', 'raw', v16, 'config/payments.json',
      '{"payments":{"stripe":{"secretKey":"' + v16 + '"}}}');

    const v17 = jp(['rk_', 'li', 've_', '8mNp', '3qRs', '6tUv', '2wXy', '9aBc', '4dEf']);
    addSecret('sec-017', 'stripe-secret-key', 'raw', v17, 'src/billing/invoices.js',
      'const restrictedKey = "' + v17 + '";');

    const v18 = jp(['rk_', 'li', 've_', '51Q7', 'rT3w', 'N8kP', '2mVx', '6bLz', '9cDf', '4hJn', '7gKs']);
    addSecret('sec-018', 'stripe-secret-key', 'raw', v18, 'src/billing/reporting.js',
      'headers["Authorization"] = "Bearer ' + v18 + '";');

    const v19 = jp(['wh', 'sec_', '7mK9', 'xP2v', 'R4nQ', '8wLz', '3jBc', '6tFy', '5dHs', '1aGe']);
    addSecret('sec-019', 'stripe-secret-key', 'raw', v19, 'src/billing/webhook.js',
      'const stripeWebhookSecret = "' + v19 + '";');
  }

  // --- Slack Bot, User, App Tokens & Incoming Webhooks (7 raw) ---
  {
    const v20 = jp(['xo', 'xb-', '7184', '9203', '1562', '-', '7192', '0483', '6519', '2-', 'k9Rm', '4xPq', '7wTz', '2vBn', '8cLf', '3hYd']);
    addSecret('sec-020', 'slack-token', 'raw', v20, 'src/notify/slack.js',
      'const slackBotToken = "' + v20 + '";');

    const v21 = jp(['xo', 'xb-', '4928', '1736', '5041', '-', '5019', '2837', '4610', '9-', 'mP4v', '8nLq', '3xKz', '7wRt', '2bYf', '9hJc']);
    addSecret('sec-021', 'slack-token', 'raw', v21, 'dist/alerts.min.js',
      'const s={channel:"#ops",bearer:"' + v21 + '"};');

    const v22 = jp(['xo', 'xp-', '3819', '4726', '5012', '-', '3819', '4726', '5098', '-', '3820', '1948', '7561', '-', '9f4a', '2c8e', '7b1d', '6a3f', '5e9c', '8d2b', '4a7f', '1c6e']);
    addSecret('sec-022', 'slack-token', 'raw', v22, 'src/notify/slack-user.js',
      'const SLACK_USER_TOKEN = "' + v22 + '";');

    const v23 = jp(['xo', 'xp-', '6194', '8273', '1045', '-', '6194', '8273', '1088', '-', '6195', '2039', '4817', '-', '3b7d', '8e2a', '5f9c', '1d4b', '6e8a', '2c7f', '9a3d', '4b6e']);
    addSecret('sec-023', 'slack-token', 'raw', v23, 'config/chatops.json',
      '{"slack":{"userToken":"' + v23 + '"}}');

    const v24 = jp([
      'xa', 'pp-1', '-A04', 'K8M2', 'P9Q7', 'R-', '7192', '0483', '6519', '2-',
      'a8f3', 'c2e9', '4b7d', '1e6a', '9c3f', '5d8b', '2a7e', '6f1c',
      '8d4a', '3e9b', '7c2f', '5a1d', '9e6b', '4f8c', '2d3a', '7b5e'
    ]);
    addSecret('sec-024', 'slack-token', 'raw', v24, 'src/notify/socket-mode.js',
      'const SLACK_APP_TOKEN = "' + v24 + '";');

    const v25 = jp(['https://', 'hooks.', 'slack.com/', 'services/', 'T04K', '8M2P', '9Q/', 'B07R', '3N5V', '2X/', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf']);
    addSecret('sec-025', 'slack-webhook', 'raw', v25, 'src/notify/deploy-hook.js',
      'fetch("' + v25 + '", { method: "POST", body: JSON.stringify({ text: "deployed" }) });');

    const v26 = jp(['https://', 'hooks.', 'slack.com/', 'services/', 'T09M', '3P7K', '4W/', 'B02V', '8N6R', '5Y/', '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '8zKq']);
    addSecret('sec-026', 'slack-webhook', 'raw', v26, 'config/webhooks.json',
      '{"incidentWebhook":"' + v26 + '"}');
  }

  // --- PEM Private Key Blocks (5 raw) ---
  {
    const v27 = buildPem(['RSA PRI', 'VATE K', 'EY'], [
      ['MIIE', 'owIB', 'AAKC', 'AQEA', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8rWx', '4bCd', '9fGh'],
      ['2jMn', '7pRs', '3vXy', '5zAq', '8wEr', '4tYu', '6iOp', '9aSd', '2fGh', '7jKl', '3zXc', '5vBn', '8mQw', '4eRt', '6yUi', '1oPa'],
      ['7sDf', '3gHj', '9kLz', '2xCv', '5bNm', '8qWe', '4rTy', '6uIo', '1pAs', '7dFg', '3hJk', '9lZx', '2cVb', '5nMq', '8wEr', '4t=='],
    ]);
    addSecret('sec-027', 'pem-private-key', 'raw', v27, 'src/crypto/signing-key.js',
      'export const RSA_SIGNING_KEY = `\n' + v27 + '\n`;');

    const v28 = buildPem(['RSA PRI', 'VATE K', 'EY'], [
      ['MIIE', 'pgIB', 'AAKC', 'AQEA', '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx', '8vBr', '4qNt', '9pLm'],
      ['5kJh', '2gFd', '8sAp', '3oIu', '7yTr', '4eWq', '9zXc', '6vBn', '1mKl', '5jHg', '2fDs', '8aPo', '3iUy', '7tRe', '4wQz', '9x=='],
    ]);
    addSecret('sec-028', 'pem-private-key', 'raw', v28, 'dist/jwt-signer.min.js',
      'const k="' + v28.replace(/\n/g, '\\n') + '";');

    const v29 = buildPem(['EC PRI', 'VATE K', 'EY'], [
      ['MHcC', 'AQEE', 'IK9m', '4xPq', '7wTz', '2vBn', '8cLf', '3hYd', '6jKs', '5mNp', '1qTv', '8rWx', '4bCd', '9fGh', '2jMn', '7pRs'],
      ['3vXy', '5zAq', '8wEr', '4tYu', '6iOp', '9aSd', '2fGh', '7jKl', '3zXc', '5vBn', '8mQw', '4eRt', '6yUi', '1oPa', '7s=='],
    ]);
    addSecret('sec-029', 'pem-private-key', 'raw', v29, 'src/crypto/ec-key.js',
      'const ecPrivatePem = `' + v29 + '`;');

    const v30 = buildPem(['PRI', 'VATE K', 'EY'], [
      ['MIIE', 'vgIB', 'ADAN', 'Bgkq', 'hkiG', '9w0B', 'AQEF', 'AASC', 'BKgw', 'ggSk', 'AgEA', 'AoIB', 'AQD7', 'mK9x', 'P2vR', '4nQ8'],
      ['wLz3', 'jBc6', 'tFy5', 'dHs1', 'aGe9', 'uWr4', 'kMn6', 'pQr2', 'tVx8', 'yZb3', 'cDf7', 'gHj5', 'kLm9', 'nPq4', 'rSt6', 'vW=='],
    ]);
    addSecret('sec-030', 'pem-private-key', 'raw', v30, 'src/auth/service-cert.js',
      'const serviceAccountPem = `' + v30 + '`;');

    const v31 = buildPem(['OPENSSH ', 'PRIVAT', 'E KEY'], [
      ['b3Bl', 'bnNz', 'aC1r', 'ZXkt', 'djEA', 'AAAA', 'BG5v', 'bmUA', 'AAAE', 'bm9u', 'ZQAA', 'AAAA', 'AAAB', 'AAAA', 'MwAA', 'AAtz'],
      ['c2gt', 'ZWQy', 'NTUx', 'OQAA', 'ACBk', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8rWx', '4b=='],
    ]);
    addSecret('sec-031', 'pem-private-key', 'raw', v31, 'deploy/ssh-key.js',
      'const deployKey = `\n' + v31 + '\n`;');
  }

  // --- JWTs with Auth Claims (4 raw) ---
  {
    const v32 = buildJwt(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'usr_88412', email: 'ops@acme.example', role: 'admin', scope: 'billing:write', iat: 1735000000, exp: 1766536000 },
      ['9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8rWx', '4bC']
    );
    addSecret('sec-032', 'jwt-auth', 'raw', v32, 'src/auth/bootstrap.js',
      'const adminToken = "' + v32 + '";');

    const v33 = buildJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'k2026a' },
      { sub: 'svc-deploy', iss: 'https://auth.acme.example', aud: 'internal-api', permissions: ['keys:rotate', 'admin:read'], iat: 1735100000, exp: 1766636000 },
      ['3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx', '8vBr', '4qNt', '9pLm', '5kJh', '2gFd', '8sAp', '3oIu']
    );
    addSecret('sec-033', 'jwt-auth', 'raw', v33, 'src/api/internal-client.js',
      'const authHeader = "Bearer ' + v33 + '";');

    const v34 = buildJwt(
      { alg: 'HS512', typ: 'JWT' },
      { uid: '90421', session_id: 'sess_7x9k2m', is_admin: true, iat: 1735200000, exp: 1766736000 },
      ['mP4v', '8nLq', '3xKz', '7wRt', '2bYf', '9hJc', '6dMn', '5kQr', '8pVx', '4sWz', '1tA']
    );
    addSecret('sec-034', 'jwt-auth', 'raw', v34, 'fixtures/session-snapshot.json',
      '{"session":{"access_token":"' + v34 + '"}}');

    const v35 = buildJwt(
      { alg: 'ES256', typ: 'JWT' },
      { sub: 'usr_55210', token_type: 'refresh', scope: 'openid profile admin', iat: 1735300000, exp: 1766836000 },
      ['7vBx', '4mKp', '9qRn', '2wTz', '6jLf', '8cYd', '3hNs', '5pGk', '4rVm', '1zXw', '8bD']
    );
    addSecret('sec-035', 'jwt-auth', 'raw', v35, 'dist/auth-chunk.min.js',
      't.refreshJwt="' + v35 + '";');
  }

  // --- Twilio API Keys & Auth Token (3 raw) ---
  {
    const v36 = jp(['S', 'K', '9f4a', '2c8e', '7b1d', '6a3f', '5e9c', '8d2b', '4a7f', '1c6e']);
    const sid1 = jp(['A', 'C', '4b8d', '1e3f', '9a2c', '7d6e', '5b1a', '8c4f', '2e9d', '6a3b']);
    addSecret('sec-036', 'twilio-key', 'raw', v36, 'src/sms/twilio.js',
      'const twilioConfig = { accountSid: "' + sid1 + '", twilioApiKey: "' + v36 + '" };');

    const v37 = jp(['S', 'K', '3d7e', '8a1b', '4c9f', '2e6d', '7a5b', '9c3e', '1f8a', '6d4c']);
    addSecret('sec-037', 'twilio-key', 'raw', v37, 'config/sms.json',
      '{"TWILIO_API_KEY":"' + v37 + '","TWILIO_REGION":"us1"}');

    const v38 = jp(['7e4b', '9c2a', '6f1d', '8a3e', '5c7b', '2d9f', '4a6e', '1b8c']);
    const sid2 = jp(['A', 'C', '8e2b', '4f7a', '1d9c', '6b3e', '2a5d', '7f8c', '9e1b', '4d6a']);
    addSecret('sec-038', 'twilio-key', 'raw', v38, 'src/sms/verify.js',
      'const TWILIO_ACCOUNT_SID = "' + sid2 + '";\nconst TWILIO_AUTH_TOKEN = "' + v38 + '";');
  }

  // --- SendGrid API Keys (3 raw) ---
  {
    const v39 = jp([
      'S', 'G.', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3h', '.',
      'mN8p', 'Q2rS', '6tUv', '1wXy', '9aBc', '4dEf', '7gHj', '3kLm', '5nPq', '8rSt', '2vW'
    ]);
    addSecret('sec-039', 'sendgrid-key', 'raw', v39, 'src/mail/sendgrid.js',
      'sgMail.setApiKey("' + v39 + '");');

    const v40 = jp([
      'S', 'G.', '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4b', '.',
      '7yKs', '6gPn', '1wMx', '8vBr', '4qNt', '9pLm', '5kJh', '2gFd', '8sAp', '3oIu', '7yT'
    ]);
    addSecret('sec-040', 'sendgrid-key', 'raw', v40, 'src/mail/sender.js',
      'const headers = { Authorization: "Bearer ' + v40 + '" };');

    const v41 = jp([
      'S', 'G.', '6jBc', '9tFy', '5dHs', '1aGe', '4uWr', '7k', '.',
      '2pQr', '8tVx', '3yZb', '9cDf', '4gHj', '6kLm', '1nPq', '7rSt', '5vWx', '8yZa', '3bC'
    ]);
    addSecret('sec-041', 'sendgrid-key', 'raw', v41, 'dist/mailer.min.js',
      'n.sendgridKey="' + v41 + '";');
  }

  // --- OpenAI API Keys (4 raw) ---
  {
    const v42 = jp([
      'sk-', 'pr', 'oj-', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp',
      '1qTv', '8rWx', '4bCd', '9fGh', '2jMn', '7pRs', '3vXy'
    ]);
    addSecret('sec-042', 'openai-key', 'raw', v42, 'src/ai/openai.js',
      'const openai = new OpenAI({ apiKey: "' + v42 + '" });');

    const v43 = jp([
      'sk-', 'pr', 'oj-', '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn',
      '1wMx', '8vBr', '4qNt', '9pLm', '5kJh', '2gFd', '8sAp'
    ]);
    addSecret('sec-043', 'openai-key', 'raw', v43, 'dist/assistant.min.js',
      'r.headers={"Authorization":"Bearer ' + v43 + '"};');

    const v44 = jp([
      'sk-', 'svc', 'acct-', '7mK9', 'xP2v', 'R4nQ', '8wLz', '3jBc', '6tFy', '5dHs', '1aGe',
      '9uWr', '4kMn', '6pQr', '2tVx', '8yZb', '3cDf', '7gHj'
    ]);
    addSecret('sec-044', 'openai-key', 'raw', v44, 'config/llm.json',
      '{"openai":{"serviceKey":"' + v44 + '"}}');

    const v45 = jp([
      's', 'k-', '7mK9', 'xP2v', 'R4nQ', '8wLz', '3jBc', 'T3Bl', 'bkFJ',
      '6tFy', '5dHs', '1aGe', '9uWr', '4kMn'
    ]);
    addSecret('sec-045', 'openai-key', 'raw', v45, 'src/ai/legacy-chat.js',
      'const OPENAI_API_KEY = "' + v45 + '";');
  }

  // --- Anthropic API Keys (3 raw) ---
  {
    const v46 = jp([
      'sk-', 'ant-', 'api', '03-',
      '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8rWx',
      '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '5zAq', '8wEr', '4tYu', '6iOp', '9aSd',
      '2fGh', '7jKl', '3zXc', '5AA'
    ]);
    addSecret('sec-046', 'anthropic-key', 'raw', v46, 'src/ai/anthropic.js',
      'const headers = { "x-api-key": "' + v46 + '", "anthropic-version": "2023-06-01" };');

    const v47 = jp([
      'sk-', 'ant-', 'api', '03-',
      '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx', '8vBr',
      '4qNt', '9pLm', '5kJh', '2gFd', '8sAp', '3oIu', '7yTr', '4eWq', '9zXc', '6vBn',
      '1mKl', '5jHg', '2fDs', '8AA'
    ]);
    addSecret('sec-047', 'anthropic-key', 'raw', v47, 'config/models.json',
      '{"anthropic":{"apiKey":"' + v47 + '"}}');

    const v48 = jp([
      'sk-', 'ant-', 'api', '03-',
      '6jBc', '9tFy', '5dHs', '1aGe', '4uWr', '7kMn', '2pQr', '8tVx', '3yZb', '9cDf',
      '4gHj', '6kLm', '1nPq', '7rSt', '5vWx', '8yZa', '3bCd', '9eFg', '2hJk', '4mNp',
      '7qRs', '5tUv', '8wXy', '1AA'
    ]);
    addSecret('sec-048', 'anthropic-key', 'raw', v48, 'dist/copilot.min.js',
      'e.anthropicKey="' + v48 + '";');
  }

  // --- NPM Tokens (3 raw) ---
  {
    const v49 = jp(['np', 'm_', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv']);
    addSecret('sec-049', 'npm-token', 'raw', v49, 'scripts/publish.js',
      'const npmrc = "//registry.npmjs.org/:_authToken=' + v49 + '\\n";');

    const v50 = jp(['np', 'm_', '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx']);
    addSecret('sec-050', 'npm-token', 'raw', v50, 'config/registry.json',
      '{"NPM_TOKEN":"' + v50 + '"}');

    const v51 = jp(['np', 'm_', '7vBx', '4mKp', '9qRn', '2wTz', '6jLf', '8cYd', '3hNs', '5pGk', '4rVm']);
    addSecret('sec-051', 'npm-token', 'raw', v51, 'src/ci/pkg-auth.js',
      'const auth = "Bearer ' + v51 + '";');
  }

  // --- PyPI Tokens (2 raw) ---
  {
    const v52 = jp([
      'py', 'pi-', 'AgEI', 'cHlwaS', '5vcmc', 'CJDk', '4ZmE', 'yYzhl', 'LTdi', 'MWQt',
      'NGY2', 'YS04', 'ZDJi', 'LTRh', 'N2Yx', 'YzZl', 'AAIq', 'WzEs', 'WyJh', 'Y21l',
      'LXNk', 'ayJd', 'XQAAB', 'iB9k', 'Lm4p', 'Qr7t', 'Wx2v', 'Yz8c', 'Bn3h', 'Df6j'
    ]);
    addSecret('sec-052', 'pypi-token', 'raw', v52, 'scripts/pypi-release.js',
      'const PYPI_API_TOKEN = "' + v52 + '";');

    const v53 = jp([
      'py', 'pi-', 'AgEI', 'cHlwaS', '5vcmc', 'CJDM', 'zZGY', '4YTFi', 'LTRj', 'OWYt',
      'NGU2', 'ZC05', 'YzNl', 'LTFm', 'OGE2', 'ZDRj', 'AAIq', 'WzEs', 'WyJw', 'eXBr',
      'ZyJd', 'XQAAB', 'iB3r', 'Tw8n', 'Vm5k', 'Qp2x', 'Lz9c', 'Df4b', 'Hj7y', 'Ks6g'
    ]);
    addSecret('sec-053', 'pypi-token', 'raw', v53, 'config/python-ci.json',
      '{"twine":{"password":"' + v53 + '"}}');
  }

  // --- Discord Bot Tokens & Webhooks (4 raw) ---
  {
    const sf1 = b64('109847261538291048').replace(/=+$/, '');
    const v54 = sf1 + '.' + jp(['G7k', 'M9p']) + '.' + jp(['9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8r']);
    addSecret('sec-054', 'discord-token', 'raw', v54, 'src/bots/discord.js',
      'const discordBotToken = "' + v54 + '";\nheaders["Authorization"] = "Bot " + discordBotToken;');

    const sf2 = b64('118492037461928374').replace(/=+$/, '');
    const v55 = sf2 + '.' + jp(['X4r', 'T2n']) + '.' + jp(['3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx', '8v']);
    addSecret('sec-055', 'discord-token', 'raw', v55, 'config/discord.json',
      '{"discord":{"botToken":"' + v55 + '"}}');

    const v56 = jp([
      'https://', 'discord.', 'com/api/', 'webhooks/', '1098', '4726', '1538', '2910', '485/',
      '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1qTv', '8rWx',
      '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '5zAq', '8wEr'
    ]);
    addSecret('sec-056', 'discord-webhook', 'raw', v56, 'src/notify/discord-hook.js',
      'const DISCORD_WEBHOOK_URL = "' + v56 + '";');

    const v57 = jp([
      'https://', 'discord.', 'com/api/', 'webhooks/', '1184', '9203', '7461', '9283', '741/',
      '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj', '7yKs', '6gPn', '1wMx', '8vBr',
      '4qNt', '9pLm', '5kJh', '2gFd', '8sAp', '3oIu', '7yTr'
    ]);
    addSecret('sec-057', 'discord-webhook', 'raw', v57, 'dist/alerts-discord.min.js',
      'const w="' + v57 + '";');
  }

  // --- Telegram Bot Tokens (2 raw) ---
  {
    const v58 = jp(['7482', '9103', '65', ':', 'AA', 'H8kM', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf', '6jKs', '5mNp', '1']);
    addSecret('sec-058', 'telegram-bot-token', 'raw', v58, 'src/bots/telegram.js',
      'const url = "https://api.telegram.org/bot' + v58 + '/sendMessage";');

    const v59 = jp(['6193', '8472', '50', ':', 'AA', 'G3rT', 'w8nV', 'm5kQ', 'p2xL', 'z9cD', 'f4bH', 'j7yK', 's6gP', 'n']);
    addSecret('sec-059', 'telegram-bot-token', 'raw', v59, 'config/telegram.json',
      '{"telegram":{"botToken":"' + v59 + '"}}');
  }

  // --- Database Connection URIs with Credentials (5 raw) ---
  {
    const v60 = jp(['post', 'gres://', 'svc_billing', ':', 'K9mV', '4xPq', '7wTz', '2vBn', '8rLs', '@', 'db-primary.acme.example:5432/ledger_prod']);
    addSecret('sec-060', 'db-connection-uri', 'raw', v60, 'src/db/pool.js',
      'const DATABASE_URL = "' + v60 + '";');

    const v61 = jp(['post', 'gresql://', 'admin_ops', ':', 'R4nQ', '8wLz', '3jBc', '6tFy', '9pXm', '@', 'pg.internal.acme.example:5432/core?sslmode=require']);
    addSecret('sec-061', 'db-connection-uri', 'raw', v61, 'config/database.json',
      '{"postgres":{"connectionString":"' + v61 + '"}}');

    const v62 = jp(['mong', 'odb://', 'app_rw', ':', 'M7kP', '2xQr', '9vTz', '4cBn', '6hDf', '@', 'mongo01.acme.example:27017/events']);
    addSecret('sec-062', 'db-connection-uri', 'raw', v62, 'src/db/mongo.js',
      'mongoose.connect("' + v62 + '");');

    const v63 = jp(['mong', 'odb+srv://', 'analytics_svc', ':', 'W5nV', '8mKp', '3qRt', '7yLz', '2bXf', '@', 'cluster0.acme.example/metrics?retryWrites=true']);
    addSecret('sec-063', 'db-connection-uri', 'raw', v63, 'dist/worker-db.min.js',
      'const dsn="' + v63 + '";');

    const v64 = jp(['red', 'is://', 'default', ':', 'T8vB', '4mKp', '9qRn', '2wTz', '6jLf', '@', 'redis.internal.acme.example:6379/0']);
    addSecret('sec-064', 'db-connection-uri', 'raw', v64, 'src/cache/redis.js',
      'const REDIS_URL = "' + v64 + '";');
  }

  // --- Generic High-Entropy Secret Assignments (7 raw) ---
  {
    const v65 = jp(['K9mV', '4xPq', '7wTz', '2vBn', '8cLf', '3hYd', '6jKs', '5mNp', '1qTv']);
    addSecret('sec-065', 'generic-secret', 'raw', v65, 'src/auth/oauth-client.js',
      'const clientSecret = "' + v65 + '";');

    const v66 = jp(['R4nQ', '8wLz', '3jBc', '6tFy', '5dHs', '1aGe', '9uWr', '4kMn', '7pQx', '2vZm']);
    addSecret('sec-066', 'generic-secret', 'raw', v66, 'config/partner-api.json',
      '{"partner":{"api_secret":"' + v66 + '"}}');

    const v67 = jp(['M7kP', '2xQr', '9vTz', '4cBn', '6hDf', '8jKs', '3mNp', '5qTv', '1rWx', '7bCd', '9fGh']);
    addSecret('sec-067', 'generic-secret', 'raw', v67, 'src/auth/jwt-config.js',
      'export const JWT_SIGNING_SECRET = "' + v67 + '";');

    const v68 = jp(['W5nV', '8mKp', '3qRt', '7yLz', '2bXf', '9cDg', '4hJk', '6mNq', '1pRs', '8t']);
    addSecret('sec-068', 'generic-secret', 'raw', v68, 'src/webhooks/verify.js',
      'const webhook_secret = "' + v68 + '";');

    const v69 = jp(['T8vB', '4mKp', '9qRn', '2wTz', '6jLf', '8cYd', '3hNs', '5pGk', '4rVm', '7xAq', '2n']);
    addSecret('sec-069', 'generic-secret', 'raw', v69, 'src/api/partner.js',
      'headers["Authorization"] = "Bearer ' + v69 + '";');

    const v70 = jp(['P3rS', '7tUv', '2wXy', '9aBc', '4dEf', '6gHj', '1kLm', '8nPq', '5rSt', '3vWx']);
    addSecret('sec-070', 'generic-secret', 'raw', v70, 'src/crypto/vault.js',
      'const encryption_key = "' + v70 + '";');

    const v71 = jp(['N6qR', '2sTv', '8wXy', '4bCd', '9fGh', '3jKm', '7pQr', '5tVx', '1yZb']);
    addSecret('sec-071', 'generic-secret', 'raw', v71, 'src/api/admin-sdk.js',
      'const private_token = "' + v71 + '";');
  }

  // --- Single-Layer Base64-Encoded Secrets (11 base64) ---
  {
    const r72 = jp(['AK', 'IA', '6W4R', '8M2P', 'T9NK', 'V7XQ']);
    const e72 = b64(r72);
    addSecret('sec-072', 'aws-access-key', 'base64', r72, 'src/config/encoded-aws.js',
      'const awsKeyId = atob("' + e72 + '");', e72);

    const r73 = jp(['gh', 'p_', '5nPq', '9rSt', '2vWx', '7yZa', '4bCd', '8eFg', '1hJk', '6mNp', '3qRs']);
    const e73 = b64(r73);
    addSecret('sec-073', 'github-token', 'base64', r73, 'src/ci/encoded-gh.js',
      'const ghPat = Buffer.from("' + e73 + '", "base64").toString("utf8");', e73);

    const r74 = jp(['sk_', 'li', 've_', '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '8zKq', '5wEr', '1tYu']);
    const e74 = b64(r74);
    addSecret('sec-074', 'stripe-secret-key', 'base64', r74, 'dist/pay-init.min.js',
      'window.__PAY_INIT="' + e74 + '";', e74);

    const r75 = jp(['xo', 'xb-', '8293', '7461', '5028', '-', '8294', '1038', '4756', '1-', 'r7Tw', '3nVm', '6kQp', '9xLz', '2cDf', '4bHj']);
    const e75 = b64(r75);
    addSecret('sec-075', 'slack-token', 'base64', r75, 'src/notify/encoded-slack.js',
      'const botCred = decodeBase64("' + e75 + '");', e75);

    const r76 = jp([
      'S', 'G.', '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '8z', '.',
      '5wEr', '1tYu', '6iOp', '9aSd', '2fGh', '7jKl', '3zXc', '5vBn', '8mQw', '4eRt', '6yU'
    ]);
    const e76 = b64(r76);
    addSecret('sec-076', 'sendgrid-key', 'base64', r76, 'config/mail-encoded.json',
      '{"mailCredB64":"' + e76 + '"}', e76);

    const r77 = jp([
      'sk-', 'ant-', 'api', '03-',
      '4bCd', '9fGh', '2jMn', '7pRs', '3vXy', '5zAq', '8wEr', '4tYu', '6iOp', '9aSd',
      '2fGh', '7jKl', '3zXc', '5vBn', '8mQw', '4eRt', '6yUi', '1oPa', '7sDf', '3gHj',
      '9kLz', '2xCv', '5bNm', '9AA'
    ]);
    const e77 = b64(r77);
    addSecret('sec-077', 'anthropic-key', 'base64', r77, 'src/ai/encoded-claude.js',
      'const claudeKey = atob("' + e77 + '");', e77);

    const r78 = jp([
      'sk-', 'pr', 'oj-', '6jBc', '9tFy', '5dHs', '1aGe', '4uWr', '7kMn', '2pQr', '8tVx',
      '3yZb', '9cDf', '4gHj', '6kLm', '1nPq', '7rSt', '5vWx'
    ]);
    const e78 = b64(r78);
    addSecret('sec-078', 'openai-key', 'base64', r78, 'src/ai/encoded-openai.js',
      'const llmSecretB64 = "' + e78 + '";', e78);

    const r79 = jp(['post', 'gres://', 'svc_migrator', ':', 'H7jK', '3mNp', '9qRs', '2vWx', '5yZb', '@', 'db-replica.acme.example:5432/analytics']);
    const e79 = b64(r79);
    addSecret('sec-079', 'db-connection-uri', 'base64', r79, 'src/db/encoded-dsn.js',
      'const dbDsn = atob("' + e79 + '");', e79);

    const r80 = jp(['np', 'm_', '6jBc', '9tFy', '5dHs', '1aGe', '4uWr', '7kMn', '2pQr', '8tVx', '3yZb']);
    const e80 = b64(r80);
    addSecret('sec-080', 'npm-token', 'base64', r80, 'scripts/encoded-npm.js',
      'const registryCred = atob("' + e80 + '");', e80);

    const r81 = buildJwt(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'svc_sync', role: 'superadmin', scope: 'all:write', iat: 1735400000, exp: 1766936000 },
      ['q8Wx', '3zBv', '7cNm', '1kLp', '9jHf', '4dSa', '6uYt', '2rEw', '5pOi', '8mNb', '3vC']
    );
    const e81 = b64(r81);
    addSecret('sec-081', 'jwt-auth', 'base64', r81, 'src/auth/encoded-jwt.js',
      'const encodedSession = "' + e81 + '";', e81);

    const r82 = buildPem(['PRI', 'VATE K', 'EY'], [
      ['MIIE', 'vgIB', 'ADAN', 'Bgkq', 'hkiG', '9w0B', 'AQEF', 'AASC', 'BKgw', 'ggSk', 'AgEA', 'AoIB', 'AQD2', 'rTw8', 'nVm5', 'kQp9'],
      ['xLz4', 'cDf7', 'bHj1', 'yKs6', 'gPn3', 'wMx8', 'vBr2', 'qNt5', 'pLm9', 'kJh4', 'gFd7', 'sAp1', 'oIu6', 'yTr3', 'eWq8', 'zX=='],
    ]);
    const e82 = b64(r82);
    addSecret('sec-082', 'pem-private-key', 'base64', r82, 'src/crypto/encoded-pem.js',
      'const pemB64 = "' + e82 + '";', e82);
  }

  // =========================================================================
  // 2. PUBLIC-BY-DESIGN KEYS (16 items: MUST NOT be classified as secrets)
  // =========================================================================

  // --- Stripe Publishable Keys (4) ---
  {
    const p1 = jp(['pk_', 'li', 've_', '9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3hDf']);
    addPublic('pub-001', 'stripe-publishable-key', p1, 'src/checkout/stripe-ui.js',
      'const stripe = window.Stripe("' + p1 + '");');

    const p2 = jp(['pk_', 'li', 've_', '51N8', 'qR2x', 'K9mV', '4pLw', '7tBc', '3hYz', '6fJn', '2dGs']);
    addPublic('pub-002', 'stripe-publishable-key', p2, 'config/public-env.js',
      'export const NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY = "' + p2 + '";');

    const p3 = jp(['pk_', 'te', 'st_', '3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4bHj']);
    addPublic('pub-003', 'stripe-publishable-key', p3, 'src/checkout/sandbox.js',
      'const stripePublishableKey = "' + p3 + '";');

    const p4 = jp(['pk_', 'te', 'st_', '51Q7', 'rT3w', 'N8kP', '2mVx', '6bLz', '9cDf', '4hJn', '7gKs']);
    addPublic('pub-004', 'stripe-publishable-key', p4, 'dist/checkout.min.js',
      'var p="' + p4 + '";window.Stripe(p);');
  }

  // --- Mapbox Public Tokens (4) ---
  {
    const p5 = jp(['p', 'k.']) + b64url(JSON.stringify({ u: 'acme-maps', a: 'ck9m4xpq7wtz2vbn8clf' })) + '.' + jp(['9kLm', '4pQr', '7tWx', '2vYz', '8cBn', '3h']);
    addPublic('pub-005', 'mapbox-public-token', p5, 'src/maps/locator.js',
      'mapboxgl.accessToken = "' + p5 + '";');

    const p6 = jp(['p', 'k.']) + b64url(JSON.stringify({ u: 'acme-geo', a: 'cl3rtw8nvm5kqp2xlz9c' })) + '.' + jp(['3rTw', '8nVm', '5kQp', '2xLz', '9cDf', '4b']);
    addPublic('pub-006', 'mapbox-public-token', p6, 'config/maps.js',
      'export const MAPBOX_PUBLIC_TOKEN = "' + p6 + '";');

    const p7 = jp(['p', 'k.']) + b64url(JSON.stringify({ u: 'acme-fleet', a: 'cm7vbx4mkp9qrn2wtz6j' })) + '.' + jp(['7vBx', '4mKp', '9qRn', '2wTz', '6jLf', '8c']);
    addPublic('pub-007', 'mapbox-public-token', p7, 'assets/map-config.json',
      '{"mapboxPublicToken":"' + p7 + '","style":"mapbox://styles/mapbox/streets-v12"}');

    const p8 = jp(['p', 'k.']) + b64url(JSON.stringify({ u: 'acme-web', a: 'cn6jbc9tfy5dhs1age4u' })) + '.' + jp(['6jBc', '9tFy', '5dHs', '1aGe', '4uWr', '7k']);
    addPublic('pub-008', 'mapbox-public-token', p8, 'dist/map-widget.min.js',
      'm.accessToken="' + p8 + '";');
  }

  // --- Firebase Web API Keys in firebaseConfig (4) ---
  {
    const p9 = jp(['AI', 'za', 'Sy', 'D9kL', 'm4pQ', 'r7tW', 'x2vY', 'z8cB', 'n3hD', 'f6jK', 's5mN', 'p']);
    addPublic('pub-009', 'firebase-web-apikey', p9, 'src/firebase/init.js',
      'const firebaseConfig = {\n  apiKey: "' + p9 + '",\n  authDomain: "acme-web.firebaseapp.com",\n  projectId: "acme-web",\n  storageBucket: "acme-web.appspot.com",\n  messagingSenderId: "482910374612",\n  appId: "1:482910374612:web:9f8e7d6c5b4a"\n};');

    const p10 = jp(['AI', 'za', 'Sy', 'B3rT', 'w8nV', 'm5kQ', 'p2xL', 'z9cD', 'f4bH', 'j7yK', 's6gP', 'n']);
    addPublic('pub-010', 'firebase-web-apikey', p10, 'src/firebase/portal.js',
      'initializeApp({ apiKey: "' + p10 + '", authDomain: "portal-acme.firebaseapp.com", projectId: "portal-acme-2026" });');

    const p11 = jp(['AI', 'za', 'Sy', 'C7vB', 'x4mK', 'p9qR', 'n2wT', 'z6jL', 'f8cY', 'd3hN', 's5pG', 'k']);
    addPublic('pub-011', 'firebase-web-apikey', p11, 'assets/firebase-config.json',
      '{"firebaseConfig":{"apiKey":"' + p11 + '","authDomain":"shop-acme.firebaseapp.com","projectId":"shop-acme"}}');

    const p12 = jp(['AI', 'za', 'Sy', 'A6jB', 'c9tF', 'y5dH', 's1aG', 'e4uW', 'r7kM', 'n2pQ', 'r8tV', 'x']);
    addPublic('pub-012', 'firebase-web-apikey', p12, 'dist/firebase-app.min.js',
      'firebase.initializeApp({apiKey:"' + p12 + '",authDomain:"docs-acme.firebaseapp.com",projectId:"docs-acme",appId:"1:918273645:web:ab12cd34"});');
  }

  // --- Google reCAPTCHA Sitekeys (4) ---
  {
    const p13 = jp(['6L', 'c9', 'kLm4', 'pQr7', 'tWx2', 'vYz8', 'cBn3', 'hDf6', 'jKs5', 'mNp1']);
    addPublic('pub-013', 'recaptcha-sitekey', p13, 'templates/login.html',
      '<div class="g-recaptcha" data-sitekey="' + p13 + '"></div>');

    const p14 = jp(['6L', 'e3', 'rTw8', 'nVm5', 'kQp2', 'xLz9', 'cDf4', 'bHj7', 'yKs6', 'gPn1']);
    addPublic('pub-014', 'recaptcha-sitekey', p14, 'src/auth/captcha.js',
      'grecaptcha.execute("' + p14 + '", { action: "signup" });');

    const p15 = jp(['6L', 'f7', 'vBx4', 'mKp9', 'qRn2', 'wTz6', 'jLf8', 'cYd3', 'hNs5', 'pGk4']);
    addPublic('pub-015', 'recaptcha-sitekey', p15, 'config/captcha.js',
      'export const recaptchaSiteKey = "' + p15 + '";');

    const p16 = jp(['6L', 'd6', 'jBc9', 'tFy5', 'dHs1', 'aGe4', 'uWr7', 'kMn2', 'pQr8', 'tVx3']);
    addPublic('pub-016', 'recaptcha-sitekey', p16, 'assets/captcha.json',
      '{"captcha":{"provider":"recaptcha","siteKey":"' + p16 + '"}}');
  }

  // =========================================================================
  // 3. REALISTIC BENIGN DECOYS / NEGATIVES (108 items)
  // =========================================================================

  // --- SHA-256 Hashes (10) ---
  const sha256Samples = [
    ['dec-001', 'a3f1c8d4e9b20765f1a4c8e2d7b90314f6a8c2e5d9b10478a2c6e9f3b5d80124', 'dist/manifest.json', 'const contentHash = "%V";'],
    ['dec-002', '9b4e7a1c3f8d2056e9a1c4f7b2d80539a6e2c8f1d4b70925c3e6a9f2b8d10476', 'src/assets/integrity.js', 'const sha256Checksum = "%V";'],
    ['dec-003', '4d8f2a6c9e1b7035a8d4f2c6e9b10735f4a8c2e6d9b30175c8e4a2f6b9d10538', 'dist/chunk-map.js', '{"chunks":{"app.js":"%V"}}'],
    ['dec-004', '7c2e9a4f1b8d6053c9e2a7f4b1d80653e7c4a9f2d1b80563a9c2e7f4b8d10356', 'src/cache/etag.js', 'const digest = "%V";'],
    ['dec-005', '1f6a9c3e8b2d5074f9a6c1e3b8d20754a1f6c9e8b3d20475c6a9e1f8b2d30574', 'src/build/git-info.js', 'export const GIT_TREE_SHA256 = "%V";'],
    ['dec-006', '8e3b5d9a2c7f1064e3b8d5a9c2f70164b8e5d3a2c9f70416d5e8b3a9c7f20614', 'src/security/audit.js', 'const fileHash = "%V";'],
    ['dec-007', '5a9c2e7f4b1d8036a5c9e2f7b4d10836c9a5e7f2d4b10683e2c9a5f7b1d40863', 'src/auth/hash-util.js', 'const tokenHash = "%V";'],
    ['dec-008', '2d7f4a9c6e3b1085d2f7a4c9e6b30185f7d2c4a9b6e30815a4f7d2c9e3b60581', 'src/webhooks/log.js', 'const signatureDigest = "%V";'],
    ['dec-009', '6b1d8e3a9c5f2047b6d1e8a3c9f50247d1b6a8e3f9c50427e8d1b6a3c5f90742', 'dist/runtime.min.js', 'var h={"bundle.js":"%V"};'],
    ['dec-010', 'c4f9a2e7d1b83065f4c9e2a7b1d80365a9f4c2e7d8b10635e7a9f4c2b8d10536', 'package-lock-snippet.json', '{"sha256":"%V","size":48120}'],
  ];
  for (const [id, val, file, tmpl] of sha256Samples) {
    addDecoy(id, 'hash-sha256', val, file, tmpl.replace('%V', val));
  }

  // --- SHA-1 Hashes (8) ---
  const sha1Samples = [
    ['dec-011', 'e4d909c290d0fb1ca068ffaddf22cbd0a71b23c4', 'src/build/version.js', 'export const BUILD_COMMIT = "%V";'],
    ['dec-012', '8f3c2a1b9e4d7065c8a2f1e9b4d70365a1c8e2f9', 'dist/meta.json', '{"gitSha":"%V","branch":"main"}'],
    ['dec-013', '3a7f9c2e4b8d1056f3a7c9e2b4d80156c9a3e7f4', 'src/cache/keys.js', 'const etagSha1 = "%V";'],
    ['dec-014', '6d1b8e4a9c2f7035d6b1e8a4c9f20735b1d6a8e9', 'src/assets/rev.js', 'const assetRevision = "%V";'],
    ['dec-015', '9c4e2a7f1b8d6053c4e9a2f7b1d80653e9c4a7f1', 'dist/vendor.min.js', 'n.commit="%V";'],
    ['dec-016', '2f8a6c3e9b1d4075f8a2c6e3b9d10475a6f8c2e9', 'src/sw/cache-manifest.js', 'const cacheRevision = "%V";'],
    ['dec-017', '5b9d3e7a1c4f8026b9d5e3a7c1f40826d5b9a3e7', 'src/cdn/fingerprint.js', 'const sha1Digest = "%V";'],
    ['dec-018', '7e1c4a9f2b6d8035e1c7a4f9b2d60835c7e1f4a9', 'config/release.json', '{"release":{"sha1":"%V"}}'],
  ];
  for (const [id, val, file, tmpl] of sha1Samples) {
    addDecoy(id, 'hash-sha1', val, file, tmpl.replace('%V', val));
  }

  // --- MD5 Hashes (8) ---
  const md5Samples = [
    ['dec-019', '9e107d9d372bb6826bd81d3542a419d6', 'src/profile/avatar.js', 'const gravatar = "https://www.gravatar.com/avatar/%V?s=64";'],
    ['dec-020', 'd41d8cd98f00b204e9800998ecf8427e', 'src/http/etag.js', 'const etag = "\\"%V\\"";'],
    ['dec-021', '5d41402abc4b2a76b9719d911017c592', 'src/upload/checksum.js', 'const contentMd5 = "%V";'],
    ['dec-022', '7d793037a0760186574b0282f2f435e7', 'dist/assets.json', '{"logo.png":"%V"}'],
    ['dec-023', '098f6bcd4621d373cade4e832627b4f6', 'src/cache/bust.js', 'const bundleMd5 = "%V";'],
    ['dec-024', 'e99a18c428cb38d5f260853678922e03', 'dist/app.min.js', 'var m="%V";'],
    ['dec-025', 'c4ca4238a0b923820dcc509a6f75849b', 'src/files/verify.js', 'const fileMd5 = "%V";'],
    ['dec-026', '202cb962ac59075b964b07152d234b70', 'config/checksums.json', '{"md5":"%V"}'],
  ];
  for (const [id, val, file, tmpl] of md5Samples) {
    addDecoy(id, 'hash-md5', val, file, tmpl.replace('%V', val));
  }

  // --- SRI Hashes (8) ---
  const sriSamples = [
    ['dec-027', 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', 'index.html', '<script src="/app.js" integrity="%V" crossorigin="anonymous"></script>'],
    ['dec-028', 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC', 'index.html', '<link rel="stylesheet" href="/app.css" integrity="%V" crossorigin="anonymous">'],
    ['dec-029', 'sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==', 'dist/sri.json', '{"vendor.js":"%V"}'],
    ['dec-030', 'sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0=', 'headers/csp.txt', "Content-Security-Policy: script-src 'self' '%V'"],
    ['dec-031', 'sha384-HSMxcRTRxnN+Bdg0JdbxYKrThecOKuH5zCYotlSAcp1+c8xmyTe9GYg1l9a69psu', 'templates/base.html', '<script src="https://cdn.acme.example/ui.js" integrity="%V"></script>'],
    ['dec-032', 'sha256-K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=', 'src/sw/integrity.js', 'const SRI_HASH = "%V";'],
    ['dec-033', 'sha512-CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2', 'dist/integrity-map.js', 'const integrity = { "main.js": "%V" };'],
    ['dec-034', 'sha384-tsQFqpEReu7ZLhBV2VZlAu7zcOV+rXbYlF2cqB8txI/8aZajjp4Bqd+V6D5IgvKT', 'templates/widget.html', '<script integrity="%V" src="/widget.js"></script>'],
  ];
  for (const [id, val, file, tmpl] of sriSamples) {
    addDecoy(id, 'hash-sri', val, file, tmpl.replace('%V', val));
  }

  // --- UUIDs (10) ---
  const uuidSamples = [
    ['dec-035', '550e8400-e29b-41d4-a716-446655440000', 'src/http/trace.js', 'const requestId = "%V";'],
    ['dec-036', '6ba7b810-9dad-11d1-80b4-00c04fd430c8', 'src/http/trace.js', 'const correlationId = "%V";'],
    ['dec-037', 'f47ac10b-58cc-4372-a567-0e02b2c3d479', 'src/tenant/ctx.js', 'const tenantId = "%V";'],
    ['dec-038', '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d', 'src/auth/profile.js', 'const userId = "%V";'],
    ['dec-039', '1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed', 'src/oauth/public.js', 'const clientId = "%V";'],
    ['dec-040', 'c9bf9e57-1685-4c89-bafb-ff5af830be8a', 'src/api/keys-ui.js', 'const apiKeyId = "%V";'],
    ['dec-041', '018f4b2c-9d3a-7e5f-8a1b-4c2d9e7f6a3b', 'src/webhooks/ui.js', 'const webhookId = "%V";'],
    ['dec-042', '3d6f0a8e-2b4c-49d1-a7e5-8f9c1b2d3e4f', 'config/org.json', '{"organizationId":"%V"}'],
    ['dec-043', '7e9a1c3f-5b7d-42e8-9a4c-6d8f2b1e3a5c', 'dist/telemetry.min.js', 'e.traceUuid="%V";'],
    ['dec-044', 'a1b2c3d4-e5f6-4789-abcd-ef0123456789', 'src/deploy/meta.js', 'const deploymentId = "%V";'],
  ];
  for (const [id, val, file, tmpl] of uuidSamples) {
    addDecoy(id, 'uuid', val, file, tmpl.replace('%V', val));
  }

  // --- Placeholder / Example Keys (16) ---
  {
    const ex1 = jp(['AK', 'IA', 'IOSF', 'ODNN', '7EXA', 'MPLE']);
    addDecoy('dec-045', 'placeholder-key', ex1, 'docs/aws-example.js',
      '// Example from AWS docs\nconst accessKeyId = "' + ex1 + '";');

    const ex2 = jp(['wJal', 'rXUt', 'nFEM', 'I/K7', 'MDEN', 'G/bP', 'xRfi', 'CYEX', 'AMPL', 'EKEY']);
    addDecoy('dec-046', 'placeholder-key', ex2, 'docs/aws-example.js',
      'const awsSecretAccessKey = "' + ex2 + '";');

    addDecoy('dec-047', 'placeholder-key', 'YOUR_API_KEY', 'docs/quickstart.js',
      'const apiKey = "YOUR_API_KEY";');

    addDecoy('dec-048', 'placeholder-key', 'YOUR_STRIPE_SECRET_KEY_HERE', 'docs/billing.js',
      'const stripeSecret = "YOUR_STRIPE_SECRET_KEY_HERE";');

    addDecoy('dec-049', 'placeholder-key', 'REPLACE_ME_WITH_SECRET_TOKEN', 'config/sample.env.js',
      'const clientSecret = "REPLACE_ME_WITH_SECRET_TOKEN";');

    const ex3 = jp(['sk_', 'li', 've_', 'xxxx', 'xxxx', 'xxxx', 'xxxx', 'xxxx', 'xxxx']);
    addDecoy('dec-050', 'placeholder-key', ex3, 'docs/stripe-sample.js',
      'const stripeKey = "' + ex3 + '";');

    const ex4 = jp(['gh', 'p_', '0000', '0000', '0000', '0000', '0000', '0000', '0000', '0000', '0000']);
    addDecoy('dec-051', 'placeholder-key', ex4, 'docs/github-sample.js',
      'const githubToken = "' + ex4 + '";');

    const ex5 = jp(['np', 'm_', 'aaaa', 'aaaa', 'aaaa', 'aaaa', 'aaaa', 'aaaa', 'aaaa', 'aaaa', 'aaaa']);
    addDecoy('dec-052', 'placeholder-key', ex5, 'docs/npm-sample.js',
      'const npmToken = "' + ex5 + '";');

    addDecoy('dec-053', 'placeholder-key', 'changeme', 'config/defaults.js',
      'const adminPassword = "changeme";');

    addDecoy('dec-054', 'placeholder-key', 'change_me_in_production', 'config/defaults.js',
      'const jwtSecret = "change_me_in_production";');

    addDecoy('dec-055', 'placeholder-key', 'dummy_secret_value_for_tests', 'test/fixtures.js',
      'const apiSecret = "dummy_secret_value_for_tests";');

    addDecoy('dec-056', 'placeholder-key', 'placeholder_token_1234567890', 'test/fixtures.js',
      'const authToken = "placeholder_token_1234567890";');

    addDecoy('dec-057', 'placeholder-key', 'example_secret_do_not_use', 'docs/sdk-init.js',
      'const signingKey = "example_secret_do_not_use";');

    addDecoy('dec-058', 'placeholder-key', '***REDACTED***', 'logs/audit-sample.json',
      '{"authorization":"Bearer ***REDACTED***","api_secret":"***REDACTED***"}');

    addDecoy('dec-059', 'placeholder-key', '${OPENAI_API_KEY}', 'config/template.json',
      '{"openai":{"apiKey":"${OPENAI_API_KEY}"}}');

    addDecoy('dec-060', 'placeholder-key', 'TODO_SET_SECRET_IN_VAULT', 'config/local.js',
      'const webhookSecret = "TODO_SET_SECRET_IN_VAULT";');
  }

  // --- Minified JS Code Blobs (12) ---
  const minJsSamples = [
    ['dec-061', '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', 'dist/vendor.min.js',
      'const ALPHABET="0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";function b62(n){let s="";while(n>0){s=ALPHABET[n%62]+s;n=Math.floor(n/62)}return s}'],
    ['dec-062', 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', 'dist/polyfill.min.js',
      'var t="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";function enc(r){return r.length?t[0]:""}'],
    ['dec-063', 'AAAA,SAAS,CAAC,IAAI,CAAC,QAAQ,CAAC,GAAG,CAAC,KAAK,CAAC,OAAO,CAAC,IAAI', 'dist/sourcemap-helper.min.js',
      'const vlqSample="AAAA,SAAS,CAAC,IAAI,CAAC,QAAQ,CAAC,GAAG,CAAC,KAAK,CAAC,OAAO,CAAC,IAAI";'],
    ['dec-064', '__webpack_require__.r(__webpack_exports__);__webpack_require__.d(__webpack_exports__,{default:()=>Zt});', 'dist/chunk-19.min.js',
      'function(e,t,n){"use strict";n.r(t);n.d(t,{default:function(){return Zt}});var r=n(482),o=n(917),i=function(a,b){return a?b.map(function(c){return c.id+":"+c.label}):[]};}'],
    ['dec-065', 'createElementNS,removeAttributeNS,getBoundingClientRect,IntersectionObserverEntry', 'dist/dom-runtime.min.js',
      'var domMethods="createElementNS,removeAttributeNS,getBoundingClientRect,IntersectionObserverEntry,MutationObserverInit".split(",");'],
    ['dec-066', 'chunk-vendors.9a4b2c1d.js,chunk-common.7e8f3a2b.js,chunk-charts.4c1d9e8f.js', 'dist/runtime-loader.min.js',
      'var chunkTable={101:"chunk-vendors.9a4b2c1d.js",102:"chunk-common.7e8f3a2b.js",103:"chunk-charts.4c1d9e8f.js"};'],
    ['dec-067', '0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1', 'dist/sha256-pure.min.js',
      'const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5];'],
    ['dec-068', 'useSyncExternalStoreWithSelector,unstable_batchedUpdates,flushSync', 'dist/react-dom.min.js',
      'Object.defineProperty(exports,"__esModule",{value:!0});exports.useSyncExternalStoreWithSelector=function(e,t,n,r,o){return r(t())};'],
    ['dec-069', 'qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM', 'dist/keyboard-layout.min.js',
      'const keyRows="qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM";'],
    ['dec-070', 'Intl.DateTimeFormat.prototype.formatToParts', 'dist/date-fmt.min.js',
      'var f=new Intl.DateTimeFormat("en-US",{year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"});'],
    ['dec-071', 'Symbol.for("react.transitional.element")', 'dist/jsx-runtime.min.js',
      'var REACT_EL=Symbol.for("react.transitional.element"),REACT_PORTAL=Symbol.for("react.portal"),REACT_FRAG=Symbol.for("react.fragment");'],
    ['dec-072', 'Object.prototype.hasOwnProperty.call', 'dist/lodash-mini.min.js',
      'function merge(a,b){for(var k in b)if(Object.prototype.hasOwnProperty.call(b,k)&&k!=="__proto__"&&k!=="constructor")a[k]=b[k];return a}'],
  ];
  for (const [id, val, file, content] of minJsSamples) {
    addDecoy(id, 'minified-js', val, file, content);
  }

  // --- CSS / SVG Path Strings (12) ---
  const cssSvgSamples = [
    ['dec-073', 'M12.43 4.18C18.92 4.18 24.1 9.36 24.1 15.85C24.1 22.34 18.92 27.52 12.43 27.52C5.94 27.52 0.76 22.34 0.76 15.85Z', 'src/icons/shield.js',
      'export const SHIELD_PATH = "M12.43 4.18C18.92 4.18 24.1 9.36 24.1 15.85C24.1 22.34 18.92 27.52 12.43 27.52C5.94 27.52 0.76 22.34 0.76 15.85Z";'],
    ['dec-074', 'M2.5 19.75L9.12 13.13L13.45 17.46L21.5 9.41M21.5 9.41H16.25M21.5 9.41V14.66', 'src/icons/chart.js',
      '<svg viewBox="0 0 24 24"><path d="M2.5 19.75L9.12 13.13L13.45 17.46L21.5 9.41M21.5 9.41H16.25M21.5 9.41V14.66"/></svg>'],
    ['dec-075', 'M19.43 12.98c.04-.32.07-.64.07-.98s-.03-.66-.07-.98l2.11-1.65c.19-.15.24-.42.12-.64l-2-3.46c-.12-.22-.39-.3-.61-.22l-2.49 1', 'dist/icons.min.js',
      'const gearD="M19.43 12.98c.04-.32.07-.64.07-.98s-.03-.66-.07-.98l2.11-1.65c.19-.15.24-.42.12-.64l-2-3.46c-.12-.22-.39-.3-.61-.22l-2.49 1";'],
    ['dec-076', 'matrix(0.8660254,-0.5,0.5,0.8660254,142.318,88.912)', 'src/graphics/canvas.js',
      'const transform = "matrix(0.8660254,-0.5,0.5,0.8660254,142.318,88.912)";'],
    ['dec-077', 'polygon(0% 15%, 15% 15%, 15% 0%, 85% 0%, 85% 15%, 100% 15%, 100% 85%, 85% 85%, 85% 100%, 15% 100%)', 'styles/cards.css',
      '.badge-clip { clip-path: polygon(0% 15%, 15% 15%, 15% 0%, 85% 0%, 85% 15%, 100% 15%, 100% 85%, 85% 85%, 85% 100%, 15% 100%); }'],
    ['dec-078', 'flex items-center justify-between px-4 py-2.5 text-sm font-medium rounded-lg border border-slate-200 shadow-sm', 'src/ui/button.js',
      'const btnClass = "flex items-center justify-between px-4 py-2.5 text-sm font-medium rounded-lg border border-slate-200 shadow-sm";'],
    ['dec-079', 'linear-gradient(135deg, rgba(15,23,42,0.96) 0%, rgba(30,41,59,0.88) 52%, rgba(51,65,85,0.92) 100%)', 'styles/theme.css',
      '.hero-bg { background: linear-gradient(135deg, rgba(15,23,42,0.96) 0%, rgba(30,41,59,0.88) 52%, rgba(51,65,85,0.92) 100%); }'],
    ['dec-080', '_ButtonPrimary_1x9k2_42 _ContainerFluid_8m3p7_19 _HeaderNav_4q2w9_88', 'dist/styles-map.js',
      'const cssModules = { primary: "_ButtonPrimary_1x9k2_42", fluid: "_ContainerFluid_8m3p7_19", nav: "_HeaderNav_4q2w9_88" };'],
    ['dec-081', '12,4 20,18 4,18 12,4 16,11 8,11 12,4', 'src/icons/triangle.js',
      '<svg><polygon points="12,4 20,18 4,18 12,4 16,11 8,11 12,4"/></svg>'],
    ['dec-082', 'cubic-bezier(0.22, 1, 0.36, 1)', 'styles/motion.css',
      ':root { --ease-out-quint: cubic-bezier(0.22, 1, 0.36, 1); --shadow-lg: 0 10px 25px -5px rgba(0,0,0,0.18); }'],
    ['dec-083', 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif', 'styles/typography.css',
      'body { font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }'],
    ['dec-084', 'M0,64L48,80C96,96,192,128,288,138.7C384,149,480,139,576,122.7C672,107,768,85,864,96C960,107,1056,149,1152,154.7L1440,160V320H0Z', 'src/ui/wave.js',
      'const waveSvgPath = "M0,64L48,80C96,96,192,128,288,138.7C384,149,480,139,576,122.7C672,107,768,85,864,96C960,107,1056,149,1152,154.7L1440,160V320H0Z";'],
  ];
  for (const [id, val, file, content] of cssSvgSamples) {
    addDecoy(id, 'css-svg-path', val, file, content);
  }

  // --- Base64 Media Data URIs & Benign Base64 Blobs (12) ---
  {
    const pngUri = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
    addDecoy('dec-085', 'data-uri-media', pngUri, 'src/assets/pixel.js',
      'export const TRANSPARENT_PNG = "' + pngUri + '";', 'base64');

    const pngUri2 = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAYAAADED76LAAAAGXRFWHRTb2Z0d2FyZQBBZG9iZSBJbWFnZVJlYWR5ccllPAAAACdJREFUeNpi/P//PwM2wMSAChiROSA+I1YFuDLoCkAa8SnApgCQAAIMAC+hAw2V2e9sAAAAAElFTkSuQmCC';
    addDecoy('dec-086', 'data-uri-media', pngUri2, 'styles/icons.css',
      '.icon-dot { background-image: url("' + pngUri2 + '"); }', 'base64');

    const jpgUri = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';
    addDecoy('dec-087', 'data-uri-media', jpgUri, 'src/assets/thumb.js',
      'const placeholderJpg = "' + jpgUri + '";', 'base64');

    const svgB64 = b64('<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="6" fill="#0ea5e9"/></svg>');
    const svgUri = 'data:image/svg+xml;base64,' + svgB64;
    addDecoy('dec-088', 'data-uri-media', svgUri, 'styles/badges.css',
      '.dot-blue { background: url("' + svgUri + '") no-repeat center; }', 'base64');

    const gifUri = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
    addDecoy('dec-089', 'data-uri-media', gifUri, 'src/assets/spacer.js',
      'const SPACER_GIF = "' + gifUri + '";', 'base64');

    const webpUri = 'data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=';
    addDecoy('dec-090', 'data-uri-media', webpUri, 'src/assets/webp-check.js',
      'const webpProbe = "' + webpUri + '";', 'base64');

    const woff2B64 = b64('wOF2\x00\x01\x00\x00\x00\x00\x00\x40\x00\x01\x00\x00font-subset-acme-ui-regular-v1');
    const woff2Uri = 'data:font/woff2;base64,' + woff2B64;
    addDecoy('dec-091', 'data-uri-media', woff2Uri, 'styles/fonts.css',
      '@font-face { font-family: "AcmeIcons"; src: url("' + woff2Uri + '") format("woff2"); }', 'base64');

    const woffB64 = b64('wOFF\x00\x01\x00\x00\x00\x00\x00\x44\x00\x02\x00\x00font-subset-acme-mono-regular-v1');
    const woffUri = 'data:font/woff;base64,' + woffB64;
    addDecoy('dec-092', 'data-uri-media', woffUri, 'styles/fonts.css',
      '@font-face { font-family: "AcmeMono"; src: url("' + woffUri + '") format("woff"); }', 'base64');

    const cssB64 = b64('body{margin:0;padding:0;color:#0f172a;background:#f8fafc;}');
    const cssUri = 'data:text/css;base64,' + cssB64;
    addDecoy('dec-093', 'data-uri-media', cssUri, 'src/ui/iframe-style.js',
      'const baseStyleHref = "' + cssUri + '";', 'base64');

    const benignJsonB64 = b64(JSON.stringify({ theme: 'dark', locale: 'en-US', flags: ['compact', 'grid'] }));
    addDecoy('dec-094', 'data-uri-media', benignJsonB64, 'src/ui/prefs.js',
      'const savedPrefsB64 = "' + benignJsonB64 + '";', 'base64');

    const benignTextB64 = b64('Welcome to Acme Cloud Console documentation and release changelog.');
    addDecoy('dec-095', 'data-uri-media', benignTextB64, 'src/docs/banner.js',
      'const bannerEncoded = "' + benignTextB64 + '";', 'base64');

    const cursorB64 = b64(JSON.stringify({ page: 4, limit: 25, sort: 'created_desc' }));
    addDecoy('dec-096', 'data-uri-media', cursorB64, 'src/api/pagination.js',
      'const nextPageCursor = "' + cursorB64 + '";', 'base64');
  }

  // --- Benign Public Certs, Non-Secret Identifiers & Safe URLs (12) ---
  {
    const pubCert = [
      '-----BEGIN CERTIFICATE-----',
      'MIIDXTCCAkWgAwIBAgIJALa8x9K2mPqRMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNV',
      'BAYTAlVTMRMwEQYDVQQIDApDYWxpZm9ybmlhMSEwHwYDVQQKDBhBY21lIFB1Ymxp',
      'YyBDZXJ0aWZpY2F0ZTAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMEU=',
      '-----END CERTIFICATE-----',
    ].join('\n');
    addDecoy('dec-097', 'benign-identifier', pubCert, 'src/tls/ca-bundle.js',
      'export const PUBLIC_ROOT_CA = `\n' + pubCert + '\n`;');

    const pubKey = [
      '-----BEGIN PUBLIC KEY-----',
      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9kLm4pQr7tWx2vYz8cBn3hDf6jKs',
      '5mNp1qTv8rWx4bCd9fGh2jMn7pRs3vXy5zAq8wEr4tYu6iOp9aSd2fGh7jKl3z==',
      '-----END PUBLIC KEY-----',
    ].join('\n');
    addDecoy('dec-098', 'benign-identifier', pubKey, 'src/crypto/verify-pub.js',
      'export const VERIFY_PUBLIC_KEY = `\n' + pubKey + '\n`;');

    const sshPub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK9m4xPq7wTz2vBn8cLf3hYd6jKs5mNp1qTv8rWx deploy-ro@acme.example';
    addDecoy('dec-099', 'benign-identifier', sshPub, 'docs/deploy-key-pub.js',
      'const publicSshKey = "' + sshPub + '";');

    addDecoy('dec-100', 'benign-identifier', 'G-9X4K2M8P1Q', 'src/analytics/ga.js',
      'const GA_MEASUREMENT_ID = "G-9X4K2M8P1Q";');

    addDecoy('dec-101', 'benign-identifier', 'GTM-K7M2P9X', 'src/analytics/gtm.js',
      'const GTM_CONTAINER_ID = "GTM-K7M2P9X";');

    addDecoy('dec-102', 'benign-identifier', 'postgres://readonly@db.acme.example:5432/public_catalog', 'docs/db-readonly.js',
      'const readOnlyHost = "postgres://readonly@db.acme.example:5432/public_catalog";');

    addDecoy('dec-103', 'benign-identifier', 'mongodb://localhost:27017/local_dev', 'docs/local-setup.js',
      'const localMongo = "mongodb://localhost:27017/local_dev";');

    addDecoy('dec-104', 'benign-identifier', 'arn:aws:s3:::acme-public-static-assets', 'src/cdn/s3.js',
      'const publicBucketArn = "arn:aws:s3:::acme-public-static-assets";');

    addDecoy('dec-105', 'benign-identifier', 'E2Q9K4M7P8R3T5', 'src/cdn/cloudfront.js',
      'const distributionId = "E2Q9K4M7P8R3T5";');

    addDecoy('dec-106', 'benign-identifier', '1-6789abcd-0123456789abcdef01234567', 'src/http/xray.js',
      'const xrayTraceHeader = "Root=1-6789abcd-0123456789abcdef01234567;Sampled=1";');

    addDecoy('dec-107', 'benign-identifier', 'MIT-License-Copyright-2026-Acme-Software-Contributors', 'dist/license-banner.js',
      '/*! MIT-License-Copyright-2026-Acme-Software-Contributors -- All rights reserved. */');

    addDecoy('dec-108', 'benign-identifier', 'i18n.dashboard.billing.invoiceDownloadTooltipLabel', 'src/i18n/en.js',
      'const labels = { key: "i18n.dashboard.billing.invoiceDownloadTooltipLabel", text: "Download invoice PDF" };');
  }

  const all = secrets.concat(publicByDesign, decoys);
  return { secrets, decoys, publicByDesign, all };
}

module.exports = { buildSecretsCorpus };
