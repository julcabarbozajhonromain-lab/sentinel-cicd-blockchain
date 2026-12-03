'use strict';
require('../src/env').loadEnv();
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

async function main() {
  const [packagePath, evidencePath, runId, repo, commitId, apiUrl = process.env.INTEGRITY_API_URL || 'http://localhost:3000'] = process.argv.slice(2);
  if (!packagePath || !evidencePath || !runId || !repo || !commitId) {
    throw new Error('Uso: node scripts/submit-release.js <paquete> <eventos.json> <runId> <repo> <commitSha> [url-api]');
  }
  const secret = process.env.WEBHOOK_SECRET;
  if (!secret || secret.length < 32 || /^(dev-|cambia-|reemplazar|change-me)/i.test(secret)) throw new Error('Define un WEBHOOK_SECRET aleatorio de al menos 32 caracteres, no el valor de ejemplo.');
  const bytes = fs.readFileSync(path.resolve(packagePath));
  const parsed = JSON.parse(fs.readFileSync(path.resolve(evidencePath), 'utf8'));
  const events = Array.isArray(parsed) ? parsed : parsed.events;
  const payload = { runId, repo, commitId, author: process.env.GITHUB_ACTOR || process.env.USER || 'ci-pipeline', packageBase64: bytes.toString('base64'), events };
  const body = JSON.stringify(payload);
  const signature = 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
  const response = await fetch(new URL('/api/releases/submit', apiUrl), { method: 'POST', headers: { 'content-type': 'application/json', 'x-hub-signature-256': signature }, body });
  const result = await response.json();
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  if (!response.ok) process.exitCode = 1;
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
