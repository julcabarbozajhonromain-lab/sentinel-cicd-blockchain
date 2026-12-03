'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { loadEnv } = require('../src/env');
loadEnv();

const [packagePath, runId, outputPath = 'release-evidence.json'] = process.argv.slice(2);
if (!packagePath || !runId) throw new Error('Uso: node scripts/create-ci-evidence.js <paquete> <runId> [salida.json]');
const cfg = require('../src/config');
const bytes = fs.readFileSync(path.resolve(packagePath));
const artifactSha256 = crypto.createHash('sha256').update(bytes).digest('hex');
const events = cfg.requiredReleaseEventTypes.map((type, index) => ({
  eventId: `${runId}:${String(index + 1).padStart(2, '0')}`,
  deploymentId: runId,
  artifactSha256,
  type,
  timestamp: new Date(Date.now() + index).toISOString()
}));
fs.writeFileSync(path.resolve(outputPath), JSON.stringify({ runId, artifactSha256, events }, null, 2), { mode: 0o600 });
console.log(`Evidencia de CI generada: ${events.length} eventos para SHA-256 ${artifactSha256}`);
