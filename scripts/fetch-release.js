'use strict';
require('../src/env').loadEnv();
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

async function main() {
  const [digest, outputPath, apiUrl = process.env.INTEGRITY_API_URL || 'http://localhost:3000'] = process.argv.slice(2);
  if (!digest || !outputPath || !/^[a-f0-9]{64}$/i.test(digest)) throw new Error('Uso: node scripts/fetch-release.js <sha256> <archivo-salida> [url-api]');
  const secret = process.env.WEBHOOK_SECRET;
  if (!secret || secret.length < 32 || /^(dev-|cambia-|reemplazar|change-me)/i.test(secret)) throw new Error('Define WEBHOOK_SECRET aleatorio de al menos 32 caracteres.');
  const normalized = digest.toLowerCase();
  const signedPath = `/api/releases/${normalized}/package`;
  const signature = crypto.createHmac('sha256', secret).update(`GET\n${signedPath}`).digest('hex');
  const response = await fetch(new URL(signedPath, apiUrl), { headers: { 'x-release-signature': signature } });
  if (!response.ok) throw new Error(`No se descargó el paquete aprobado: HTTP ${response.status}.`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const actual = crypto.createHash('sha256').update(bytes).digest('hex');
  if (actual !== normalized) throw new Error(`Digest recibido ${actual} no coincide con ${normalized}.`);
  const destination = path.resolve(outputPath);
  const temp = `${destination}.${process.pid}.tmp`;
  fs.writeFileSync(temp, bytes, { flag: 'wx', mode: 0o600 });
  fs.renameSync(temp, destination);
  console.log(`Paquete aprobado descargado y verificado: ${actual}`);
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; });
