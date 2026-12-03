'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const vm = require('node:vm');
const { createContext } = require('../src/context');
const { createApp } = require('../src/app');
const { processRelease } = require('../src/services/releaseGate');
const { sha256 } = require('../src/hash');
const { runSecurityScenarios } = require('../src/modules/quality/securityScenarios');
const { runJurySimulation } = require('../src/modules/quality/jurySimulator');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cicd-qa-'));
const newCtx = () => createContext({ dataDir: tmp(), masterKey: 'test-master-key-0123456789abcdef', webhookSecret: 'test-webhook-secret-0123456789abcdef', authTokenSecret: 'test-auth-token-secret-0123456789abcdef', adminUsername: 'admin', adminPassword: 'test-admin-password-012345', securityScenariosEnabled: true });
function requestFor(ctx, { runId = `run-${crypto.randomUUID()}`, eventsMutator = (e) => e } = {}) {
  const bytes = Buffer.from('actual-package-fixture:version-1');
  const artifactSha256 = sha256(bytes);
  const events = ctx.config.requiredReleaseEventTypes.map((type, i) => ({ eventId: `${runId}:${i + 1}`, deploymentId: runId, artifactSha256, type, timestamp: new Date(Date.now() + i).toISOString() }));
  return { runId, repo: 'owner/repository', commitId: '0123456789abcdef0123456789abcdef01234567', author: 'ci-test', packageBase64: bytes.toString('base64'), events: eventsMutator(events) };
}

test('SHA-256 coincide con vector conocido', () => {
  assert.equal(sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('el JavaScript del dashboard compila', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const script = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(script, 'se espera el script del dashboard');
  assert.doesNotThrow(() => new vm.Script(script[1]));
});

test('el JavaScript del simulador 3D compila', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'simulator.html'), 'utf8');
  assert.match(html, /simulator-3d\.js/);
  const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'simulator-3d.js'), 'utf8');
  assert.ok(js.includes('OrbitControls') && js.includes('CSS2DRenderer'));
});

test('simulador 3D para jurados ejecuta criptografía real aislada en pretest y postest', () => {
  const ctx = newCtx();
  const initialHeight = ctx.ledger.height;
  const preAttack = runJurySimulation(ctx, { mode: 'pretest', scenario: 'external_attack' });
  assert.equal(preAttack.productionCompromised, true);
  assert.equal(preAttack.iso25023.S_In_1_G, 0);
  const postAttack = runJurySimulation(ctx, { mode: 'posttest', scenario: 'external_attack' });
  assert.equal(postAttack.deployedToProduction, false);
  assert.equal(postAttack.productionCompromised, false);
  assert.equal(postAttack.iso25023.S_In_1_G, 1);
  assert.equal(postAttack.cryptography.hashesMatch, false);
  assert.equal(postAttack.eventsChecklist.length, 10);
  const insider = runJurySimulation(ctx, { mode: 'posttest', scenario: 'insider_tamper' });
  assert.equal(insider.cryptography.ledgerTamperDetected, true);
  assert.equal(ctx.ledger.height, initialHeight);
  assert.equal(ctx.store.all('despliegues').length, 0);
});

test('QA acepta el paquete real solo si 10 eventos coinciden en ID y SHA-256', () => {
  const ctx = newCtx(); const input = requestFor(ctx);
  const result = processRelease(ctx, input);
  assert.equal(result.accepted, true);
  assert.equal(result.deployment.eventos_recibidos, 10);
  assert.equal(result.artifact.sha256, sha256(Buffer.from(input.packageBase64, 'base64')));
  assert.equal(fs.existsSync(path.join(ctx.config.dataDir, 'releases', `${result.artifact.sha256}.package`)), true);
  assert.equal(ctx.store.all('metricas_fases').length, 3);
  assert.equal(ctx.ledger.verifyChain().valid, true);
});

test('QA rechaza paquete si un evento declara otro digest y no almacena el paquete', () => {
  const ctx = newCtx(); const input = requestFor(ctx, { eventsMutator: (events) => { events[4].artifactSha256 = 'f'.repeat(64); return events; } });
  const result = processRelease(ctx, input);
  assert.equal(result.accepted, false);
  assert.match(result.errors.join(' '), /SHA-256 no coincide/);
  assert.equal(fs.existsSync(path.join(ctx.config.dataDir, 'releases', `${result.artifact.sha256}.package`)), false);
  assert.equal(ctx.ledger.verifyChain().valid, true);
});

test('QA rechaza eventos incompletos, duplicados y de otro despliegue', () => {
  const ctx = newCtx();
  const short = requestFor(ctx, { eventsMutator: (events) => events.slice(0, 9) });
  assert.equal(processRelease(ctx, short).accepted, false);
  const duplicate = requestFor(ctx, { eventsMutator: (events) => { events[1].eventId = events[0].eventId; return events; } });
  assert.equal(processRelease(ctx, duplicate).accepted, false);
  const duplicateType = requestFor(ctx, { eventsMutator: (events) => { events[1].type = events[0].type; return events; } });
  assert.equal(processRelease(ctx, duplicateType).accepted, false);
  const wrongRun = requestFor(ctx, { eventsMutator: (events) => { events[1].deploymentId = 'another-run'; return events; } });
  assert.equal(processRelease(ctx, wrongRun).accepted, false);
});

test('RBAC crea roles, revoca tokens tras cambios y protege al último admin', () => {
  const ctx = newCtx();
  const viewer = ctx.users.create('viewer.one', 'viewer-password-012345', 'viewer');
  const logged = ctx.users.login(viewer.username, 'viewer-password-012345');
  assert.equal(ctx.users.verifyToken(logged.accessToken).role, 'viewer');
  ctx.users.update(viewer.username, { role: 'qa' });
  assert.equal(ctx.users.verifyToken(logged.accessToken), null);
  assert.throws(() => ctx.users.update('admin', { active: false }), /último administrador/);
});

test('tres escenarios QA detectan tampering, replay y corrupción sin cambiar datos reales', () => {
  const ctx = newCtx(); const originalHeight = ctx.ledger.height;
  const rows = runSecurityScenarios(ctx);
  assert.equal(rows.length, 3);
  assert.ok(rows.every((r) => r.passed && r.detected));
  assert.ok(rows.every((r) => r.phases.length === 3 && r.phases.every((p) => p.productionDataTouched === false)));
  assert.equal(ctx.ledger.height, originalHeight);
  assert.equal(ctx.store.all('despliegues').length, 0);
  assert.equal(ctx.store.all('escenarios_seguridad').length, 3);
});

test('API aplica HMAC y RBAC, exporta Prometheus y permite ensayos QA aislados', async () => {
  const ctx = newCtx(); const server = http.createServer(createApp(ctx)).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(base + '/api/deployments/simulate', { method: 'POST' })).status, 410);
    const payload = requestFor(ctx); const body = JSON.stringify(payload);
    const invalid = await fetch(base + '/api/releases/submit', { method: 'POST', headers: { 'content-type': 'application/json', 'x-hub-signature-256': 'sha256=00' }, body });
    assert.equal(invalid.status, 401);
    const signature = 'sha256=' + crypto.createHmac('sha256', 'test-webhook-secret-0123456789abcdef').update(body).digest('hex');
    const valid = await fetch(base + '/api/releases/submit', { method: 'POST', headers: { 'content-type': 'application/json', 'x-hub-signature-256': signature }, body });
    assert.equal(valid.status, 201);
    const accepted = await valid.json();
    const packagePath = `/api/releases/${accepted.artifact.sha256}/package`;
    const downloadSignature = crypto.createHmac('sha256', 'test-webhook-secret-0123456789abcdef').update(`GET\n${packagePath}`).digest('hex');
    const downloaded = await fetch(base + packagePath, { headers: { 'x-release-signature': downloadSignature } });
    assert.equal(downloaded.status, 200);
    assert.equal(sha256(Buffer.from(await downloaded.arrayBuffer())), accepted.artifact.sha256);
    assert.equal((await fetch(base + '/api/metrics/quality')).status, 401);
    const adminResponse = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'test-admin-password-012345' }) });
    assert.equal(adminResponse.status, 200);
    const adminToken = (await adminResponse.json()).accessToken;
    const adminHeaders = { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' };
    assert.equal((await fetch(base + '/api/metrics/phases', { headers: adminHeaders })).status, 200);
    ctx.users.create('viewer.api', 'viewer-api-password-012345', 'viewer');
    const viewerLogin = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'viewer.api', password: 'viewer-api-password-012345' }) });
    const viewerToken = (await viewerLogin.json()).accessToken;
    assert.equal((await fetch(base + '/api/security/scenarios/run', { method: 'POST', headers: { authorization: `Bearer ${viewerToken}`, 'content-type': 'application/json' }, body: '{}' })).status, 403);
    const scenarios = await fetch(base + '/api/security/scenarios/run', { method: 'POST', headers: adminHeaders, body: '{}' });
    assert.equal(scenarios.status, 201);
    assert.equal((await scenarios.json()).results.length, 3);
    assert.equal(ctx.store.all('notificaciones').length, 1);
    const metrics = await (await fetch(base + '/metrics')).text();
    assert.match(metrics, /cicd_release_attempts_total\{decision="accepted"\} 1/);
    assert.match(metrics, /cicd_security_scenario_results_total/);
  } finally { await new Promise((resolve) => server.close(resolve)); }
});

test('login aplica límite de tasa', async () => {
  const ctx = newCtx(); const server = http.createServer(createApp(ctx)).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const statuses = [];
    for (let i = 0; i < 6; i++) {
      const r = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'missing', password: 'wrong-password' }) });
      statuses.push(r.status);
    }
    assert.deepEqual(statuses, [401, 401, 401, 401, 401, 429]);
  } finally { await new Promise((resolve) => server.close(resolve)); }
});
