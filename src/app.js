'use strict';
const fs = require('fs');
const path = require('path');
const express = require('express');
const { processRelease } = require('./services/releaseGate');
const runtimeMetrics = require('./services/runtimeMetrics');
const { rateLimit } = require('./modules/ingestion/rateLimit');
const { verifyHmac, signDownloadPath, verifySignatureText } = require('./modules/ingestion/signature');
const { runSecurityScenarios, SCENARIOS } = require('./modules/quality/securityScenarios');
const { runJurySimulation, DEMO_SCENARIOS, DEMO_MODES } = require('./modules/quality/jurySimulator');
const { summarizePhases } = require('./modules/monitoring/phaseAnalytics');
const { notifyRelease, qualityCsv } = require('./modules/reports/notifications');
const { ROLES } = require('./modules/users/userManager');

function createApp(ctx) {
  const { store, ledger, config, users } = ctx;
  const app = express();
  app.disable('x-powered-by');
  app.use(runtimeMetrics.middleware);
  app.use('/api', rateLimit({ windowMs: 60_000, max: 120 }));
  app.use('/api/auth/login', rateLimit({ windowMs: 15 * 60_000, max: 5 }));
  app.use('/api/releases/submit', rateLimit({ windowMs: 60_000, max: 10 }));
  app.use('/api/security/scenarios/run', rateLimit({ windowMs: 60_000, max: 20 }));
  app.use('/api/demo/run', rateLimit({ windowMs: 60_000, max: 60 }));
  app.use(express.json({ limit: '16mb', verify: (req, _res, buf) => { req.rawBody = buf; } }));
  app.use(express.static(path.join(__dirname, '..', 'public')));
  app.use('/vendor/three', express.static(path.join(__dirname, '..', 'node_modules', 'three')));

  const wrap = (fn) => (req, res) => {
    try { fn(req, res); } catch (e) { res.status(400).json({ error: e.message }); }
  };
  const hasSecureSecrets = () => {
    const placeholder = /^(dev-|cambia-|reemplazar|change-me)/i;
    return config.webhookSecret.length >= 32 && config.masterKey.length >= 32 && !placeholder.test(config.webhookSecret) && !placeholder.test(config.masterKey) && config.webhookSecret !== config.masterKey;
  };
  function auth(req, res, allowedRoles) {
    const header = req.get('authorization') || '';
    const user = header.startsWith('Bearer ') ? users.verifyToken(header.slice(7)) : null;
    if (!user) { res.status(401).json({ error: 'Autenticación requerida o token expirado.' }); return false; }
    if (allowedRoles && !allowedRoles.includes(user.role)) { res.status(403).json({ error: 'Tu rol no tiene permiso para esta operación.' }); return false; }
    req.user = user;
    return true;
  }
  function validSignature(req) {
    const sig = req.get('x-hub-signature-256') || '';
    return verifyHmac(req.rawBody || '', sig, config.webhookSecret);
  }

  // Gestión de identidad y RBAC
  app.post('/api/auth/login', wrap((req, res) => {
    if (config.authTokenSecret.length < 32 || /^(dev-|cambia-|reemplazar|change-me)/i.test(config.authTokenSecret) || config.authTokenSecret === config.webhookSecret || config.authTokenSecret === config.masterKey) return res.status(503).json({ error: 'AUTH_TOKEN_SECRET debe ser aleatorio, distinto y tener al menos 32 caracteres.' });
    const token = users.login(req.body && req.body.username, req.body && req.body.password);
    if (!token) return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
    res.json(token);
  }));
  app.get('/api/auth/me', (req, res) => { if (auth(req, res)) res.json(req.user); });
  app.get('/api/users', (req, res) => { if (auth(req, res, ['admin'])) res.json(users.list()); });
  app.post('/api/users', wrap((req, res) => {
    if (!auth(req, res, ['admin'])) return;
    const user = users.create(req.body && req.body.username, req.body && req.body.password, req.body && req.body.role);
    res.status(201).json(user);
  }));
  app.patch('/api/users/:username', wrap((req, res) => {
    if (!auth(req, res, ['admin'])) return;
    const user = users.update(req.params.username, req.body || {});
    if (!user) return res.status(404).json({ error: 'Usuario no encontrado.' });
    res.json(user);
  }));

  // Ingestión de CI: firma HMAC, límite de tasa, digest real y evidencia.
  app.post('/api/releases/submit', wrap((req, res) => {
    if (!hasSecureSecrets()) return res.status(503).json({ error: 'Configura WEBHOOK_SECRET y MASTER_KEY aleatorios, distintos y de al menos 32 caracteres.' });
    if (!validSignature(req)) return res.status(401).json({ error: 'Firma HMAC inválida.' });
    const result = processRelease(ctx, { ...(req.body || {}), receivedAt: req.requestStartedAt });
    result.notification = notifyRelease(store, result);
    res.status(result.accepted ? 201 : 409).json(result);
  }));
  app.get('/api/releases/:sha256/package', wrap((req, res) => {
    if (!hasSecureSecrets()) return res.status(503).json({ error: 'Configura secretos seguros antes de habilitar acceso a paquetes.' });
    const digest = String(req.params.sha256 || '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(digest)) return res.status(400).json({ error: 'Digest SHA-256 inválido.' });
    const signedPath = `/api/releases/${digest}/package`;
    const expected = signDownloadPath('GET', signedPath, config.webhookSecret);
    const provided = req.get('x-release-signature') || '';
    if (!verifySignatureText(expected, provided)) return res.status(401).json({ error: 'Firma de descarga inválida.' });
    const approved = store.find('despliegues', (d) => d.fuente === 'pipeline' && d.liberado && d.hash_sha256 === digest)[0];
    if (!approved) return res.status(404).json({ error: 'No existe un paquete aprobado con ese digest.' });
    const file = path.join(config.dataDir, 'releases', `${digest}.package`);
    if (!fs.existsSync(file)) return res.status(404).json({ error: 'El paquete aprobado no está disponible en el almacén.' });
    res.set('Content-Type', 'application/octet-stream').set('Digest', `sha-256=${digest}`).sendFile(file);
  }));

  // Escenarios de seguridad aislados: nunca alteran paquetes ni ledger de producción.
  app.post('/api/security/scenarios/run', wrap((req, res) => {
    if (!auth(req, res, ['admin', 'qa'])) return;
    if (!config.securityScenariosEnabled) return res.status(403).json({ error: 'Los escenarios QA están desactivados por configuración.' });
    const requested = req.body && req.body.scenarios ? req.body.scenarios : SCENARIOS;
    res.status(201).json({ isolated: true, results: runSecurityScenarios(ctx, requested) });
  }));
  app.get('/api/security/scenarios', (req, res) => {
    if (auth(req, res, ['admin', 'qa', 'auditor'])) res.json(store.all('escenarios_seguridad').slice().reverse());
  });

  // Simulador interactivo End-to-End para jurados (100% aislado en memoria).
  app.get('/api/demo/scenarios', (req, res) => {
    if (!auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) return;
    res.json({ modes: DEMO_MODES, scenarios: Object.values(DEMO_SCENARIOS) });
  });
  app.post('/api/demo/run', wrap((req, res) => {
    if (!auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) return;
    const { mode, scenario } = req.body || {};
    res.json(runJurySimulation(ctx, { mode, scenario }));
  }));

  // Consultas con RBAC
  app.get('/api/deployments', (req, res) => {
    if (!auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) return;
    const rows = store.all('despliegues').filter((d) => d.fuente === 'pipeline');
    const aud = new Map(store.all('auditoria_blockchain').map((a) => [a.id_despliegue, a]));
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    res.json(rows.map((d) => ({ ...d, auditoria: aud.get(d.id) || null })).slice(-limit).reverse());
  });
  app.get('/api/deployments/:id', wrap((req, res) => {
    if (!auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) return;
    const id = Number(req.params.id); const d = store.get('despliegues', id);
    if (!d || d.fuente !== 'pipeline') return res.status(404).json({ error: 'No existe un despliegue de pipeline con ese ID.' });
    res.json({ despliegue: d, auditoria: store.find('auditoria_blockchain', (a) => a.id_despliegue === id)[0] || null, eventos: store.find('eventos_auditoria', (e) => e.id_despliegue === id) });
  }));
  app.get('/api/metrics/quality', (req, res) => {
    if (!auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) return;
    const rows = store.all('despliegues').filter((d) => d.fuente === 'pipeline');
    const accepted = rows.filter((d) => d.liberado).length; const rejected = rows.length - accepted;
    const eventRows = store.all('eventos_auditoria').filter((e) => { const d = store.get('despliegues', e.id_despliegue); return d && d.fuente === 'pipeline'; });
    const audMap = new Map(store.all('auditoria_blockchain').map((a) => [a.id_despliegue, a]));
    const auds = rows.map((d) => audMap.get(d.id)).filter(Boolean);
    const avg = (fn) => auds.length ? Math.round((auds.reduce((s, a) => s + fn(a), 0) / auds.length) * 10000) / 10000 : null;
    res.json({
      attempts: rows.length, accepted, rejected, acceptance_rate: rows.length ? accepted / rows.length : null,
      events_received: rows.reduce((n, d) => n + (d.eventos_recibidos || 0), 0),
      required_events_per_release: config.requiredReleaseEventTypes.length,
      audit_events: eventRows.length, artifact_packages_stored: rows.filter((d) => d.liberado).length,
      iso25023: {
        S_Ac_1_G: avg((a) => Number(a.metrica_s_ac_1_g ?? 1)),
        M_An_1_G: avg((a) => Number(a.metrica_m_an_1_g ?? 0)),
        S_In_1_G: avg((a) => Number(a.metrica_s_in_1_g ?? 1))
      }
    });
  });
  app.get('/api/metrics/phases', (req, res) => {
    if (!auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) return;
    const rows = store.all('metricas_fases');
    res.json({ phases: summarizePhases(rows), samples: rows.length });
  });
  app.get('/api/metrics/runtime', (req, res) => { if (auth(req, res, ['admin', 'qa', 'auditor', 'viewer'])) res.json(runtimeMetrics.snapshot(store)); });
  app.get('/metrics', (_req, res) => res.set('Content-Type', 'text/plain; version=0.0.4; charset=utf-8').send(runtimeMetrics.prometheus(store)));

  // Reportes, notificaciones y evidencia criptográfica
  app.get('/api/reports/quality.csv', (req, res) => {
    if (!auth(req, res, ['admin', 'auditor'])) return;
    const rows = store.all('despliegues').filter((d) => d.fuente === 'pipeline').slice().reverse();
    res.set('Content-Type', 'text/csv; charset=utf-8').set('Content-Disposition', 'attachment; filename="sentinel-quality-report.csv"').send('\uFEFF' + qualityCsv(rows));
  });
  app.get('/api/reports/audit/:id', (req, res) => {
    if (!auth(req, res, ['admin', 'auditor'])) return;
    const id = Number(req.params.id); const deployment = store.get('despliegues', id);
    if (!deployment || deployment.fuente !== 'pipeline') return res.status(404).json({ error: 'Despliegue no encontrado.' });
    const audit = store.find('auditoria_blockchain', (a) => a.id_despliegue === id)[0] || null;
    const events = store.find('eventos_auditoria', (e) => e.id_despliegue === id);
    const block = audit && audit.audit_block_number != null ? ledger.blocks.find((b) => b.number === audit.audit_block_number) : null;
    res.json({ generatedAt: new Date().toISOString(), deployment, audit, events, auditBlock: block, ledgerVerification: ledger.verifyChain() });
  });
  app.get('/api/reports/notifications', (req, res) => {
    if (auth(req, res, ['admin', 'qa', 'auditor'])) res.json(store.all('notificaciones').slice().reverse());
  });

  app.get('/api/ledger/blocks', (req, res) => {
    if (!auth(req, res, ['admin', 'auditor'])) return;
    const limit = Math.min(Math.max(Number(req.query.limit) || 30, 1), 500);
    res.json({ height: ledger.height, blocks: ledger.blocks.slice(-limit).reverse() });
  });
  app.get('/api/ledger/verify', (req, res) => { if (auth(req, res, ['admin', 'auditor', 'qa', 'viewer'])) res.json(ledger.verifyChain()); });
  app.get('/api/health', (_req, res) => res.json({ ok: true, height: ledger.height, mode: 'pipeline-gate', requiredEvents: config.requiredReleaseEventTypes.length, roles: Object.keys(ROLES) }));
  app.post('/api/webhook', (_req, res) => res.status(410).json({ error: 'Usa /api/releases/submit con paquete y evidencia firmados.' }));
  app.post('/api/deployments/simulate', (_req, res) => res.status(410).json({ error: 'Las simulaciones heredadas están retiradas; los nuevos escenarios de seguridad requieren rol QA.' }));
  app.post('/api/scenarios/run', (_req, res) => res.status(410).json({ error: 'Usa /api/security/scenarios/run, protegido por rol QA.' }));
  return app;
}

module.exports = { createApp };
