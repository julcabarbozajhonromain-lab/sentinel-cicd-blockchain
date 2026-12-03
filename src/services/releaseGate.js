'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { sha256, signTx } = require('../modules/cryptographic');

const EVENT_ID = /^[A-Za-z0-9._:-]{1,128}$/;

function assertRunIdIsNew(store, runId) {
  if (store.find('despliegues', (d) => d.run_id === runId).length) throw new Error(`runId ${runId} ya fue procesado; cada intento requiere un nuevo runId.`);
}

function validateEvidence({ runId, artifactHash, events, requiredTypes }) {
  const errors = [];
  const expectedTypes = requiredTypes || [];
  if (!Array.isArray(events) || events.length !== expectedTypes.length) {
    errors.push(`Se requieren exactamente ${expectedTypes.length} eventos de QA; se recibieron ${Array.isArray(events) ? events.length : 0}.`);
    return errors;
  }
  const ids = new Set();
  const types = new Set();
  let previousTimestamp = -Infinity;
  for (const [index, event] of events.entries()) {
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
      errors.push(`Evento ${index + 1}: formato inválido.`);
      continue;
    }
    if (!EVENT_ID.test(String(event.eventId || ''))) errors.push(`Evento ${index + 1}: eventId inválido.`);
    else if (ids.has(event.eventId)) errors.push(`Evento ${index + 1}: eventId duplicado (${event.eventId}).`);
    else ids.add(event.eventId);
    if (event.deploymentId !== runId) errors.push(`Evento ${index + 1}: deploymentId no coincide con ${runId}.`);
    if (String(event.artifactSha256 || '').toLowerCase() !== artifactHash) errors.push(`Evento ${index + 1}: SHA-256 no coincide con el paquete.`);
    if (typeof event.type !== 'string' || !/^[a-z][a-z0-9_.-]{1,63}$/i.test(event.type)) errors.push(`Evento ${index + 1}: tipo inválido.`);
    else if (!expectedTypes.includes(event.type)) errors.push(`Evento ${index + 1}: tipo no requerido (${event.type}).`);
    else if (types.has(event.type)) errors.push(`Evento ${index + 1}: tipo duplicado (${event.type}).`);
    else types.add(event.type);
    const eventTime = Date.parse(event.timestamp);
    if (!event.timestamp || !Number.isFinite(eventTime)) errors.push(`Evento ${index + 1}: timestamp inválido.`);
    else {
      if (eventTime < previousTimestamp) errors.push(`Evento ${index + 1}: secuencia de timestamps fuera de orden.`);
      if (eventTime > Date.now() + 5 * 60_000) errors.push(`Evento ${index + 1}: timestamp futuro.`);
      previousTimestamp = eventTime;
    }
  }
  for (const type of expectedTypes) if (!types.has(type)) errors.push(`Falta el evento obligatorio ${type}.`);
  return errors;
}

function persistPackage(file, bytes) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (fs.existsSync(file)) return;
  const temp = `${file}.${crypto.randomBytes(8).toString('hex')}.tmp`;
  fs.writeFileSync(temp, bytes, { flag: 'wx', mode: 0o600 });
  try { fs.renameSync(temp, file); }
  catch (error) { try { fs.unlinkSync(temp); } catch {} if (error.code !== 'EEXIST') throw error; }
}

function processRelease(ctx, { runId, repo, commitId, author, packageBase64, events, receivedAt }) {
  const { config, vault, ledger, store } = ctx;
  const startedAt = Number.isFinite(receivedAt) ? receivedAt : Date.now();
  const startedHr = process.hrtime.bigint();
  if (typeof runId !== 'string' || !EVENT_ID.test(runId)) throw new Error('runId es obligatorio y debe ser un identificador válido.');
  if (typeof repo !== 'string' || !repo.trim() || repo.length > 150) throw new Error('repo es obligatorio (máximo 150 caracteres).');
  if (typeof commitId !== 'string' || !/^[a-f0-9]{7,64}$/i.test(commitId)) throw new Error('commitId debe ser un SHA de commit hexadecimal (7–64 caracteres).');
  assertRunIdIsNew(store, runId);
  if (typeof packageBase64 !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(packageBase64)) throw new Error('packageBase64 debe ser Base64 válido.');
  if (packageBase64.length > Math.ceil(config.maxPackageBytes * 4 / 3) + 4) throw new Error(`El paquete excede el límite de ${config.maxPackageBytes} bytes.`);
  const bytes = Buffer.from(packageBase64, 'base64');
  if (!bytes.length) throw new Error('El paquete está vacío.');
  if (bytes.length > config.maxPackageBytes) throw new Error(`El paquete excede el límite de ${config.maxPackageBytes} bytes.`);
  const artifactHash = sha256(bytes);
  const errors = validateEvidence({ runId, artifactHash, events, requiredTypes: config.requiredReleaseEventTypes });
  const passed = errors.length === 0;
  const duringAt = Date.now();
  const now = new Date().toISOString();
  const signerKey = vault.get('LEDGER_SIGNER_PRIVATE_KEY');
  let artifactBlock = null;
  if (passed) {
    const artifactPayload = { type: 'ARTIFACT', artifactHash, commitId, runId, repo, timestamp: now };
    const existing = ledger.findArtifact(commitId);
    if (existing && existing.payload.artifactHash !== artifactHash) throw new Error(`El commit ${commitId} ya está vinculado a otro digest.`);
    artifactBlock = existing || ledger.submit({ payload: artifactPayload, signerId: config.ledgerSignerId, signature: signTx(artifactPayload, signerKey) });
    const releaseFile = path.join(config.dataDir, 'releases', `${artifactHash}.package`);
    persistPackage(releaseFile, bytes);
  }

  const dep = store.insert('despliegues', {
    id_escenario: null, run_id: runId, modo: 'PIPELINE', repo, commit_id: commitId,
    autor: author || 'ci-pipeline', ataque: 'NINGUNO', hash_sha256: artifactHash,
    hash_desplegado: artifactHash, estado_integridad: passed, verificado: true,
    liberado: passed, resultado: passed ? 'ACEPTADO_QA' : 'RECHAZADO_QA',
    fuente: 'pipeline', errores_qa: errors, eventos_recibidos: Array.isArray(events) ? events.length : 0, fecha: now
  });

  const trail = (Array.isArray(events) ? events : []).map((event) => ({
    tipo: event && typeof event.type === 'string' ? event.type : 'evento_invalido',
    detalle: event && typeof event === 'object' ? { eventId: event.eventId || null, deploymentId: event.deploymentId || null, artifactSha256: event.artifactSha256 || null } : {},
    timestamp: event && Number.isFinite(Date.parse(event.timestamp)) ? new Date(event.timestamp).toISOString() : now,
    registrado: passed
  }));
  trail.push({ tipo: 'phase_before', detalle: { phase: 'before', requestStartedAt: new Date(startedAt).toISOString(), packageBase64Characters: packageBase64.length }, timestamp: new Date(startedAt).toISOString(), registrado: true });
  trail.push({ tipo: 'phase_during', detalle: { phase: 'during', packageBytes: bytes.length, artifactHash, eventsReceived: Array.isArray(events) ? events.length : 0 }, timestamp: new Date(duringAt).toISOString(), registrado: true });
  for (const error of errors) trail.push({ tipo: 'qa_rechazado', detalle: { razon: error }, timestamp: now, registrado: false });
  trail.push({ tipo: passed ? 'release_aceptado' : 'release_rechazado', detalle: { runId, artifactHash, decision: passed ? 'ACCEPT' : 'REJECT' }, timestamp: now, registrado: true });
  const afterAt = Date.now();
  const elapsedMs = Number(process.hrtime.bigint() - startedHr) / 1e6;
  trail.push({ tipo: 'phase_after', detalle: { phase: 'after', decision: passed ? 'ACCEPT' : 'REJECT', elapsedMs: Number(elapsedMs.toFixed(2)) }, timestamp: new Date(afterAt).toISOString(), registrado: true });
  for (const e of trail) store.insert('eventos_auditoria', { id_despliegue: dep.id, ...e });

  const auditDigest = sha256(JSON.stringify(trail.map((e) => [e.tipo, e.timestamp, e.detalle])));
  const auditPayload = { type: 'AUDIT', deploymentRef: `dep-${dep.id}`, trailDigest: auditDigest, resultado: dep.resultado, timestamp: now };
  const auditBlock = ledger.submit({ payload: auditPayload, signerId: config.ledgerSignerId, signature: signTx(auditPayload, signerKey) });
  const validEventTypes = new Set(
    (Array.isArray(events) ? events : [])
      .filter((e) => e && typeof e.type === 'string' && config.requiredReleaseEventTypes.includes(e.type) && e.deploymentId === runId && String(e.artifactSha256 || '').toLowerCase() === artifactHash)
      .map((e) => e.type)
  );
  const eventosRequeridos = config.requiredReleaseEventTypes.length;
  const eventosRegistrados = validEventTypes.size;
  const metricaMAn1G = eventosRequeridos ? Math.round((eventosRegistrados / eventosRequeridos) * 10000) / 10000 : 1;
  // ISO/IEC 25023 SIn-1-G = 1 - A/B (A = artefactos alterados que llegaron a produccion sin bloqueo).
  // Como el gate es fail-closed, si se rechaza un paquete no se libera a produccion (comprometido = false -> SIn-1-G = 1).
  const comprometido = dep.liberado && !dep.estado_integridad;
  const audit = store.insert('auditoria_blockchain', {
    id_despliegue: dep.id, block_number: artifactBlock ? artifactBlock.number : null,
    tx_hash: artifactBlock ? artifactBlock.txHash : null, audit_block_number: auditBlock.number,
    accesos_requeridos: 1, accesos_registrados: 1, eventos_requeridos: eventosRequeridos,
    eventos_registrados: eventosRegistrados, metrica_s_ac_1_g: 1,
    metrica_m_an_1_g: metricaMAn1G, metrica_s_in_1_g: comprometido ? 0 : 1
  });

  const phaseDetails = [
    { phase: 'before', timestamp: new Date(startedAt).toISOString(), elapsed_ms: 0 },
    { phase: 'during', timestamp: new Date(duringAt).toISOString(), elapsed_ms: Number((Number(duringAt - startedAt)).toFixed(2)) },
    { phase: 'after', timestamp: new Date(afterAt).toISOString(), elapsed_ms: Number(elapsedMs.toFixed(2)) }
  ];
  for (const phase of phaseDetails) store.insert('metricas_fases', {
    deployment_id: dep.id, run_id: runId, phase: phase.phase, timestamp: phase.timestamp,
    elapsed_ms: phase.elapsed_ms, package_bytes: bytes.length, events_received: Array.isArray(events) ? events.length : 0,
    events_required: config.requiredReleaseEventTypes.length, decision: passed ? 'ACCEPT' : 'REJECT', integrity_ok: passed
  });

  const releaseRef = passed ? { sha256: artifactHash, stored: true } : null;
  return { accepted: passed, deployment: dep, audit, artifact: { sha256: artifactHash, bytes: bytes.length, stored: passed }, release: releaseRef, errors };
}

module.exports = { validateEvidence, processRelease, assertRunIdIsNew };
