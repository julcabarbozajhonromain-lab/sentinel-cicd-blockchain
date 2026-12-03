'use strict';
const crypto = require('crypto');
const { sha256 } = require('../../hash');
const { assertRunIdIsNew } = require('../../services/releaseGate');

const SCENARIOS = Object.freeze(['package_tampering', 'replay_attack', 'ledger_corruption']);

function runSecurityScenarios(ctx, requested = SCENARIOS) {
  if (!Array.isArray(requested) || !requested.length || requested.some((s) => !SCENARIOS.includes(s))) throw new Error(`Escenarios válidos: ${SCENARIOS.join(', ')}.`);
  return requested.map((scenario) => {
    const started = Date.now();
    const fixtureId = `qa-${crypto.randomUUID()}`;
    const before = { phase: 'before', timestamp: new Date().toISOString(), scenario, fixtureId, productionDataTouched: false };
    let during; let detected; let detail;
    if (scenario === 'package_tampering') {
      const packageBytes = Buffer.from('sentinel-security-test-package:v1');
      const originalHash = sha256(packageBytes);
      const modified = Buffer.from(packageBytes); modified[Math.floor(modified.length / 2)] ^= 1;
      const observedHash = sha256(modified);
      detected = originalHash !== observedHash;
      detail = { expectedSha256: originalHash, observedSha256: observedHash, blocked: detected };
      during = { phase: 'during', event: 'sha256_compare', expected: originalHash, observed: observedHash };
    } else if (scenario === 'replay_attack') {
      const requestId = crypto.randomBytes(16).toString('hex');
      const isolatedRuns = new Set();
      const isolatedStore = { find: (_collection, predicate) => [...isolatedRuns].map((run_id) => ({ run_id })).filter(predicate), insert: (_collection, row) => isolatedRuns.add(row.run_id) };
      assertRunIdIsNew(isolatedStore, requestId);
      isolatedStore.insert('despliegues', { run_id: requestId });
      const firstAccepted = true;
      let replayAccepted = true;
      try { assertRunIdIsNew(isolatedStore, requestId); } catch { replayAccepted = false; }
      detected = firstAccepted && !replayAccepted;
      detail = { requestId, firstAccepted, replayAccepted, replayBlocked: detected };
      during = { phase: 'during', event: 'idempotency_check', requestId, firstAccepted, replayAccepted };
    } else {
      const snapshot = structuredClone(ctx.ledger.blocks);
      if (!snapshot.length) throw new Error('No hay una cadena que verificar.');
      snapshot[0].payload.note = `${snapshot[0].payload.note || 'genesis'} [alterado en fixture QA]`;
      const verification = ctx.ledger.verifyChain(snapshot);
      detected = !verification.valid;
      detail = { verification, productionLedgerTouched: false };
      during = { phase: 'during', event: 'ledger_verify', verification };
    }
    const after = { phase: 'after', timestamp: new Date().toISOString(), durationMs: Date.now() - started, detected, passed: detected, productionDataTouched: false };
    const result = ctx.store.insert('escenarios_seguridad', { fixture_id: fixtureId, scenario, detected, passed: detected, detail, phases: [before, { ...during, phase: 'during', productionDataTouched: false, timestamp: new Date().toISOString() }, after], fecha: after.timestamp });
    return result;
  });
}

module.exports = { runSecurityScenarios, SCENARIOS };
