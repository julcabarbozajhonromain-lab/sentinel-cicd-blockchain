'use strict';

function summarizePhases(rows) {
  const names = ['before', 'during', 'after'];
  return names.map((phase) => {
    const sample = rows.filter((r) => r.phase === phase).sort((a, b) => a.elapsed_ms - b.elapsed_ms);
    const total = sample.reduce((sum, r) => sum + r.elapsed_ms, 0);
    return {
      phase,
      samples: sample.length,
      average_elapsed_ms: sample.length ? Number((total / sample.length).toFixed(2)) : null,
      p95_elapsed_ms: sample.length ? sample[Math.min(sample.length - 1, Math.ceil(sample.length * 0.95) - 1)].elapsed_ms : null,
      accepted: sample.filter((r) => r.decision === 'ACCEPT').length,
      rejected: sample.filter((r) => r.decision === 'REJECT').length,
      event_count: sample.reduce((sum, r) => sum + r.events_received, 0),
      package_bytes: sample.reduce((sum, r) => sum + r.package_bytes, 0)
    };
  });
}

module.exports = { summarizePhases };
