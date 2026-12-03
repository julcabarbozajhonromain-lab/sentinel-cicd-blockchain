'use strict';

function notifyRelease(store, result) {
  const accepted = result.accepted;
  return store.insert('notificaciones', {
    tipo: accepted ? 'RELEASE_ACCEPTED' : 'RELEASE_REJECTED',
    severidad: accepted ? 'info' : 'high',
    deployment_id: result.deployment.id,
    run_id: result.deployment.run_id,
    mensaje: accepted ? 'El paquete pasó las reglas de QA y quedó almacenado.' : 'El paquete fue rechazado por el gate de QA.',
    canales: ['audit_log'],
    estado: 'RECORDED',
    fecha: new Date().toISOString()
  });
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[=+@\-\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

function qualityCsv(rows) {
  const header = ['run_id', 'repo', 'commit_id', 'artifact_sha256', 'events_received', 'result', 'qa_errors', 'date'];
  const lines = [header.map(csvCell).join(',')];
  for (const d of rows) lines.push([
    d.run_id, d.repo, d.commit_id, d.hash_sha256, d.eventos_recibidos, d.resultado,
    (d.errores_qa || []).join('; '), d.fecha
  ].map(csvCell).join(','));
  return lines.join('\r\n') + '\r\n';
}

module.exports = { notifyRelease, qualityCsv };
