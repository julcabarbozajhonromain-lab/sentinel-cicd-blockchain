'use strict';
/**
 * Metricas de calidad ISO/IEC 25023 (caracteristica Seguridad / Mantenibilidad).
 *
 *  S-Ac-1-G  Auditabilidad de acceso : X = A / B
 *            A = accesos al sistema/datos registrados en el historial auditable
 *            B = accesos que requieren ser registrados            (ideal = 1)
 *  M-An-1-G  Completitud del registro de eventos : X = A / B
 *            A = eventos de auditoria realmente registrados
 *            B = eventos obligatorios definidos                    (ideal = 1)
 *  S-In-1-G  Integridad de artefactos : X = 1 - A / B
 *            A = artefactos alterados que llegaron a produccion
 *            B = artefactos procesados                             (ideal = 1)
 * Los valores van de 0 a 1. Los supuestos de "que se considera registrado" estan en config.js.
 */
const round = (x, d = 4) => Math.round(x * 10 ** d) / 10 ** d;

function computeDeploymentMetrics({ config, trail, liberado, intact }) {
  const recorded = new Set(trail.filter((e) => e.registrado).map((e) => e.tipo));
  const accReq = config.requiredAccesses.length;
  const evReq = config.requiredEvents.length;
  const accReg = config.requiredAccesses.filter((a) => recorded.has(a)).length;
  const evReg = config.requiredEvents.filter((a) => recorded.has(a)).length;
  const comprometido = liberado && !intact;
  return {
    accesos_requeridos: accReq,
    accesos_registrados: accReg,
    eventos_requeridos: evReq,
    eventos_registrados: evReg,
    metrica_s_ac_1_g: round(accReg / accReq),
    metrica_m_an_1_g: round(evReg / evReq),
    metrica_s_in_1_g: comprometido ? 0 : 1
  };
}

/** Agrega metricas por grupo (PRETEST / POSTTEST) o globales. */
function aggregate(despliegues, auditorias) {
  const byId = new Map(auditorias.map((a) => [a.id_despliegue, a]));
  const groups = {};
  for (const d of despliegues) {
    const g = (groups[d.modo] ||= { modo: d.modo, n: 0, sAc: 0, mAn: 0, ataques: 0, ataquesDetenidos: 0, ataquesEnProduccion: 0, falsosPositivos: 0, exitosos: 0 });
    const a = byId.get(d.id);
    g.n++;
    if (a) {
      g.sAc += a.metrica_s_ac_1_g;
      g.mAn += a.metrica_m_an_1_g;
    }
    if (!d.estado_integridad) {
      g.ataques++;
      if (d.liberado) g.ataquesEnProduccion++;
      else g.ataquesDetenidos++;
    }
    if (d.resultado === 'ABORTADO_FALSO_POSITIVO') g.falsosPositivos++;
    if (d.resultado === 'EXITOSO') g.exitosos++;
  }
  return Object.values(groups).map((g) => ({
    modo: g.modo,
    despliegues: g.n,
    S_Ac_1_G: g.n ? round(g.sAc / g.n) : null,
    M_An_1_G: g.n ? round(g.mAn / g.n) : null,
    S_In_1_G: g.n ? round(1 - g.ataquesEnProduccion / g.n) : null,
    ataques: g.ataques,
    ataques_detenidos: g.ataquesDetenidos,
    ataques_en_produccion: g.ataquesEnProduccion,
    tasa_deteccion: g.ataques ? round(g.ataquesDetenidos / g.ataques) : null,
    falsos_positivos: g.falsosPositivos,
    exitosos: g.exitosos
  }));
}

module.exports = { computeDeploymentMetrics, aggregate };
