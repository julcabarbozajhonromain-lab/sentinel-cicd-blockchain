'use strict';

const requests = [];
const counts = new Map();
const buckets = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];
const latencyCounts = new Map(buckets.map((b) => [b, 0]));
let latencyCount = 0;
let latencySum = 0;
let cpuSample = process.cpuUsage();
let cpuTime = Date.now();

function middleware(req, res, next) {
  req.requestStartedAt = Date.now();
  const begin = process.hrtime.bigint();
  res.once('finish', () => {
    const seconds = Number(process.hrtime.bigint() - begin) / 1e9;
    const status = String(res.statusCode);
    const key = `${req.method} ${status}`;
    counts.set(key, (counts.get(key) || 0) + 1);
    latencyCount++;
    latencySum += seconds;
    for (const bucket of buckets) if (seconds <= bucket) latencyCounts.set(bucket, latencyCounts.get(bucket) + 1);
    requests.push({ at: Date.now(), seconds, status: Number(status) });
    const cutoff = Date.now() - 3600_000;
    while (requests.length && requests[0].at < cutoff) requests.shift();
  });
  next();
}

function pipelineRows(store) {
  return store.all('despliegues').filter((d) => d.fuente === 'pipeline');
}

function snapshot(store) {
  const now = Date.now();
  const recent = requests.filter((r) => r.at >= now - 60_000);
  const rows = pipelineRows(store);
  const phaseRows = store.all('metricas_fases');
  const securityRows = store.all('escenarios_seguridad');
  const byMinute = new Map();
  for (let i = 59; i >= 0; i--) {
    const t = Math.floor((now - i * 60_000) / 60_000) * 60_000;
    byMinute.set(t, { timestamp: new Date(t).toISOString(), requests: 0, accepted: 0, rejected: 0 });
  }
  for (const r of requests) {
    const t = Math.floor(r.at / 60_000) * 60_000;
    if (byMinute.has(t)) byMinute.get(t).requests++;
  }
  for (const d of rows) {
    const t = Math.floor(Date.parse(d.fecha) / 60_000) * 60_000;
    if (!byMinute.has(t)) continue;
    if (d.liberado) byMinute.get(t).accepted++;
    else byMinute.get(t).rejected++;
  }
  const sorted = recent.map((r) => r.seconds).sort((a, b) => a - b);
  const p95 = sorted.length ? sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)] : 0;
  const elapsed = Math.max(1, now - cpuTime) / 1000;
  const usage = process.cpuUsage(cpuSample);
  const cpuPercent = Math.min(100, ((usage.user + usage.system) / 1e6 / elapsed) * 100 / Math.max(1, require('node:os').cpus().length));
  cpuSample = process.cpuUsage();
  cpuTime = now;
  return {
    sampled_at: new Date(now).toISOString(),
    runtime: { uptime_seconds: Math.round(process.uptime()), memory_rss_bytes: process.memoryUsage().rss, cpu_percent_process: Number(cpuPercent.toFixed(2)) },
    http: { requests_last_minute: recent.length, p95_latency_ms_last_minute: Number((p95 * 1000).toFixed(2)), status_5xx_last_minute: recent.filter((r) => r.status >= 500).length, samples_last_hour: requests.length },
    releases: { attempts: rows.length, accepted: rows.filter((d) => d.liberado).length, rejected: rows.filter((d) => !d.liberado).length, events_received: rows.reduce((n, d) => n + (d.eventos_recibidos || 0), 0) },
    phases: Object.fromEntries(['before', 'during', 'after'].map((phase) => { const samples = phaseRows.filter((r) => r.phase === phase); return [phase, { samples: samples.length, duration_ms_sum: samples.reduce((n, r) => n + r.elapsed_ms, 0) }]; })),
    security_scenarios: securityRows.reduce((acc, r) => { const key = `${r.scenario}:${r.passed ? 'passed' : 'failed'}`; acc[key] = (acc[key] || 0) + 1; return acc; }, {}),
    series: [...byMinute.values()]
  };
}

function prometheus(store) {
  const s = snapshot(store);
  const out = ['# HELP cicd_process_uptime_seconds Process uptime in seconds', '# TYPE cicd_process_uptime_seconds gauge', `cicd_process_uptime_seconds ${s.runtime.uptime_seconds}`,
    '# HELP cicd_process_resident_memory_bytes Resident memory in bytes', '# TYPE cicd_process_resident_memory_bytes gauge', `cicd_process_resident_memory_bytes ${s.runtime.memory_rss_bytes}`,
    '# HELP cicd_process_cpu_percent Process CPU usage percentage, sampled on scrape', '# TYPE cicd_process_cpu_percent gauge', `cicd_process_cpu_percent ${s.runtime.cpu_percent_process}`,
    '# HELP cicd_http_requests_total HTTP responses by method and status', '# TYPE cicd_http_requests_total counter'];
  for (const [key, value] of counts) { const [method, status] = key.split(' '); out.push(`cicd_http_requests_total{method="${method}",status="${status}"} ${value}`); }
  out.push('# HELP cicd_http_request_duration_seconds HTTP response latency histogram', '# TYPE cicd_http_request_duration_seconds histogram');
  for (const le of buckets) out.push(`cicd_http_request_duration_seconds_bucket{le="${le}"} ${latencyCounts.get(le)}`);
  out.push(`cicd_http_request_duration_seconds_bucket{le="+Inf"} ${latencyCount}`);
  out.push(`cicd_http_request_duration_seconds_sum ${latencySum}`, `cicd_http_request_duration_seconds_count ${latencyCount}`,
    '# HELP cicd_release_attempts_total Release gate outcomes', '# TYPE cicd_release_attempts_total counter',
    `cicd_release_attempts_total{decision="accepted"} ${s.releases.accepted}`,
    `cicd_release_attempts_total{decision="rejected"} ${s.releases.rejected}`,
    '# HELP cicd_release_events_received_total Events received for actual CI pipeline submissions', '# TYPE cicd_release_events_received_total counter',
    `cicd_release_events_received_total ${s.releases.events_received}`,
    '# HELP cicd_ci_phase_observations_total CI release gate measurements by phase', '# TYPE cicd_ci_phase_observations_total counter',
    '# HELP cicd_ci_phase_duration_ms_sum Cumulative gate processing time by phase', '# TYPE cicd_ci_phase_duration_ms_sum counter');
  for (const [phase, metric] of Object.entries(s.phases)) {
    out.push(`cicd_ci_phase_observations_total{phase="${phase}"} ${metric.samples}`);
    out.push(`cicd_ci_phase_duration_ms_sum{phase="${phase}"} ${metric.duration_ms_sum}`);
  }
  out.push('# HELP cicd_security_scenario_results_total Isolated security scenario results', '# TYPE cicd_security_scenario_results_total counter');
  for (const [key, count] of Object.entries(s.security_scenarios)) {
    const [scenario, result] = key.split(':');
    out.push(`cicd_security_scenario_results_total{scenario="${scenario}",result="${result}"} ${count}`);
  }
  return out.join('\n') + '\n';
}

module.exports = { middleware, snapshot, prometheus };
