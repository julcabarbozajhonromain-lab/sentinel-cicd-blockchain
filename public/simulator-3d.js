import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { CSS2DRenderer, CSS2DObject } from 'three/addons/renderers/CSS2DRenderer.js';

const $ = (s) => document.querySelector(s);
const TOKEN_KEY = 'sentinel_access';

const SCENARIO_CARDS = [
  { id: 'clean', badge: 'NORMAL', badgeCls: 'normal', title: '1. Flujo Limpio', sub: 'Código y 10 eventos íntegros sin alteraciones.', threat: false },
  { id: 'external_attack', badge: 'EXTERNO', badgeCls: 'critical', title: '2. Atacante Externo', sub: 'Inyección de 1 byte en tránsito (Supply Chain / MitM).', threat: true },
  { id: 'insider_tamper', badge: 'INSIDER', badgeCls: 'critical', title: '3. Usuario Interno', sub: 'Reemplazo sin QA + intento de editar bloque histórico.', threat: true },
  { id: 'human_error', badge: 'HUMANO', badgeCls: 'threat', title: '4. Error Humano', sub: 'Se sube por error un paquete antiguo de staging.', threat: true },
  { id: 'system_corruption', badge: 'SISTEMA', badgeCls: 'threat', title: '5. Fallo Técnico', sub: 'Bytes dañados en envío + pérdida de logs locales.', threat: true }
];

const DEFAULT_EVENTS = [
  'source_checkout', 'dependencies_installed', 'unit_tests_passed', 'security_audit_passed',
  'build_completed', 'package_created', 'artifact_hashed', 'deployment_id_bound',
  'artifact_digest_bound', 'release_evidence_ready'
];

const state = {
  user: null,
  mode: 'posttest',
  scenario: 'external_attack',
  sim: null,
  stepIdx: -1,
  playing: false,
  progress: 0,
  camMode: 'drone',
  camTargetPos: new THREE.Vector3(-4, 17.5, 24.5),
  camTargetLook: new THREE.Vector3(0, 1.0, -2.0),
  lerpCam: false
};

// ---------------- Auth & API ----------------
async function api(url, options = {}) {
  const token = sessionStorage.getItem(TOKEN_KEY);
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    logout();
    throw new Error('Sesión caducada. Inicia sesión nuevamente.');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function setUser(user) {
  state.user = user;
  $('#login-view').classList.toggle('hidden', !!user);
  $('#sim-view').classList.toggle('hidden', !user);
  $('#who').classList.toggle('hidden', !user);
  $('#logout').classList.toggle('hidden', !user);
  if (user) {
    $('#who').textContent = `${user.username.toUpperCase()} · ${user.role.toUpperCase()}`;
    requestAnimationFrame(() => resize3D());
  }
}

function logout() {
  sessionStorage.removeItem(TOKEN_KEY);
  setUser(null);
}

$('#logout').addEventListener('click', logout);
$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#login-error').textContent = '';
  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: $('#username').value, password: $('#password').value })
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Credenciales inválidas');
    sessionStorage.setItem(TOKEN_KEY, data.accessToken);
    setUser(data.user);
    $('#password').value = '';
  } catch (err) {
    $('#login-error').textContent = err.message;
  }
});

// ---------------- UI Controls ----------------
function renderScenarioButtons() {
  const sel = $('#scenario-select');
  sel.replaceChildren();
  for (const sc of SCENARIO_CARDS) {
    const opt = document.createElement('option');
    opt.value = sc.id;
    opt.textContent = `${sc.title} — ${sc.badge}`;
    if (sc.id === state.scenario) opt.selected = true;
    sel.append(opt);
  }
}
$('#scenario-select').addEventListener('change', (e) => {
  state.scenario = e.target.value;
});

// Inspector Tabs (Resumen | Auditoría QA | O1 vs O2)
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const target = btn.dataset.tab;
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
    ['resumen', 'auditoria', 'comparar'].forEach((id) => {
      $(`#tab-${id}`).classList.toggle('hidden', id !== target);
    });
    if (target === 'comparar' && state.user) comparePreVsPost();
  });
});

function renderChecklist(items = null) {
  const grid = $('#ev-grid');
  grid.replaceChildren();
  const list = items || DEFAULT_EVENTS.map((type) => ({ type, status: 'wait' }));
  for (const item of list) {
    const div = document.createElement('div');
    const cls = item.status === 'ok' ? 'ok' : item.status === 'wait' ? '' : 'bad';
    const icon = item.status === 'ok' ? '✓' : item.status === 'wait' ? '•' : item.status === 'missing' ? '✗ Falta' : '✗ SHA';
    div.className = `ev-item ${cls}`;
    div.innerHTML = `<span>${item.type.replace(/_/g, ' ')}</span><b>${icon}</b>`;
    grid.append(div);
  }
}

function setMode(mode) {
  state.mode = mode;
  $('#mode-post').className = mode === 'posttest' ? 'active-post' : '';
  $('#mode-pre').className = mode === 'pretest' ? 'active-pre' : '';
  const badge = $('#hud-mode-badge');
  if (mode === 'posttest') {
    badge.textContent = 'POSTEST · BLOCKCHAIN';
    badge.className = 'pill ok';
  } else {
    badge.textContent = 'PRETEST · SIN BLOCKCHAIN';
    badge.className = 'pill warn';
  }
  updateSceneState();
}

$('#mode-post').addEventListener('click', () => setMode('posttest'));
$('#mode-pre').addEventListener('click', () => setMode('pretest'));

function setMetricBox(valId, barId, fracId, value, fracText) {
  const el = $(valId);
  const bar = $(barId);
  const frac = $(fracId);
  if (value == null) {
    el.textContent = '—';
    el.style.color = '';
    bar.style.width = '0%';
    bar.className = '';
    if (frac) frac.textContent = 'sin datos';
    return;
  }
  const pct = Math.round(value * 100);
  el.textContent = value.toFixed(2);
  bar.style.width = `${pct}%`;
  bar.className = value >= 0.95 ? 'ok' : value >= 0.6 ? 'warn' : 'bad';
  el.style.color = value >= 0.95 ? 'var(--green)' : value >= 0.6 ? 'var(--orange)' : 'var(--red)';
  if (frac) frac.textContent = fracText || '';
}

function renderInspector() {
  const sim = state.sim;
  if (!sim || state.stepIdx < 0) return;
  const step = sim.steps[state.stepIdx];
  $('#step-origin').textContent = sim.scenario.originCategory;
  $('#step-origin').className = `pill ${step.status === 'danger' || step.status === 'blocked' ? 'bad' : step.status === 'warn' ? 'warn' : 'ok'}`;
  $('#step-title').textContent = step.title;
  $('#step-summary').textContent = step.summary;
  $('#hud-step-counter').textContent = `${state.stepIdx + 1} / ${sim.steps.length}`;

  const ckv = $('#crypto-kv');
  const c = sim.cryptography;
  const rows = [
    ['SHA-256 Build', c.originalSha256.slice(0, 26) + '…', ''],
    ['SHA-256 Recibido', c.deliveredSha256.slice(0, 26) + '…', c.hashesMatch ? 'ok' : 'bad'],
    ['Bloque Ledger', c.block ? `#${c.block.number} (${c.block.hash.slice(0, 14)}…)` : 'Sin blockchain', c.block ? (c.ledgerTamperDetected ? 'bad' : 'ok') : 'warn'],
    ['Decisión', `${sim.decision.replace(/_/g, ' ')} (${sim.httpStatus})`, sim.productionCompromised ? 'bad' : sim.deployedToProduction ? 'ok' : 'warn']
  ];
  ckv.replaceChildren();
  for (const [k, v, cls] of rows) {
    const dk = document.createElement('div'); dk.className = 'k'; dk.textContent = k;
    const dv = document.createElement('div'); dv.className = `v ${cls}`; dv.textContent = v;
    ckv.append(dk, dv);
  }

  if (state.stepIdx >= 3) {
    renderChecklist(sim.eventsChecklist);
  } else if (state.stepIdx >= 1) {
    renderChecklist(sim.eventsChecklist.map((ev) => ({ ...ev, status: ev.present ? 'ok' : 'missing' })));
  } else {
    renderChecklist(null);
  }

  if (state.stepIdx >= 4) {
    const d = sim.iso25023.detail;
    setMetricBox('#m-sac', '#b-sac', '#f-sac', sim.iso25023.S_Ac_1_G, `${d.accessesRecorded}/${d.accessesRequired} accesos`);
    setMetricBox('#m-man', '#b-man', '#f-man', sim.iso25023.M_An_1_G, `${d.logsRecorded}/${d.logsRequired} eventos`);
    setMetricBox('#m-sin', '#b-sin', '#f-sin', sim.iso25023.S_In_1_G, `1 − ${d.corruptedDeployed}/${d.totalArtifacts}`);
  } else {
    setMetricBox('#m-sac', '#b-sac', '#f-sac', null);
    setMetricBox('#m-man', '#b-man', '#f-man', null);
    setMetricBox('#m-sin', '#b-sin', '#f-sin', null);
  }

  const dots = $('#step-dots');
  dots.replaceChildren();
  sim.steps.forEach((s, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.title = s.title;
    b.className = 'step-dot';
    if (i === state.stepIdx) {
      b.classList.add(s.status === 'danger' || s.status === 'blocked' ? 'danger' : s.status === 'warn' ? 'warn' : 'active');
    } else if (i < state.stepIdx) {
      b.classList.add('done');
    }
    b.addEventListener('click', () => {
      state.playing = false;
      $('#btn-pause').textContent = 'Reanudar';
      state.stepIdx = i;
      state.progress = i;
      renderInspector();
    });
    dots.append(b);
  });

  $('#btn-prev').disabled = state.stepIdx <= 0;
  $('#btn-next').disabled = state.stepIdx >= sim.steps.length - 1;
  updateSceneState();
}

async function runSimulation() {
  const btn = $('#btn-run');
  btn.disabled = true;
  $('#hud-decision').textContent = 'Ejecutando…';
  $('#hud-decision').className = 'pill warn';
  try {
    const sim = await api('/api/demo/run', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ mode: state.mode, scenario: state.scenario })
    });
    state.sim = sim;
    state.stepIdx = 0;
    state.progress = 0;
    state.playing = true;
    $('#btn-pause').disabled = false;
    $('#btn-pause').textContent = 'Pausa';
    $('#hud-decision').textContent = sim.decision.replace(/_/g, ' ');
    $('#hud-decision').className = `pill ${sim.productionCompromised ? 'bad' : sim.deployedToProduction ? 'ok' : 'warn'}`;
    renderInspector();
  } catch (err) {
    $('#hud-decision').textContent = err.message;
    $('#hud-decision').className = 'pill bad';
  } finally {
    btn.disabled = false;
  }
}

async function comparePreVsPost() {
  const btn = $('#btn-compare');
  btn.disabled = true;
  try {
    const [pre, post] = await Promise.all([
      api('/api/demo/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ mode: 'pretest', scenario: state.scenario }) }),
      api('/api/demo/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ mode: 'posttest', scenario: state.scenario }) })
    ]);
    $('#compare-content').innerHTML = `
      <div style="margin-bottom:8px;color:var(--navy-deep)"><strong>${post.scenario.title}</strong></div>
      <table class="compare-table">
        <thead><tr><th>Indicador</th><th>Pretest (O₁)</th><th>Postest (O₂)</th></tr></thead>
        <tbody>
          <tr><td>SAc-1-G</td><td style="color:var(--orange);font-weight:700">${pre.iso25023.S_Ac_1_G.toFixed(2)}</td><td style="color:var(--green);font-weight:700">${post.iso25023.S_Ac_1_G.toFixed(2)}</td></tr>
          <tr><td>MAn-1-G</td><td style="color:var(--orange);font-weight:700">${pre.iso25023.M_An_1_G.toFixed(2)}</td><td style="color:var(--green);font-weight:700">${post.iso25023.M_An_1_G.toFixed(2)}</td></tr>
          <tr><td>SIn-1-G</td><td style="color:${pre.iso25023.S_In_1_G < 1 ? 'var(--red)' : 'var(--green)'};font-weight:700">${pre.iso25023.S_In_1_G.toFixed(2)}</td><td style="color:var(--green);font-weight:700">${post.iso25023.S_In_1_G.toFixed(2)}</td></tr>
          <tr><td>Producción</td><td style="color:${pre.productionCompromised ? 'var(--red)' : 'var(--green)'};font-weight:700">${pre.productionCompromised ? 'Comprometida' : 'Segura'}</td><td style="color:var(--green);font-weight:700">Protegida</td></tr>
        </tbody>
      </table>
    `;
  } catch (err) {
    $('#compare-content').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

$('#btn-run').addEventListener('click', runSimulation);
$('#btn-compare').addEventListener('click', comparePreVsPost);
$('#btn-pause').addEventListener('click', () => {
  state.playing = !state.playing;
  $('#btn-pause').textContent = state.playing ? 'Pausa' : 'Reanudar';
});
$('#btn-prev').addEventListener('click', () => {
  if (!state.sim || state.stepIdx <= 0) return;
  state.playing = false;
  $('#btn-pause').textContent = 'Reanudar';
  state.stepIdx--;
  state.progress = state.stepIdx;
  renderInspector();
});
$('#btn-next').addEventListener('click', () => {
  if (!state.sim || state.stepIdx >= state.sim.steps.length - 1) return;
  state.playing = false;
  $('#btn-pause').textContent = 'Reanudar';
  state.stepIdx++;
  state.progress = state.stepIdx;
  renderInspector();
});
$('#btn-fullscreen').addEventListener('click', () => {
  const el = $('#stage-wrap');
  if (!document.fullscreenElement) el.requestFullscreen?.();
  else document.exitFullscreen?.();
});

// =========================================================================
// THREE.JS DAYLIGHT ARCHITECTURAL 3D ENGINE (Switchboard Social Palette)
// =========================================================================
const host = $('#webgl-host');
const scene = new THREE.Scene();
scene.background = new THREE.Color(0xd5dee9);
scene.fog = new THREE.FogExp2(0xd5dee9, 0.011);

const camera = new THREE.PerspectiveCamera(40, 16 / 9, 0.1, 160);
camera.position.set(-4, 17.5, 24.5);

const renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = THREE.PCFSoftShadowMap;
renderer.toneMapping = THREE.ACESFilmicToneMapping;
renderer.toneMappingExposure = 1.05;
host.appendChild(renderer.domElement);

const labelRenderer = new CSS2DRenderer();
labelRenderer.domElement.style.position = 'absolute';
labelRenderer.domElement.style.top = '0';
labelRenderer.domElement.style.left = '0';
labelRenderer.domElement.style.pointerEvents = 'none';
host.appendChild(labelRenderer.domElement);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.dampingFactor = 0.07;
controls.target.set(0, 1.0, -2.0);
controls.minDistance = 10;
controls.maxDistance = 46;
controls.maxPolarAngle = Math.PI * 0.44;
controls.minPolarAngle = 0.08;
controls.addEventListener('start', () => { state.lerpCam = false; });

function setCameraPreset(mode, pos, look, activeBtn) {
  state.camMode = mode;
  state.camTargetPos.copy(pos);
  state.camTargetLook.copy(look);
  state.lerpCam = true;
  ['#btn-cam-drone', '#btn-cam-hawk', '#btn-cam-follow'].forEach((id) => {
    $(id).classList.toggle('active-cam', id === activeBtn);
  });
}
$('#btn-cam-drone').addEventListener('click', () => setCameraPreset('drone', new THREE.Vector3(-4, 17.5, 24.5), new THREE.Vector3(0, 1.0, -2.0), '#btn-cam-drone'));
$('#btn-cam-hawk').addEventListener('click', () => setCameraPreset('hawk', new THREE.Vector3(0, 31, 5.5), new THREE.Vector3(0, 0, -2.0), '#btn-cam-hawk'));
$('#btn-cam-follow').addEventListener('click', () => setCameraPreset('follow', new THREE.Vector3(0, 11, 14), new THREE.Vector3(0, 1.5, 0), '#btn-cam-follow'));

// Bright Natural Daylight Lighting
scene.add(new THREE.HemisphereLight(0xffffff, 0xc7d2e0, 1.25));
const sunLight = new THREE.DirectionalLight(0xfffaf0, 1.75);
sunLight.position.set(16, 28, 18);
sunLight.castShadow = true;
sunLight.shadow.mapSize.set(2048, 2048);
sunLight.shadow.camera.near = 2;
sunLight.shadow.camera.far = 75;
sunLight.shadow.camera.left = -24;
sunLight.shadow.camera.right = 24;
sunLight.shadow.camera.top = 20;
sunLight.shadow.camera.bottom = -20;
sunLight.shadow.bias = -0.0005;
scene.add(sunLight);

const fillLight = new THREE.DirectionalLight(0xbfd7ff, 0.55);
fillLight.position.set(-16, 12, -14);
scene.add(fillLight);

// Architectural Isometric City Base Platform (Warm Cream / Sandstone + Blueprint Grid)
const ground = new THREE.Mesh(
  new THREE.PlaneGeometry(90, 70),
  new THREE.MeshStandardMaterial({ color: 0xd5dee9, roughness: 0.95 })
);
ground.rotation.x = -Math.PI / 2;
ground.position.y = -0.35;
scene.add(ground);

const island = new THREE.Mesh(
  new THREE.BoxGeometry(34, 0.36, 21),
  new THREE.MeshStandardMaterial({ color: 0xf4eed9, roughness: 0.85, metalness: 0.05 })
);
island.position.set(0, -0.18, -2.2);
island.receiveShadow = true;
scene.add(island);

const islandRim = new THREE.Mesh(
  new THREE.BoxGeometry(34.3, 0.14, 21.3),
  new THREE.MeshStandardMaterial({ color: 0x21448a, roughness: 0.5 })
);
islandRim.position.set(0, -0.32, -2.2);
scene.add(islandRim);

const grid = new THREE.GridHelper(33, 28, 0xb8c5d6, 0xdce3ec);
grid.position.set(0, 0.015, -2.2);
scene.add(grid);

// Station Positions (well spaced so labels NEVER overlap)
const POS = {
  developer: new THREE.Vector3(-12.8, 0, 3.5),
  cicd: new THREE.Vector3(-6.4, 0, -1.2),
  transit: new THREE.Vector3(-0.3, 0, 3.4),
  sentinel: new THREE.Vector3(5.6, 0, 0.2),
  blockchain: new THREE.Vector3(5.6, 0, -9.2),
  production: new THREE.Vector3(12.6, 0, 3.0)
};
const STATION_ORDER = [POS.developer, POS.cicd, POS.transit, POS.sentinel, POS.blockchain, POS.production];

function makeCodeTexture() {
  const c = document.createElement('canvas');
  c.width = 256; c.height = 160;
  const g = c.getContext('2d');
  g.fillStyle = '#183166'; g.fillRect(0, 0, 256, 160);
  g.fillStyle = '#F7D154'; g.font = 'bold 12px monospace';
  g.fillText('$ git commit -m "v2.4.0"', 12, 26);
  g.fillStyle = '#6EE7B7';
  g.fillText('$ git push origin main', 12, 48);
  g.fillStyle = '#93C5FD';
  for (let i = 0; i < 6; i++) g.fillRect(14, 64 + i * 14, 80 + ((i * 53) % 130), 6);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function createPad(pos, color = 0x21448a, radius = 2.15) {
  const grp = new THREE.Group();
  grp.position.copy(pos);
  const base = new THREE.Mesh(
    new THREE.CylinderGeometry(radius, radius + 0.22, 0.20, 32),
    new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.7, metalness: 0.05 })
  );
  base.position.y = 0.10;
  base.receiveShadow = true;
  const ring = new THREE.Mesh(
    new THREE.TorusGeometry(radius + 0.04, 0.065, 12, 48),
    new THREE.MeshStandardMaterial({ color, roughness: 0.35 })
  );
  ring.rotation.x = Math.PI / 2;
  ring.position.y = 0.21;
  grp.add(base, ring);
  scene.add(grp);
  return { grp, ring };
}

const labels = {};
function addLabel(key, pos, height, title, sub, cls = '') {
  const div = document.createElement('div');
  div.className = `label3d ${cls}`;
  div.innerHTML = `<div class="t">${title}</div><div class="s">${sub}</div>`;
  const obj = new CSS2DObject(div);
  obj.position.set(pos.x, height, pos.z);
  scene.add(obj);
  labels[key] = div;
  return obj;
}
function setLabel(key, title, sub, cls = '') {
  const div = labels[key];
  if (!div) return;
  div.className = `label3d ${cls}`;
  div.innerHTML = `<div class="t">${title}</div><div class="s">${sub}</div>`;
}

function createConduit(a, b, color = 0x21448a) {
  const mid = a.clone().lerp(b, 0.5);
  mid.y = 0.42;
  const curve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(a.x, 0.30, a.z),
    mid,
    new THREE.Vector3(b.x, 0.30, b.z)
  ]);
  const mat = new THREE.MeshStandardMaterial({ color, roughness: 0.4 });
  const mesh = new THREE.Mesh(new THREE.TubeGeometry(curve, 24, 0.09, 8, false), mat);
  mesh.castShadow = true;
  scene.add(mesh);
  const pulse = new THREE.Mesh(
    new THREE.SphereGeometry(0.18, 12, 12),
    new THREE.MeshBasicMaterial({ color: 0xf7d154 })
  );
  scene.add(pulse);
  return { curve, mesh, mat, pulse };
}

const conduits = {
  devToCi: createConduit(POS.developer, POS.cicd, 0x21448a),
  ciToTr: createConduit(POS.cicd, POS.transit, 0x21448a),
  trToSg: createConduit(POS.transit, POS.sentinel, 0x21448a),
  sgToBc: createConduit(POS.sentinel, POS.blockchain, 0x0e7490),
  sgToPr: createConduit(POS.sentinel, POS.production, 0x16803c)
};

// --- STATION 1: Developer Workstation ---
createPad(POS.developer, 0x21448a, 2.35);
{
  const g = new THREE.Group();
  g.position.copy(POS.developer);
  const deskMat = new THREE.MeshStandardMaterial({ color: 0xe6d6b5, roughness: 0.7 });
  const legMat = new THREE.MeshStandardMaterial({ color: 0x263244, roughness: 0.4, metalness: 0.3 });
  const top = new THREE.Mesh(new THREE.BoxGeometry(3.0, 0.16, 1.7), deskMat);
  top.position.set(0, 1.35, 0); top.castShadow = true; top.receiveShadow = true; g.add(top);
  [[-1.3, -0.65], [1.3, -0.65], [-1.3, 0.65], [1.3, 0.65]].forEach(([lx, lz]) => {
    const leg = new THREE.Mesh(new THREE.BoxGeometry(0.12, 1.2, 0.12), legMat);
    leg.position.set(lx, 0.7, lz); leg.castShadow = true; g.add(leg);
  });
  const lapBase = new THREE.Mesh(new THREE.BoxGeometry(1.15, 0.08, 0.78), new THREE.MeshStandardMaterial({ color: 0x94a3b8, metalness: 0.4, roughness: 0.3 }));
  lapBase.position.set(-0.45, 1.47, 0.15); g.add(lapBase);
  const screenTex = makeCodeTexture();
  const lapScreen = new THREE.Mesh(new THREE.BoxGeometry(1.15, 0.76, 0.06), [
    legMat, legMat, legMat, legMat, new THREE.MeshBasicMaterial({ map: screenTex }), legMat
  ]);
  lapScreen.position.set(-0.45, 1.84, -0.22); lapScreen.rotation.x = -0.18; g.add(lapScreen);
  const mon = new THREE.Mesh(new THREE.BoxGeometry(1.3, 0.82, 0.07), [
    legMat, legMat, legMat, legMat, new THREE.MeshBasicMaterial({ map: screenTex }), legMat
  ]);
  mon.position.set(0.75, 2.05, -0.45); mon.rotation.y = -0.22; g.add(mon);
  const stand = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.22, 0.45, 12), legMat);
  stand.position.set(0.75, 1.62, -0.45); g.add(stand);
  // Stylized Developer (Navy uniform + yellow badge like Switchboard crew!)
  const torso = new THREE.Mesh(new THREE.CapsuleGeometry(0.32, 0.62, 6, 12), new THREE.MeshStandardMaterial({ color: 0x21448a, roughness: 0.55 }));
  torso.position.set(-0.15, 1.4, 1.15); torso.castShadow = true; g.add(torso);
  const head = new THREE.Mesh(new THREE.SphereGeometry(0.28, 16, 16), new THREE.MeshStandardMaterial({ color: 0xe8bc96, roughness: 0.6 }));
  head.position.set(-0.15, 2.15, 1.15); head.castShadow = true; g.add(head);
  scene.add(g);
}
addLabel('developer', POS.developer, 3.8, '1. Desarrollador', 'Laptop · git push');

// --- STATION 2: CI/CD Server Tower ---
createPad(POS.cicd, 0x21448a, 2.15);
const ciLeds = [];
let ciHalo;
{
  const g = new THREE.Group();
  g.position.copy(POS.cicd);
  const rack = new THREE.Mesh(
    new THREE.BoxGeometry(2.1, 3.4, 1.8),
    new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.45, metalness: 0.25 })
  );
  rack.position.y = 1.9; rack.castShadow = true; rack.receiveShadow = true; g.add(rack);
  const roof = new THREE.Mesh(new THREE.BoxGeometry(2.2, 0.18, 1.9), new THREE.MeshStandardMaterial({ color: 0xf7d154, roughness: 0.4 }));
  roof.position.y = 3.65; roof.castShadow = true; g.add(roof);
  for (let i = 0; i < 5; i++) {
    const ledMat = new THREE.MeshStandardMaterial({ color: 0xf7d154, emissive: 0xf7d154, emissiveIntensity: 0.8 });
    const led = new THREE.Mesh(new THREE.BoxGeometry(1.45, 0.14, 0.08), ledMat);
    led.position.set(0, 0.8 + i * 0.52, 0.92);
    g.add(led);
    ciLeds.push(ledMat);
  }
  ciHalo = new THREE.Mesh(
    new THREE.TorusGeometry(1.45, 0.05, 10, 40),
    new THREE.MeshStandardMaterial({ color: 0x21448a, roughness: 0.3 })
  );
  ciHalo.rotation.x = Math.PI / 2;
  ciHalo.position.y = 4.05;
  g.add(ciHalo);
  scene.add(g);
}
addLabel('cicd', POS.cicd, 5.0, '2. Pipeline CI/CD', 'Build + SHA-256 + 10 eventos');

// --- STATION 3: Transit Zone & Threat Drone ---
const transitPad = createPad(POS.transit, 0x64748b, 1.75);
const threatGroup = new THREE.Group();
threatGroup.position.copy(POS.transit);
threatGroup.visible = false;
const threatCore = new THREE.Mesh(
  new THREE.OctahedronGeometry(0.75, 0),
  new THREE.MeshStandardMaterial({ color: 0xd93838, emissive: 0xd93838, emissiveIntensity: 0.45, roughness: 0.25 })
);
threatCore.position.y = 2.6; threatCore.castShadow = true;
const threatRing = new THREE.Mesh(
  new THREE.TorusGeometry(1.15, 0.055, 8, 32),
  new THREE.MeshBasicMaterial({ color: 0xe86a2c })
);
threatRing.position.y = 2.6;
const threatBeam = new THREE.Mesh(
  new THREE.CylinderGeometry(0.06, 0.36, 2.2, 12),
  new THREE.MeshBasicMaterial({ color: 0xd93838, transparent: true, opacity: 0.42 })
);
threatBeam.position.y = 1.3;
threatGroup.add(threatCore, threatRing, threatBeam);
scene.add(threatGroup);
addLabel('transit', POS.transit, 3.9, '3. Tránsito', 'Enlace hacia Sentinel');

// --- STATION 4: Sentinel Gate (Architectural Portal + Hex Shield + Rejection Barrier) ---
const sentinelPad = createPad(POS.sentinel, 0x16803c, 2.35);
const sentinelMat = new THREE.MeshStandardMaterial({ color: 0x21448a, roughness: 0.4, metalness: 0.2 });
let sentinelShield, sentinelBarrier;
{
  const g = new THREE.Group();
  g.position.copy(POS.sentinel);
  const pL = new THREE.Mesh(new THREE.BoxGeometry(0.6, 3.8, 0.95), sentinelMat);
  pL.position.set(-1.35, 2.1, 0); pL.castShadow = true;
  const pR = new THREE.Mesh(new THREE.BoxGeometry(0.6, 3.8, 0.95), sentinelMat);
  pR.position.set(1.35, 2.1, 0); pR.castShadow = true;
  const beam = new THREE.Mesh(new THREE.BoxGeometry(3.5, 0.62, 1.1), new THREE.MeshStandardMaterial({ color: 0xf7d154, roughness: 0.4 }));
  beam.position.set(0, 4.15, 0); beam.castShadow = true;
  g.add(pL, pR, beam);

  sentinelShield = new THREE.Mesh(
    new THREE.CylinderGeometry(1.12, 1.12, 0.14, 6),
    new THREE.MeshPhysicalMaterial({ color: 0x16a34a, transparent: true, opacity: 0.36, roughness: 0.15 })
  );
  sentinelShield.rotation.x = Math.PI / 2;
  sentinelShield.position.set(0, 2.25, 0);
  g.add(sentinelShield);

  sentinelBarrier = new THREE.Mesh(
    new THREE.PlaneGeometry(2.3, 3.5),
    new THREE.MeshBasicMaterial({ color: 0xd93838, transparent: true, opacity: 0.42, side: THREE.DoubleSide })
  );
  sentinelBarrier.position.set(0, 2.1, 0.25);
  sentinelBarrier.visible = false;
  g.add(sentinelBarrier);
  scene.add(g);
}
addLabel('sentinel', POS.sentinel, 5.4, '4. Puerta Sentinel', 'HMAC + SHA-256 + 10 eventos', 'ok');

// --- STATION 5: Permissioned Blockchain (3 Nodes + Physical 3D Chained Blocks) ---
const bcPad = createPad(POS.blockchain, 0x0e7490, 2.85);
const bcNodes = [];
const bcBlocks = [];
let bcBrokenLink;
{
  const g = new THREE.Group();
  g.position.copy(POS.blockchain);
  const offsets = [[-1.7, 0.9], [0, -1.5], [1.7, 0.9]];
  offsets.forEach(([ox, oz]) => {
    const mat = new THREE.MeshStandardMaterial({ color: 0x0e7490, roughness: 0.35, metalness: 0.2 });
    const node = new THREE.Mesh(new THREE.BoxGeometry(0.95, 1.35, 0.95), mat);
    node.position.set(ox, 0.95, oz); node.castShadow = true;
    g.add(node);
    bcNodes.push({ mesh: node, mat });
  });
  for (let i = 0; i < 4; i++) {
    const bMat = new THREE.MeshStandardMaterial({ color: 0x38bdf8, roughness: 0.25, metalness: 0.15 });
    const blk = new THREE.Mesh(new THREE.BoxGeometry(0.78, 0.78, 0.78), bMat);
    blk.position.set(-1.65 + i * 1.1, 2.65, 0);
    blk.castShadow = true;
    if (i === 3) blk.visible = false;
    g.add(blk);
    bcBlocks.push({ mesh: blk, mat: bMat });
    if (i > 0) {
      const link = new THREE.Mesh(
        new THREE.CylinderGeometry(0.065, 0.065, 0.45, 8),
        new THREE.MeshStandardMaterial({ color: 0x21448a })
      );
      link.rotation.z = Math.PI / 2;
      link.position.set(-1.65 + i * 1.1 - 0.55, 2.65, 0);
      if (i === 2) bcBrokenLink = link;
      g.add(link);
    }
  }
  scene.add(g);
}
addLabel('blockchain', POS.blockchain, 4.4, '5. Blockchain Permisionada', '3 Nodos · Ed25519', 'cyan');

// --- STATION 6: Production Server Cluster (Architectural Sandstone + Navy Roof) ---
const prodPad = createPad(POS.production, 0x16803c, 2.35);
const prodMat = new THREE.MeshStandardMaterial({ color: 0xf1e8cf, roughness: 0.65 });
let prodDome;
{
  const g = new THREE.Group();
  g.position.copy(POS.production);
  const t1 = new THREE.Mesh(new THREE.BoxGeometry(1.3, 3.2, 1.5), prodMat);
  t1.position.set(-0.72, 1.8, 0); t1.castShadow = true; t1.receiveShadow = true;
  const r1 = new THREE.Mesh(new THREE.BoxGeometry(1.38, 0.18, 1.58), new THREE.MeshStandardMaterial({ color: 0x21448a }));
  r1.position.set(-0.72, 3.45, 0);
  const t2 = new THREE.Mesh(new THREE.BoxGeometry(1.3, 2.5, 1.5), prodMat);
  t2.position.set(0.78, 1.45, 0.2); t2.castShadow = true; t2.receiveShadow = true;
  const r2 = new THREE.Mesh(new THREE.BoxGeometry(1.38, 0.18, 1.58), new THREE.MeshStandardMaterial({ color: 0x21448a }));
  r2.position.set(0.78, 2.75, 0.2);
  prodDome = new THREE.Mesh(
    new THREE.SphereGeometry(0.52, 20, 20),
    new THREE.MeshStandardMaterial({ color: 0x16a34a, emissive: 0x16a34a, emissiveIntensity: 0.35 })
  );
  prodDome.position.set(0, 4.0, 0); prodDome.castShadow = true;
  g.add(t1, r1, t2, r2, prodDome);
  scene.add(g);
}
addLabel('production', POS.production, 5.2, '6. Producción', 'Entorno Cliente', 'ok');

// --- ANIMATED 3D ARTIFACT PACKET ---
const packetGroup = new THREE.Group();
packetGroup.visible = false;
const packetCoreMat = new THREE.MeshStandardMaterial({ color: 0xf7d154, emissive: 0xd9a71c, emissiveIntensity: 0.35, metalness: 0.2, roughness: 0.25 });
const packetCore = new THREE.Mesh(new THREE.BoxGeometry(0.85, 0.85, 0.85), packetCoreMat);
packetCore.castShadow = true;
const packetRing1 = new THREE.Mesh(new THREE.TorusGeometry(0.78, 0.045, 8, 28), new THREE.MeshStandardMaterial({ color: 0x21448a }));
const packetRing2 = new THREE.Mesh(new THREE.TorusGeometry(0.78, 0.045, 8, 28), new THREE.MeshStandardMaterial({ color: 0x0e7490 }));
packetRing2.rotation.x = Math.PI / 2;
packetGroup.add(packetCore, packetRing1, packetRing2);
scene.add(packetGroup);

function updateSceneState() {
  const isPost = state.mode === 'posttest';
  const sim = state.sim;
  const altered = sim && !sim.cryptography.hashesMatch && state.stepIdx >= 2;
  const blocked = sim && !sim.deployedToProduction && state.stepIdx >= 3;
  const compromised = sim && sim.productionCompromised && state.stepIdx >= 5;
  const bcBroken = sim && sim.cryptography.ledgerTamperDetected && state.stepIdx >= 4;

  threatGroup.visible = !!altered;
  transitPad.ring.material.color.setHex(altered ? 0xd93838 : 0x64748b);
  setLabel('transit', altered ? `⚠ ${sim.scenario.originCategory}` : '3. Tránsito', altered ? sim.scenario.actor : 'Enlace hacia Sentinel', altered ? 'danger' : '');

  conduits.ciToTr.mat.color.setHex(altered ? 0xd93838 : 0x21448a);
  conduits.trToSg.mat.color.setHex(altered ? 0xd93838 : 0x21448a);
  conduits.sgToBc.mat.color.setHex(isPost ? (bcBroken ? 0xd93838 : 0x0e7490) : 0xe86a2c);
  conduits.sgToPr.mat.color.setHex(blocked || compromised ? 0xd93838 : 0x16803c);

  sentinelBarrier.visible = !!(isPost && blocked);
  if (!isPost) {
    sentinelMat.color.setHex(0x94a3b8);
    sentinelShield.visible = false;
    sentinelPad.ring.material.color.setHex(0xe86a2c);
    setLabel('sentinel', '4. Sin Gate (Pretest)', 'Sin verificación SHA-256', 'warn');
  } else if (blocked) {
    sentinelMat.color.setHex(0xd93838);
    sentinelShield.visible = true;
    sentinelShield.material.color.setHex(0xd93838);
    sentinelPad.ring.material.color.setHex(0xd93838);
    setLabel('sentinel', '4. Puerta Sentinel', 'BLOQUEADO · HTTP 409', 'danger');
  } else {
    sentinelMat.color.setHex(0x21448a);
    sentinelShield.visible = true;
    sentinelShield.material.color.setHex(0x16a34a);
    sentinelPad.ring.material.color.setHex(0x16803c);
    setLabel('sentinel', '4. Puerta Sentinel', 'HMAC + SHA-256 + 10 eventos', 'ok');
  }

  bcPad.ring.material.color.setHex(!isPost ? 0xe86a2c : bcBroken ? 0xd93838 : 0x0e7490);
  bcNodes.forEach(({ mat }) => {
    mat.color.setHex(!isPost ? 0x94a3b8 : bcBroken ? 0xd93838 : 0x0e7490);
  });
  bcBlocks.forEach(({ mesh, mat }, i) => {
    mesh.visible = isPost && (i < 3 || (sim && state.stepIdx >= 4));
    if (bcBroken && i === 2) mat.color.setHex(0xd93838);
    else if (i === 3) mat.color.setHex(0x16a34a);
    else mat.color.setHex(0x38bdf8);
  });
  if (bcBrokenLink) bcBrokenLink.visible = isPost && !bcBroken;
  setLabel(
    'blockchain',
    isPost ? '5. Blockchain Permisionada' : '5. Logs Locales (Volátil)',
    !isPost ? 'Editable / volátil sin alerta' : bcBroken ? '¡BLOQUE ALTERADO DETECTADO!' : (sim && sim.cryptography.block && state.stepIdx >= 4 ? `Bloque #${sim.cryptography.block.number} sellado` : '3 Nodos · Ed25519'),
    !isPost ? 'warn' : bcBroken ? 'danger' : 'cyan'
  );

  if (compromised) {
    prodMat.color.setHex(0xfecaca);
    prodDome.material.color.setHex(0xd93838); prodDome.material.emissive.setHex(0xd93838);
    prodPad.ring.material.color.setHex(0xd93838);
    setLabel('production', '6. Producción', '¡ARTEFACTO COMPROMETIDO!', 'danger');
  } else if (sim && state.stepIdx >= 5 && blocked) {
    prodMat.color.setHex(0xe0f2fe);
    prodDome.material.color.setHex(0x0e7490); prodDome.material.emissive.setHex(0x0e7490);
    prodPad.ring.material.color.setHex(0x0e7490);
    setLabel('production', '6. Producción', 'PROTEGIDO (Ataque detenido)', 'cyan');
  } else {
    prodMat.color.setHex(0xf1e8cf);
    prodDome.material.color.setHex(0x16a34a); prodDome.material.emissive.setHex(0x16a34a);
    prodPad.ring.material.color.setHex(0x16803c);
    setLabel('production', '6. Producción', sim && state.stepIdx >= 5 ? 'Despliegue íntegro ✓' : 'Entorno Cliente', 'ok');
  }

  packetGroup.visible = !!(sim && state.stepIdx >= 0);
  packetCoreMat.color.setHex(altered ? 0xd93838 : 0xf7d154);
  packetCoreMat.emissive.setHex(altered ? 0xb91c1c : 0xd9a71c);
}

function resize3D() {
  const w = host.clientWidth;
  const h = host.clientHeight;
  if (!w || !h) return;
  camera.aspect = w / h;
  camera.updateProjectionMatrix();
  renderer.setSize(w, h);
  labelRenderer.setSize(w, h);
}
window.addEventListener('resize', resize3D);
document.addEventListener('fullscreenchange', () => setTimeout(resize3D, 80));

const clock = new THREE.Clock();
function animate() {
  requestAnimationFrame(animate);
  const dt = Math.min(0.05, clock.getDelta());
  const t = clock.elapsedTime;

  if (state.playing && state.sim) {
    state.progress += dt * 0.52;
    const maxStep = state.sim.steps.length - 1;
    if (state.progress >= maxStep) {
      state.progress = maxStep;
      state.playing = false;
      $('#btn-pause').textContent = 'Finalizado';
    }
    const nextIdx = Math.min(maxStep, Math.floor(state.progress + 0.05));
    if (nextIdx !== state.stepIdx) {
      state.stepIdx = nextIdx;
      renderInspector();
    }
  }

  ciHalo.rotation.z = t * 0.9;
  ciLeds.forEach((m, i) => { m.emissiveIntensity = 0.25 + 0.65 * Math.abs(Math.sin(t * 2.5 + i)); });
  sentinelShield.rotation.y = t * 0.8;
  threatCore.rotation.y = t * 2.4;
  threatCore.position.y = 2.6 + Math.sin(t * 4) * 0.25;
  threatRing.rotation.x = t * 1.8;
  threatRing.rotation.y = t * 1.2;
  bcBlocks.forEach(({ mesh }, i) => {
    mesh.rotation.y = t * 0.7 + i * 0.5;
    mesh.position.y = 2.65 + Math.sin(t * 2.2 + i) * 0.14;
  });

  Object.values(conduits).forEach((c, idx) => {
    const pt = c.curve.getPointAt((t * 0.35 + idx * 0.17) % 1);
    c.pulse.position.copy(pt);
  });

  if (state.sim && state.stepIdx >= 0) {
    const blocked = !state.sim.deployedToProduction && state.stepIdx >= 3;
    const pIdx = Math.min(STATION_ORDER.length - 1, Math.floor(state.progress));
    const nIdx = Math.min(STATION_ORDER.length - 1, pIdx + 1);
    const frac = state.progress - pIdx;

    if (blocked && pIdx >= 3) {
      packetGroup.position.set(POS.sentinel.x - 1.65, 2.2 + Math.sin(t * 5) * 0.15, POS.sentinel.z + 1.0);
    } else {
      const a = STATION_ORDER[pIdx];
      const b = STATION_ORDER[nIdx];
      packetGroup.position.lerpVectors(a, b, frac);
      packetGroup.position.y = 2.15 + Math.sin(t * 3.5) * 0.18;
    }
    packetCore.rotation.y = t * 1.6;
    packetCore.rotation.x = t * 0.9;
    packetRing1.rotation.z = t * 2.4;
    packetRing2.rotation.y = -t * 2.1;

    if (state.camMode === 'follow') {
      const focus = packetGroup.position;
      const desiredPos = new THREE.Vector3(focus.x - 2.5, 10.5, focus.z + 12.0);
      camera.position.lerp(desiredPos, 0.04);
      controls.target.lerp(new THREE.Vector3(focus.x, 1.5, focus.z), 0.06);
    }
  }

  if (state.lerpCam && state.camMode !== 'follow') {
    camera.position.lerp(state.camTargetPos, 0.08);
    controls.target.lerp(state.camTargetLook, 0.08);
    if (camera.position.distanceTo(state.camTargetPos) < 0.08) state.lerpCam = false;
  }

  controls.update();
  renderer.render(scene, camera);
  labelRenderer.render(scene, camera);
}

renderScenarioButtons();
renderChecklist(null);
setMode('posttest');
resize3D();
animate();

(async function boot() {
  try {
    const user = await api('/api/auth/me');
    setUser(user);
  } catch {
    setUser(null);
  }
})();
