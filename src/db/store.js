'use strict';
/**
 * Almacen local de control/auditoria/metricas. Persiste en JSON con escritura atomica.
 * Modela las mismas tablas que sql/schema.sql (MySQL/PostgreSQL) para migrar sin cambios de logica.
 */
const fs = require('fs');
const path = require('path');

const COLLECTIONS = ['repositorios', 'escenarios_prueba', 'escenarios_seguridad', 'despliegues', 'auditoria_blockchain', 'eventos_auditoria', 'metricas_fases', 'notificaciones'];

class Store {
  constructor(file) {
    this.file = file;
    this.data = { seq: {}, ...Object.fromEntries(COLLECTIONS.map((c) => [c, []])) };
    if (fs.existsSync(file)) this.data = { ...this.data, ...JSON.parse(fs.readFileSync(file, 'utf8')) };
  }

  _save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2));
    fs.renameSync(tmp, this.file);
  }

  insert(coll, row) {
    this.data.seq[coll] = (this.data.seq[coll] || 0) + 1;
    const rec = { id: this.data.seq[coll], ...row };
    this.data[coll].push(rec);
    this._save();
    return rec;
  }

  update(coll, id, patch) {
    const rec = this.data[coll].find((r) => r.id === id);
    if (!rec) return null;
    Object.assign(rec, patch);
    this._save();
    return rec;
  }

  all(coll) {
    return this.data[coll];
  }

  find(coll, pred) {
    return this.data[coll].filter(pred);
  }

  get(coll, id) {
    return this.data[coll].find((r) => r.id === id) || null;
  }

  reset(colls = COLLECTIONS) {
    for (const c of colls) {
      this.data[c] = [];
      this.data.seq[c] = 0;
    }
    this._save();
  }
}

module.exports = { Store };
