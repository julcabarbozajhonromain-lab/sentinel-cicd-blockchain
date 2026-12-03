'use strict';
/**
 * Gestor de secretos (RF-02).
 * Boveda cifrada en disco con AES-256-GCM; la clave se deriva de MASTER_KEY con scrypt.
 * Los secretos jamas se guardan en texto plano ni se exponen por la API.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

class SecretsManager {
  constructor({ dir, masterKey, onAccess = () => {} }) {
    this.file = path.join(dir, 'vault.enc');
    this.masterKey = masterKey;
    this.onAccess = onAccess;
    this.salt = null;
    this.entries = {}; // name -> { iv, tag, data } (base64)
    this._load();
  }

  _key() {
    return crypto.scryptSync(this.masterKey, this.salt, 32);
  }

  _load() {
    if (fs.existsSync(this.file)) {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      this.salt = Buffer.from(raw.salt, 'base64');
      this.entries = raw.entries;
    } else {
      this.salt = crypto.randomBytes(16);
      this._save();
    }
  }

  _save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(
      this.file,
      JSON.stringify({ salt: this.salt.toString('base64'), entries: this.entries }, null, 2),
      { mode: 0o600 }
    );
  }

  set(name, value) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this._key(), iv);
    const data = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
    this.entries[name] = {
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      data: data.toString('base64')
    };
    this._save();
  }

  has(name) {
    return Object.prototype.hasOwnProperty.call(this.entries, name);
  }

  /** Descifra un secreto. Lanza error si fue manipulado o la clave maestra es incorrecta. */
  get(name) {
    const e = this.entries[name];
    if (!e) throw new Error(`Secreto no encontrado: ${name}`);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this._key(), Buffer.from(e.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(e.tag, 'base64'));
    const out = Buffer.concat([decipher.update(Buffer.from(e.data, 'base64')), decipher.final()]).toString('utf8');
    this.onAccess(name);
    return out;
  }

  names() {
    return Object.keys(this.entries);
  }
}

module.exports = { SecretsManager };
