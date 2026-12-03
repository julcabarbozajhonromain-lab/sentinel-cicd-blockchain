'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROLES = Object.freeze({ admin: 100, qa: 70, auditor: 60, viewer: 20 });
const NAME = /^[A-Za-z0-9._-]{3,64}$/;
const b64 = (x) => Buffer.from(x).toString('base64url');
const safe = (u) => ({ username: u.username, role: u.role, active: u.active, createdAt: u.createdAt });

class UserManager {
  constructor({ file, tokenSecret, adminUsername, adminPassword }) {
    this.file = file;
    this.tokenSecret = tokenSecret;
    this.users = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : [];
    if (!Array.isArray(this.users)) throw new Error('El archivo de usuarios no es válido.');
    if (!this.users.length && adminPassword) this.create(adminUsername || 'admin', adminPassword, 'admin');
    if (!fs.existsSync(file)) this._save();
  }

  _save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const temp = `${this.file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(temp, JSON.stringify(this.users, null, 2), { flag: 'wx', mode: 0o600 });
    fs.renameSync(temp, this.file);
  }

  _hash(password, salt = crypto.randomBytes(16).toString('hex')) {
    return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
  }

  create(username, password, role) {
    if (typeof username !== 'string' || !NAME.test(username)) throw new Error('El usuario debe tener 3–64 caracteres alfanuméricos, punto, guion o guion bajo.');
    if (typeof password !== 'string' || password.length < 12 || password.length > 256) throw new Error('La contraseña debe tener entre 12 y 256 caracteres.');
    if (!Object.hasOwn(ROLES, role)) throw new Error(`Rol inválido. Usa: ${Object.keys(ROLES).join(', ')}.`);
    if (this.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) throw new Error('El usuario ya existe.');
    const { salt, hash } = this._hash(password);
    const user = { username, role, active: true, salt, passwordHash: hash, tokenVersion: 1, createdAt: new Date().toISOString() };
    this.users.push(user);
    this._save();
    return safe(user);
  }

  login(username, password) {
    if (typeof username !== 'string' || typeof password !== 'string') return null;
    const user = this.users.find((u) => u.username.toLowerCase() === username.toLowerCase());
    const salt = user ? user.salt : 'sentinel-fixed-unknown-user-salt';
    const actual = crypto.scryptSync(password, salt, 64);
    const expected = user ? Buffer.from(user.passwordHash, 'hex') : Buffer.alloc(64);
    if (!user || !user.active || expected.length !== actual.length || !crypto.timingSafeEqual(actual, expected)) return null;
    if (typeof this.tokenSecret !== 'string' || this.tokenSecret.length < 32) throw new Error('AUTH_TOKEN_SECRET debe tener al menos 32 caracteres aleatorios.');
    const payload = b64(JSON.stringify({ sub: user.username, role: user.role, tv: user.tokenVersion, exp: Math.floor(Date.now() / 1000) + 3600 }));
    const signature = crypto.createHmac('sha256', this.tokenSecret).update(payload).digest('base64url');
    return { accessToken: `${payload}.${signature}`, tokenType: 'Bearer', expiresIn: 3600, user: safe(user) };
  }

  verifyToken(token) {
    if (typeof token !== 'string' || typeof this.tokenSecret !== 'string' || this.tokenSecret.length < 32) return null;
    const [payload, signature, extra] = token.split('.');
    if (!payload || !signature || extra) return null;
    const expected = crypto.createHmac('sha256', this.tokenSecret).update(payload).digest();
    let provided;
    try { provided = Buffer.from(signature, 'base64url'); } catch { return null; }
    if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) return null;
    try {
      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      const user = this.users.find((u) => u.username === claims.sub && u.active);
      if (!user || user.role !== claims.role || user.tokenVersion !== claims.tv || claims.exp <= Date.now() / 1000) return null;
      return safe(user);
    } catch { return null; }
  }

  list() { return this.users.map(safe); }
  update(username, patch) {
    const user = this.users.find((u) => u.username.toLowerCase() === String(username).toLowerCase());
    if (!user) return null;
    if (patch.role !== undefined && !Object.hasOwn(ROLES, patch.role)) throw new Error('Rol inválido.');
    if (patch.active !== undefined && typeof patch.active !== 'boolean') throw new Error('active debe ser booleano.');
    if (patch.password !== undefined && (typeof patch.password !== 'string' || patch.password.length < 12 || patch.password.length > 256)) throw new Error('La contraseña debe tener entre 12 y 256 caracteres.');
    const activeAdmin = user.active && user.role === 'admin';
    const anotherActiveAdmin = this.users.some((u) => u !== user && u.active && u.role === 'admin');
    if (activeAdmin && !anotherActiveAdmin && patch.role !== undefined && patch.role !== 'admin') throw new Error('No se puede degradar al último administrador activo.');
    if (activeAdmin && !anotherActiveAdmin && patch.active === false) throw new Error('No se puede desactivar al último administrador activo.');
    if (patch.role !== undefined) user.role = patch.role;
    if (patch.active !== undefined) user.active = patch.active;
    if (patch.password !== undefined) Object.assign(user, this._hash(patch.password));
    user.tokenVersion++;
    this._save();
    return safe(user);
  }
}

module.exports = { UserManager, ROLES };
