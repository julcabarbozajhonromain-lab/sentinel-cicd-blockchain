'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/** SHA-256 (hex) de un Buffer o string. RF-03 */
function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/** SHA-256 de un archivo, leido por streaming. */
function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(filePath)
      .on('error', reject)
      .on('data', (c) => h.update(c))
      .on('end', () => resolve(h.digest('hex')));
  });
}

/** Hash determinista de un directorio: rutas ordenadas + contenido de cada archivo. */
function sha256Dir(dir) {
  const h = crypto.createHash('sha256');
  const walk = (d) => {
    for (const name of fs.readdirSync(d).sort()) {
      const full = path.join(d, name);
      const st = fs.statSync(full);
      if (st.isDirectory()) walk(full);
      else {
        h.update(path.relative(dir, full).split(path.sep).join('/'));
        h.update('\0');
        h.update(fs.readFileSync(full));
        h.update('\0');
      }
    }
  };
  walk(dir);
  return h.digest('hex');
}

/** Comparacion en tiempo constante de dos hashes hex. */
function safeEqualHex(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

module.exports = { sha256, sha256File, sha256Dir, safeEqualHex };
