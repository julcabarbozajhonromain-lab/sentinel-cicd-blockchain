'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const defaults = require('./config');
const { SecretsManager } = require('./secrets');
const { PermissionedLedger } = require('./ledger/permissionedLedger');
const { Store } = require('./db/store');
const { UserManager } = require('./modules/users/userManager');

/**
 * Construye las dependencias del sistema y arranca (bootstrap) la red permisionada:
 *  - genera el par Ed25519 del orquestador CI/CD la primera vez,
 *  - guarda la clave privada SOLO en la boveda cifrada,
 *  - publica la clave publica como autoridad del ledger.
 */
function createContext(overrides = {}) {
  const config = { ...defaults, ...overrides };
  fs.mkdirSync(config.dataDir, { recursive: true });

  const vault = new SecretsManager({ dir: config.dataDir, masterKey: config.masterKey });
  const authFile = path.join(config.dataDir, 'authorities.json');

  if (!vault.has('LEDGER_SIGNER_PRIVATE_KEY') || !fs.existsSync(authFile)) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    vault.set('LEDGER_SIGNER_PRIVATE_KEY', privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(
      authFile,
      JSON.stringify({ [config.ledgerSignerId]: publicKey.export({ type: 'spki', format: 'pem' }) }, null, 2)
    );
  }
  if (!vault.has('DEPLOY_TARGET_TOKEN')) {
    // Credencial simulada del destino de despliegue (p. ej. AWS EC2). Reemplazar por la real via vault.set().
    vault.set('DEPLOY_TARGET_TOKEN', 'demo-' + crypto.randomBytes(16).toString('hex'));
  }

  const authorities = JSON.parse(fs.readFileSync(authFile, 'utf8'));
  const ledger = new PermissionedLedger({ file: path.join(config.dataDir, 'ledger.json'), authorities });
  const store = new Store(path.join(config.dataDir, 'db.json'));
  const users = new UserManager({
    file: path.join(config.dataDir, 'users.json'),
    tokenSecret: config.authTokenSecret,
    adminUsername: config.adminUsername,
    adminPassword: config.adminPassword
  });

  return { config, vault, ledger, store, users };
}

module.exports = { createContext };
