'use strict';
const path = require('path');

module.exports = {
  host: process.env.HOST || '127.0.0.1',
  port: Number(process.env.PORT || 3000),
  dataDir: process.env.DATA_DIR || path.join(__dirname, '..', 'data-runtime'),
  webhookSecret: process.env.WEBHOOK_SECRET || 'dev-webhook-secret',
  masterKey: process.env.MASTER_KEY || 'dev-master-key-change-me-please',
  authTokenSecret: process.env.AUTH_TOKEN_SECRET || 'dev-auth-token-secret-change-this-now',
  adminUsername: process.env.ADMIN_USERNAME || 'admin',
  adminPassword: process.env.ADMIN_PASSWORD || '',
  securityScenariosEnabled: process.env.SECURITY_SCENARIOS_ENABLED === 'true',
  maxPackageBytes: Number(process.env.MAX_PACKAGE_BYTES || 10 * 1024 * 1024),
  requiredReleaseEventTypes: [
    'source_checkout', 'dependencies_installed', 'unit_tests_passed', 'security_audit_passed',
    'build_completed', 'package_created', 'artifact_hashed', 'deployment_id_bound',
    'artifact_digest_bound', 'release_evidence_ready'
  ],

  // Firmantes autorizados en la red permisionada (nodo del pipeline).
  ledgerSignerId: 'ci-orchestrator-node-1',

};
