'use strict';

const hash = require('../../hash');
const ledger = require('../../ledger/permissionedLedger');

module.exports = { ...hash, ...ledger };
