'use strict';
/**
 * Ledger permisionado local (simulacion de una red blockchain tipo Hardhat/Ganache/Fabric).
 *  - Solo firmantes autorizados (clave publica Ed25519 registrada) pueden escribir.
 *  - Cadena de bloques enlazada por hash (prevHash) y append-only.
 *  - verifyChain() detecta cualquier alteracion posterior del archivo de ledger.
 * La interfaz (submit / findArtifact / verifyChain) es la misma que expone el contrato
 * ArtifactRegistry.sol, por lo que se puede sustituir por un adaptador a nodo EVM real.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { sha256 } = require('../hash');

const canonical = (p) => JSON.stringify(p, Object.keys(p).sort());

/** Firma una transaccion con la clave privada Ed25519 (PEM) del firmante. */
function signTx(payload, privateKeyPem) {
  return crypto.sign(null, Buffer.from(canonical(payload)), crypto.createPrivateKey(privateKeyPem)).toString('base64');
}

function verifyTx(payload, signature, publicKeyPem) {
  try {
    return crypto.verify(null, Buffer.from(canonical(payload)), crypto.createPublicKey(publicKeyPem), Buffer.from(signature, 'base64'));
  } catch {
    return false;
  }
}

function blockHash(b) {
  return sha256([b.number, b.prevHash, b.timestamp, canonical(b.payload), b.signerId, b.signature].join('|'));
}

class PermissionedLedger {
  /**
   * @param {{file:string, authorities:Record<string,string>}} opts  authorities: signerId -> publicKeyPem
   */
  constructor({ file, authorities }) {
    this.file = file;
    this.authorities = authorities;
    this.blocks = [];
    if (fs.existsSync(file)) this.blocks = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (this.blocks.length === 0) this._genesis();
  }

  _genesis() {
    const g = {
      number: 0,
      prevHash: '0'.repeat(64),
      timestamp: new Date().toISOString(),
      payload: { type: 'GENESIS', note: 'Bloque genesis del ledger de auditoria CI/CD' },
      signerId: 'genesis',
      signature: ''
    };
    g.hash = blockHash(g);
    g.txHash = '0x' + sha256('tx' + g.hash);
    this.blocks.push(g);
    this._save();
  }

  _save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify(this.blocks, null, 2));
  }

  get height() {
    return this.blocks.length - 1;
  }

  /**
   * Envia una transaccion firmada. Rechaza firmantes no autorizados o firmas invalidas.
   * Para tipo ARTIFACT el registro es inmutable: un commit no puede registrarse dos veces.
   */
  submit({ payload, signerId, signature }) {
    const pub = this.authorities[signerId];
    if (!pub) throw new Error(`Firmante no autorizado en la red permisionada: ${signerId}`);
    if (!verifyTx(payload, signature, pub)) throw new Error('Firma invalida: transaccion rechazada');
    if (payload.type === 'ARTIFACT' && this.findArtifact(payload.commitId)) {
      throw new Error(`El commit ${payload.commitId} ya tiene un artefacto registrado (registro inmutable)`);
    }
    const prev = this.blocks[this.blocks.length - 1];
    const block = {
      number: prev.number + 1,
      prevHash: prev.hash,
      timestamp: new Date().toISOString(),
      payload,
      signerId,
      signature
    };
    block.hash = blockHash(block);
    block.txHash = '0x' + sha256('tx' + block.hash + signature);
    this.blocks.push(block);
    this._save();
    return block;
  }

  /** Bloque ARTIFACT registrado para un commit (RF-05). */
  findArtifact(commitId) {
    return this.blocks.find((b) => b.payload.type === 'ARTIFACT' && b.payload.commitId === commitId) || null;
  }

  findAudit(deploymentRef) {
    return this.blocks.find((b) => b.payload.type === 'AUDIT' && b.payload.deploymentRef === deploymentRef) || null;
  }

  /** Recalcula toda la cadena. Devuelve { valid, brokenAt, reason }. */
  verifyChain(blocks = this.blocks) {
    for (let i = 0; i < blocks.length; i++) {
      const b = blocks[i];
      if (blockHash(b) !== b.hash) return { valid: false, brokenAt: b.number, reason: 'Hash del bloque no coincide (contenido alterado)' };
      if (i > 0) {
        if (b.prevHash !== blocks[i - 1].hash) return { valid: false, brokenAt: b.number, reason: 'Enlace prevHash roto' };
        const pub = this.authorities[b.signerId];
        if (!pub || !verifyTx(b.payload, b.signature, pub)) return { valid: false, brokenAt: b.number, reason: 'Firma invalida o firmante no autorizado' };
      }
    }
    return { valid: true, brokenAt: null, reason: null, height: blocks.length - 1 };
  }

  reset() {
    this.blocks = [];
    this._genesis();
  }
}

module.exports = { PermissionedLedger, signTx, verifyTx };
