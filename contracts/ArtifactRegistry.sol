// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * Registro inmutable de huellas SHA-256 de artefactos de despliegue (RF-04 / RF-05).
 * Red permisionada: solo cuentas autorizadas por el propietario pueden registrar.
 * Equivale a PermissionedLedger.js (src/ledger) pero ejecutado en una EVM (Hardhat/Ganache/Besu).
 */
contract ArtifactRegistry {
    struct Record {
        bytes32 artifactHash; // SHA-256 del artefacto
        string  author;       // usuario / autor del commit
        uint64  timestamp;    // marca temporal del bloque
        address registrar;    // cuenta que lo registro
        bool    exists;
    }

    address public owner;
    mapping(address => bool) public authorized;
    mapping(bytes32 => Record) private records; // clave = keccak256(commitId)

    event ArtifactRegistered(bytes32 indexed commitKey, string commitId, bytes32 artifactHash, string author, uint64 timestamp);
    event IntegrityChecked(bytes32 indexed commitKey, bool ok, bytes32 provided);
    event RegistrarSet(address indexed account, bool allowed);

    modifier onlyOwner() { require(msg.sender == owner, "No es propietario"); _; }
    modifier onlyAuthorized() { require(authorized[msg.sender], "Firmante no autorizado"); _; }

    constructor() {
        owner = msg.sender;
        authorized[msg.sender] = true;
        emit RegistrarSet(msg.sender, true);
    }

    function setRegistrar(address account, bool allowed) external onlyOwner {
        authorized[account] = allowed;
        emit RegistrarSet(account, allowed);
    }

    /// Registra la huella de un commit. No se puede sobrescribir (inmutable).
    function register(string calldata commitId, bytes32 artifactHash, string calldata author) external onlyAuthorized {
        bytes32 key = keccak256(bytes(commitId));
        require(!records[key].exists, "Commit ya registrado");
        records[key] = Record(artifactHash, author, uint64(block.timestamp), msg.sender, true);
        emit ArtifactRegistered(key, commitId, artifactHash, author, uint64(block.timestamp));
    }

    /// Consulta de solo lectura previa al despliegue (no consume gas desde un cliente).
    function verify(string calldata commitId, bytes32 currentHash) external view returns (bool ok, bool registered) {
        Record storage r = records[keccak256(bytes(commitId))];
        registered = r.exists;
        ok = r.exists && r.artifactHash == currentHash;
    }

    function getRecord(string calldata commitId) external view returns (bytes32 artifactHash, string memory author, uint64 timestamp, address registrar) {
        Record storage r = records[keccak256(bytes(commitId))];
        require(r.exists, "No registrado");
        return (r.artifactHash, r.author, r.timestamp, r.registrar);
    }
}
