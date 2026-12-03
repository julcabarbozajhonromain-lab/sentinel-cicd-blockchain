-- Esquema relacional (MySQL 8 / MariaDB). Para PostgreSQL: SERIAL en lugar de AUTO_INCREMENT y
-- TEXT/CHECK en lugar de ENUM. Refleja el gate y sus módulos de analytics, identidad y auditoría.

CREATE TABLE escenarios_prueba (
    id_escenario          INT AUTO_INCREMENT PRIMARY KEY,
    tipo_grupo            ENUM('PRETEST','POSTTEST') NOT NULL,
    descripcion_escenario VARCHAR(255) NOT NULL,
    ataque                VARCHAR(40)  NOT NULL DEFAULT 'NINGUNO',
    estado_ejecucion      VARCHAR(50)  NOT NULL,
    fecha_registro        TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE despliegues (
    id_despliegue     INT AUTO_INCREMENT PRIMARY KEY,
    id_escenario      INT NULL,                      -- NULL cuando viene de un webhook real
    modo              ENUM('PRETEST','POSTTEST') NOT NULL,
    repo              VARCHAR(150) NOT NULL,
    commit_id         VARCHAR(64)  NOT NULL,
    autor             VARCHAR(100) NOT NULL,
    ataque            VARCHAR(40)  NOT NULL DEFAULT 'NINGUNO',
    hash_sha256       VARCHAR(64)  NOT NULL,         -- huella del build (la registrada en el ledger)
    hash_desplegado   VARCHAR(64)  NOT NULL,         -- huella del artefacto que llego al despliegue
    estado_integridad BOOLEAN NOT NULL,              -- hash_desplegado = hash_sha256
    verificado        BOOLEAN NOT NULL,              -- paso la verificacion pre-despliegue (RF-05)
    liberado          BOOLEAN NOT NULL,              -- se libero a produccion
    resultado         VARCHAR(40) NOT NULL,          -- EXITOSO | ABORTADO_INTEGRIDAD | COMPROMETIDO_EN_PRODUCCION ...
    fecha             TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (id_escenario) REFERENCES escenarios_prueba(id_escenario)
);

CREATE TABLE auditoria_blockchain (
    id_auditoria         INT AUTO_INCREMENT PRIMARY KEY,
    id_despliegue        INT NOT NULL,
    block_number         BIGINT NULL,                -- NULL en Pretest (no hay ledger)
    tx_hash              VARCHAR(66) NULL,
    audit_block_number   BIGINT NULL,                -- bloque que ancla el rastro de eventos
    accesos_requeridos   INT NOT NULL,
    accesos_registrados  INT NOT NULL,
    eventos_requeridos   INT NOT NULL,
    eventos_registrados  INT NOT NULL,
    metrica_s_ac_1_g     DECIMAL(5,4) COMMENT 'Auditabilidad de accesos (0-1)',
    metrica_m_an_1_g     DECIMAL(5,4) COMMENT 'Completitud de eventos obligatorios (0-1)',
    metrica_s_in_1_g     DECIMAL(5,4) COMMENT 'Integridad de artefactos (0-1)',
    FOREIGN KEY (id_despliegue) REFERENCES despliegues(id_despliegue)
);

CREATE TABLE eventos_auditoria (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    id_despliegue INT NOT NULL,
    tipo          VARCHAR(40) NOT NULL,
    detalle       JSON,
    timestamp     TIMESTAMP NOT NULL,
    registrado    BOOLEAN NOT NULL,                  -- anclado en el rastro auditable
    FOREIGN KEY (id_despliegue) REFERENCES despliegues(id_despliegue)
);

CREATE TABLE metricas_fases (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    deployment_id   INT NOT NULL,
    run_id          VARCHAR(128) NOT NULL,
    fase            ENUM('before','during','after') NOT NULL,
    timestamp       TIMESTAMP(3) NOT NULL,
    elapsed_ms      DECIMAL(12,3) NOT NULL,
    package_bytes   BIGINT NOT NULL,
    events_received INT NOT NULL,
    events_required INT NOT NULL,
    decision        ENUM('ACCEPT','REJECT') NOT NULL,
    integrity_ok    BOOLEAN NOT NULL,
    FOREIGN KEY (deployment_id) REFERENCES despliegues(id_despliegue),
    INDEX idx_metricas_fases_run (run_id, fase, timestamp)
);

CREATE TABLE escenarios_seguridad (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    fixture_id  VARCHAR(128) NOT NULL UNIQUE,
    scenario    ENUM('package_tampering','replay_attack','ledger_corruption') NOT NULL,
    detected    BOOLEAN NOT NULL,
    passed      BOOLEAN NOT NULL,
    detail      JSON NOT NULL,
    phases      JSON NOT NULL,
    fecha       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE usuarios (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(64) NOT NULL UNIQUE,
    password_hash CHAR(128) NOT NULL,
    salt          VARCHAR(64) NOT NULL,
    role          ENUM('admin','qa','auditor','viewer') NOT NULL,
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    token_version INT NOT NULL DEFAULT 1,
    created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE notificaciones (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tipo          VARCHAR(40) NOT NULL,
    severidad     ENUM('info','high') NOT NULL,
    deployment_id INT NOT NULL,
    run_id        VARCHAR(128) NOT NULL,
    mensaje       VARCHAR(255) NOT NULL,
    canales       JSON NOT NULL,
    estado        VARCHAR(20) NOT NULL,
    fecha         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (deployment_id) REFERENCES despliegues(id_despliegue)
);

CREATE TABLE repositorios (
    id     INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(150) NOT NULL,
    url    VARCHAR(255),
    fecha  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
