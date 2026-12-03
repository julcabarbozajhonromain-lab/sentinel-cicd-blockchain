# Sentinel · QA e integridad para entregas CI/CD

Puerta funcional de QA que recibe un paquete creado por CI, comprueba su digest SHA-256 y diez eventos obligatorios enlazados al mismo `runId` y al mismo paquete. Si todo coincide, guarda el paquete por digest y registra la decisión; ante un dato ausente o discrepante, rechaza el paquete, no lo publica y conserva la causa para auditoría. Los endpoint de simulación se retiraron.

## Ejecución local

Requiere Node.js 18+.

```powershell
npm ci
Copy-Item .env.example .env
# Edita .env y define secretos aleatorios, únicos y de al menos 32 caracteres.
npm test
npm start
```

Panel: `http://localhost:3000` · Salud: `/api/health` · Métricas Prometheus: `/metrics`.

El servicio carga `.env`. No uses las claves de ejemplo en CI ni en una instalación accesible por red. Para crear secretos: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`.

El entorno local actual ya tiene valores aleatorios en `.env`; allí están el usuario y la contraseña de administrador iniciales. No copies ni publiques ese archivo. En otra instalación, el admin se crea una sola vez al iniciar si el almacén aún no tiene usuarios.

## Contrato de evidencia

Cada solicitud firmada HMAC a `POST /api/releases/submit` contiene:

- `runId`: identidad única del intento CI; un reintento requiere otro ID.
- `repo`, `commitId` y `author`.
- `packageBase64`: bytes del paquete que realmente produjo el build.
- `events`: exactamente diez eventos requeridos. Cada uno contiene `eventId`, `deploymentId`, `artifactSha256`, `type` y `timestamp`.

El servidor calcula el SHA-256 desde los bytes recibidos, valida que los diez tipos de evento estén presentes una vez cada uno y comprueba que todos incluyan el mismo `runId` y hash. La firma HMAC se calcula sobre el cuerpo JSON exacto. Acepta `201`; ante evidencia incompleta o inconsistente responde `409`; ante firma inválida responde `401`. Los reintentos con el mismo `runId` se rechazan para evitar replay.

Al aceptar, el paquete queda en `data/releases/<sha256>.package`; el ledger local ancla el digest y la auditoría. Los rechazos guardan una decisión auditable y no guardan el paquete. No se borra la evidencia del rechazo.

La ruta actual constituye una puerta de verificación y un almacén local de paquetes aprobados. Tras aceptarlo, el workflow vuelve a descargar el paquete por digest, recalcula el hash y publica ese mismo paquete como artefacto de GitHub Actions. **No despliega a AWS, EC2, Kubernetes ni otro destino.** Promover el artefacto verificado requiere configurar una cuenta/destino, credenciales de mínimo privilegio y política de rollback por entorno.

## Arquitectura modular

### Componentes del sistema

| Módulo | Implementación | Responsabilidad |
|---|---|---|
| Ingestión | `src/modules/ingestion/` + `POST /api/releases/submit` | Validación HMAC del cuerpo, límites de tasa y recepción segura de paquetes CI |
| Criptográfico | `src/modules/cryptographic/` y `src/ledger/` | SHA-256, firmas Ed25519, bloques y verificación de integridad |
| Verificación de calidad | `src/services/releaseGate.js` | 10 eventos obligatorios ligados al mismo `runId` y digest; fallo cerrado |
| Monitorización y analítica | `src/modules/monitoring/`, `src/services/runtimeMetrics.js` | Métricas antes/durante/después, API JSON, Prometheus y gráficas |
| Usuarios | `src/modules/users/` y `/api/auth/*`, `/api/users` | Contraseñas con scrypt, token Bearer de una hora y roles |
| Reportes y notificaciones | `src/modules/reports/` y `/api/reports/*` | CSV de QA, evidencia por despliegue y alertas internas auditables |

### Usuarios, roles y límites

El usuario inicial se crea desde `ADMIN_USERNAME` y `ADMIN_PASSWORD` al arrancar una instalación nueva. Cambia también `AUTH_TOKEN_SECRET`; debe ser aleatorio, distinto a las otras claves y de al menos 32 caracteres. El panel conserva el token en `sessionStorage` por una hora. El administrador gestiona cuentas con `POST/GET /api/users` y `PATCH /api/users/:username`.

| Rol | Capacidades |
|---|---|
| `admin` | Gestión de usuarios, QA, reportes, ledger y métricas |
| `qa` | Ejecutar escenarios aislados, ver resultados de CI y métricas |
| `auditor` | Consultar ledger, reportes CSV, auditoría y notificaciones |
| `viewer` | Ver actividad y métricas, sin ejecutar escenarios ni gestionar usuarios |

Límites por IP observada por Node: 120 solicitudes API/minuto, 5 inicios de sesión/15 minutos, 10 paquetes/minuto y 20 ensayos/minuto. Detrás de un proxy, configúralo para preservar una identidad de cliente segura antes de subir esos límites.

### Ensayos de seguridad

`POST /api/security/scenarios/run` requiere rol `qa` o `admin` y `SECURITY_SCENARIOS_ENABLED=true`. Prueba modificación de bytes con SHA-256, repetición del mismo `runId` y corrupción de una copia del ledger. Los resultados se guardan en `escenarios_seguridad`, separados del historial de paquetes CI. Nunca modifica `data-live/releases` ni la cadena activa. `GET /api/security/scenarios` permite revisar resultados con roles QA, auditor o administrador.

Los ensayos están desactivados por defecto fuera del `.env` local. Ejecútalos en un entorno de QA; no son una prueba de penetración ni certifican la seguridad del sistema.

### Reportes y alertas

- `GET /api/metrics/phases`: muestras, media y p95 del procesamiento antes/durante/después, bytes y eventos.
- `GET /api/reports/quality.csv`: exportación de decisiones de QA; requiere auditor o administrador.
- `GET /api/reports/audit/:id`: paquete, eventos, bloque de auditoría y estado de cadena.
- `GET /api/reports/notifications`: registro interno de aceptaciones/rechazos. No envía correo, Slack ni webhook externo.
- Alertas Prometheus cubren latencia, respuestas 5xx, paquetes rechazados y fallos en ensayos de seguridad; agrega un canal de Alertmanager para notificar personas.

## GitHub Actions

El workflow `.github/workflows/deploy.yml` instala dependencias, ejecuta pruebas, revisa dependencias de producción, crea un tar desde el commit exacto y envía paquete + evidencia a la puerta.

Configura estos secretos del repositorio:

- `WEBHOOK_SECRET`: secreto aleatorio de al menos 32 caracteres. Debe coincidir con el del servicio.
- `INTEGRITY_API_URL`: URL base HTTPS accesible desde GitHub Actions, por ejemplo `https://integridad.example.com`.

En GitHub configura el environment `release` con ramas permitidas y revisores requeridos antes de guardar ahí `WEBHOOK_SECRET`; protege `main` con revisión obligatoria de cambios a `.github/workflows/**`. Genera `WEBHOOK_SECRET` y `MASTER_KEY` con valores diferentes, aleatorios y de 32 bytes o más. El servidor responde `503` al gate mientras detecte valores predeterminados o secretos iguales.

La API no debe exponerse sin TLS, controles de red, rotación de secretos, backups y protección del almacenamiento. El almacén y ledger actuales son archivos locales de una sola instancia; no son multi-tenant ni resistentes a pérdida de host o a un administrador que reescriba todos los archivos.

## Panel operativo y Grafana

El panel interno grafica solicitudes por minuto, latencia p95 aproximada, memoria del proceso, CPU del proceso y paquetes aceptados/rechazados. Su serie de carga se mantiene en memoria hasta una hora y desaparece al reiniciar. No mide temperatura física: para temperatura o carga del host/cloud conecta Node Exporter, CloudWatch u otro agente del entorno. La ejecución integrada usa `data-live/`, separada del historial de laboratorio anterior.

Prometheus puede hacer scrape de `http://<host>:3000/metrics`. Métricas exportadas:

- `cicd_http_requests_total` y `cicd_http_request_duration_seconds`.
- `cicd_process_uptime_seconds`, `cicd_process_resident_memory_bytes`, `cicd_process_cpu_percent`.
- `cicd_release_attempts_total` por decisión y `cicd_release_events_received_total`.

Se incluye una composición con la app, un dashboard provisionado de Grafana y reglas base de alertas en Prometheus 3.15.1 y Grafana 13.2.4. Las reglas alertan de latencia elevada, errores 5xx y rechazos del gate; requieren conectar Alertmanager/contacto de notificación para avisar a una persona. Con el archivo raíz `.env` configurado, detén `npm start` si está ocupando el puerto 3000 y ejecuta:

```powershell
Copy-Item monitoring/.env.example monitoring/.env
# Cambia GRAFANA_ADMIN_PASSWORD por una clave aleatoria antes de iniciar.
docker compose --env-file monitoring/.env -f monitoring/docker-compose.yml up -d
```

App: `http://localhost:3000` · Grafana: `http://localhost:3001` · Prometheus: `http://localhost:9090`. Usuario inicial de Grafana: `admin`; la clave queda en `monitoring/.env`. Los tres puertos están enlazados a localhost para el entorno de desarrollo. No publiques esos servicios directamente. Para GitHub Actions, instala el gate en un host con TLS y un proxy que exponga solo las rutas necesarias.

## Rutas principales

| Método | Ruta | Uso |
|---|---|---|
| `POST` | `/api/releases/submit` | Registrar y verificar paquete real + evidencia firmada |
| `GET` | `/api/releases/:sha256/package` | Descargar paquete aceptado; requiere firma HMAC de descarga |
| `GET` | `/api/deployments` | Historial del gate CI |
| `GET` | `/api/deployments/:id` | Detalle y eventos del intento |
| `GET` | `/api/metrics/quality` | Aceptados, rechazados, eventos y cobertura |
| `GET` | `/api/metrics/phases` | Medición antes/durante/después |
| `GET` | `/api/metrics/runtime` | Serie operativa para panel |
| `POST` | `/api/auth/login` | Crear token de sesión |
| `GET/POST/PATCH` | `/api/users` | Administración de cuentas, solo admin |
| `POST` | `/api/security/scenarios/run` | Tres ensayos aislados, rol QA/admin y feature flag |
| `GET` | `/api/reports/quality.csv` | Reporte descargable, rol auditor/admin |
| `GET` | `/api/reports/audit/:id` | Evidencia por despliegue, rol auditor/admin |
| `GET` | `/metrics` | Scrape Prometheus |
| `GET` | `/api/ledger/verify` | Verificar cadena local |

## Límites y siguiente trabajo

- Los eventos demuestran lo que reporta el workflow firmado; no prueban por sí solos que un runner comprometido ejecutó honestamente cada control. Para una garantía mayor, integrar identidad federada CI, attestations/provenance verificables y escaneo SBOM/vulnerabilidades.
- No hay despliegue real a un destino, autenticación multiusuario, autorización por tenant, base de datos de producción ni almacenamiento remoto inmutable.
- `npm audit` en CI es una señal de dependencias conocida, no un análisis completo de seguridad del código o del artefacto.
- ISO/IEC, NIST, SLSA y OWASP son referencias de ingeniería; esta aplicación no declara certificación ni cumplimiento demostrado.

Plan comercial y de seguridad: [`docs/plan-producto.md`](docs/plan-producto.md).
