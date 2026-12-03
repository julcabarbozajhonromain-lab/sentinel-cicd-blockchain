# Plan de producto: Sentinel CI/CD Integrity

## Dirección

**Categoría:** plataforma de verificación de procedencia e integridad de artefactos de software para equipos que entregan software mediante CI/CD.

**Promesa verificable:** cada despliegue que la plataforma autoriza tiene evidencia vinculada a una identidad de build, artefacto, política y decisión de liberación; si no puede verificar la evidencia requerida, falla de forma segura y deja una razón auditable.

No vender “blockchain” como garantía de seguridad. La cadena de bloques es un mecanismo de evidencia; la confianza depende también de la identidad del workflow, la custodia de claves, la protección del runner, las políticas de liberación y la independencia de la verificación.

### Cliente inicial

Equipos de plataforma y seguridad de organizaciones medianas que ya usan GitHub Actions o GitLab CI, tienen despliegues regulados o sensibles y no cuentan con un equipo grande para operar una plataforma interna de supply chain. Compradores: responsable de plataforma, AppSec o seguridad de producto. Usuarios diarios: quienes mantienen pipelines.

### Diferenciación que debemos probar

- Puerta de despliegue integrable con pipelines existentes y resultado claro de permitir o bloquear.
- Evidencia legible y exportable para cada decisión, enlazada a commits, workflows, artefactos y políticas.
- Verificación independiente del registro y del artefacto, con historial de claves y rotaciones.
- Instalación alojada o autogestionada, con configuración segura por defecto y una ruta de adopción gradual.

Son hipótesis de producto, no capacidades que el prototipo actual ya tenga.

## Estado honesto del prototipo

La app actual demuestra un flujo de laboratorio: hash SHA-256, ledger local firmado, simulación de manipulaciones y métricas agregadas. No crea un artefacto reproducible, no despliega a AWS, no usa un ledger distribuido ni implementa autenticación. El webhook acepta una bandera de simulación de ataque y las rutas de simulación/escenarios no tienen autenticación. Los resultados 100 %/0 % son de escenarios deterministas y no son evidencia de desempeño en producción. No anunciar certificación, cumplimiento normativo ni protección de producción basándose en esta versión.

## Secuencia de producto

| Fase | Resultado para el cliente | Entregables | Condición de salida |
|---|---|---|---|
| 0. Fundamento seguro | El laboratorio no puede confundirse con una puerta real de producción | Separar perfil demo del perfil productivo; desactivar ataques simulados en webhooks reales; autenticación/autorización para operaciones administrativas; validación de entrada; TLS/proxy documentado; límites de tamaño y tasa; gestión externa de claves; modelo de amenazas y diagrama de datos | Pruebas automatizadas demuestran que rutas no autorizadas no escriben ni liberan; secretos y datos de prueba no aparecen en logs; revisión de seguridad resuelta |
| 1. Integración CI | Un equipo protege un repositorio piloto con poco esfuerzo | Acción GitHub versionada y ejemplo GitLab; artefacto real identificado por digest; política como código; modo observación y luego bloqueo; API versionada; instalación Docker; health/readiness | Dos repositorios piloto integrados; tasa de falsos bloqueos medida y acordada; guía de recuperación y rollback usada por el equipo |
| 2. Evidencia de confianza | El responsable puede verificar independientemente qué se construyó y por qué se liberó | Attestations firmadas compatibles con SLSA/in-toto según alcance; verificación de firma y procedencia en el pipeline de destino; almacenamiento durable y backup/restore probado; exportación de auditoría; rotación y revocación de claves | Un verificador independiente reproduce la decisión a partir del paquete de evidencia; restore probado; pruebas de manipulación, repetición y rollback pasan |
| 3. Piloto comercial | Seguridad y plataforma operan el servicio con SLOs y soporte definidos | Multi-tenant aislado o despliegue dedicado; SSO/OIDC, RBAC, audit log administrativo; observabilidad, alertas, runbooks y soporte; modelo de precios por repositorio/volumen; revisión contractual y privacidad | Piloto pagado; onboarding, soporte y coste de operación medidos; objetivos de disponibilidad y respuesta aprobados con clientes |
| 4. Escala y aseguramiento | El producto soporta clientes con requisitos altos de disponibilidad y auditoría | Alta disponibilidad, recuperación regional según demanda, pruebas de carga, pentest periódico, SDLC seguro, gestión de vulnerabilidades y dependencias, proceso de incidentes; preparar auditorías/certificaciones que el mercado exija | Auditorías independientes concluidas y remediadas; SLO medidos durante un periodo acordado; controles operativos demostrables |

## Barra de confianza antes de producción

1. **Identidad del build:** identidad federada de CI, claims verificables de repositorio/branch/workflow y protección contra replay; no confiar en campos arbitrarios del webhook.
2. **Artefacto:** digest del artefacto realmente construido y desplegado; promoción del mismo digest entre entornos; verificación justo antes del despliegue.
3. **Claves:** KMS/HSM o proveedor gestionado, separación de funciones, rotación, revocación y recuperación; ninguna clave privada persistida junto a datos de aplicación.
4. **Política de fallo seguro:** evidencia ausente, inválida, expirada o desconocida bloquea; excepciones aprobadas dejan actor, alcance, expiración y motivo.
5. **Registro:** almacenamiento externo resistente a borrado/rollback, copias y restauración ensayadas; el hash encadenado local por sí solo no evita que un administrador reescriba toda la historia.
6. **Aislamiento:** tenants, permisos mínimos para workers, secretos no expuestos en logs, red restringida, límites de consumo y protección contra abuso.
7. **Operación:** métricas de latencia, errores, decisiones bloqueadas y falsos positivos; alertas, SLO, runbooks, respuesta a incidentes y comunicación de vulnerabilidades.
8. **Calidad:** CI con análisis estático, dependencias y secretos; pruebas unitarias, integración y extremo a extremo; cobertura de requisitos/riesgos; compatibilidad, accesibilidad y pruebas de carga según perfil.

## Estándares de referencia y límites

Usar como marcos de diseño y mapeo, en las ediciones aplicables al mercado objetivo: **NIST SSDF (SP 800-218)** para prácticas de desarrollo seguro; **NIST SP 800-204D** para seguridad de supply chain en CI/CD; **SLSA v1.2** para niveles de garantías de build/procedencia; **in-toto** para layout y verificaciones de pasos; **OWASP ASVS 5.0.0** para controles de aplicación y API; **ISO/IEC 25010:2023** para calidad del producto y **ISO/IEC 25023:2016** para medición. ISO indica que 25023 permanece vigente mientras se desarrolla su reemplazo DIS 25000-23.2. Confirmar versiones y licencias antes de fijar una matriz contractual. Adoptar una referencia no equivale a certificación ni conformidad demostrada.

Fuentes oficiales consultadas el 22 de octubre de 2026: [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final), [NIST SP 800-204D](https://csrc.nist.gov/pubs/sp/800/204/d/final), [SLSA v1.2](https://slsa.dev/spec/v1.2/), [in-toto](https://in-toto.io/docs/specs/), [OWASP ASVS 5.0.0](https://asvs.owasp.org/), [ISO/IEC 25010:2023](https://www.iso.org/standard/78176.html), [ISO/IEC 25023 y su revisión](https://www.iso.org/standard/35747.html).

Crear una matriz requisito → amenaza → control → prueba → evidencia → responsable. Cada cifra del tablero debe mostrar periodo, tamaño de muestra, numerador/denominador y política de clasificación. El indicador de seguridad no se debe reportar como “100 % seguro”; medir, por ejemplo, artefactos alterados detectados antes de despliegue sobre pruebas controladas y muestras representativas, además de falsos positivos y falsos negativos.

## Métricas de negocio y confiabilidad

- **Adopción:** tiempo hasta primer pipeline protegido, repositorios activos por cliente y conversión de modo observación a bloqueo.
- **Confianza:** falsos positivos/negativos en suite de ataque controlada, porcentaje de decisiones con evidencia verificable, rotaciones completadas y restauraciones exitosas.
- **Operación:** disponibilidad de API, latencia p95 de decisión, errores por integración, tiempo de recuperación y coste por build verificado.
- **Valor comercial:** pilotos pagados, retención, expansión por repositorio y coste de adquisición/soporte.
- Reportar siempre denominadores y ventanas de tiempo; no mezclar corridas de laboratorio con tráfico real.

## Primeros 90 días de trabajo

- **Semanas 1–2:** entrevistar 8–12 equipos objetivo; elegir un flujo principal y proveedor CI; acordar amenazas, requisitos y política de bloqueo.
- **Semanas 3–5:** cerrar riesgos críticos del prototipo y construir un piloto vertical con digest de artefacto real, identidad federada y verificación fail-closed.
- **Semanas 6–8:** integrar dos repositorios piloto; ejecutar pruebas de abuso, replay, manipulación, indisponibilidad y recuperación; medir falsos positivos.
- **Semanas 9–10:** revisión externa de seguridad y accesibilidad; corregir hallazgos críticos/altos; publicar documentación de arquitectura, límites y evidencias del piloto.
- **Semanas 11–12:** decidir precio y modelo alojado/autogestionado a partir de uso y costes; continuar solo con un cliente piloto que valide el problema y los criterios de compra.

## Decisión de posicionamiento

Empezar como **control de políticas y verificación de procedencia de artefactos para CI/CD**, con evidencia auditable. Presentar “ledger permisionado” como detalle técnico opcional hasta demostrar que aporta una ventaja frente a attestations firmadas, transparencia externa y controles de acceso. La ventaja defendible debe ser integración, verificación operable y evidencia útil para auditoría, no una promesa absoluta de que blockchain hace confiable cualquier despliegue.
