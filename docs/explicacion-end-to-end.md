# Sentinel explicado de principio a fin

## Explicacion corta para alguien nuevo

**Sentinel es un control de calidad y seguridad para paquetes de software.** Cuando un cambio llega al flujo de CI/CD, Sentinel recibe el paquete que se construyo y la evidencia de las verificaciones. Comprueba que el paquete no haya cambiado y que la evidencia requerida este completa. Si todo coincide, acepta y guarda el paquete aprobado con un registro de auditoria. Si algo falla, rechaza el paquete y conserva el motivo.

En una frase: **Sentinel ayuda a responder “que paquete se construyo, que controles paso y por que se permitio o se rechazo”.**

## Una analogia

Imagina un control de seguridad en la entrada de un almacen:

- El **pipeline de CI/CD** prepara una caja (el paquete de software) y adjunta sus documentos de inspeccion.
- **Sentinel** comprueba la identidad de quien envia la caja, pesa y sella su contenido con una huella digital, y revisa que los documentos correspondan a esa caja.
- Si todo coincide, la caja recibe una aprobacion y se guarda con un registro verificable.
- Si falta un documento o la huella no coincide, la caja no se aprueba y queda anotado el motivo.

La huella digital del ejemplo es SHA-256. Un cambio en los bytes del paquete produce otra huella.

## Flujo de extremo a extremo

```mermaid
flowchart LR
    A[Desarrollador envia cambios a main] --> B[GitHub Actions obtiene el commit]
    B --> C[Instala dependencias y ejecuta pruebas]
    C --> D[Empaqueta exactamente ese commit]
    D --> E[Calcula SHA-256 y prepara 10 eventos de evidencia]
    E --> F[Envia paquete y evidencia con firma HMAC]
    F --> G{Sentinel valida firma, huella y eventos}
    G -->|Falla| H[Rechaza y registra el motivo]
    G -->|Pasa| I[Guarda paquete por su digest]
    I --> J[Ancla digest y auditoria en ledger local firmado]
    J --> K[Workflow descarga el paquete aprobado]
    K --> L[Comprueba de nuevo el digest]
    L --> M[Publica el paquete como artefacto de GitHub Actions]
    H --> N[Panel, API, auditoria y metricas]
    J --> N
```

### Que ocurre en cada paso

1. **Se inicia el flujo.** El workflow actual se activa cuando hay un `push` a la rama `main`.
2. **Se ejecutan controles en GitHub Actions.** El workflow instala las dependencias fijadas, ejecuta `npm test` y revisa dependencias de produccion con `npm audit --omit=dev`.
3. **Se crea el paquete.** GitHub Actions forma un archivo desde el commit que disparo el flujo. Asi el paquete se vincula a un repositorio, un commit y un intento de ejecucion.
4. **Se prepara la evidencia.** El script genera diez eventos QA. Cada evento debe apuntar al mismo intento y a la huella del mismo paquete.
5. **Se envia la solicitud a Sentinel.** El workflow firma el cuerpo de la solicitud con HMAC. Sentinel valida la firma antes de procesar la entrega.
6. **Sentinel toma la decision.** Calcula SHA-256 desde los bytes recibidos y revisa que esten los diez tipos de evento requeridos, sin duplicados y con el mismo identificador de ejecucion y digest.
7. **Si se rechaza.** Sentinel no almacena el paquete como aprobado. Guarda la decision y las razones para poder revisarlas.
8. **Si se acepta.** Sentinel guarda el paquete por su digest y anota la evidencia de artefacto y auditoria en un ledger local cuyos bloques estan enlazados y firmados.
9. **Se vuelve a comprobar el paquete.** El workflow lo descarga de Sentinel y verifica otra vez su digest antes de publicarlo como artefacto del workflow.
10. **Se consulta la operacion.** El panel muestra entregas y metricas. Prometheus puede recolectar metricas y Grafana mostrarlas.

## Que aporta cada modulo

| Modulo | Para que sirve |
|---|---|
| Ingestion | Recibir el paquete y su evidencia; comprobar HMAC y aplicar limites de solicitudes. |
| Calidad y seguridad | Revisar SHA-256, los diez eventos, la identidad del intento y las reglas de aceptacion. |
| Criptografia y ledger | Crear huellas, firmar registros y detectar cambios en la cadena local de auditoria. |
| Paquetes aprobados | Guardar solo el paquete que paso el gate y permitir recuperarlo mediante un acceso firmado. |
| Usuarios y roles | Proteger el panel y limitar operaciones a administrador, QA, auditor o lector. |
| Monitorizacion y analitica | Mostrar solicitudes, latencia, uso del proceso, decisiones y medidas por fase. |
| Reportes y notificaciones | Consultar evidencia, descargar reportes CSV y revisar avisos internos. |

## Como se mide

- **Por entrega:** aceptada o rechazada, repositorio, commit, digest, eventos recibidos y razon de rechazo.
- **Por fase:** mediciones antes, durante y despues de procesar la entrega, incluyendo duracion, bytes y eventos.
- **Por servicio:** solicitudes, latencia aproximada, errores HTTP 5xx, CPU y memoria del proceso Node.js.
- **Por commit:** la vista de commits agrupa los commits que llegaron a Sentinel desde el pipeline. No representa todos los commits del repositorio si nunca iniciaron o no completaron el flujo.
- **Por infraestructura:** Prometheus puede consultar `/metrics` y Grafana puede presentar esos datos. Las metricas actuales de CPU y memoria describen el proceso Node.js; no miden temperatura fisica del equipo.

## Que significa “blockchain” en este proyecto

El sistema actual usa un **ledger permisionado local**: los registros se enlazan por hashes y las entradas se firman con Ed25519. Esto ayuda a detectar modificaciones del historial guardado.

No es una red blockchain publica o distribuida entre varias organizaciones. Como los archivos viven en el mismo entorno que la aplicacion, un administrador con acceso suficiente podria reemplazar tanto el ledger como sus datos. Por eso la cadena aporta evidencia tecnica, pero no vuelve confiable por si sola todo el proceso ni protege frente a cualquier administrador o servidor comprometido.

## Que esta implementado y que no

### Implementado en el codigo

- Workflow de GitHub Actions para `main` con pruebas, revision de dependencias, empaquetado, envio a Sentinel y verificacion del paquete recuperado.
- Gate que valida firma HMAC, digest del paquete y diez eventos obligatorios.
- Aceptacion o rechazo con razon registrada; el paquete rechazado no queda como paquete aprobado.
- Ledger local firmado, autenticacion por contrasena y roles, panel y endpoints de metricas, y configuracion para Prometheus/Grafana.
- El panel de commits utiliza entregas que llegan a Sentinel desde los pipelines.

### Limites que hay que explicar con honestidad

- El workflow publica un **artefacto de GitHub Actions**; hoy no realiza un despliegue automatico a AWS, Kubernetes ni a otro servidor de produccion.
- El almacenamiento de la aplicacion usa archivos JSON locales; `sql/schema.sql` es un esquema, pero no hay una base de datos SQL conectada en el flujo actual.
- El ledger es local y de una sola instancia, no una blockchain distribuida.
- Los diez eventos son evidencia que informa el workflow. Por si solos no demuestran que un runner comprometido ejecuto honestamente cada control.
- Las notificaciones se registran dentro del sistema; no se envian automaticamente por correo, Slack u otro servicio.
- No se debe afirmar que el producto esta certificado por ISO, NIST, SLSA u otro estandar. Esas referencias pueden orientar el trabajo futuro, pero requieren controles y evidencia adicionales.

## Como invitar a otra persona a trabajar contigo

Puedes cerrar la presentacion asi:

> “Quiero desarrollar Sentinel como un control verificable entre CI y la publicacion de software. Hoy ya tenemos un prototipo que recibe paquetes reales del workflow, valida su digest y evidencia, acepta o rechaza la entrega y registra una auditoria. Todavia no despliega a produccion y usa almacenamiento local. Me gustaria que revisemos juntos el flujo, las amenazas que queremos cubrir y que integracion piloto necesitamos completar primero.”

Luego acuerden estas preguntas antes de ampliar el alcance:

1. **Quien lo usara primero?** Un equipo de desarrollo, plataforma, seguridad o auditoria.
2. **Que se protegera?** Que repositorio, tipo de paquete y entorno de destino.
3. **Que debe ocurrir ante una falla?** Bloquear siempre, permitir una excepcion aprobada o empezar en modo de observacion.
4. **Que evidencia necesita el equipo?** Pruebas, analisis de dependencias, procedencia del build, aprobaciones u otros controles.
5. **Donde correra Sentinel?** Equipo local, servidor de pruebas o infraestructura administrada.
6. **Que significa exito para el piloto?** Por ejemplo, procesar un repositorio de prueba, bloquear un paquete alterado, poder explicar cada decision y recuperar el servicio desde una copia de seguridad.

## Frase final para una presentacion

**“Sentinel se coloca entre la construccion y la publicacion de un paquete. Revisa que el paquete recibido conserve su huella y que la evidencia del pipeline este completa; luego registra por que lo aprobo o rechazo para que el equipo pueda revisar esa decision.”**

