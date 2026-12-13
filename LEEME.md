# Observatorio · Seguridad e infraestructura

Versión 4 (27-11-2026; la versión 3 se preparó el 20-11-2026). App local que cruza el inventario de servidores con avisos oficiales de seguridad y noticias, confirma cada hallazgo en el propio servidor antes de avisar y conecta las consultas con un chat de Codex. No tiene claves ni facturación API configuradas. `GET /api/health` devuelve `{"app":"observatorio","version":4}`.

Las decisiones de diseño están en [docs/decisions/](docs/decisions/README.md).

## Novedades del 30-11-2026

- **Modo servidor.** Observatorio puede correr como servicio systemd en el servidor Plesk de la red local, con HTTPS propio, acceso restringido a la red de la oficina e inicio de sesión con contraseña común. Decisión en [ADR-0007](docs/decisions/0007-servidor-plesk-red-local.md).
- **Ejecutor SSH en Node.** `ssh-runner.cjs` sustituye al `.ps1` con las mismas garantías de solo lectura. En Windows sigue por defecto `powershell` hasta que se cambie `ssh.executor` a `"node"`; en Linux es `node`.
- **Configuración por plataforma.** Escucha, HTTPS, hosts permitidos, rutas del espacio de trabajo, inventario total programado e IA desactivable (sin notas de la bóveda en el servidor).
- **Instalación y actualización.** `deploy/instalar.sh` y `deploy/actualizar.sh` (con vuelta atrás automática si la versión nueva no pasa las pruebas o no arranca).

## Servidor Plesk

Instalación, actualización, comprobación y retirada: [docs/Despliegue-Plesk.md](docs/Despliegue-Plesk.md).

## Novedades del 27-11-2026

- **Prioridades por casos.** La vista agrupa en un solo caso los avisos oficiales (OSV) y las noticias que tratan el mismo problema: por producto (todas las variantes de MariaDB, el núcleo, OpenSSL…) y por CVE compartido. Cada caso lleva sus servidores, sus fuentes y un seguimiento que se conserva entre arranques (`data/osv/case-history.json`). Contrato de la API en `docs/Contrato-casos.md`.
- **Solo se avisa de lo confirmado en el servidor.** `lookup-queries/confirmar.sh` comprueba por SSH, en solo lectura, la versión instalada ahora, la compara con `rpm` o `dpkg` del propio servidor, busca los CVE en el registro de cambios del paquete y lee KernelCare. Se lanza desde Prioridades o sola cada 12 h si `confirmation.auto` es `true`.
- **Época rpm y paquete fuente deb.** El inventario guarda `epoch=N` (rpm) y `source=nombre` (deb) por paquete; la comparación con OSV usa la época real y el paquete fuente real.
- **Fichas plegables.** Las fichas de Prioridades tienen una altura máxima común y se abren con «Mostrar todo».
- **Menú reorganizado.** «Búsquedas y resultados» pasa a ser una subcategoría de «Consultas con IA». Las vistas de noticias anteriores quedan en «Vistas anteriores» hasta que se valide Prioridades.
- **Inventario fuera de Git.** El inventario real vive en `data/inventory.js`; el repositorio solo lleva `inventory.example.js` con servidores ficticios. `check.cjs` falla si un archivo versionado contiene una IP pública.
- **Configuración que falla cerrada.** `confirmation.auto`, `notifications.windows` y `notifications.email.enabled` deben ser booleanos reales (`"false"` entre comillas impide arrancar en vez de activar nada). `excludeIpPrefixes` acepta CIDR u octetos completos terminados en punto.
- **Fin de «Vistas anteriores».** Validada Prioridades, se retiran «Noticias contrastadas» y «Noticias y seguimiento» (`views/noticias.js`, `views/seguimiento.js`) y su grupo del menú. Los enlaces guardados `#alerts` y `#history` abren Prioridades. Las noticias de cada caso enlazan a su fuente original. La ficha de una noticia (con «Analizar aviso con IA», «Comprobar en servidores» y la ayuda para aportar datos) sigue abriéndose desde **Búsquedas y resultados → Abrir ficha y siguiente paso**. Desaparece el editor manual de reglas de versiones: las reglas siguen llegando en las respuestas de Consultas con IA (`assessmentRules`). Al abrir la app ya no se fuerza un nuevo cruce ni una recogida: el servicio rehace el cruce por su cuenta (al arrancar, al recoger noticias, tras cada revisión SSH y al incorporar una respuesta) y la recogida sigue su frecuencia o el botón «Recoger ahora» de Fuentes.

## Novedades del 26-11-2026

- **Prioridades** (nueva vista). Cruza los paquetes de cada servidor con los avisos oficiales de
  Debian 11, Ubuntu 24.04 y AlmaLinux publicados en OSV, con el catálogo CISA KEV de fallos
  explotados y con EPSS. Todo se descarga y compara en este equipo: no sale ningún dato del
  inventario. Primera descarga unos 190 MB (menos de un minuto); después, cambios diarios y
  descarga completa semanal. Lo guardado ocupa unos 11 MB en `data/osv/`.
- Cada hallazgo explica su prioridad (KEV, EPSS, CVSS, exposición estimada, criticidad del
  servidor) y propone la acción para el administrador. Reglas para evitar falsos positivos:
  flujos de módulo de AlmaLinux, paquetes de terceros, bibliotecas de versiones anteriores,
  núcleo en ejecución frente a instalado («basta con reiniciar») y KernelCare.
- **Avisos**: notificación de Windows y correo con un resumen de lo nuevo de prioridad alta o
  crítica. El correo se configura con `Configurar-Correo.ps1` (contraseña cifrada con DPAPI).
- **Configuración** en `config.local.json` (fuera de Git; plantilla en `config.example.json`):
  servidores autorizados, rutas, usuario SSH, puerto, criticidad y avisos.
- **Integridad de las consultas SSH**: solo se ejecutan si su SHA256 coincide con
  `queryHashes`. Tras un cambio revisado a mano, ejecuta `Actualizar-Huellas.ps1`.
  `verify-readonly.ps1 -DryRun` valida un destino sin conectar.
- **Protección frente a Codex**: `Proteger-Observatorio.ps1` impide al grupo
  `CodexSandboxUsers` modificar la app, su configuración y las consultas; solo puede escribir
  en `data/responses`. `-Quitar` lo deshace (necesario si vuelves a editar la app con Codex).
- A Codex se le envía solo la consulta y su noticia (`data/consultas/<id>.json`), no el estado, y **seudonimizadas**: servidores, hostnames, dominios, IP y cuentas van como SRV01, DOM01… (ADR-0008). Lo mismo al copiar la consulta para un chat.
- **API de Claude** (preparada, apagada): `ai.mode: "api"` y la clave en `data/claude-api-key` (`chmod 600`). Ver ADR-0008.
- La evidencia de paquetes se guarda aparte (`data/evidence/`): `state.json` pasó de 9 a 3,7 MB.
- En los servidores: ver `docs/Endurecer-cuenta-inventario.md` (restringir la cuenta de
  inventario y pasar a clave el servidor que aún entra con contraseña).
- Comprobaciones: `node check-osv.cjs`, `check-versions.cjs` y `check-storage.cjs`, además de
  las existentes. Requiere Node.js (instalado en el sistema desde el 26-11-2026).

## Abrir y mantener en marcha

Ejecuta **Abrir Observatorio.cmd** (lanza `Iniciar.ps1`). Abre `http://127.0.0.1:8765`, inicia el servicio local (`preview.cjs`) y reutiliza o inicia el servicio compartido de Codex. Solo escucha en este equipo. Requiere Node.js.

También está disponible **Observatorio.lnk** en el escritorio del usuario y en esta carpeta (desde el 23-11-2026). Abre el lanzador con doble clic, con PowerShell oculto. El acceso apunta a esta ubicación de la app: no es un ejecutable portable para otro equipo. El lanzador guarda una ruta de respaldo de Node.js en `data/launcher-runtime.json` para funcionar aunque Node no esté en el PATH.

El proceso sigue funcionando al cerrar la pestaña. Debe mantenerse el equipo encendido y con conexión. No hay arranque automático al iniciar Windows: tras reiniciar, usa el lanzador. Para pausar la recogida de noticias, entra en **Fuentes → Estado → Pausar recogida → Guardar frecuencia**.

Abrir `index.html` directamente permite consultar y exportar información local, pero no activa la recogida ni el conector de chat. En ese modo los cambios se guardan en el navegador, separados del archivo compartido.

## Vistas

Menú principal: **Vista general**, **Servidores**, **Prioridades**, **Fuentes**, **Consultas con IA** (con las subcategorías **Consultas** y **Búsquedas y resultados**) e **Informes**.

- **Búsquedas y resultados**: historial de lecturas SSH; qué se obtuvo, qué falló y qué queda por completar. «Abrir ficha y siguiente paso» muestra la ficha de la noticia de esa revisión.
- Las noticias cruzadas con el inventario se consultan en **Prioridades**. Los enlaces antiguos `#alerts` y `#history` llevan allí.

## Prioridades

Un **caso** es un problema de seguridad con los servidores afectados dentro. Reúne los hallazgos de OSV y las noticias del cruce con el inventario. Una noticia cuyo CVE coincide con un caso OSV se añade a ese caso como fuente y no crea otro.

Estados de cada servidor dentro del caso, y del caso (el más grave de sus servidores):

| Estado | En pantalla | Significado |
| --- | --- | --- |
| `confirmed` | A actuar | Comprobado en el servidor: afecta. Es lo único que avisa. |
| `unconfirmed` | Por revisar | Posible afectación que el servidor no ha confirmado: revisar a mano. |
| `pending` | Pendiente de comprobar | Aún no se ha comprobado, o el aviso cambió desde la última comprobación. No avisa. |
| `dismissed` | Descartado | Comprobado: no afecta (ya actualizado, desinstalado, parcheado por KernelCare…). |
| `informational` | Informativas | Noticia sin servidores relacionados en el inventario. |

Las noticias nunca suben a «A actuar»: eso solo lo hace la confirmación en el servidor. Un sistema sin soporte se da por confirmado porque sale de `/etc/os-release` del propio servidor.

Cada ficha muestra prioridad, motivos (KEV, EPSS, CVSS, exposición estimada, criticidad), avisos oficiales y CVE, noticias, servidores con sus paquetes y la acción propuesta, y el seguimiento del caso. Las fichas largas tienen una altura máxima y se abren con «Mostrar todo». Hay filtros por texto, servidor, prioridad y fuente, y vista por día.

### Avisos oficiales: OSV, KEV y EPSS

Se descargan los avisos de Debian 11, Ubuntu 24.04 y AlmaLinux de OSV, el catálogo CISA KEV y las puntuaciones EPSS, y se comparan en este equipo con los paquetes del inventario. `download.cjs` solo descarga por HTTPS de tres hosts (`osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`), con DNS fijado a direcciones públicas y límite de tamaño. No se envía ningún paquete ni dato del inventario a servicios externos. Resultado en `data/osv/result.json`.

La comparación usa la época rpm y el paquete fuente deb que recoge el inventario; para inventarios antiguos sin esos campos se usa una tabla de equivalencias.

### Confirmación en el servidor

Antes de avisar, Observatorio comprueba cada hallazgo en el propio servidor con `lookup-queries/confirmar.sh`:

- Consulta la versión instalada (`rpm -q` o `dpkg-query`) y la compara con la corregida usando la herramienta del propio sistema (`rpm.vercmp` o `dpkg --compare-versions`). Observatorio repite la comparación; si las dos discrepan, el hallazgo queda «Por revisar».
- Busca los CVE en el registro de cambios del paquete instalado. Si la versión es anterior pero el registro ya menciona todos los CVE, queda «Por revisar» (puede haber un parche aplicado a la versión antigua).
- Si hay KernelCare, lee la versión efectiva del núcleo con `kcarectl --uname` y decide con ella.
- No usa `sudo` ni escribe nada. Es una consulta fija con huella SHA256; solo se le insertan datos que cumplen un patrón estricto (clave, paquete, versión corregida y hasta 60 CVE por línea, máximo 400 líneas).

Se lanza con el botón «Comprobar en todos los servidores» (o en uno, si está filtrado). Si `confirmation.auto` es `true`, también se lanza sola tras cada pasada en los servidores con pendientes, como mucho cada 12 h por servidor y nunca a la vez que una revisión SSH. Resultado en `data/osv/confirmations.json`. Si cambia la versión corregida de un aviso, su confirmación caduca y vuelve a «Pendiente».

### Avisos por Windows y correo

Tras cada pasada se envía un único resumen de los hallazgos confirmados nuevos o que suben de prioridad, a partir de `notifications.minPriority` (por defecto `alta`). Lo ya avisado se recuerda en `data/osv/notified.json`.

- Windows: notificación del sistema (`notifications.windows`).
- Correo: se configura con `Configurar-Correo.ps1`; la contraseña SMTP queda cifrada con DPAPI en `data/smtp-password.dpapi`, legible solo por este usuario de Windows.

## Noticias automáticas

- Frecuencia inicial: cada 60 minutos por fuente. Se puede cambiar a 30 minutos, 4, 12 o 24 horas.
- Revisión del trabajo pendiente cada minuto, máximo 20 fuentes por pasada y dos descargas simultáneas. Las pasadas sin fuentes pendientes no reescriben los datos.
- Tiempo de espera de 20 segundos, límite de 6 MB por descarga descomprimida, ETag/Last-Modified cuando el canal lo permita y retroceso de reintentos tras errores.
- Se respetan robots.txt y bloqueos. No se ejecuta JavaScript remoto, no se sortean controles y no se visitan direcciones locales/privadas. Se fija la resolución DNS de cada conexión y se comprueban las redirecciones.
- Se guardan titular, enlace, fechas disponibles, fuente, un extracto de hasta 240 caracteres y CVE identificados en titular/extracto. No se guardan los artículos completos. Las fechas desconocidas quedan sin atribuir.
- Duplicados por URL normalizada. Varias publicaciones sobre un CVE se conservan como publicaciones distintas: compartir CVE no constituye confirmación independiente ni afectación de nuestros servidores.
- Las nuevas noticias quedan **pendientes de contrastar**. Los cambios detectados vuelven a abrir su revisión. Una respuesta para una versión anterior no valida una publicación modificada.
- Límite: 10.000 noticias y 12 MB de estado. No se borran automáticamente las antiguas: si se alcanza el límite, la fuente muestra un error para que se exporte y archive de forma controlada.

### Canales iniciales comprobados

| Fuente solicitada | Canal de recogida |
| --- | --- |
| Wordfence | RSS público `https://www.wordfence.com/blog/feed/` |
| cPanel Security | Índice público Zendesk de la sección 360007088193 |
| Plesk Security | Índice público Zendesk de la sección 43383903365655 |
| Cyber Security News | RSS de la categoría `https://cybersecuritynews.com/category/cyber-security/feed/` |
| Fortinet PSIRT Blogs | Se conserva la URL original. Su política no permite este recolector; se recoge el RSS oficial de **avisos PSIRT**, que no son las entradas del blog: `https://filestore.fortinet.com/fortiguard/rss/ir.xml` |

La alternativa de Fortinet queda identificada en la ficha de la fuente. Está documentada por el fabricante en https://community.fortinet.com/fortigate-3/technical-tip-fortinet-product-vulnerabilities-news-feeds-143896.

## Consultas con IA

En **Consultas con IA → Consultas**, escribe tu pregunta y pulsa **Guardar y enviar a este chat**. También puedes guardarla solo como borrador.

El servicio usa el comando nativo **codex queue --thread ... --message ... --resume**, dirigido exclusivamente al chat autorizado de `chat-config.json`. No crea otro chat ni cambia su modelo. Comprueba que la sesión corresponde a ChatGPT y rechaza el envío si solo encuentra una clave API.

Si el chat tiene un escritor activo, el mensaje queda en cola; el conector no inicia otro escritor simultáneo. Si no se confirma la reanudación por otro motivo, la app muestra un aviso para abrir el chat. La respuesta no tiene un plazo garantizado: depende de la disponibilidad de Codex, permisos y límites de la sesión.

Las noticias no provocan llamadas a IA por sí solas. Solo se encolan las consultas que el usuario envía. El uso de Codex cuenta para sus límites habituales y no equivale a uso ilimitado gratuito.

A Codex se le pasa solo la consulta y su noticia (`data/consultas/<id>.json`), no el estado completo ni credenciales. Se le pide contrastar con fuentes primarias, distinguir dudas y no conectar ni modificar servidores. El chat guarda un JSON en **data/responses/ID.json**. El servicio lo valida e incorpora; la interfaz se actualiza cada 15 segundos, con una comprobación de revisión para no transferir de nuevo el estado si no cambió.

La respuesta contiene resumen sencillo, detalle técnico desplegable, aplicabilidad, parche/medida, fecha, fuentes y límites. Los archivos locales y la autoría del JSON no se autentican criptográficamente.

Documentación del mecanismo nativo: https://learn.chatgpt.com/docs/developer-commands.

### Componente de Codex instalado

El CLI incluido en la app de escritorio podía encolar mensajes, pero carecía del paquete completo para iniciar el servicio compartido. Se descargó el paquete oficial **0.169.1**, igual que el CLI existente, y se verificó SHA256:

`6fafb4a62e9d784eaeebabd3b1aa2539d48af753693f62800d73884fbf85600e`

El paquete gestionado quedó en el perfil del usuario, dentro de `.codex/packages/app-server-daemon`; su ruta se conserva en `data/codex-runtime.json`. No se modificó el PATH ni se sustituyó la aplicación de escritorio. No se activó control remoto de Codex.

## Inventario y fuentes

El inventario real vive en `data/inventory.js`, fuera de Git (`inventory-file.cjs`). Si no existe, la app muestra `inventory.example.js`, con servidores ficticios e IPs de documentación; las pruebas usan siempre el ejemplo. La ruta del inventario de partida (`inventoryBaseline`) se lee de la configuración.

Por cada paquete el inventario guarda nombre y versión y, desde el 26-11-2026, la época rpm (`epoch=N`) y el paquete fuente deb (`source=nombre`). Los estados de Apache no acreditan el estado de NGINX, PHP ni la seguridad global.

La lista permite buscar, filtrar y mostrar todas las columnas. Las fichas empiezan por seguridad y despliegan todas las secciones disponibles, con pendientes explícitos. La información ampliada aportada mediante JSON se distingue de la instantánea original.

El catálogo admite hasta 5.000 fuentes, lotes de hasta 2.000 URL y 40 filas por página. Las nuevas fuentes intentan descubrir un feed público. Se puede configurar un feed compatible en Editar. Un sitio sin feed/índice legible queda con error; no se declara cobertura automática garantizada de cualquier web.

## Configuración

`config.local.json` (fuera de Git) se crea copiando `config.example.json`. Las rutas son relativas a la raíz del espacio de trabajo (dos carpetas por encima de la app). Sin el archivo se usan valores seguros: ningún servidor autorizado, sin correo y sin confirmación automática.

| Clave | Uso |
| --- | --- |
| `port` | Puerto local (8765). |
| `sshUser`, `maxConcurrentSessions` | Cuenta de inventario y sesiones SSH simultáneas. |
| `approvedHosts` | Únicos servidores a los que se conecta. |
| `excludeIpPrefixes` | Servidores que nunca se revisan por SSH. CIDR (`192.168.0.0/16`, `fd00::/8`) u octetos completos terminados en punto (`192.168.`). Otro formato impide arrancar. |
| `inventoryBaseline`, `queryDir`, `credentialsFile` | Inventario de partida, consultas de inventario y archivo de hosts SSH. |
| `sshPath`, `plinkPath`, `passwordHosts` | Clientes SSH; `passwordHosts` solo para servidores que aún no admiten clave (con huella de host fija). |
| `criticality` | `alta`, `media` o `baja` por servidor (sin valor: `media`). |
| `queryHashes` | Huellas SHA256 de las consultas; las genera `Actualizar-Huellas.ps1`. |
| `notifications` | `windows` (booleano), `email` (`false` o un objeto de correo con `enabled` booleano), `minPriority`. |
| `confirmation.auto` | `true` activa la confirmación automática cada 12 h. Si falta, queda desactivada. |

Validación estricta: `confirmation.auto`, `notifications.windows` y `notifications.email.enabled` solo admiten `true` o `false` sin comillas. Un valor no válido detiene el arranque con un mensaje que dice qué corregir.

## Seguridad de las consultas SSH

- **Consultas fijas con huella.** `verify-readonly.ps1` solo ejecuta consultas cuya SHA256 coincide con `queryHashes`, y solo contra servidores de `approvedHosts` cuyo destino, puerto y usuario coinciden con el inventario. Tras revisar a mano un cambio intencionado en una consulta, ejecuta `Actualizar-Huellas.ps1`. `verify-readonly.ps1 -DryRun` valida un destino sin conectar.
- **Solo lectura.** La excepción del `AGENTS.md` de la bóveda (26-11-2026) cubre las consultas fijas con huella (inventario y `confirmar.sh`) con la cuenta de inventario y sin `sudo`. Quedan excluidas las opciones de KernelCare que modifican parches (`--update`, `--auto-update`, `--unload`).
- **Protección frente a Codex.** `Proteger-Observatorio.ps1` impide al grupo local `CodexSandboxUsers` modificar la app, su configuración y las consultas; solo puede escribir en `data/responses`. `-Quitar` lo deshace (necesario si vuelves a editar la app con Codex).
- En los servidores: `docs/Endurecer-cuenta-inventario.md`.

## Datos, copia y acceso

- Estado: **data/state.json**, con revisión numérica para evitar sobrescribir cambios externos.
- Evidencia de paquetes: **data/evidence/**.
- Inventario real: **data/inventory.js**.
- Prioridades: **data/osv/** (`result.json`, `confirmations.json`, `case-history.json`, `notified.json` y las descargas de OSV, KEV y EPSS).
- Consultas enviadas a Codex: **data/consultas/**; respuestas: **data/responses/**.
- Ruta del CLI gestionado: **data/codex-runtime.json**. Proceso de la app: **data/service.json**.
- Configuración del chat autorizado: **chat-config.json** (fuera de Git; plantilla en **chat-config.example.json**). Estado inicial del programa: **seed-state.json**.

`data/` queda excluido de Git. No hay telemetría añadida por Observatorio. Los permisos de los archivos dependen del equipo y de la carpeta. Exporta copias desde Informes antes de cambiar de equipo, navegador o archivar noticias.

El historial de Git anterior al 27-11-2026 todavía contiene el inventario real (`inventory.js`). Antes de subir el repositorio a GitHub hay que comprimir o reescribir ese historial (ver ADR-0006).

No hay autenticación multiusuario ni publicación en Internet. No expongas el servicio en la red sin diseñar el control de acceso. Las APIs locales exigen host/origen y cabecera propia para modificar datos; no ofrecen un ejecutor de comandos general ni un proxy de direcciones privadas.

La bóveda sigue siendo documentación de origen. Sus notas y la app no se sincronizan automáticamente en ambos sentidos.

## Verificación y mantenimiento

La app no tiene dependencias npm: basta con Node.js. Desde la raíz del espacio de trabajo:

```powershell
node apps/inventario-servidores/check.cjs
node apps/inventario-servidores/check-association.cjs
node apps/inventario-servidores/check-casos.cjs
node apps/inventario-servidores/check-config.cjs
node apps/inventario-servidores/check-confirm.cjs
node apps/inventario-servidores/check-news.cjs
node apps/inventario-servidores/check-osv.cjs
node apps/inventario-servidores/check-partial.cjs
node apps/inventario-servidores/check-specific.cjs
node apps/inventario-servidores/check-storage.cjs
node apps/inventario-servidores/check-triage.cjs
node apps/inventario-servidores/check-version-assessment.cjs
node apps/inventario-servidores/check-version-properties.cjs
node apps/inventario-servidores/check-versions.cjs
```

Las suites prueban con estado temporal, el inventario de ejemplo y ejecutores simulados (DOM simulado, servidor HTTP, recogida, cruce con OSV, casos, confirmación, configuración…). No conectan con servidores ni incorporan datos de prueba al catálogo real. `check.cjs` incluye además la revisión de IPs públicas en archivos versionados.

`node apps/inventario-servidores/collect-now.cjs` ejecuta una pasada real de noticias solo para fuentes pendientes. `--force` fuerza las fuentes habilitadas; úsalo para diagnóstico, no para sondear repetidamente.

## Documentación

- [docs/Despliegue-Plesk.md](docs/Despliegue-Plesk.md): instalar y mantener el servicio en el servidor Plesk.
- [docs/Alta-de-servidores.md](docs/Alta-de-servidores.md): añadir o reparar un servidor vigilado (asistente en el Plesk).
- [docs/decisions/](docs/decisions/README.md): decisiones de arquitectura (ADR).
- [docs/Contrato-casos.md](docs/Contrato-casos.md): API de casos de Prioridades.
- [docs/Endurecer-cuenta-inventario.md](docs/Endurecer-cuenta-inventario.md): restringir la cuenta de inventario en los servidores.
