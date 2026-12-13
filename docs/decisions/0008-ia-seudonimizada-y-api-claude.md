# ADR-0008: Todo lo que sale hacia una IA va seudonimizado; API de Claude preparada

## Status

Accepted

## Date

2026-12-02

## Context

Las consultas con IA salían por tres caminos (copiar al chat, archivo para Codex y, en adelante, API) y en los tres podían viajar en claro nombres de servidor (que son nombres de clientes), hostnames, dominios, IP, la cuenta de acceso y notas libres de la ficha. En el servidor Plesk no hay Codex; se quiere una IA con búsqueda web que resuelva dudas, sin exponer el inventario.

## Decision

- **Un único punto de salida** (`seudonimos.cjs`, en el servidor): el texto para copiar, el archivo para Codex y la petición a la API se generan allí. El navegador ya no monta el texto.
- **Seudónimos estables**: `SRV<id>` (id de la ficha), `SRV<id>-HOST`, `SRV<id>-IP`, `DOM<n>`, `USR<n>`; IP privadas ajenas al inventario → `IP-PRIVADA`. Se aplican a todo el texto, incluida la pregunta escrita a mano. Las URL públicas de fuentes no se tocan.
- **Lista blanca de la ficha**: sistema, kernel, panel, paquetes y versiones, PHP, servicios y puertos (sin IP). Nunca nombre, acceso, hostname, IP, evidencias, observaciones ni notas libres.
- **Restauración** al incorporar la respuesta (Codex, API o pegada a mano, esta última vía `/api/chat/restore`). Cada envío guarda en `data/consultas/<id>.dict.json` (600) solo los seudónimos que salieron; la respuesta se restaura con ellos, así que un cambio posterior del inventario no puede poner otro nombre real. El diccionario nunca sale del servidor.
- Se seudonimiza valor a valor (no el JSON serializado, donde los saltos de línea y tabuladores escapados ocultaban nombres). El alias se tapa aunque tenga 2 caracteres; IPv6 completas.
- Límite de 3 consultas simultáneas a la API; la clave debe ser un archivo normal del usuario del servicio.
- **Modo `ai.mode: "api"`** (`claude-api.cjs`): API Messages de Claude con `fetch` nativo, búsqueda y lectura web del proveedor (`web_search_20260209`, `web_fetch_20260209`, con máximo configurable), `fallbacks: "default"` ante rechazos del filtro, reanudación de `pause_turn`. Clave en `data/claude-api-key` (en el servidor, `/var/lib/observatorio/datos/claude-api-key`) (propietario `observatorio`, `chmod 600`; con permisos abiertos no se usa). Por defecto `claude-opus-5-5`, esfuerzo `high`. Apagado hasta que exista la clave y `ai.enabled` sea `true`.
- La respuesta de la API pasa por el mismo validador que la de Codex (incluidas `assessmentRules`). Las fuentes citadas que no salieron de la búsqueda se marcan «(no consultada en la búsqueda)».

## Alternatives Considered

- **Formato genérico compatible con OpenAI (Chat Completions)**: sin búsqueda web, el modelo solo razona sobre lo enviado y las fuentes pueden salir inventadas o caducadas. Descartado.
- **OpenAI (API Responses) o ambos proveedores**: equivalente en búsqueda, pero duplicaría código, pruebas y revisión. La llamada queda aislada en `claude-api.cjs` para añadirlo si hiciera falta.
- **Recalcular el diccionario al restaurar**: sin archivos extra, pero los números DOM/USR dependen del orden del inventario y un cambio entre envío y respuesta podía restaurar otro cliente (revisión de seguridad del 02-12-2026). Descartado.
- **SDK oficial de Anthropic**: contradice ADR-0001 (sin dependencias npm).

## Consequences

- Un nombre de cliente que no esté en el inventario (escrito a mano en la pregunta) no se puede detectar: el texto libre debe evitarlo.
- Los dominios de los sitios alojados y los nombres de cliente que no son alias no están en el diccionario. Un seudónimo que la IA invente sin haberlo recibido queda tal cual.
- Codex se ejecuta en la carpeta del espacio de trabajo y podría leer `data/`: allí la seudonimización es de buena fe; la API solo recibe lo seudonimizado.
- Coste: tokens y búsquedas de la API por consulta, solo al pulsar «Consultar con IA». Sin envío automático.
- `check-seudonimos.cjs` comprueba que ningún nombre, IP, hostname, dominio ni cuenta del inventario aparece en lo que sale, y simula la API (sin llamadas reales).
