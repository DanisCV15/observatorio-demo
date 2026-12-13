# ADR-0004: Solo consultas SSH fijas, de solo lectura, con huella SHA256 y datos validados por patrón

## Status
Accepted

## Date
2026-11-26

Commit f95819b (huellas) y be38ad2 (modo de confirmación con datos validados).

## Context
Observatorio se conecta por SSH a servidores de clientes con una cuenta de inventario. Las normas de la bóveda (`boveda/AGENTS.md`) prohíben escribir o modificar nada en los servidores, ejecutar scripts o instalar herramientas. Además, la app maneja texto no fiable (noticias, respuestas de Codex) que nunca debe acabar en un comando remoto. Para Observatorio hay una excepción expresa:

> Excepción autorizada por el usuario (2026-11-26): Observatorio puede ejecutar sus consultas fijas con huella registrada (inventario y `lookup-queries/confirmar.sh`) con la cuenta de inventario y sin `sudo`. Solo admiten comandos estrictamente de lectura: consulta de paquetes (`rpm -q`, `dpkg-query`), comparación de versiones, lectura de registros de cambios y `kcarectl --uname`/`--patch-info`. Quedan excluidas las opciones que modifican parches (`--update`, `--auto-update`, `--unload`).

## Decision
`verify-readonly.ps1` es el único punto que lanza SSH:

- `Read-ApprovedQuery` solo lee una consulta si su SHA256 coincide con `queryHashes` de `config.local.json`; si no hay huella o no coincide, no se ejecuta. `Actualizar-Huellas.ps1` recalcula las huellas tras revisar a mano un cambio.
- Consultas admitidas: la de inventario (`consulta-lectura.txt` y `complemento-paquetes.txt`), una lista cerrada de búsquedas en `lookup-queries/` (modo `specific`) y `lookup-queries/confirmar.sh` (modo `confirm`).
- En modo `confirm` solo se insertan en la plantilla líneas que cumplen `$linePattern`: clave numérica, nombre de paquete o `@kernel`, versión y hasta 60 CVE, sin espacios, comillas ni caracteres de shell; como mucho 400 líneas.
- El destino debe estar en `approvedHosts` y coincidir en IP, puerto y usuario con el inventario; SSH con `BatchMode` y `StrictHostKeyChecking=yes`.
- `confirmar.sh` solo usa comandos de lectura: `rpm -q`, `rpm --eval` con `rpm.vercmp`, `dpkg-query`, `dpkg --compare-versions`, lectura de registros de cambios y `kcarectl --uname`. No usa `--patch-info` (permitido) ni `--update`, `--auto-update` o `--unload` (excluidos).

## Alternatives Considered

### Comandos construidos a la carta según el hallazgo
- Pros: flexibles.
- Cons: cualquier dato (nombre de paquete, texto de una noticia) podría inyectar órdenes; no hay forma de revisar de antemano lo que se ejecuta.
- Rejected.

### Agente o script instalado en cada servidor
- Pros: sin enviar el script en cada conexión.
- Cons: exige instalar y escribir en los servidores, algo prohibido.
- Rejected.

## Consequences
- Cualquier cambio en una consulta, aunque sea de un carácter, la bloquea hasta registrar su huella nueva: hay que revisarla y ejecutar `Actualizar-Huellas.ps1`.
- Un comando nuevo en `confirmar.sh` que no encaje en la excepción exige otra autorización del usuario en `AGENTS.md`.
- `verify-readonly.ps1 -DryRun` permite validar destino, configuración y huellas sin conectar.
- La huella protege frente a cambios del archivo, no frente a lo que haga un comando de lectura en el servidor (registros de acceso, por ejemplo).
