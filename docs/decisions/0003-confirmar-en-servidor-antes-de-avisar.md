# ADR-0003: Confirmar cada hallazgo en el propio servidor antes de avisar

## Status
Accepted

## Date
2026-11-26

Commits be38ad2 (script) y 627ad11 (avisos solo de lo confirmado).

## Context
El cruce con OSV (ADR-0002) usa el inventario, que es una foto de un momento. En la primera pasada muchas alarmas eran falsas: los paquetes ya se habían actualizado después del inventario. Además, la comparación de versiones de Observatorio puede discrepar de la del sistema, una distribución puede parchear la versión antigua sin cambiarle el número, y KernelCare puede parchear el núcleo en caliente.

## Decision
Antes de avisar, cada hallazgo se comprueba en su servidor:

- `confirm.cjs` prepara una línea por paquete (`clave|paquete|versión corregida|CVE,...`; el núcleo en uso como `@kernel`) y luego decide el estado de cada hallazgo.
- `lookup-queries/confirmar.sh` (solo lectura, sin `sudo`) lee la versión instalada con `rpm -q` o `dpkg-query`, la compara con `rpm.vercmp` o `dpkg --compare-versions` del propio sistema, busca los CVE en el registro de cambios del paquete y, si hay KernelCare, lee `kcarectl --uname`.
- `vulns.cjs` lanza `confirm` desde la vista o `autoConfirm` tras cada pasada, cada 12 h por servidor como mucho, en los servidores con pendientes, si `confirmation.auto` es exactamente `true`, y nunca a la vez que una revisión SSH.

Estados: `confirmed` (los dos comparadores dicen que la versión instalada es anterior a la corregida y el registro de cambios no lo contradice), `dismissed` (ya actualizado, desinstalado o elevado por KernelCare), `unconfirmed` (comparadores en conflicto, CVE ya citados en el registro de cambios o KernelCare sin acceso) y `pending`. Los avisos de Windows y correo y los recuentos solo cuentan `confirmed`.

## Alternatives Considered

### Avisar directamente con el inventario
- Pros: inmediato, sin conexiones adicionales.
- Cons: avisos falsos de paquetes ya actualizados; acaban ignorándose.
- Rejected: es lo que falló en la primera pasada.

### Volver a hacer el inventario completo antes de cada aviso
- Pros: datos frescos de todo.
- Cons: consulta mucho más larga y no resuelve los parches sin cambio de versión ni KernelCare.
- Rejected.

## Consequences
- Primera pasada real (627ad11): 44 confirmados, 50 descartados por estar ya actualizados y 1 por revisar.
- Hace falta una conexión SSH más por servidor, con su propia huella (ADR-0004).
- Si cambia la versión corregida de un aviso, la confirmación caduca (`signatureOf`) y el hallazgo vuelve a `pending`.
- Un núcleo sin corrección publicada sigue confirmado aunque haya KernelCare.
- Lo que el script no sabe comprobar queda `unconfirmed` para revisión manual; un sistema sin soporte se da por confirmado porque sale de `/etc/os-release`.
- La confirmación automática viene desactivada por defecto (`config.example.json`).
