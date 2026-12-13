# ADR-0007: Observatorio como servicio en el servidor Plesk de la red local

## Status

Accepted

## Date

2026-11-30

## Context

Observatorio nació como app local de un solo usuario en Windows. Se quiere que corra también de forma permanente en el servidor Plesk de la red local (AlmaLinux), accesible desde el resto de la oficina, sin dominio y sin salir a Internet. La app lanza SSH contra los servidores vigilados y guarda el inventario, así que el despliegue no puede ampliar el alcance de lectura ni escritura fijado en `AGENTS.md` (excepción del 2026-11-30).

## Decision

- **Red.** Sin dominio ni proxy: la app sirve HTTPS propio con certificado autofirmado y el cortafuegos solo admite `192.0.2.0/24`.
- **Ejecutor SSH en Node** (`ssh-runner.cjs`) en lugar de `verify-readonly.ps1`, con las mismas garantías (consultas fijas con huella, solo lectura). En Windows el valor por defecto sigue siendo `powershell` hasta que el usuario valide el ejecutor Node y cambie `ssh.executor` a `node`; en Linux es `node`.
- **Servicio systemd** con usuario sin privilegios, que solo escribe en `/var/lib/observatorio/datos`.
- **Acceso con contraseña común** (hash scrypt), cookie `__Host-` de 12 h y 5 intentos por minuto.
- **Clave SSH de inventario reutilizada** de la del PC (riesgo aceptado: ver Consequences).
- **Sin IA ni notas de la bóveda en el servidor.** La IA queda desactivada y los informes no leen la bóveda.
- **Instalación y actualización.** `deploy/instalar.sh` instala; una tarea programada de Plesk lanza `deploy/actualizar.sh`, que prueba la versión nueva y vuelve a la anterior si falla.
- **Escrituras acotadas** a la excepción de `AGENTS.md` del 2026-11-30. Los servidores vigilados siguen siendo de solo lectura.

## Alternatives Considered

### Passenger (Node de Plesk)

- Pros: integrado en la interfaz de Plesk.
- Cons: Passenger duerme las apps inactivas y puede duplicar procesos, y esta app tiene planificadores internos (inventario nocturno, confirmación cada 12 h) que deben correr siempre y una sola vez.
- Rejected.

### Proxy inverso de Plesk con dominio

- Pros: certificado de confianza.
- Cons: exige dominio y tocar la configuración de Plesk, fuera del alcance autorizado.
- Rejected.

### Usuarios individuales con roles

- Pros: trazabilidad por persona.
- Cons: más superficie y gestión para un equipo pequeño.
- Rejected: contraseña común, revisable más adelante.

### Mantener solo el `.ps1`

- Pros: ya validado.
- Cons: no existe PowerShell 7 en el servidor.
- Rejected.

## Consequences

- La clave de inventario existe ahora en dos equipos: quien comprometa el servidor Plesk puede leer los servidores vigilados. Se acepta por ser de solo lectura y estar restringida por la cuenta de inventario (`docs/Endurecer-cuenta-inventario.md`).
- El cierre de sesión solo borra la sesión en memoria: tras reiniciar, una sesión cerrada vuelve a valer hasta que caduque (12 h como máximo).
- El navegador avisa del certificado autofirmado hasta que se importe. Hay que renovarlo a mano a los 825 días.
- Dos ejecutores SSH conviven en Windows hasta la validación; `check-executor.cjs` prueba su paridad.
- Procedimientos: `docs/Despliegue-Plesk.md`.
