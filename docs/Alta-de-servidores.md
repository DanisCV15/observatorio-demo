# Alta de servidores en Observatorio

Cómo añadir un servidor nuevo para que Observatorio lo vigile, o reparar uno que falla con
`config` («Destino fuera de los remotos autorizados», «El destino o usuario no coinciden…»).
Se hace en el **servidor Plesk** donde corre el servicio, como root.

## Qué tiene que coincidir

Antes de conectar, `ssh-runner.cjs` exige que el servidor esté igual en 4 sitios:

| Sitio | Archivo en el Plesk |
| --- | --- |
| Inventario base (alias, IP, puerto) y ficha de la interfaz | `/var/lib/observatorio/espacio/outputs/inventario-seguridad-…/inventario-seguridad.json` y `/var/lib/observatorio/datos/inventory.js` |
| Autorización y criticidad | `approvedHosts` y `criticality` (por IP) de `/opt/observatorio/config.local.json` |
| Bloque `Host <alias>` (HostName, Port, `User inventario_ro`, IdentityFile) | `/var/lib/observatorio/.ssh/ssh_config` |
| Huella del servidor | `/var/lib/observatorio/.ssh/known_hosts` |

El asistente rellena o corrige los cuatro. Lo único que no puede hacer es preparar el servidor nuevo.

## 1. En el servidor nuevo (una vez, como su administrador)

1. Cuenta `inventario_ro` de solo lectura: `docs/Endurecer-cuenta-inventario.md`.
2. Clave del servicio en `~inventario_ro/.ssh/authorized_keys`. Para obtenerla, en el Plesk:

   ```bash
   ssh-keygen -y -f /var/lib/observatorio/.ssh/id_inventario
   ```

3. Copia su clave de host para el paso siguiente:

   ```bash
   cat /etc/ssh/ssh_host_ed25519_key.pub
   ```

   Sale una línea `ssh-ed25519 AAAA… root@…`. Al copiarla del propio servidor ya está verificada.

## 2. En el Plesk: el asistente

```bash
/opt/observatorio/deploy/alta-servidor.sh
```

Pregunta, por orden:

| Pregunta | Ejemplo | Nota |
| --- | --- | --- |
| Alias | `cloud12-reina` | Sin espacios. Si ya existe, solo completa lo que falte. |
| IP, puerto, sistema, criticidad | `203.0.113.7`, `22`, `AlmaLinux 9.6`, `alta` | Solo si el alias es nuevo. |
| Clave del host | la línea del paso 1.3 | Muestra su huella `SHA256:…`. Intro si ya estaba en `known_hosts`. |

Después enseña el plan y pide confirmación. Al aplicar:

- guarda una copia de cada archivo que cambia (`<archivo>.antes-alta-<fecha>`) y escribe en el
  mismo archivo, conservando propietario y permisos;
- comprueba los 4 sitios y prueba la conexión como el usuario `observatorio` (solo ejecuta `true`
  en el servidor remoto);
- si todo sale bien, ofrece reiniciar `observatorio`.

Por último, en el panel: **Revisar servidores por SSH → el servidor** (revisión completa).

## Sin preguntas (para copiar y pegar)

```bash
cd /opt/observatorio
N=/opt/plesk/node/22/bin/node
$N tools/anadir-servidor.cjs alta --alias web7 --ip 203.0.113.7 --so "AlmaLinux 9.6" \
   --clave-host "ssh-ed25519 AAAA…"              # plan, sin escribir
$N tools/anadir-servidor.cjs alta --alias web7 --ip 203.0.113.7 --so "AlmaLinux 9.6" \
   --clave-host "ssh-ed25519 AAAA…" --aplicar
systemctl restart observatorio
```

Opcionales: `--puerto 2222`, `--criticidad media`. Para un servidor que ya existe basta
`alta --alias <alias> [--clave-host …]`.

## Otras órdenes

| Orden | Para qué |
| --- | --- |
| `comprobar <alias>` | Ver qué falta en los 4 sitios, sin cambiar nada. |
| `renombrar --de "<alias>" --a <alias>` | Corregir un alias (p. ej. con espacios). Después, `alta --alias <nuevo>` para el bloque Host. |
| `usar-clave <alias>` | Quitarlo de `passwordHosts` cuando ya entra con clave (`alta` también lo hace). |

Todas muestran el plan sin `--aplicar`.

## Si la prueba de conexión falla

| Mensaje | Arreglo |
| --- | --- |
| la clave del servicio no está en authorized_keys… | Paso 1.2 en el servidor nuevo, o su `from=` no admite la IP pública de la oficina. |
| la huella de known_hosts no corresponde… | Vuelve a copiar `ssh_host_ed25519_key.pub` del servidor y repite `alta` con `--clave-host`. Borra a mano la línea vieja. |
| no hay red hasta el servidor… | Cortafuegos del servidor nuevo o del proveedor. |

## Vuelta atrás

Copia cada `*.antes-alta-<fecha>` sobre su archivo (`cp -p`) y `systemctl restart observatorio`.

## Límites

- `alta` y el asistente solo funcionan en Linux y se niegan si el archivo SSH es `credenciales.txt`
  (el del PC, que lleva contraseñas y edita el usuario). En el PC usa `comprobar`, `anadir`,
  `renombrar` y `usar-clave`, y edita `credenciales.txt` a mano.
- No acepta huellas sin verificar: nunca ejecuta `ssh-keyscan` por su cuenta.
- No quita servidores. Para retirar uno: borra su bloque Host, su IP de `approvedHosts` y su entrada
  del inventario base e `inventory.js`, con copia previa.
