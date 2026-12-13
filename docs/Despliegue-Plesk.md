# Runbook: despliegue de Observatorio en el servidor Plesk

**Responsable:** el usuario (dueño de la app) o el administrador del servidor · **Frecuencia:** instalación una vez; actualización bajo demanda
**Última actualización:** 2026-11-30 · **Contrastado con:** `deploy/instalar.sh`, `deploy/actualizar.sh`, `deploy/observatorio.service`, `deploy/migrar-datos.cjs`, `tools/exportar-ssh.cjs` y `config.server.example.json` a esa fecha. Aún no se ha ejecutado en el servidor: lo que depende de la interfaz de Plesk lleva la marca **«sin verificar»**.

## Propósito

Instalar, actualizar, comprobar, deshacer y retirar Observatorio en el servidor Plesk de la red local
(`192.0.2.10`, AlmaLinux 9, Plesk Obsidian 18). La app corre como servicio systemd con un usuario sin
privilegios, escucha en `https://192.0.2.10:8765` con un certificado autofirmado propio y el
cortafuegos solo deja entrar a `192.0.2.0/24`. No usa dominio, proxy ni la extensión Git de Plesk.

> **Alcance autorizado (AGENTS.md de la bóveda, excepción del 2026-11-30).** En este servidor solo se
> escribe en: el usuario de sistema `observatorio` (sin privilegios ni shell), `/opt/observatorio`,
> `/var/lib/observatorio`, la unidad `/etc/systemd/system/observatorio.service`, la regla de cortafuegos
> del puerto 8765 limitada a la red local, la tarea programada «Actualizar Observatorio» (Node.js: se usa el 22 de Plesk,
> `/opt/plesk/node/22`; no se instala ni cambia el del sistema). Nada en la carpeta personal de root ni en carpetas temporales del sistema: todo lo que se sube
> va directamente a su sitio dentro de esas dos carpetas. **No** se tocan sitios, dominios, correo, bases
> de datos ni otra configuración de Plesk, ni otros servidores. Los 17 servidores vigilados siguen siendo
> de **solo lectura**: este procedimiento no cambia nada en ellos.

Las órdenes del servidor se ejecutan **como root** en una consola SSH del servidor Plesk. Las del PC, en
PowerShell desde la carpeta de la app
(`C:\ruta\observatorio`). `<ALIAS>` es el alias de un
servidor del inventario; aquí no se escriben alias reales ni credenciales.

## Qué queda en el servidor

| Ruta                                       | Propietario y permisos                 | Contenido                                                                                                                                              |
| ------------------------------------------ | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/opt/observatorio`                        | `root:root` 755                        | Código (clon del repositorio privado). El servicio no puede escribir aquí.                                                                             |
| `/opt/observatorio/.deploy/`               | `root:root` 700; archivos 600          | Acceso de solo lectura a GitHub (`id_deploy` y su `known_hosts`, o `git-credentials`) y `actualizar.sh` (700), la copia fija que ejecuta la tarea programada. Fuera de Git (`.git/info/exclude`).                              |
| `/opt/observatorio/config.local.json`      | `root:observatorio` 640                | Configuración (hash de la contraseña del panel, `approvedHosts`, `queryHashes`). Fuera de Git.                                                         |
| `/opt/observatorio/data`                   | enlace → `/var/lib/observatorio/datos` | Donde la app guarda su estado.                                                                                                                         |
| `/var/lib/observatorio`                    | `root:observatorio` 750                | HOME del usuario `observatorio`.                                                                                                                       |
| `/var/lib/observatorio/datos/`             | `observatorio` 700                     | **Lo único que puede escribir el servicio** (`ReadWritePaths`): `state.json`, `osv/`, `consultas/`, `session-secret`, `inventory.js`, `smtp-password`. |
| `/var/lib/observatorio/.ssh/`              | `root:observatorio` 750; archivos 640  | `id_inventario` (tu clave actual de la cuenta de inventario), `ssh_config`, `known_hosts`. Solo lectura para el servicio.                              |
| `/var/lib/observatorio/tls/`               | `root:observatorio` 750                | `observatorio.crt` (644) y `observatorio.key` (640), autofirmados, 825 días.                                                                           |
| `/var/lib/observatorio/espacio/`           | `root:observatorio` 750                | `workspaceRoot`: inventario base y consultas fijas (`inventoryBaseline`, `queryDir`).                                                                  |
| `/var/lib/observatorio/tmp/`               | `root:observatorio` 750                | Carpetas temporales de las pruebas de `actualizar.sh` (se borran al terminar).                                                                         |
| `/var/lib/observatorio/.actualizar.lock`   | `root`                                 | Cerrojo de `actualizar.sh`.                                                                                                                            |
| `/etc/systemd/system/observatorio.service` | `root` 644                             | Copia de `deploy/observatorio.service`.                                                                                                                |
| firewalld                                  | —                                      | `rule family=ipv4 source address=192.0.2.0/24 port port=8765 protocol=tcp accept`                                                                    |

## Requisitos previos

- [ ] **Nada que hacer en los 17 servidores.** Se reutiliza la clave SSH que ya usa el PC con la cuenta
      de inventario. Consecuencia aceptada (diseño, 2026-11-30): si el servidor Plesk se compromete, hay
      que revocar esa clave en los 17 servidores y deja de valer también la del PC. Si
      `authorized_keys` usa `from=`, el servidor Plesk sale a internet por la misma IP pública de la
      oficina que el PC; se comprueba en el paso 10 con un ensayo y una revisión parcial.
- [ ] La clave privada **no tiene frase de paso** (el ejecutor usa `BatchMode=yes`, igual que en el PC).
- [ ] Consola de root en el servidor Plesk (SSH a `192.0.2.10`), y `ssh`/`scp` en el PC (OpenSSH de
      Windows).
- [ ] `git`, `openssl`, `curl` y `firewalld` presentes y activos en el servidor (el script lo comprueba;
      no los instala). Node.js 22 de Plesk en `/opt/plesk/node/22` (extensión Node.js; el script no instala Node).
- [ ] Acceso de solo lectura al repositorio privado `DanisCV15/observatorio` (paso 1).
- [ ] En el PC: Node.js, la app al día y `config.local.json` con `approvedHosts` y `credentialsFile`.
- [ ] Ventana tranquila: la instalación no reinicia nada de Plesk, pero conviene avisar al administrador.

## Procedimiento de instalación

### Paso 1: acceso de solo lectura al repositorio privado (servidor)

El repositorio es privado. Elige **una** de las dos opciones. El secreto queda en
`/opt/observatorio/.deploy/` (root, 700), nunca dentro del repositorio, y no se toca la configuración SSH
de root.

```bash
install -d -o root -g root -m 755 /opt/observatorio
install -d -o root -g root -m 700 /opt/observatorio/.deploy
```

**Opción A: clave de despliegue de GitHub (recomendada, solo lectura y solo para este repositorio).**

```bash
ssh-keygen -t ed25519 -N '' -C 'observatorio-plesk-deploy' -f /opt/observatorio/.deploy/id_deploy
cat /opt/observatorio/.deploy/id_deploy.pub
ssh-keyscan -t ed25519 github.com > /opt/observatorio/.deploy/known_hosts
ssh-keygen -lf /opt/observatorio/.deploy/known_hosts
```

Esta clave es **solo para leer el repositorio en GitHub**; no tiene nada que ver con la cuenta de
inventario. En GitHub: repositorio → _Settings → Deploy keys → Add deploy key_, pega la clave pública y
deja **sin marcar** «Allow write access».

**Esperado:** la huella de la última orden coincide con la que publica GitHub para ed25519 en su
documentación («GitHub's SSH key fingerprints»): **compruébala allí**, no la copies de esta guía. Si no
coincide, borra `/opt/observatorio/.deploy/known_hosts` y no sigas.

El instalador lo detecta solo: con `id_deploy` usa `git@github.com:DanisCV15/observatorio-demo.git` y
`core.sshCommand` con `-i "/opt/observatorio/.deploy/id_deploy"`,
`UserKnownHostsFile="/opt/observatorio/.deploy/known_hosts"`, `StrictHostKeyChecking=yes` e
`IdentitiesOnly=yes`.

**Opción B: token de acceso fino (fine-grained) de solo lectura.** En GitHub: _Settings → Developer
settings → Fine-grained tokens_, solo el repositorio `DanisCV15/observatorio`, permiso _Contents:
Read-only_ y caducidad corta. En el servidor:

```bash
install -m 600 /dev/null /opt/observatorio/.deploy/git-credentials
read -rs TOKEN && printf 'https://x-access-token:%s@github.com\n' "$TOKEN" > /opt/observatorio/.deploy/git-credentials; unset TOKEN
ls -l /opt/observatorio/.deploy/git-credentials
```

**Esperado:** `-rw------- 1 root root …`. El instalador lo detecta y lo usa como `credential.helper` del
repositorio; el token no se escribe en `.git/config`.

**Si falla:** sin acceso al repositorio el paso 3 se detiene en `git fetch` con `Repository not found` o
`Permission denied (publickey)`; revisa la clave o el token, borra `/opt/observatorio/.git` y repite.

### Paso 2: ensayo del instalador sin copiarlo al servidor (PC)

El instalador está en el repositorio, que aún no está en el servidor. Se envía por la propia conexión SSH
(`bash -s`), sin dejar ningún archivo. PowerShell no admite `<`, así que se usa `cmd /c`:

```powershell
cmd /c "ssh root@192.0.2.10 bash -s -- --dry-run < deploy\instalar.sh"
```

**Esperado:** `Modo simulación (--dry-run): no se cambia nada.`, `AlmaLinux 9.x`, una línea
`[simulación] …` por cada cambio (`useradd …`,
`install -d …`, `git init …`, `git fetch …`, `openssl req …`), el aviso de los archivos SSH que faltan, y
al final `Simulación terminada; no se ha cambiado nada.`

**Si falla:**

| Mensaje                                            | Qué hacer                                                                                       |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `Sistema no previsto`                              | No es AlmaLinux 9: no sigas.                                                                    |
| `No está /opt/plesk/node/22/bin/node`               | Falta Node 22 en Plesk: instálalo desde la extensión Node.js de Plesk (decide con el administrador). |
| `Falta la orden …`                                 | Pide al administrador que la instale; el script no lo hace.                                     |
| `El usuario observatorio ya existe con el shell …` | Alguien creó ese usuario con otro uso: no sigas, revísalo.                                      |
| `… tiene archivos además de .deploy …`             | `/opt/observatorio` ya tenía algo: revísalo a mano.                                             |

### Paso 3: primera ejecución real (PC)

```powershell
cmd /c "ssh root@192.0.2.10 bash -s -- < deploy\instalar.sh"
```

**Esperado:** comprueba el Node 22 de Plesk, crea el usuario y las carpetas, clona en `/opt/observatorio`
(`git init` + `fetch` + `checkout`, conservando `.deploy`), crea `config.local.json` desde la plantilla y
el certificado, y se **detiene** en «Acceso SSH» con `DETENIDO: Faltan los archivos de acceso SSH…` y las
instrucciones. Es lo normal: aún no has copiado la clave. Desde aquí el instalador ya está en el servidor:
`/opt/observatorio/deploy/instalar.sh`.

**Si falla en el certificado:** `DETENIDO: openssl no ha podido crear el certificado` con el mensaje de
openssl encima; no queda ningún certificado a medias. Corrige la causa y repite.

### Paso 4: acceso SSH de la cuenta de inventario (PC → servidor)

1. En el PC, genera `ssh_config` (solo alias autorizados, rutas de Linux, sin contraseñas ni servidores
   que entran con contraseña, tampoco por otro alias con su IP) y `known_hosts` (solo las entradas de
   esas IP y puertos, también las cifradas `|1|…`). Nunca se copia `credenciales.txt`.

   ```powershell
   node tools\exportar-ssh.cjs --salida "$env:USERPROFILE\observatorio-ssh"
   ```

   **Esperado:** solo recuentos, por ejemplo `ssh_config: 17 bloque(s) Host exportados; N descartado(s) …`
   y `known_hosts: M línea(s) exportadas.` Si sale `AVISO: K servidor(es) exportados no tienen entrada
en known_hosts`, esos fallarán con `host_key` desde el servidor hasta añadir su huella verificada por
   un canal de confianza (igual que en el PC; nunca se acepta automáticamente).
   Por defecto lee `%USERPROFILE%\.ssh\known_hosts`; otro archivo con `--known-hosts <archivo>`.
   Si la carpeta de salida ya tiene esos archivos, se niega a sobrescribirlos: usa una nueva.

2. Copia los dos archivos y **tu clave privada actual** de la cuenta de inventario (la del `IdentityFile`
   de tu configuración SSH del PC) **directamente a su sitio**:

   ```powershell
   scp "<ruta de tu clave privada>" root@192.0.2.10:/var/lib/observatorio/.ssh/id_inventario
   scp "$env:USERPROFILE\observatorio-ssh\ssh_config" "$env:USERPROFILE\observatorio-ssh\known_hosts" root@192.0.2.10:/var/lib/observatorio/.ssh/
   ```

   La carpeta `.ssh` es de root con grupo `observatorio` (750) y `/var/lib/observatorio` es 750, así que
   solo root y el servicio pueden llegar a los archivos. El servicio solo los lee: root nunca escribe en
   una carpeta del servicio (podría seguir un enlace simbólico dejado por este).

3. En el servidor, propietario y permisos:

   ```bash
   chown root:observatorio /var/lib/observatorio/.ssh/id_inventario /var/lib/observatorio/.ssh/ssh_config /var/lib/observatorio/.ssh/known_hosts
   chmod 640 /var/lib/observatorio/.ssh/id_inventario /var/lib/observatorio/.ssh/ssh_config /var/lib/observatorio/.ssh/known_hosts
   ls -la /var/lib/observatorio/.ssh/
   ```

   **Esperado:** tres archivos `-rw-r----- 1 root observatorio`. OpenSSH acepta esa clave para el usuario
   `observatorio` porque no es su dueño; se confirma con el ensayo del paso 10.

4. En el PC, borra la carpeta exportada: `Remove-Item -Recurse "$env:USERPROFILE\observatorio-ssh"`.

### Paso 5: espacio de trabajo, datos e inventario (PC → servidor)

1. **Inventario base y consultas fijas.** De la carpeta `outputs\inventario-seguridad-AAAA-MM-DD` del PC
   (la de `inventoryBaseline` y `queryDir`) copia solo `inventario-seguridad.json`,
   `consulta-lectura.txt` y `complemento-paquetes.txt`, directamente al espacio de trabajo:

   ```powershell
   ssh root@192.0.2.10 "install -d -o root -g observatorio -m 750 /var/lib/observatorio/espacio/outputs /var/lib/observatorio/espacio/outputs/inventario-seguridad-AAAA-MM-DD"
   scp <carpeta>\inventario-seguridad.json <carpeta>\consulta-lectura.txt <carpeta>\complemento-paquetes.txt root@192.0.2.10:/var/lib/observatorio/espacio/outputs/inventario-seguridad-AAAA-MM-DD/
   ```

   ```bash
   D=/var/lib/observatorio/espacio/outputs/inventario-seguridad-AAAA-MM-DD
   chown root:observatorio "$D"/* && chmod 640 "$D"/*
   ```

2. **Estado del PC** (para no repetir avisos ni casos ya conocidos). En el PC:

   ```powershell
   node deploy\migrar-datos.cjs --origen data --destino "$env:USERPROFILE\observatorio-migracion"
   Copy-Item data\inventory.js "$env:USERPROFILE\observatorio-migracion\inventory.js"
   scp -r "$env:USERPROFILE\observatorio-migracion" root@192.0.2.10:/var/lib/observatorio/migracion
   ```

   `migrar-datos.cjs` copia solo `state.json`, `osv/case-history.json`, `osv/confirmations.json`,
   `osv/notified.json` y `consultas/` (nunca `*.dpapi`, `session-secret` ni registros) y no sobrescribe
   nada. `data\inventory.js` (fichas de servidores de la interfaz) se añade aparte: sin él, el panel
   muestra el inventario de ejemplo.

   En el servidor (en la primera instalación el servicio aún no está en marcha; si lo está, páralo antes
   con `systemctl stop observatorio`):

   ```bash
   M=/var/lib/observatorio/migracion
   chgrp -R observatorio "$M" && chmod -R g+rX,o-rwx "$M"
   cd / && runuser -u observatorio -- cp -rn -P "$M"/. /var/lib/observatorio/datos/
   runuser -u observatorio -- chmod -R go-rwx /var/lib/observatorio/datos
   rm -r "$M"
   ```

   La copia la hace el usuario `observatorio`, no root: root solo toca su propia carpeta de subida
   (`/var/lib/observatorio/migracion`), nunca `datos`. `cp -n` no pisa nada que ya exista en el servidor.
   En el PC, borra la carpeta de migración.

3. **Desactiva en Windows** lo que pasa a hacer el servidor (decisión del 2026-11-30): en el
   `config.local.json` del PC, `"confirmation": { "auto": false }`, correo apagado
   (`"email": false`) y `schedule.fullInventory` sin activar.

### Paso 6: configuración del servidor

Edita `/opt/observatorio/config.local.json` (creada desde `config.server.example.json`) y copia del PC
`approvedHosts`, `criticality`, `excludeIpPrefixes` y `sshUser`. Ajusta `inventoryBaseline` y `queryDir`
a la carpeta del paso 5 (relativas a `workspaceRoot`, `/var/lib/observatorio/espacio`). **No** copies
`passwordHosts` ni rutas de Windows: el servidor que entra con contraseña queda fuera y la app no arranca
con rutas `C:\…`.

```bash
cp -p /opt/observatorio/config.local.json /opt/observatorio/config.local.json.bak
vi /opt/observatorio/config.local.json
```

Contraseña común del panel (la pide dos veces, guarda solo el hash):

```bash
/opt/plesk/node/22/bin/node /opt/observatorio/tools/fijar-contrasena.cjs
```

Huellas de las consultas fijas (solo tras revisar las consultas copiadas):

```bash
/opt/plesk/node/22/bin/node /opt/observatorio/tools/actualizar-huellas.cjs
```

Correo de avisos (opcional): añade en `notifications` el objeto `email` con `"enabled": true`, `host`,
`port`, `security`, `user`, `from`, `to` y `"passwordFile": "/var/lib/observatorio/datos/smtp-password"`,
y guarda la contraseña **como usuario observatorio** para que el archivo sea suyo y 600:

```bash
cd / && runuser -u observatorio -- /opt/plesk/node/22/bin/node /opt/observatorio/tools/fijar-correo.cjs --file /var/lib/observatorio/datos/smtp-password
```

API de Claude para Consultas con IA (opcional, solo cuando se decida activarla; ADR-0008). Pon en `ai` `"enabled": true` y `"mode": "api"`, y guarda la clave **como usuario observatorio**, sin que quede en el historial (la pide sin mostrarla):

```bash
cd / && runuser -u observatorio -- sh -c 'umask 077; printf "Clave: "; stty -echo; read -r K; stty echo; echo; printf %s "$K" > /var/lib/observatorio/datos/claude-api-key'
```

**Esperado:** `ls -l /var/lib/observatorio/datos/claude-api-key` → `-rw------- 1 observatorio`. Con otros permisos la app no la usa. Lo que se envía a la API va seudonimizado (SRV01, DOM01…). Para desactivarla: `"enabled": false` o borrar el archivo.

Las herramientas ejecutadas como root reescriben `config.local.json` y pierden el grupo; restáuralo
**siempre** después:

```bash
chown root:observatorio /opt/observatorio/config.local.json && chmod 640 /opt/observatorio/config.local.json
```

**Esperado:** `ls -l /opt/observatorio/config.local.json` → `-rw-r----- 1 root observatorio`.
(Volver a ejecutar `instalar.sh` también lo corrige.)

### Paso 7: segunda ejecución del instalador (servidor)

```bash
/opt/observatorio/deploy/instalar.sh
```

**Esperado:** todo lo anterior «ya existe», `Acceso SSH … Correcto`, instala y habilita
`observatorio.service`, añade la regla de cortafuegos (o explica el paso 8), valida la configuración como
usuario `observatorio` y termina con `En marcha: {"app":"observatorio","version":4,"auth":true}`.

**Si falla:**

| Mensaje                                    | Qué hacer                                                        |
| ------------------------------------------ | ---------------------------------------------------------------- |
| `Falta la contraseña del panel`            | Paso 6, `fijar-contrasena.cjs`.                                  |
| `config.local.json no es válida` + mensaje | Corrige el campo indicado (p. ej. ruta de Windows) y repite.     |
| `AVISO: inventoryBaseline no existe…`      | Revisa las rutas de los pasos 5 y 6.                             |
| `firewalld no está activo`                 | No se activa desde aquí: consulta al administrador.              |
| `Observatorio no responde en /api/health`  | `journalctl -u observatorio -n 50 --no-pager` (ver «Problemas»). |

### Paso 8: cortafuegos desde Plesk (solo si el instalador lo indica)

Si existe la extensión Cortafuegos de Plesk, el instalador **no** añade la regla por consola (Plesk podría
borrarla al aplicar sus reglas) y lo avisa. Añádela en Plesk: **Herramientas y configuración →
Cortafuegos → Añadir regla personalizada**: nombre «Observatorio», dirección entrante, acción
**Permitir**, puerto **8765/TCP**, origen **192.0.2.0/24**; guarda y **Aplicar cambios**. **Sin
verificar** (textos de la interfaz).

Si el administrador confirma que esa extensión no gestiona firewalld, repite con
`/opt/observatorio/deploy/instalar.sh --cortafuegos-cli`.

En el servidor Plesk de la oficina (verificado el 2026-12-01) la extensión está instalada pero **desactivada**:
la regla se añadió con `--cortafuegos-cli`. Si algún día se activa el cortafuegos de Plesk, aplicará sus
propias reglas y probablemente borrará esta: créala entonces también en Plesk como se indica arriba.

**Esperado (consola):**

```bash
firewall-cmd --get-active-zones
Z=<zona de la interfaz con 192.0.2.10>
firewall-cmd --permanent --zone="$Z" --get-target
firewall-cmd --zone="$Z" --list-rich-rules
firewall-cmd --zone="$Z" --list-ports
```

El objetivo de la zona **no** debe ser `ACCEPT` (el instalador se detiene si lo es). Si Plesk crea la regla
en otra zona distinta de la de la interfaz, no se aplica: revísalo con el administrador. Las dos últimas
órdenes: la primera muestra la regla de `192.0.2.0/24` y el puerto 8765 (por consola, exactamente
`rule family="ipv4" source address="192.0.2.0/24" port port="8765" protocol="tcp" accept`); la segunda
**no** debe mostrar `8765/tcp` (eso lo abriría a todos).

### Paso 9: tarea programada «Actualizar Observatorio» (Plesk)

**Herramientas y configuración → Tareas programadas (cron) → Añadir tarea** (**sin verificar**):

- Tipo de tarea: **Ejecutar un comando**.
- Comando: `/opt/observatorio/.deploy/actualizar.sh` (copia fija, solo root, que instala `instalar.sh`; **no**
  la del repositorio, para que un push a la rama no se ejecute como root sin revisarlo)
- Usuario del sistema: **root**.
- Sin repetición: desmarca **Activo** (o la opción equivalente) para que no se ejecute sola; se lanza con
  **Ejecutar ahora**.
- Descripción: «Actualizar Observatorio». Notificaciones: solo en caso de error.

**Esperado con «Ejecutar ahora»:** `Ya está al día (commit …)` y `El servicio responde.`

> **Cuándo lanzarla.** Si hay cambios, la actualización **reinicia el servicio y corta cualquier revisión
> SSH en curso** (queda marcada como interrumpida y hay que repetirla). Lánzala cuando nadie esté
> revisando desde el panel y **lejos de las 03:00** (hora de Madrid), cuando corre el inventario total
> programado.

Qué hace `actualizar.sh`: toma la **rama actual** del repositorio (`main` tras instalar), `git fetch`,
guarda el commit actual, comprueba que el nuevo **desciende** de él (un historial reescrito por push
forzado no se aplica), `git reset --hard origin/<rama>` y `npm test` como `observatorio` (HOME y
temporales en `/var/lib/observatorio/tmp`, con `OBSERVATORIO_SKIP_REAL_DATA=1` para que las pruebas no
lean los datos reales). Si fallan, vuelve al commit guardado y termina con error **sin reiniciar**. Si
pasan, reinicia y comprueba `/api/health`; si no responde, vuelve al commit anterior y reinicia otra vez.
Ante cualquier fallo inesperado tras el `reset`, también vuelve al commit guardado. Si hay archivos del
código modificados en el servidor, no actualiza y los lista. Si cambia `deploy/observatorio.service`,
avisa para repetir `instalar.sh`; igual si cambia `deploy/actualizar.sh` (revisa el diff antes: repetir
`instalar.sh` renueva la copia fija que ejecuta root). Las pruebas no están aisladas de la red; no la necesitan.

### Paso 10: comprobación

```bash
systemctl status observatorio --no-pager
curl -fsS --cacert /var/lib/observatorio/tls/observatorio.crt https://192.0.2.10:8765/api/health
journalctl -u observatorio -n 20 --no-pager
```

**Esperado:** `active (running)`; `{"app":"observatorio","version":4,"auth":true}`; sin errores.

Ensayo de un servidor sin conectar (valida destino, `ssh_config` y huellas):

```bash
cd /opt/observatorio && runuser -u observatorio -- /opt/plesk/node/22/bin/node -e "require('./ssh-runner.cjs').runQuery({ alias: process.argv[1], dryRun: true }, { config: require('./config.cjs').loadConfig() }).then((r) => console.log(JSON.stringify(r)), (e) => { console.error(e.code + ': ' + e.message); process.exit(1); })" '<ALIAS>'
```

**Esperado:** `{"alias":"<ALIAS>","mode":"full","dryRun":true,…}`. `config: …` o `integrity: …` indican
qué corregir (pasos 4–6).

Desde un PC de la red local:

- [ ] `https://192.0.2.10:8765` muestra el aviso del certificado autofirmado (normal) y luego el
      formulario de entrada; la contraseña del paso 6 entra.
- [ ] Una **revisión parcial** de un servidor termina bien (comprueba también `from=` en
      `authorized_keys`, ver requisitos).
- [ ] Desde fuera de `192.0.2.0/24` el puerto 8765 no responde.

## Vuelta atrás

| Situación                                                | Cómo deshacer                                                                                                                                                                                                                                                 |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Una actualización deja algo mal pese a pasar las pruebas | `cd /opt/observatorio && git log --oneline -5` (o el commit anterior que mostró la tarea de Plesk), luego `git reset --hard <commit> && systemctl restart observatorio`. La siguiente «Ejecutar ahora» volverá a traer la rama: corrige antes el repositorio. |
| El servicio no arranca tras cambiar la configuración     | `cp -p /opt/observatorio/config.local.json.bak /opt/observatorio/config.local.json && systemctl restart observatorio`.                                                                                                                                        |
| Datos migrados dañados                                   | `systemctl stop observatorio`, borra los archivos migrados de `/var/lib/observatorio/datos` y repite el paso 5.2.                                                                                                                                             |
| Instalación a medias                                     | Repite `instalar.sh` (es idempotente) o haz la retirada completa.                                                                                                                                                                                             |

## Retirada completa

1. Copia de los datos al PC, **sin** `session-secret` ni la contraseña SMTP (la clave SSH no está en
   `datos`). En el PC (con `cmd /c` para que PowerShell no altere el archivo binario):

   ```powershell
   ssh root@192.0.2.10 "systemctl stop observatorio"
   cmd /c "ssh root@192.0.2.10 tar -czf - -C /var/lib/observatorio/datos --exclude=session-secret --exclude=smtp-password . > observatorio-datos.tgz"
   tar -tzf observatorio-datos.tgz
   ```

   **Esperado:** la lista incluye `./state.json`, `./osv/…`, `./consultas/…`, y no `session-secret` ni
   `smtp-password`.

2. Servicio y unidad (servidor):

   ```bash
   systemctl disable --now observatorio
   rm -f /etc/systemd/system/observatorio.service
   systemctl daemon-reload
   ```

3. Cortafuegos (si lo añadió el script; si se hizo en Plesk, borra la regla «Observatorio» allí y aplica):

   ```bash
   firewall-cmd --permanent --remove-rich-rule='rule family=ipv4 source address=192.0.2.0/24 port port=8765 protocol=tcp accept'
   firewall-cmd --remove-rich-rule='rule family=ipv4 source address=192.0.2.0/24 port port=8765 protocol=tcp accept'
   ```

4. Tarea programada: bórrala en **Herramientas y configuración → Tareas programadas**.

5. Código (con `.deploy`), datos, clave SSH y usuario:

   ```bash
   rm -rf /opt/observatorio /var/lib/observatorio
   userdel observatorio
   getent group observatorio && groupdel observatorio
   ```

6. En GitHub, borra la deploy key (opción A) o revoca el token (opción B). En el servidor no queda nada
   fuera de las carpetas borradas.

7. Node.js: no se toca (es el de Plesk y no lo instaló `instalar.sh`).

8. En el PC, vuelve a activar en `config.local.json` la confirmación automática, el correo y el
   inventario programado si quieres que Windows sea de nuevo la instancia principal.

**Esperado:** `systemctl status observatorio` → `could not be found`; `id observatorio` → `no such user`;
`ls /opt/observatorio /var/lib/observatorio` → `No such file or directory`.

## Problemas frecuentes

| Síntoma                                                         | Causa probable                                                    | Solución                                                                                                            |
| --------------------------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `journalctl` dice `No se puede leer tls.key … EACCES`           | Permisos del certificado                                          | Repite `instalar.sh` (corrige `root:observatorio 640`).                                                             |
| `config.local.json no es un JSON válido` o `EACCES` al arrancar | Edición rota o grupo perdido tras una herramienta                 | Corrige el JSON; `chown root:observatorio … && chmod 640 …`.                                                        |
| `EROFS` o `EACCES` al guardar estado                            | Datos fuera de `/var/lib/observatorio/datos` o enlace `data` roto | `ls -l /opt/observatorio/data` debe apuntar a `/var/lib/observatorio/datos`; repite `instalar.sh`.                  |
| `IdentityFile de <ALIAS> es una ruta de Windows`                | `ssh_config` copiado a mano                                       | Genera de nuevo con `tools/exportar-ssh.cjs` (paso 4).                                                              |
| Fallo `host_key` en un servidor                                 | Falta su entrada en `known_hosts`                                 | Obtén la huella por un canal de confianza; nunca se acepta sola.                                                    |
| Fallo `authentication` solo desde el servidor                   | `from=` en `authorized_keys` no admite la IP de salida            | Lo decide el administrador del servidor vigilado; no se cambia desde aquí.                                          |
| Fallo `integrity`                                               | Huellas sin registrar o consultas distintas                       | Revisa las consultas y repite `actualizar-huellas.cjs` (paso 6).                                                    |
| La tarea de Plesk termina en `Las pruebas han fallado`          | Commit roto en la rama                                            | Ya se volvió atrás; corrige el repositorio y repite.                                                                |
| La tarea dice `Hay archivos del código modificados`             | Alguien editó `/opt/observatorio`                                 | Revisa `git -C /opt/observatorio diff`; descarta con `git -C /opt/observatorio checkout -- .` si no son necesarios. |
| La tarea dice `no está en ninguna rama`                         | HEAD separado tras una vuelta atrás manual                        | `git -C /opt/observatorio checkout main` (o la rama que corresponda).                                               |
| Una revisión SSH aparece como interrumpida                      | Se actualizó o reinició mientras corría                           | Repite la revisión; actualiza fuera de horas de uso y lejos de las 03:00.                                           |
| El navegador no conecta desde la red local                      | Regla de cortafuegos ausente o en otra zona                       | Paso 8; `firewall-cmd --get-active-zones` para ver la zona de la interfaz.                                          |
| La sesión no se mantiene                                        | Se entró por `http://` o por otro nombre                          | Usa exactamente `https://192.0.2.10:8765` (cookie `Secure`, `allowedHosts`).                                     |

## Escalado

| Situación                                                                                                          | A quién                                        | Cómo                                                                                 |
| ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- | ------------------------------------------------------------------------------------ |
| Cualquier cambio fuera del alcance (otra configuración de Plesk, otro paquete, otra carpeta, un servidor vigilado) | El usuario                                     | Parar y preguntar; necesita una instrucción explícita nueva.                         |
| Node antiguo instalado, firewalld inactivo, extensión Cortafuegos                                                  | Administrador del servidor Plesk               | Consola / interfaz de Plesk.                                                         |
| Sospecha de compromiso del servidor Plesk                                                                          | Usuario y administradores de los 17 servidores | Revocar la clave de la cuenta de inventario en los 17 y en el PC; retirada completa. |

## Historial

| Fecha      | Quién                          | Notas                                                                                                                                      |
| ---------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| 2026-11-30 | Claude (Task 10)               | Primera versión. Scripts probados con `bash -n` y `check-deploy.cjs`; aún no ejecutados en el servidor.                                    |
| 2026-11-30 | Claude (Task 10, corrección 1) | Solo se escribe en `/opt/observatorio` y `/var/lib/observatorio`; acceso a GitHub en `.deploy`; datos en `datos/`; unidad más restringida. |
| 2026-12-01 | Claude                         | Node 22 de Plesk (`/opt/plesk/node/22`): el del sistema es el 20 y no se cambia. Ensayo y primera ejecución con `--rama plesk`. |
| 2026-12-01 | Claude (revisión de seguridad) | `.ssh` de root (640), migración copiada como `observatorio`, unidad habilitada solo tras arrancar bien, escucha en 192.0.2.10, zona de firewalld explícita, actualizador fijo en `.deploy`, actualización solo hacia delante, unidad más restringida. |
