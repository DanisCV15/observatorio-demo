#!/usr/bin/env bash
# Instala Observatorio en el servidor Plesk de la red local (AlmaLinux 9). Ejecútalo como root.
# Idempotente: se puede repetir; solo crea o corrige lo que falta. Con --dry-run solo muestra lo que haría.
# Se puede lanzar sin copiarlo al servidor: ssh root@192.0.2.10 'bash -s -- --dry-run' < deploy/instalar.sh
#
# Alcance (excepción de AGENTS.md del 2026-11-30): usuario de sistema observatorio, /opt/observatorio,
# /var/lib/observatorio, la unidad observatorio.service, una regla de cortafuegos para el puerto 8765
# limitada a 192.0.2.0/24. Usa el Node.js 22 que trae Plesk (/opt/plesk/node/22); no instala ni cambia
# el Node del sistema. No escribe en ningún otro sitio ni toca sitios,
# dominios, correo, bases de datos u otra configuración de Plesk. Nunca genera claves SSH: la clave de la
# cuenta de inventario la copia el usuario (ver docs/Despliegue-Plesk.md).
set -euo pipefail
umask 022
# PATH completo aunque se lance desde un entorno reducido (runuser, useradd en /usr/sbin).
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

APP_DIR=/opt/observatorio
DEPLOY_DIR=/opt/observatorio/.deploy
DATA_DIR=/var/lib/observatorio
DATOS_DIR=/var/lib/observatorio/datos
SSH_DIR=/var/lib/observatorio/.ssh
TLS_DIR=/var/lib/observatorio/tls
WORK_DIR=/var/lib/observatorio/espacio
TMP_DIR=/var/lib/observatorio/tmp
SERVICE_USER=observatorio
CONFIG="$APP_DIR/config.local.json"
UNIT_SRC="$APP_DIR/deploy/observatorio.service"
UNIT_DST=/etc/systemd/system/observatorio.service
TLS_CERT="$TLS_DIR/observatorio.crt"
TLS_KEY="$TLS_DIR/observatorio.key"
FW_RULE='rule family=ipv4 source address=192.0.2.0/24 port port=8765 protocol=tcp accept'
HEALTH_URL='https://192.0.2.10:8765/api/health'
# Node.js 22 de Plesk (extensión Node.js). El del sistema (/usr/bin/node) no se usa ni se toca.
NODE_DIR=/opt/plesk/node/22/bin
NODE="$NODE_DIR/node"
# Copia fija de actualizar.sh que ejecuta la tarea programada de Plesk.
UPDATER="$DEPLOY_DIR/actualizar.sh"
# Acceso de solo lectura al repositorio privado: todo dentro de /opt/observatorio/.deploy (root, 700).
DEPLOY_SSH='ssh -i "/opt/observatorio/.deploy/id_deploy" -o UserKnownHostsFile="/opt/observatorio/.deploy/known_hosts" -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes'

REPO_URL=''
BRANCH=main
DRY_RUN=0
FW_CLI=0

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
warn() { printf 'AVISO: %s\n' "$*"; }
stop() {
  printf '\nDETENIDO: %s\n' "$*" >&2
  exit 1
}
# Ejecuta una orden que cambia el sistema, o solo la muestra con --dry-run.
run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[simulación]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}
# Propietario y permisos de un archivo ("usuario permisos", p. ej. "observatorio 600").
owner_mode() { stat -c '%U %a' "$1"; }
# Propietario, grupo y permisos ("usuario:grupo permisos").
owner_group_mode() { stat -c '%U:%G %a' "$1"; }

usage() {
  cat <<'EOF'
Uso: instalar.sh [--dry-run] [--repo <url>] [--rama <rama>] [--cortafuegos-cli]
  --dry-run          muestra lo que haría, sin cambiar nada
  --repo <url>       repositorio (por defecto git@github.com:DanisCV15/observatorio-demo.git si existe
                     /opt/observatorio/.deploy/id_deploy; si no, https://github.com/DanisCV15/observatorio-demo.git)
  --rama <rama>      rama a instalar (main)
  --cortafuegos-cli  añade la regla por consola aunque exista la extensión Cortafuegos de Plesk
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=1 ;;
      --repo) REPO_URL="${2:?Falta la URL de --repo}"; shift ;;
      --rama) BRANCH="${2:?Falta el nombre de --rama}"; shift ;;
      --cortafuegos-cli) FW_CLI=1 ;;
      -h | --help)
        usage
        exit 0
        ;;
      *) stop "Argumento desconocido: $1 (usa --help)." ;;
    esac
    shift
  done
  [[ $BRANCH =~ ^[A-Za-z0-9._/-]+$ && $BRANCH != -* ]] || stop "Nombre de rama no válido: $BRANCH"
  if [ -n "$REPO_URL" ]; then
    [[ $REPO_URL =~ ^(git@github\.com:|https://github\.com/)[A-Za-z0-9._/-]+$ ]] || stop "URL de repositorio no válida: $REPO_URL"
  fi
  if [ -z "$REPO_URL" ]; then
    if [ -f "$DEPLOY_DIR/id_deploy" ]; then
      REPO_URL='git@github.com:DanisCV15/observatorio-demo.git'
    else
      REPO_URL='https://github.com/DanisCV15/observatorio-demo.git'
    fi
  fi
}

check_root_and_os() {
  step 'Sistema'
  if [ "$(id -u)" -ne 0 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then warn 'No eres root: la simulación puede no ver todos los archivos.'; else stop 'Ejecuta este script como root.'; fi
  fi
  [ -r /etc/os-release ] || stop 'No se encuentra /etc/os-release.'
  local id version
  id=$(. /etc/os-release && printf '%s' "${ID:-}")
  version=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
  [ "$id" = almalinux ] && [[ "$version" == 9* ]] || stop "Sistema no previsto ($id $version); este script es para AlmaLinux 9."
  say "AlmaLinux $version"
  local tool
  for tool in git openssl runuser systemctl curl stat install cmp flock find ip awk; do
    command -v "$tool" >/dev/null 2>&1 || stop "Falta la orden $tool. Este script no la instala: pídesela al administrador."
  done
}

ensure_node() {
  step "Node.js 22 de Plesk ($NODE_DIR)"
  [ -x "$NODE" ] || stop "No está $NODE. Instala Node.js 22 desde Plesk (extensión Node.js). Este script no instala ni cambia el Node del sistema."
  [ -e "$NODE_DIR/npm" ] || stop "No está $NODE_DIR/npm (lo necesita actualizar.sh para las pruebas)."
  local major
  major=$("$NODE" -p 'process.versions.node.split(".")[0]' 2>/dev/null || printf '0')
  [ "$major" -ge 22 ] || stop "$NODE es la versión $major y Observatorio necesita 22 o superior."
  say "Node.js $("$NODE" --version) de Plesk"
}

ensure_user() {
  step "Usuario de sistema $SERVICE_USER"
  if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    local shell
    shell=$(getent passwd "$SERVICE_USER" | cut -d: -f7)
    [ "$shell" = /sbin/nologin ] || [ "$shell" = /usr/sbin/nologin ] || stop "El usuario $SERVICE_USER ya existe con el shell $shell; no es el que crea este script. Revísalo antes de seguir."
    [ "$(id -u "$SERVICE_USER")" -lt 1000 ] || stop "El usuario $SERVICE_USER ya existe y no es de sistema (UID $(id -u "$SERVICE_USER")). Revísalo antes de seguir."
    [ "$(id -Gn "$SERVICE_USER")" = "$SERVICE_USER" ] || stop "El usuario $SERVICE_USER ya existe y pertenece a otros grupos ($(id -Gn "$SERVICE_USER")). Revísalo antes de seguir."
    say "Ya existe ($(id "$SERVICE_USER"))"
  else
    run useradd --system --user-group --home-dir "$DATA_DIR" --no-create-home --shell /sbin/nologin --comment 'Observatorio (servicio)' "$SERVICE_USER"
  fi
}

ensure_dirs() {
  step "Carpetas en $DATA_DIR"
  # Raíz, certificado, espacio de trabajo y temporales de las pruebas: de root, legibles por el servicio.
  run install -d -o root -g "$SERVICE_USER" -m 750 "$DATA_DIR"
  run install -d -o root -g "$SERVICE_USER" -m 750 "$TLS_DIR"
  run install -d -o root -g "$SERVICE_USER" -m 750 "$WORK_DIR"
  run install -d -o root -g "$SERVICE_USER" -m 750 "$TMP_DIR"
  # Lo único que escribe el servicio (ReadWritePaths).
  run install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 700 "$DATOS_DIR"
  # Su acceso SSH es de root y el servicio solo lo lee: root nunca escribe en una carpeta del servicio,
  # donde podría seguir un enlace simbólico dejado por este.
  run install -d -o root -g "$SERVICE_USER" -m 750 "$SSH_DIR"
}

check_deploy_access() {
  [ -d "$DEPLOY_DIR" ] || return 0
  local f
  for f in id_deploy git-credentials; do
    if [ -f "$DEPLOY_DIR/$f" ] && [ "$(owner_mode "$DEPLOY_DIR/$f")" != 'root 600' ]; then
      stop "$DEPLOY_DIR/$f debe ser de root con permisos 600 (chown root:root $DEPLOY_DIR/$f && chmod 600 $DEPLOY_DIR/$f)."
    fi
  done
  if [ -f "$DEPLOY_DIR/id_deploy" ] && [ ! -s "$DEPLOY_DIR/known_hosts" ]; then
    stop "Falta $DEPLOY_DIR/known_hosts con la huella verificada de github.com (docs/Despliegue-Plesk.md, paso 1)."
  fi
}

ensure_code() {
  step "Código en $APP_DIR"
  check_deploy_access
  if [ -d "$APP_DIR/.git" ]; then
    git -C "$APP_DIR" rev-parse -q --verify HEAD >/dev/null || stop "El clon de $APP_DIR está incompleto (sin commit). Bórralo con rm -rf $APP_DIR/.git y repite."
    say "Ya clonado (rama $(git -C "$APP_DIR" rev-parse --abbrev-ref HEAD), commit $(git -C "$APP_DIR" rev-parse --short HEAD)). Se actualiza con deploy/actualizar.sh."
  else
    if [ -e "$APP_DIR" ]; then
      [ -d "$APP_DIR" ] || stop "$APP_DIR existe y no es una carpeta."
      [ -z "$(find "$APP_DIR" -mindepth 1 -maxdepth 1 ! -name .deploy -print -quit)" ] ||
        stop "$APP_DIR tiene archivos además de .deploy y no es un repositorio git. Revísalo a mano; no se toca."
    fi
    # Clon en la carpeta existente: git init + fetch, para conservar .deploy sin copiarlo a otro sitio.
    run install -d -o root -g root -m 755 "$APP_DIR"
    run git init -q "$APP_DIR"
    if [ -f "$DEPLOY_DIR/id_deploy" ]; then run git -C "$APP_DIR" config core.sshCommand "$DEPLOY_SSH"; fi
    if [ -f "$DEPLOY_DIR/git-credentials" ]; then
      run git -C "$APP_DIR" config credential.helper "store --file=$DEPLOY_DIR/git-credentials"
    fi
    run git -C "$APP_DIR" remote add origin "$REPO_URL"
    run git -C "$APP_DIR" fetch origin "$BRANCH"
    run git -C "$APP_DIR" checkout -b "$BRANCH" "origin/$BRANCH"
  fi
  # data/ (enlace) y .deploy/ no son del repositorio: git no debe verlos como archivos nuevos.
  local pattern
  for pattern in '/data' '/.deploy'; do
    if ! grep -qxF "$pattern" "$APP_DIR/.git/info/exclude" 2>/dev/null; then
      if [ "$DRY_RUN" -eq 1 ]; then say "[simulación] añadir $pattern a $APP_DIR/.git/info/exclude"; else printf '%s\n' "$pattern" >>"$APP_DIR/.git/info/exclude"; fi
    fi
  done
  run chown -R root:root "$APP_DIR"
  # config.local.json debe seguir legible por el servicio aunque el script se detenga más abajo.
  if [ -f "$CONFIG" ]; then run chown root:"$SERVICE_USER" "$CONFIG"; fi
  run chmod 755 "$APP_DIR"
  if [ -d "$DEPLOY_DIR" ]; then
    run chmod 700 "$DEPLOY_DIR"
    run find "$DEPLOY_DIR" -type f -exec chmod 600 {} +
  fi
  if [ -L "$APP_DIR/data" ]; then
    [ "$(readlink "$APP_DIR/data")" = "$DATOS_DIR" ] || stop "$APP_DIR/data apunta a $(readlink "$APP_DIR/data"), no a $DATOS_DIR."
    say "$APP_DIR/data -> $DATOS_DIR"
  elif [ -e "$APP_DIR/data" ]; then
    stop "$APP_DIR/data existe y no es un enlace a $DATOS_DIR. Revísalo a mano."
  else
    run ln -s "$DATOS_DIR" "$APP_DIR/data"
  fi
}

ensure_config() {
  step 'Configuración'
  if [ -f "$CONFIG" ]; then
    say "$CONFIG ya existe; se corrigen propietario y permisos (root:$SERVICE_USER 640)."
  else
    run install -o root -g "$SERVICE_USER" -m 640 "$APP_DIR/config.server.example.json" "$CONFIG"
    say 'Creada a partir de config.server.example.json: complétala (ver docs/Despliegue-Plesk.md, paso 6).'
  fi
  run chown root:"$SERVICE_USER" "$CONFIG"
  run chmod 640 "$CONFIG"
}

ensure_cert() {
  step 'Certificado autofirmado'
  if [ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ]; then
    say "Ya existe: $(openssl x509 -in "$TLS_CERT" -noout -enddate)"
  elif [ "$DRY_RUN" -eq 1 ]; then
    say "[simulación] openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj /CN=192.0.2.10 -addext subjectAltName=IP:192.0.2.10 -keyout $TLS_KEY -out $TLS_CERT"
  else
    if ! (umask 077 && openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj /CN=192.0.2.10 -addext subjectAltName=IP:192.0.2.10 -keyout "$TLS_KEY" -out "$TLS_CERT"); then
      rm -f "$TLS_KEY" "$TLS_CERT"
      stop 'openssl no ha podido crear el certificado (su mensaje está arriba). No se ha dejado ningún certificado a medias.'
    fi
    say "Creado $TLS_CERT (825 días)"
  fi
  run chown root:"$SERVICE_USER" "$TLS_KEY" "$TLS_CERT"
  run chmod 640 "$TLS_KEY"
  run chmod 644 "$TLS_CERT"
}

check_ssh_files() {
  step "Acceso SSH en $SSH_DIR (id_inventario, ssh_config, known_hosts)"
  local problems=() name file om
  for name in id_inventario ssh_config known_hosts; do
    file="$SSH_DIR/$name"
    if [ ! -f "$file" ]; then
      problems+=("$name: no existe")
      continue
    fi
    if [ -L "$file" ]; then
      problems+=("$name: es un enlace simbólico; debe ser un archivo normal")
      continue
    fi
    om=$(owner_group_mode "$file")
    [ "$om" = "root:$SERVICE_USER 640" ] || problems+=("$name: propietario y permisos «$om»; deben ser «root:$SERVICE_USER 640»")
  done
  if [ -f "$SSH_DIR/ssh_config" ]; then
    if grep -Eiq '^[[:space:]]*(password|pass|passwd)[[:space:]]' "$SSH_DIR/ssh_config"; then
      problems+=('ssh_config: contiene una línea de contraseña; genera el archivo con tools/exportar-ssh.cjs')
    fi
    if grep -Ei '^[[:space:]]*IdentityFile[[:space:]]' "$SSH_DIR/ssh_config" | grep -Ev "IdentityFile[[:space:]]+$SSH_DIR/id_inventario[[:space:]]*\$" >/dev/null; then
      problems+=("ssh_config: algún IdentityFile no es $SSH_DIR/id_inventario")
    fi
  fi
  if [ ${#problems[@]} -eq 0 ]; then
    say 'Correcto'
    return 0
  fi
  printf '  - %s\n' "${problems[@]}"
  cat <<EOF

Copia los tres archivos desde tu PC (ver docs/Despliegue-Plesk.md, paso 4):
  1. En el PC: node tools\\exportar-ssh.cjs --salida <carpeta nueva>   (genera ssh_config y known_hosts)
  2. En el PC, directamente a su sitio:
       scp <clave privada de la cuenta de inventario> root@192.0.2.10:$SSH_DIR/id_inventario
       scp <carpeta>\\ssh_config <carpeta>\\known_hosts root@192.0.2.10:$SSH_DIR/
  3. En el servidor, como root:
       chown root:$SERVICE_USER $SSH_DIR/id_inventario $SSH_DIR/ssh_config $SSH_DIR/known_hosts
       chmod 640 $SSH_DIR/id_inventario $SSH_DIR/ssh_config $SSH_DIR/known_hosts
  4. Vuelve a ejecutar este script.
Este script no genera claves.
EOF
  if [ "$DRY_RUN" -eq 1 ]; then
    warn 'En una instalación real el script se detendría aquí.'
  else
    stop 'Faltan los archivos de acceso SSH o sus permisos no son los esperados.'
  fi
}

ensure_unit() {
  step 'Unidad systemd observatorio.service'
  if cmp -s "$UNIT_SRC" "$UNIT_DST"; then
    say "$UNIT_DST al día"
  else
    run install -o root -g root -m 644 "$UNIT_SRC" "$UNIT_DST"
    run systemctl daemon-reload
  fi
  # Se habilita al final (check_config_and_start), solo si el cortafuegos y el arranque han ido bien.
}

ensure_firewall() {
  step 'Cortafuegos: puerto 8765 solo desde 192.0.2.0/24'
  command -v firewall-cmd >/dev/null 2>&1 || stop 'No está firewall-cmd. Sin cortafuegos activo no se publica el puerto 8765; consulta al administrador.'
  systemctl is-active --quiet firewalld || stop 'firewalld no está activo. Sin él, el puerto 8765 quedaría abierto a cualquiera: consulta al administrador antes de seguir (no se activa desde aquí).'
  # Zona de la interfaz que tiene 192.0.2.10: la regla va ahí, de forma explícita.
  local iface zone target
  iface=$(ip -o -4 addr show | awk '$4 ~ /^192\.168\.1\.199\// { print $2; exit }')
  [ -n "$iface" ] || stop 'No se encuentra la interfaz con la IP 192.0.2.10.'
  zone=$(firewall-cmd --get-zone-of-interface="$iface" 2>/dev/null || firewall-cmd --get-default-zone)
  target=$(firewall-cmd --permanent --zone="$zone" --get-target)
  say "Interfaz $iface en la zona $zone (objetivo $target)"
  case "$target" in
    ACCEPT) stop "La zona $zone acepta todo el tráfico (objetivo ACCEPT): el puerto 8765 quedaría abierto a cualquiera. Consulta al administrador; no se cambia desde aquí." ;;
  esac
  if firewall-cmd --zone="$zone" --list-ports 2>/dev/null | grep -qw '8765/tcp'; then
    warn "el puerto 8765/tcp está abierto para todos en la zona $zone. Retíralo para que solo valga la regla de la red local."
  fi
  if firewall-cmd --permanent --zone="$zone" --query-rich-rule="$FW_RULE" >/dev/null 2>&1; then
    say "La regla ya existe (permanente, zona $zone)."
    firewall-cmd --zone="$zone" --query-rich-rule="$FW_RULE" >/dev/null 2>&1 || run firewall-cmd --zone="$zone" --add-rich-rule="$FW_RULE"
    return 0
  fi
  if [ "$FW_CLI" -eq 0 ] && { [ -d /usr/local/psa/var/modules/firewall ] || [ -d /opt/psa/var/modules/firewall ]; }; then
    warn 'la extensión Cortafuegos de Plesk gestiona firewalld y podría borrar una regla añadida por consola.'
    say 'Añádela desde Plesk (Herramientas y configuración → Cortafuegos), según docs/Despliegue-Plesk.md, paso 8:'
    say "  origen 192.0.2.0/24, puerto 8765/TCP, acción Permitir. Regla equivalente (zona $zone): $FW_RULE"
    say 'Si el administrador confirma que esa extensión no gestiona el cortafuegos, repite con --cortafuegos-cli.'
    return 0
  fi
  run firewall-cmd --permanent --zone="$zone" --add-rich-rule="$FW_RULE"
  run firewall-cmd --zone="$zone" --add-rich-rule="$FW_RULE"
}

# La tarea programada ejecuta una copia fija de actualizar.sh en .deploy (solo root), no la del repositorio:
# así un push a la rama no se ejecuta como root sin que nadie lo revise. Se renueva solo al repetir
# este script a mano (tras revisar el diff).
ensure_updater() {
  step "Actualizador fijo en $UPDATER"
  run install -d -o root -g root -m 700 "$DEPLOY_DIR"
  if cmp -s "$APP_DIR/deploy/actualizar.sh" "$UPDATER"; then
    say 'Al día.'
  else
    run install -o root -g root -m 700 "$APP_DIR/deploy/actualizar.sh" "$UPDATER"
  fi
  if [ -f "$UPDATER" ] || [ "$DRY_RUN" -eq 1 ]; then
    run chmod 700 "$UPDATER"
  fi
}

check_config_and_start() {
  step 'Comprobación de la configuración'
  if [ "$DRY_RUN" -eq 1 ]; then
    say '[simulación] validar config.local.json como observatorio, arrancar observatorio.service y, si responde, habilitarla'
    return 0
  fi
  grep -q '"RELLENAR"' "$CONFIG" && stop "Falta la contraseña del panel: $NODE $APP_DIR/tools/fijar-contrasena.cjs y luego chown root:$SERVICE_USER $CONFIG && chmod 640 $CONFIG."
  (cd "$APP_DIR" && runuser -u "$SERVICE_USER" -- "$NODE" -e "
const c = require('$APP_DIR/config.cjs').loadConfig();
const fs = require('node:fs'), p = require('node:path');
for (const k of ['inventoryBaseline', 'queryDir', 'credentialsFile']) {
  const f = c[k] ? p.resolve(c.workspaceRoot, c[k]) : '(sin valor)';
  if (!c[k] || !fs.existsSync(f)) console.log('AVISO: ' + k + ' no existe o no es legible: ' + f);
}
if (!c.approvedHosts.length) console.log('AVISO: approvedHosts está vacío; no se revisará ningún servidor.');
") || stop "config.local.json no es válida (mensaje de arriba). Corrígela y vuelve a ejecutar."
  step 'Arranque'
  systemctl restart observatorio.service
  local i out=''
  for i in $(seq 1 15); do
    out=$(curl -fsS --max-time 5 --cacert "$TLS_CERT" "$HEALTH_URL" 2>/dev/null) && break
    sleep 2
  done
  case "$out" in
    *'"app":"observatorio"'*)
      systemctl enable observatorio.service
      say "En marcha y habilitada al arrancar el sistema: $out"
      ;;
    *) stop 'Observatorio no responde en /api/health. Revisa: journalctl -u observatorio -n 50 --no-pager' ;;
  esac
}

main() {
  parse_args "$@"
  [ "$DRY_RUN" -eq 1 ] && say 'Modo simulación (--dry-run): no se cambia nada.'
  check_root_and_os
  ensure_node
  ensure_user
  ensure_dirs
  ensure_code
  ensure_updater
  ensure_config
  ensure_cert
  check_ssh_files
  ensure_unit
  ensure_firewall
  check_config_and_start
  step 'Terminado'
  if [ "$DRY_RUN" -eq 1 ]; then
    say 'Simulación terminada; no se ha cambiado nada.'
  else
    say "Abre https://192.0.2.10:8765 desde la red local. Actualizaciones: tarea programada de Plesk con $UPDATER."
  fi
}

# Todo está en main: con «bash -s» el script entero se lee antes de ejecutar nada.
main "$@"
