#!/usr/bin/env bash
# Actualiza Observatorio en el servidor Plesk. Pensado para la tarea programada de Plesk
# «Actualizar Observatorio» (usuario root, sin repetición, «Ejecutar ahora»); Plesk muestra esta salida.
#
#   1. git fetch de la rama actual del repositorio y guarda el commit actual.
#   2. git reset --hard origin/<rama>.
#   3. npm test como usuario observatorio, con HOME y temporales propios bajo /var/lib/observatorio/tmp
#      y OBSERVATORIO_SKIP_REAL_DATA=1 (las pruebas no leen los datos reales del servicio).
#   4. Si las pruebas fallan: vuelve al commit guardado y sale con error (el servicio no se reinicia).
#   5. Si pasan: reinicia observatorio.service y comprueba /api/health; si no responde, vuelve al commit
#      guardado, reinicia otra vez y sale con error.
# Cualquier fallo inesperado después del reset también vuelve al commit guardado (trap EXIT).
# Reiniciar corta una revisión SSH en curso: no lo lances cerca del inventario de las 03:00.
#
# Solo escribe en /opt/observatorio y /var/lib/observatorio, y reinicia el servicio observatorio.
set -euo pipefail
umask 022
# PATH completo: la tarea programada de Plesk usa uno reducido sin /usr/sbin (runuser).
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

APP_DIR=/opt/observatorio
SERVICE_USER=observatorio
LOCK_FILE=/var/lib/observatorio/.actualizar.lock
TMP_ROOT=/var/lib/observatorio/tmp
TLS_CERT=/var/lib/observatorio/tls/observatorio.crt
HEALTH_URL='https://192.0.2.10:8765/api/health'
UNIT_SRC="$APP_DIR/deploy/observatorio.service"
UNIT_DST=/etc/systemd/system/observatorio.service
# Node.js 22 de Plesk: va delante en PATH para que npm y los `node` de npm test no usen el del sistema.
NODE_DIR=/opt/plesk/node/22/bin

# Commit al que volver si el script termina sin haber dado la actualización por buena.
PENDING=''
TEST_TMP=''

say() { printf '%s\n' "$*"; }
fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

on_exit() {
  local rc=$?
  if [ -n "$TEST_TMP" ]; then rm -rf "$TEST_TMP" || true; fi
  if [ -n "$PENDING" ]; then
    if git -C "$APP_DIR" reset -q --hard "$PENDING"; then
      printf 'ERROR: fallo inesperado; se ha vuelto al commit %s. El servicio no se ha reiniciado.\n' "$(git -C "$APP_DIR" rev-parse --short HEAD)" >&2
    else
      printf 'ERROR: fallo inesperado y no se pudo volver al commit %s: hazlo a mano (git -C %s reset --hard %s).\n' "$PENDING" "$APP_DIR" "$PENDING" >&2
    fi
    [ "$rc" -ne 0 ] || rc=1
  fi
  exit "$rc"
}

# Responde /api/health en hasta 30 s.
healthy() {
  local i out=''
  for i in $(seq 1 15); do
    out=$(curl -fsS --max-time 5 --cacert "$TLS_CERT" "$HEALTH_URL" 2>/dev/null) || out=''
    case "$out" in *'"app":"observatorio"'*) return 0 ;; esac
    sleep 2
  done
  return 1
}

# npm test como observatorio, con HOME, TMPDIR y caché de npm en una carpeta propia bajo /var/lib/observatorio/tmp.
run_tests() {
  local rc=0
  install -d -o root -g "$SERVICE_USER" -m 750 "$TMP_ROOT"
  TEST_TMP=$(mktemp -d "$TMP_ROOT/pruebas.XXXXXX")
  chown "$SERVICE_USER:$SERVICE_USER" "$TEST_TMP"
  chmod 700 "$TEST_TMP"
  (cd "$APP_DIR" && runuser -u observatorio -- env PATH="$NODE_DIR:/usr/bin:/bin" HOME="$TEST_TMP" TMPDIR="$TEST_TMP" npm_config_cache="$TEST_TMP/npm-cache" \
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$APP_DIR" \
    OBSERVATORIO_SKIP_REAL_DATA=1 npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false \
    "$NODE_DIR/npm" test) || rc=$?
  rm -rf "$TEST_TMP"
  TEST_TMP=''
  return "$rc"
}

main() {
  [ "$(id -u)" -eq 0 ] || fail 'Ejecuta este script como root (tarea programada de Plesk con usuario root).'
  [ -d "$APP_DIR/.git" ] || fail "$APP_DIR no es un repositorio git; instala primero con deploy/instalar.sh."
  [ -d /var/lib/observatorio ] || fail 'No existe /var/lib/observatorio; instala primero con deploy/instalar.sh.'
  exec 9>"$LOCK_FILE"
  flock -n 9 || fail 'Ya hay otra actualización en curso.'
  trap on_exit EXIT
  cd "$APP_DIR"

  local branch prev new
  branch=$(git rev-parse --abbrev-ref HEAD)
  [ "$branch" != HEAD ] || fail "$APP_DIR no está en ninguna rama (HEAD separado). Vuelve a una rama con git checkout <rama>."
  say "Observatorio: actualización $(date '+%F %T') · rama $branch"
  if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    git status --short --untracked-files=no
    fail "Hay archivos del código modificados en el servidor (arriba). No se actualiza para no perderlos: revísalos con git -C $APP_DIR diff."
  fi

  prev=$(git rev-parse HEAD)
  git fetch --quiet origin "$branch" || fail 'git fetch ha fallado (red o acceso al repositorio). No se ha cambiado nada.'
  new=$(git rev-parse "origin/$branch")
  if [ "$prev" = "$new" ]; then
    say "Ya está al día (commit $(git rev-parse --short HEAD)). No se reinicia."
    if systemctl is-active --quiet observatorio && healthy; then say 'El servicio responde.'; else fail 'El servicio no responde en /api/health: journalctl -u observatorio -n 50 --no-pager'; fi
    exit 0
  fi

  # Solo hacia delante: un historial reescrito (push forzado) no se aplica sin revisarlo a mano.
  git merge-base --is-ancestor "$prev" "$new" ||
    fail "origin/$branch no desciende del commit actual $(git rev-parse --short "$prev") (historial reescrito). No se actualiza: revísalo a mano."
  say "Commit actual: $(git rev-parse --short "$prev") → nuevo: $(git rev-parse --short "$new")"
  git log --oneline "$prev..$new" | head -n 20 || true
  PENDING="$prev"
  git reset --hard origin/"$branch"

  say 'Pruebas (npm test como observatorio)…'
  if ! run_tests; then
    git reset -q --hard "$prev"
    PENDING=''
    fail "Las pruebas han fallado: se ha vuelto al commit $(git rev-parse --short "$prev") y el servicio sigue como estaba."
  fi

  if ! cmp -s "$UNIT_SRC" "$UNIT_DST"; then
    say "AVISO: deploy/observatorio.service ha cambiado; ejecuta $APP_DIR/deploy/instalar.sh para aplicarla."
  fi
  if ! cmp -s "$APP_DIR/deploy/actualizar.sh" /opt/observatorio/.deploy/actualizar.sh; then
    say "AVISO: deploy/actualizar.sh ha cambiado; revisa el diff y ejecuta $APP_DIR/deploy/instalar.sh para usar la versión nueva."
  fi

  systemctl restart observatorio || true
  if healthy; then
    PENDING=''
    say "Actualizado a $(git rev-parse --short HEAD); /api/health responde."
    exit 0
  fi
  say 'El servicio no responde tras reiniciar; se vuelve al commit anterior.'
  git reset -q --hard "$prev"
  PENDING=''
  systemctl restart observatorio || true
  if healthy; then
    fail "La versión nueva no arrancaba; se ha vuelto a $(git rev-parse --short "$prev"), que responde. Revisa: journalctl -u observatorio -n 100 --no-pager"
  fi
  fail "Tampoco responde la versión anterior $(git rev-parse --short "$prev"). Revisa: journalctl -u observatorio -n 100 --no-pager"
}

# La tarea de Plesk ejecuta la copia fija /opt/observatorio/.deploy/actualizar.sh (la instala instalar.sh).
# Todo el script está en main: aunque se lance desde el repositorio, bash lo lee completo antes del reset.
main "$@"
