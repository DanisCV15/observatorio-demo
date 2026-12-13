#!/usr/bin/env bash
# Asistente para dar de alta o reparar un servidor vigilado por Observatorio.
# Uso (como root en el servidor Plesk): /opt/observatorio/deploy/alta-servidor.sh
# Guía: docs/Alta-de-servidores.md
set -euo pipefail
NODE=/opt/plesk/node/22/bin/node
[ -x "$NODE" ] || NODE=node
if [ "$(id -u)" -ne 0 ]; then echo "Ejecútalo como root." >&2; exit 1; fi
cd "$(dirname "$0")/.."
exec "$NODE" tools/anadir-servidor.cjs asistente "$@"
