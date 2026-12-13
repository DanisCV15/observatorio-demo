printf '\n=== IDENTIDAD ===\n'; date -u '+%Y-%m-%dT%H:%M:%SZ'; id; hostname; uname -r; cat /etc/os-release
printf '\n=== CONFIRMACION ===\n'
# Solo lectura: consulta la base de paquetes, compara versiones con la herramienta del propio sistema
# y busca los CVE en el registro de cambios del paquete instalado. No usa sudo ni escribe nada.
# Cada línea de datos: clave|paquete|versión corregida|CVE,CVE,...   (paquete @kernel = núcleo en uso)
# Salida, una línea por paquete instalado:
#   R|clave|paquete|instalada|cmp|registro|CVE encontrados
#   cmp: lt (anterior a la corregida), ge (igual o posterior), ? (sin comparador), - (no instalado)
#   registro: si (hay registro de cambios), no (no lo hay)
if command -v rpm >/dev/null 2>&1; then fam=rpm; else fam=deb; fi
running=$(uname -r)
obs_cmp() {
  if test "$fam" = rpm; then
    r=$(rpm --eval "%{lua: print(rpm.vercmp('$1', '$2'))}" 2>/dev/null)
    case "$r" in -1) echo lt ;; 0|1) echo ge ;; *) echo '?' ;; esac
  elif dpkg --compare-versions "$1" lt "$2" 2>/dev/null; then echo lt
  elif dpkg --compare-versions "$1" ge "$2" 2>/dev/null; then echo ge
  else echo '?'; fi
}
obs_log() {
  if test "$fam" = rpm; then
    if test "$1" = @kernel; then LC_ALL=C rpm -q --changelog "kernel-core-$running" "kernel-$running" 2>/dev/null
    else LC_ALL=C rpm -q --changelog "$1" 2>/dev/null; fi
  else
    p=$1; if test "$p" = @kernel; then p="linux-image-$running"; fi
    for f in "/usr/share/doc/$p/changelog.Debian.gz" "/usr/share/doc/$p/changelog.gz"; do
      if test -r "$f"; then zcat "$f" 2>/dev/null; return; fi
    done
  fi
}
obs_versions() {
  if test "$fam" = rpm; then
    if test "$1" = @kernel; then
      v=$(rpm -q --qf '%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' "kernel-core-$running" "kernel-$running" 2>/dev/null | grep -v 'not installed' | head -n 1)
      test -n "$v" && echo "$v" || echo "$running" | sed 's/\.[^.]*$//'
    else rpm -q --qf '%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' "$1" 2>/dev/null | grep -v 'not installed' | sort -u
    fi
  else
    p=$1; if test "$p" = @kernel; then p="linux-image-$running"; fi
    dpkg-query -W -f='${Version}\t${db:Status-Abbrev}\n' "$p" 2>/dev/null | awk -F '\t' '$2 ~ /^ii/ {print $1}' | sort -u
  fi
}
while IFS='|' read -r key pkg fixed cves; do
  test -n "$pkg" || continue
  # Un solo recorrido del registro de cambios (el del núcleo ocupa varios MB): se extraen sus CVE
  # y después se buscan en esa lista corta.
  logcves=$(obs_log "$pkg" | awk 'NR == 1 {print "HAY-REGISTRO"} {while (match($0, /CVE-[0-9]+-[0-9]+/)) {print substr($0, RSTART, RLENGTH); $0 = substr($0, RSTART + RLENGTH)}}' | sort -u)
  if printf '%s\n' "$logcves" | grep -qx 'HAY-REGISTRO'; then haslog=si; else haslog=no; fi
  found=''
  for c in $(echo "$cves" | tr ',' ' '); do
    if printf '%s\n' "$logcves" | grep -qxF "$c"; then found="$found${found:+,}$c"; fi
  done
  versions=$(obs_versions "$pkg")
  if test -z "$versions"; then printf 'R|%s|%s|-|-|%s|%s\n' "$key" "$pkg" "$haslog" "$found"; continue; fi
  for v in $versions; do
    printf 'R|%s|%s|%s|%s|%s|%s\n' "$key" "$pkg" "$v" "$(obs_cmp "$v" "$fixed")" "$haslog" "$found"
  done
done <<'OBS_DATOS'
__DATOS__
OBS_DATOS
printf '\n=== KERNELCARE ===\n'
if command -v kcarectl >/dev/null 2>&1; then
  printf 'kcare=instalado\n'
  u=$(kcarectl --uname 2>/dev/null) && printf 'kcare_uname=%s\n' "$u" || printf 'kcare_uname=sin-acceso\n'
else printf 'kcare=no\n'; fi
printf '\n=== FIN ===\n'
