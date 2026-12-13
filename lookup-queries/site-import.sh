printf '\n=== IDENTIDAD ===\n'; date -u '+%Y-%m-%dT%H:%M:%SZ'; id; hostname; uname -r; cat /etc/os-release
printf '\n=== BUSQUEDA CONCRETA ===\n'
if ! command -v xmllint >/dev/null 2>&1; then
  printf 'status=parser_missing\n'
else
  found=0
  for meta in /usr/local/psa/admin/plib/modules/*/meta.xml; do
    if test -r "$meta"; then
      module_id=$(xmllint --nonet --xpath 'string(/*/id)' "$meta" 2>/dev/null)
      module_name=$(xmllint --nonet --xpath 'string(/*/name)' "$meta" 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]')
      case "$module_id:$module_name" in
site-import:*|siteimport:*|website-import:*|*:siteimport|*:websiteimport)
        module_version=$(xmllint --nonet --xpath 'string(/*/version)' "$meta" 2>/dev/null)
        module_release=$(xmllint --nonet --xpath 'string(/*/release)' "$meta" 2>/dev/null)
        if test -n "$module_version"; then
          printf 'status=found\nid=%s\nversion=%s\nrelease=%s\n' "$module_id" "$module_version" "$module_release"
          found=1
          break
        fi
        ;;
      esac
    fi
  done
  if test "$found" -eq 0; then printf 'status=not_visible\n'; fi
fi
printf '\n=== FIN ===\n'
