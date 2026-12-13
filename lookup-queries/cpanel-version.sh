printf '\n=== IDENTIDAD ===\n'; date -u '+%Y-%m-%dT%H:%M:%SZ'; id; hostname; uname -r; cat /etc/os-release
printf '\n=== BUSQUEDA CONCRETA ===\n'
if test -r /usr/local/cpanel/version; then printf 'status=found\nversion='; cat /usr/local/cpanel/version; printf '\n'; else printf 'status=not_visible\n'; fi
printf '\n=== FIN ===\n'
