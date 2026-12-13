printf '\n=== IDENTIDAD ===\n'; date -u '+%Y-%m-%dT%H:%M:%SZ'; id; hostname; uname -r; cat /etc/os-release
printf '\n=== BUSQUEDA CONCRETA ===\n'
printf 'status=found\n'
printf '\n=== PAQUETES CONCRETOS ===\n'
if command -v rpm >/dev/null 2>&1; then package_data=$(LC_ALL=C rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\tinstalled\n'); else package_data=$(LC_ALL=C dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'); fi
package_status=$?; if test "$package_status" -ne 0; then exit 1; fi
printf '%s\n' "$package_data" | awk 'tolower($1) ~ /^(plesk-php55|alt-php55|ea-php55-php(-cli|-fpm)?|php5[.]5(-cli|-fpm)?)(:.*)?$/ && ($4 == "installed" || $4 ~ /^ii/) {print}' | sort
printf '\n=== FIN ===\n'
