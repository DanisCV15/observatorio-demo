'use strict';
const definitions = {
  'site-import': {
    label: 'Versión de Site Import',
    extension: 'Site Import',
    ids: ['site-import', 'siteimport', 'website-import'],
    names: ['siteimport', 'websiteimport'],
  },
  'nodejs-toolkit': {
    label: 'Versión de Node.js Toolkit',
    extension: 'Node.js Toolkit',
    ids: ['nodejs'],
    names: ['nodejstoolkit', 'nodejs'],
  },
  'ruby-extension': { label: 'Versión de Ruby', extension: 'Ruby', ids: ['ruby'], names: ['ruby'] },
  'rest-api-extension': {
    label: 'Versión de RESTful API',
    extension: 'RESTful API',
    ids: ['rest-api', 'rest-api-sdk', 'restapi'],
    names: ['restfulapi', 'restapi'],
  },
  ghostscript: {
    label: 'Paquetes de Ghostscript',
    pattern: '^(ghostscript|libgs[0-9]|gs-common)',
    rx: /^(ghostscript|libgs[0-9]|gs-common)/i,
  },
  'php-internal': {
    label: 'PHP interno del panel',
    pattern: '^(cpanel-php|sw-engine)',
    rx: /^(cpanel-php|sw-engine)/i,
  },
  'php-packages': {
    label: 'Revisiones de PHP',
    pattern: '^(php|plesk-php|alt-php|ea-php|cpanel-php|sw-engine)',
    rx: /^(php|plesk-php|alt-php|ea-php|cpanel-php|sw-engine)/i,
  },
  'nginx-packages': {
    label: 'Paquetes de NGINX y del panel',
    pattern: '^(sw-nginx|nginx|ea-nginx|sw-cp-server)',
    rx: /^(sw-nginx|nginx|ea-nginx|sw-cp-server)/i,
  },
  'apache-packages': {
    label: 'Apache y módulo HTTP/2',
    pattern: '^(httpd|apache2|mod_http2|ea-apache24)',
    rx: /^(httpd|apache2|mod_http2|ea-apache24)/i,
  },
  'openssl-packages': { label: 'Paquetes OpenSSL', pattern: '^(openssl|libssl)', rx: /^(openssl|libssl)/i },
  'kernel-packages': {
    label: 'Kernel activo y paquetes',
    pattern: '^(kernel|linux-image|kernelcare|kcare)',
    rx: /^(kernel|linux-image|kernelcare|kcare)/i,
    kernel: true,
  },
  'plesk-packages': {
    label: 'Build de Plesk',
    pattern: '^(psa$|plesk-core$|sw-engine$|sw-cp-server$)',
    rx: /^(psa$|plesk-core$|sw-engine$|sw-cp-server$)/i,
  },
  'cpanel-version': { label: 'Versión del núcleo de cPanel', file: '/usr/local/cpanel/version' },
};
for (const branch of [
  '52',
  '53',
  '54',
  '55',
  '56',
  '70',
  '71',
  '72',
  '73',
  '74',
  '80',
  '81',
  '82',
  '83',
  '84',
  '85',
  '86',
]) {
  const dotted = branch[0] + '[.]' + branch[1],
    pattern =
      '^(plesk-php' +
      branch +
      '|alt-php' +
      branch +
      '|ea-php' +
      branch +
      '-php(-cli|-fpm)?|php' +
      dotted +
      '(-cli|-fpm)?)(:.*)?$';
  definitions['php-' + branch] = {
    label: 'Revisión de la rama PHP ' + branch[0] + '.' + branch[1],
    pattern,
    rx: new RegExp(pattern, 'i'),
  };
}
function capability(check) {
  if (check.status !== 'needs_info') return null;
  const name = String(check.component || '').toLowerCase();
  let id;
  if (/site import/.test(name)) id = 'site-import';
  else if (/node\.js toolkit/.test(name)) id = 'nodejs-toolkit';
  else if (/^ruby$/.test(name)) id = 'ruby-extension';
  else if (/restful api/.test(name)) id = 'rest-api-extension';
  else if (/ghostscript/.test(name)) id = 'ghostscript';
  else if (/php interno|motor php.*plesk/.test(name)) id = 'php-internal';
  else if (/php|int[eé]rprete/.test(name)) id = 'php-packages';
  else if (/nginx/.test(name)) id = 'nginx-packages';
  else if (/apache|mod_http2/.test(name)) id = 'apache-packages';
  else if (/openssl|libssl/.test(name)) id = 'openssl-packages';
  else if (/kernel/.test(name)) id = 'kernel-packages';
  else if (/cpanel.*whm|^cpanel$/.test(name)) id = 'cpanel-version';
  else if (/^plesk$/.test(name)) id = 'plesk-packages';
  const phpBranch = name.match(/(?:plesk|alt)-php(\d\d)|ea-php(\d\d)-php/);
  if (phpBranch && definitions['php-' + (phpBranch[1] || phpBranch[2])])
    id = 'php-' + (phpBranch[1] || phpBranch[2]);
  return id
    ? {
        id,
        label: definitions[id].label,
        availability: definitions[id].extension ? 'depends_on_permissions' : 'readable_metadata',
        description: definitions[id].extension
          ? 'Se puede intentar leer el metadato de esta extensión con inventario_ro. Requiere archivos legibles y xmllint ya instalado; si no, seguirá pendiente.'
          : 'SSH puede obtener este metadato. Si además falta una errata, una configuración de sitio o prueba de carga del parche, esa parte seguirá pendiente.',
      }
    : {
        id: null,
        availability: 'not_available',
        description:
          'Este requisito no se resuelve con una consulta de metadatos de lectura ya definida. Utiliza los pasos del panel/proveedor o aporta la evidencia indicada; no se improvisarán comandos ni se elevarán permisos.',
      };
}
const header = String.raw`printf '\n=== IDENTIDAD ===\n'; date -u '+%Y-%m-%dT%H:%M:%SZ'; id; hostname; uname -r; cat /etc/os-release
printf '\n=== BUSQUEDA CONCRETA ===\n'
`;
function queryFor(id) {
  const d = definitions[id];
  if (!d) throw Error('Búsqueda no autorizada');
  let query = header;
  if (d.extension) {
    query += String.raw`if ! command -v xmllint >/dev/null 2>&1; then
  printf 'status=parser_missing\n'
else
  found=0
  for meta in /usr/local/psa/admin/plib/modules/*/meta.xml; do
    if test -r "$meta"; then
      module_id=$(xmllint --nonet --xpath 'string(/*/id)' "$meta" 2>/dev/null)
      module_name=$(xmllint --nonet --xpath 'string(/*/name)' "$meta" 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]')
      case "$module_id:$module_name" in
__CASES__)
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
`;
    query = query.replace(
      '__CASES__',
      [...d.ids.map((x) => x + ':*'), ...d.names.map((x) => '*:' + x)].join('|'),
    );
  } else if (d.file) {
    query += String.raw`if test -r /usr/local/cpanel/version; then printf 'status=found\nversion='; cat /usr/local/cpanel/version; printf '\n'; else printf 'status=not_visible\n'; fi
`;
  } else {
    query += String.raw`printf 'status=found\n'
printf '\n=== PAQUETES CONCRETOS ===\n'
if command -v rpm >/dev/null 2>&1; then package_data=$(LC_ALL=C rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\tinstalled\n'); else package_data=$(LC_ALL=C dpkg-query -W -f='__DOLLAR__{binary:Package}\t__DOLLAR__{Version}\t__DOLLAR__{Architecture}\t__DOLLAR__{db:Status-Abbrev}\n'); fi
package_status=$?; if test "$package_status" -ne 0; then exit 1; fi
printf '%s\n' "$package_data" | awk 'tolower($1) ~ /__PATTERN__/ && ($4 == "installed" || $4 ~ /^ii/) {print}' | sort
`.replace('__PATTERN__', d.pattern);
  }
  return (query + "printf '\\n=== FIN ===\\n'\n").replaceAll('__DOLLAR__', '$');
}
function mergeSpecific(raw, previous, id) {
  const d = definitions[id];
  if (!d || raw.mode !== 'specific' || raw.lookup !== id) throw Error('Búsqueda distinta de la autorizada.');
  const parts = raw.body.split(/^=== ([^\r\n=]+) ===\r?\n/m),
    s = {};
  for (let i = 1; i < parts.length; i += 2) s[parts[i]] = parts[i + 1].trim();
  const lines = s.IDENTIDAD?.split(/\r?\n/) || [],
    at = lines.findIndex((l) => /^uid=\d+\(inventario_ro\)/.test(l));
  if (
    at < 0 ||
    /^uid=0\b/.test(lines[at]) ||
    lines[at + 1] !== previous.hostname ||
    !Object.hasOwn(s, 'BUSQUEDA CONCRETA') ||
    !Object.hasOwn(s, 'FIN')
  )
    throw Error('Identidad o evidencia incompleta.');
  const fields = Object.fromEntries(
    s['BUSQUEDA CONCRETA']
      .split(/\r?\n/)
      .map((l) => l.split(/=(.*)/s).slice(0, 2))
      .filter((p) => p.length === 2),
  );
  if (!['found', 'not_visible', 'parser_missing'].includes(fields.status))
    throw Error('Estado de evidencia no válido.');
  const summary = {
    lookup: id,
    label: d.label,
    checkedAt: raw.checkedAt,
    status: fields.status,
    readOnly: true,
    limited: raw.limited,
    version: fields.version || null,
    release: fields.release || null,
  };
  let fresh = { ...previous, specificChecks: { ...previous.specificChecks, [id]: summary } };
  if (d.extension && fields.status === 'found') {
    if (
      (fields.version || '').length > 120 ||
      !/^\d+(?:\.\d+){1,5}(?:[-+._][a-zA-Z0-9.-]+)?$/.test(fields.version || '')
    )
      throw Error('Versión de extensión no válida.');
    summary.release = (fields.release || '').slice(0, 120);
    summary.extension = d.extension;
    fresh.extensionEvidence = {
      ...previous.extensionEvidence,
      [d.extension]: {
        version: fields.version,
        release: summary.release,
        checkedAt: raw.checkedAt,
        origin: 'SSH específico · metadato XML de la extensión',
        enabled: 'No comprobado',
      },
    };
  } else if (d.file && fields.status === 'found') {
    if (!/^11\.\d+\.\d+\.\d+$/.test((fields.version || '').trim()))
      throw Error('Versión de cPanel no válida.');
    fresh.panel = [fields.version.trim()];
    fresh.panelCheckedAt = raw.checkedAt;
  } else if (d.rx) {
    if (!Object.hasOwn(s, 'PAQUETES CONCRETOS')) throw Error('Falta la consulta de paquetes.');
    const incoming = s['PAQUETES CONCRETOS']
      .split(/\r?\n/)
      .map((l) => l.split('\t'))
      .filter((p) => p.length >= 3)
      .map(([name, version, architecture]) => ({ name, version, architecture }));
    if (incoming.some((p) => !d.rx.test(p.name))) throw Error('Datos fuera de alcance.');
    fresh.packages = incoming.length
      ? [...previous.packages.filter((p) => !d.rx.test(p.name)), ...incoming]
      : previous.packages;
    summary.packages = incoming;
    summary.count = incoming.length;
    if (d.kernel) fresh.runningKernel = lines[at + 2];
    fresh.packageCheckedAt = { ...previous.packageCheckedAt };
    for (const p of incoming) fresh.packageCheckedAt[p.name] = raw.checkedAt;
  }
  if (d.rx) {
    fresh.phpRuntimes = fresh.packages.filter((p) =>
      /^(?:(?:plesk|alt)-php\d\d|ea-php\d\d-php(?:-cli|-fpm)?|php\d*(?:\.\d+)?(?:-cli|-fpm)?)$/.test(p.name),
    );
    fresh.corePackages = fresh.packages.filter((p) =>
      /^(?:sw-nginx|nginx|ea-nginx|sw-cp-server|sw-engine|httpd|apache2|mod_http2|ea-apache24|openssh-server|openssl|sudo)(?::[^ ]+)?$/.test(
        p.name,
      ),
    );
    if (!summary.count) summary.status = 'no_packages_observed';
  }
  return { fresh, summary, found: fields.status === 'found' && (!d.rx || summary.count > 0) };
}
module.exports = { definitions, capability, queryFor, mergeSpecific };
