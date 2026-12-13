'use strict';
const { specification } = require('./advisory-catalog.cjs');
function componentScope(n, asset) {
  const s = specification(n);
  if (!s) return { present: false, required: ['Componente del aviso aún sin identificar'], evidence: [] };
  const packages = asset.packages || [],
    evidence = [],
    missing = [];
  function requirePackages(label, pattern) {
    const found = packages.filter((p) => pattern.test(p.name));
    if (found.length)
      evidence.push(
        ...found.map((p) => ({
          component: label,
          package: p.name,
          version: p.version,
          origin: 'Inventario de paquetes',
        })),
      );
    else missing.push(label);
    return found.length > 0;
  }
  switch (s.kind) {
    case 'upload':
      requirePackages(
        'Roundcube',
        /^(?:plesk-roundcube|cpanel-roundcubemail|cpanel-roundcube|roundcube)(?::.*)?$/i,
      );
      requirePackages('Ghostscript', /^(?:ghostscript(?:-[a-z0-9]+)*|libgs\d+)(?::.*)?$/i);
      break;
    case 'roundcube':
      requirePackages(
        'Roundcube',
        /^(?:plesk-roundcube|cpanel-roundcubemail|cpanel-roundcube|roundcube)(?::.*)?$/i,
      );
      break;
    case 'php':
      requirePackages(
        'Intérprete PHP o motor PHP del panel',
        /^(?:plesk-php\d\d|ea-php\d\d-php(?:-cli|-fpm)?|alt-php\d\d(?:-cli|-fpm)?|php(?:\d[.]\d)?(?:-cli|-fpm)?|sw-engine|cpanel-php\d*|alt-php-internal)(?::.*)?$/i,
      );
      break;
    case 'nginx':
      requirePackages(
        'NGINX o NGINX integrado en el servidor del panel',
        /^(?:nginx(?:-core|-full|-light)?|sw-nginx|ea-nginx|sw-cp-server)(?::.*)?$/i,
      );
      break;
    case 'apache':
      requirePackages(
        'Apache HTTP Server o su módulo HTTP/2',
        /^(?:httpd|apache2|apache2-bin|mod_http2|ea-apache24)(?::.*)?$/i,
      );
      break;
    case 'openssl':
      requirePackages('OpenSSL', /^(?:openssl(?:-libs)?|libssl\d+[a-z0-9]*)(?::.*)?$/i);
      break;
    case 'toolkit':
      requirePackages('WP Toolkit', /^wp-toolkit(?:-cpanel)?$/i);
      break;
    case 'exim':
      requirePackages('Exim', /^(?:cpanel-)?exim$/i);
      break;
    case 'accelerate':
      requirePackages('AccelerateWP', /^(?:acceleratewp|accelerate-wp)(?:-.*)?$/i);
      break;
    case 'extension':
    case 'rest': {
      let installed = 0;
      for (const [name] of s.components || []) {
        const e = asset.extensionEvidence?.[name];
        if (e?.version || e?.present === true) {
          installed++;
          evidence.push({
            component: name,
            version: e.version,
            origin: e.origin || 'Metadato inventariado de la extensión',
            checkedAt: e.checkedAt,
          });
        } else missing.push(name);
      }
      if (installed && s.kind === 'extension')
        return { present: true, required: (s.components || []).map(([n]) => n), missing, evidence };
      break;
    }
    case 'plesk':
      requirePackages('Núcleo de Plesk (función integrada)', /^(?:psa|plesk-core)$/i);
      break;
    case 'cpanel': {
      const version = (asset.panel || []).find((v) => /\b11\.\d+\.\d+\.\d+\b/.test(v));
      if (version)
        evidence.push({
          component: 'Núcleo cPanel & WHM (función integrada)',
          version,
          origin: 'Versión inventariada del núcleo',
        });
      else missing.push('Núcleo cPanel & WHM');
      if (s.requiredComponents?.includes('WP Toolkit'))
        requirePackages('WP Toolkit', /^wp-toolkit(?:-cpanel)?$/i);
      break;
    }
    default:
      missing.push('Componente concreto del aviso');
  }
  return {
    present: evidence.length > 0 && missing.length === 0,
    required: [...new Set([...evidence.map((e) => e.component), ...missing])],
    missing,
    evidence,
  };
}
module.exports = { componentScope };
