'use strict';
const { specification } = require('./advisory-catalog.cjs');
const { capability } = require('./targeted-lookups.cjs');
const { verrevcmp } = require('./versions.cjs');
const SOURCE = {
  pleskNginx: 'https://support.plesk.com/hc/en-us/articles/45139407796119',
  pleskPhp: 'https://support.plesk.com/hc/en-us/articles/45146523211671',
  cpanelPhp: 'https://support.cpanel.net/hc/en-us/articles/45152249350423',
  cpanelApache: 'https://support.cpanel.net/hc/en-us/articles/44958593582103',
  ubuntuApache: 'https://ubuntu.com/security/CVE-2026-119618',
  redhatApache: 'https://access.redhat.com/security/cve/cve-2026-119618',
  debianApache: 'https://security-tracker.debian.org/tracker/CVE-2026-119618',
};
function numbers(v) {
  return (
    String(v)
      .replace(/^\d+:/, '')
      .match(/^\d+(?:\.\d+)*/)?.[0]
      .split('.')
      .map(Number) || null
  );
}
// Pre-release justo detrás del prefijo numérico (sin época): '~' como en dpkg/rpm (1.31.9~rc1) o
// los sufijos upstream rc/beta/alpha, pegados o tras '-', '.' o '_' (1.31.9-rc1, 4.98-RC2,
// 2.4.71beta). Devuelve la etiqueta normalizada para ordenar pre-releases entre sí, o null si es
// una versión final; lo que sigue a '-' en la etiqueta (revisión del paquete) no cuenta.
function prerelease(v) {
  const rest = String(v)
    .replace(/^\d+:/, '')
    .replace(/^\d+(?:\.\d+)*/, '');
  const m = rest.match(/^~(.*)$/s) || rest.match(/^[-._]?((?:alpha|beta|rc)(?![a-z]).*)$/is);
  return m ? m[1].split('-')[0].toLowerCase() : null;
}
// Orden: prefijo numérico; con el mismo número, una pre-release va antes que la final (como dpkg y
// rpm con '~'), y dos pre-releases se ordenan por su etiqueta con el algoritmo de dpkg. Así una
// pre-release nunca alcanza un umbral corregido. El resto del sufijo (-1.el9, -1ubuntu1, +p…) se
// ignora, como antes: los umbrales son upstream o builds de proveedor.
function compare(a, b) {
  const x = numbers(a),
    y = numbers(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return Math.sign(d);
  }
  const p = prerelease(a),
    q = prerelease(b);
  if (p === null || q === null) return p === q ? 0 : p === null ? 1 : -1;
  return Math.sign(verrevcmp(p, q));
}
function pleskVersion(a) {
  const p = a.packages.find((p) => p.name === 'psa') || a.packages.find((p) => p.name === 'plesk-core');
  const tagged = p?.version.match(/\+p(18\.0\.\d+\.\d+)/)?.[1];
  return tagged || null;
}
function cpanelVersion(a) {
  return (a.panel || []).map((x) => x.match(/\b11\.\d+\.\d+\.\d+\b/)?.[0]).find(Boolean) || null;
}
function vendor(a) {
  return cpanelVersion(a) ? 'cpanel' : pleskVersion(a) ? 'plesk' : null;
}
function outcome(status, component, installed, fixed, reason, source, evidenceAt, affected) {
  const check = {
    status,
    component,
    installed: installed || 'No inventariado',
    fixed: fixed || 'Sin tabla inequívoca',
    affected: affected || 'Consultar alcance del aviso',
    reason,
    source,
    evidenceAt,
  };
  if (status === 'needs_info') check.sshLookup = capability(check);
  return check;
}
function aggregate(rows) {
  if (rows.some((r) => r.status === 'affected')) return 'affected';
  if (rows.some((r) => r.status === 'needs_info')) return 'needs_info';
  if (rows.some((r) => r.status === 'resolved')) return 'resolved';
  return rows.every((r) => r.status === 'informational') ? 'informational' : 'not_applicable';
}
function evaluate(a, s) {
  const out = [],
    v = vendor(a),
    date = (key) => a.componentCheckedAt?.[key] || a.checkedAt;
  const add = (
    status,
    component,
    installed,
    fixed,
    reason,
    source = s.source,
    key = '',
    affected = s.affected,
  ) => {
    const check = outcome(status, component, installed, fixed, reason, source, date(key), affected);
    if (check.sshLookup?.id && a.specificChecks?.[check.sshLookup.id])
      check.lastLookup = a.specificChecks[check.sshLookup.id];
    out.push(check);
  };
  const missing = (component, reason, fixed) => add('needs_info', component, null, fixed, reason);
  const pkg = (p, fixed, source = s.source, key = '', affected = s.affected) => {
    const c = compare(p.version, fixed);
    add(
      c === null ? 'needs_info' : c >= 0 ? 'resolved' : 'affected',
      p.name,
      p.version,
      fixed,
      c === null
        ? 'La revisión no se puede comparar con seguridad.'
        : c >= 0
          ? 'La versión instalada alcanza la corrección del proveedor.'
          : 'La revisión instalada es anterior a la corrección del proveedor; explotación efectiva no comprobada.',
      source,
      key,
      affected,
    );
    out.at(-1).evidenceAt = a.packageCheckedAt?.[p.name] || out.at(-1).evidenceAt;
  };
  const absent = (component) =>
    add(
      'not_applicable',
      component,
      'No observado en el inventario de paquetes',
      'No procede',
      'Componente del proveedor no instalado en el alcance de paquetes consultado. No cubre instalaciones manuales o contenedores.',
    );
  function panel(minima = s.fixedPlesk, component = 'Plesk', source = s.source) {
    const installed = pleskVersion(a);
    if (!installed) {
      missing(
        component,
        'Falta la revisión completa de Plesk y su Update; la versión genérica 18.0 no basta.',
      );
      return;
    }
    const branch = numbers(installed)[2],
      known = Object.keys(minima)
        .map(Number)
        .sort((a, b) => a - b),
      threshold =
        minima[branch] !== undefined
          ? `18.0.${branch}.${minima[branch]}`
          : branch > known.at(-1)
            ? `18.0.${known.at(-1)}.${minima[known.at(-1)]}`
            : null;
    if (!threshold) {
      missing(component, 'Falta una tabla de corrección para esta rama de Plesk.');
      return;
    }
    add(
      compare(installed, threshold) >= 0 ? 'resolved' : 'affected',
      component,
      installed,
      threshold,
      compare(installed, threshold) >= 0
        ? 'Build de Plesk con la corrección indicada por su fabricante.'
        : 'Build anterior al Update corregido.',
      source,
      'plesk',
    );
  }
  if (s.kind === 'informational') {
    add(
      'informational',
      'Artículo de ayuda',
      null,
      null,
      'No es un aviso con una vulnerabilidad y versiones afectadas/corregidas.',
    );
    return out;
  }
  if (s.kind === 'unknown-products') {
    missing('Alcance pendiente', s.missing);
    return out;
  }
  if (s.kind === 'windows') {
    add(
      'not_applicable',
      'Plesk PHP para Windows',
      a.os,
      'Solo Windows',
      'El activo inventariado es Linux. No se atribuye este aviso de Windows a PHP Linux.',
    );
    return out;
  }
  const expectedVendor = s.vendor || (s.kind === 'cpanel' ? 'cpanel' : s.kind === 'plesk' ? 'plesk' : null);
  if (expectedVendor && v !== expectedVendor) {
    add(
      'not_applicable',
      'Ámbito del proveedor',
      v || a.os,
      expectedVendor,
      'El producto del aviso no corresponde al panel de este activo.',
    );
    return out;
  }
  if (s.kind === 'cpanel') {
    const installed = cpanelVersion(a),
      branch = numbers(installed)?.[1],
      fixed =
        s.fixed[branch] ||
        (s.laterBranches && branch > Math.max(...Object.keys(s.fixed).map(Number))
          ? Object.values(s.fixed).at(-1)
          : null);
    if (!fixed) missing('cPanel & WHM', 'Falta la versión de cPanel o el umbral corregido de su rama.');
    else
      add(
        compare(installed, fixed) >= 0 ? 'resolved' : 'affected',
        'cPanel & WHM',
        installed,
        fixed,
        compare(installed, fixed) >= 0
          ? 'Build corregido según la tabla del fabricante.'
          : 'Build anterior al parche. Revisar las condiciones del aviso.',
        s.source,
        '',
      );
    out.at(-1).evidenceAt = a.panelCheckedAt || a.checkedAt;
    return out;
  }
  if (s.kind === 'plesk') {
    panel();
    return out;
  }
  if (s.kind === 'extension' || s.kind === 'rest') {
    if (s.kind === 'rest') panel();
    for (const [component, fixed] of s.components) {
      const e = a.extensionEvidence?.[component];
      if (e?.version) {
        pkg({ name: component, version: e.version }, fixed, s.source);
        out.at(-1).evidenceAt = e.checkedAt;
        out.at(-1).origin = e.origin;
      } else
        missing(
          component,
          `Se necesita versión instalada o ausencia confirmada de la extensión ${component}. La revisión del panel no acredita la revisión de sus extensiones.`,
          fixed,
        );
    }
    return out;
  }
  if (s.kind === 'toolkit') {
    const p = a.packages.find((p) => /^wp-toolkit(?:-cpanel)?$/.test(p.name));
    if (p) pkg(p, s.fixed, s.source, 'cpanel');
    else
      missing('WP Toolkit', 'Falta la versión del Toolkit; no se deduce de la versión de cPanel.', s.fixed);
    return out;
  }
  if (s.kind === 'accelerate') {
    if (!/CloudLinux/i.test(a.os)) {
      add(
        'not_applicable',
        'AccelerateWP en CloudLinux',
        a.os,
        s.fixed,
        'El aviso limita el producto a CloudLinux; este activo inventariado utiliza otro sistema.',
      );
    } else
      missing(
        'AccelerateWP',
        'Se necesitan versión del componente, estado de Object Cache y existencia del respaldo expuesto, sin leer secretos.',
        s.fixed,
      );
    return out;
  }
  if (s.kind === 'exim') {
    const p = a.packages.find((p) => /^(?:cpanel-)?exim$/.test(p.name));
    if (p) pkg(p, s.fixed, s.source, 'exim');
    else missing('Exim', 'Falta la revisión instalada de Exim.', s.fixed);
    return out;
  }
  if (s.kind === 'openssl') {
    const list = a.packages.filter((p) =>
      /^(?:openssl(?:-libs)?|libssl\d+(?:[a-z0-9]*)?)(?::.*)?$/.test(p.name),
    );
    if (!list.length) missing('OpenSSL', 'Falta la versión real de la biblioteca OpenSSL.');
    for (const p of list) {
      const x = numbers(p.version);
      if (x && x[0] < 4)
        add(
          'not_applicable',
          p.name,
          p.version,
          'Fuera de OpenSSL 4.0/4.1',
          'El proveedor excluye OpenSSL 3.5 y anteriores del rango de este CVE.',
          s.source,
          'openssl',
        );
      else
        missing(
          p.name,
          'Se necesita tabla corregida para la rama OpenSSL 4.x y confirmar la llamada EVP_EncodeBlock con tamaños controlables.',
        );
    }
    return out;
  }
  if (s.kind === 'roundcube' || s.kind === 'upload') {
    const list = a.packages.filter((p) =>
      /^(?:plesk-roundcube|cpanel-roundcubemail|roundcube)(?::.*)?$/.test(p.name),
    );
    if (!list.length) {
      if (v === 'plesk' || v === 'cpanel') absent('Roundcube del proveedor');
      else missing('Roundcube', 'Falta inventario de Roundcube.');
    }
    for (const p of list) {
      const branch = numbers(p.version);
      const threshold = branch?.[0] === 1 && branch?.[1] === 7 ? '1.7.5' : s.fixed || s.roundcube;
      pkg(
        p,
        threshold,
        s.source,
        'roundcube',
        'Roundcube 1.6 anterior a 1.6.20 / rama 1.7 anterior a 1.7.5.',
      );
    }
    if (s.kind === 'upload')
      missing(
        'Ghostscript y otras aplicaciones',
        s.missing,
        'Ghostscript upstream 10.08.0 o backport confirmado del sistema',
      );
    return out;
  }
  if (s.kind === 'nginx') {
    if (v === 'plesk') {
      for (const name of ['sw-nginx', 'sw-cp-server']) {
        const p = a.packages.find((p) => p.name === name);
        if (!p) {
          absent(name);
          continue;
        }
        const build = p.version.match(/\+p(18\.0\.\d+\.\d+)/)?.[1];
        if (!build) {
          missing(name, 'Falta la revisión de proveedor con el Update que incorpora NGINX corregido.');
          continue;
        }
        const branch = numbers(build)[2],
          min = { 81: 9, 82: 4 };
        if (branch < 81 || min[branch] === undefined) {
          missing(name, 'Falta la tabla corregida para esta rama.');
          continue;
        }
        const fixed = `18.0.${branch}.${min[branch]}`;
        add(
          compare(build, fixed) >= 0 ? 'resolved' : 'affected',
          name,
          p.version,
          fixed + ' (NGINX 1.30.7)',
          compare(build, fixed) >= 0
            ? 'El paquete contiene la revisión corregida de Plesk, también para el servidor del panel.'
            : 'Update de Plesk anterior al parche. HTTP/2/3 y otras condiciones siguen sin comprobar.',
          SOURCE.pleskNginx,
          name === 'sw-nginx' ? 'nginx' : 'plesk',
        );
      }
    } else if (v === 'cpanel') {
      const p = a.packages.find((p) => p.name === 'ea-nginx');
      if (p) pkg(p, '1.31.9', 'https://support.cpanel.net/hc/en-us/articles/45136220741399', 'nginx');
      else absent('ea-nginx');
    } else
      missing(
        'NGINX',
        'Se necesita paquete completo, proveedor y su tabla de versiones corregidas; no se compara un backport solo por el número upstream.',
      );
    return out;
  }
  if (s.kind === 'apache') {
    const ea = a.packages.find((p) => p.name === 'ea-apache24'),
      deb = a.packages.find((p) => /^apache2(?::.*)?$/.test(p.name)),
      mod = a.packages.find((p) => p.name === 'mod_http2');
    if (ea) pkg(ea, '2.4.71', SOURCE.cpanelApache, 'apache', 'Apache 2.4.55–2.4.70 con mod_http2.');
    else if (deb && /Ubuntu 24\.04/.test(a.os)) {
      const m = deb.version.match(/^2\.4\.58-1ubuntu8\.(\d+)$/);
      if (m)
        add(
          Number(m[1]) >= 19 ? 'resolved' : 'affected',
          deb.name,
          deb.version,
          '2.4.58-1ubuntu8.19',
          Number(m[1]) >= 19
            ? 'Backport de Ubuntu confirmado; no exige alcanzar Apache upstream 2.4.71.'
            : 'Revisión Ubuntu anterior a la corrección.',
          SOURCE.ubuntuApache,
          'apache',
        );
      else
        missing(
          deb.name,
          'Se necesita comparar la revisión completa con la tabla de Ubuntu para esta rama.',
          '2.4.58-1ubuntu8.19',
        );
    } else if (mod && compare(mod.version, '2.0.8') < 0)
      add(
        'not_applicable',
        mod.name,
        mod.version,
        'Módulo afectado desde 2.0.8',
        'Esta versión del módulo queda fuera del código afectado, según el aviso del proveedor.',
        SOURCE.redhatApache,
        'apache',
      );
    else if (mod && /AlmaLinux 9[.]/.test(a.os) && mod.version === '2.0.26-7.el9_9.1')
      add(
        'resolved',
        mod.name,
        mod.version,
        '2.0.26-7.el9_9.1',
        'La revisión completa coincide con el backport de ALSA-2026:98981.',
        'https://github.com/AlmaLinux/osv-database/blob/master/advisories/almalinux9/ALSA-2026%3A98981.json',
        'apache',
      );
    else if (deb && /Debian/.test(a.os))
      missing(
        deb.name,
        `Instalada ${deb.version}. Falta confirmación de backport/ELTS para Debian 11; no basta aplicar la tabla de Debian 12 o la de cPanel.`,
        'Revisión corregida Debian 11 / ELTS',
      );
    else if (!mod && /AlmaLinux|CentOS/.test(a.os)) absent('mod_http2');
    else
      missing(
        'mod_http2',
        'Falta la errata exacta de la distribución para el paquete instalado, configuración HTTP/2 y posible módulo alternativo.',
      );
    return out;
  }
  if (s.kind === 'php') {
    const minima =
        s.release === 'october'
          ? { 8.2: '8.2.35', 8.3: '8.3.36', 8.4: '8.4.27', 8.5: '8.5.12' }
          : { 8.2: '8.2.36', 8.3: '8.3.37', 8.4: '8.4.28', 8.5: '8.5.13' },
      list = a.packages.filter((p) => /^(?:plesk-php\d\d|ea-php\d\d-php(?:-cli|-fpm)?)$/.test(p.name));
    if (!list.length)
      missing(
        'PHP',
        'Falta identificar el intérprete y los paquetes reales utilizados por las aplicaciones.',
      );
    for (const p of list) {
      const x = numbers(p.version),
        branch = x?.slice(0, 2).join('.'),
        fixed = minima[branch];
      if (fixed)
        pkg(
          p,
          fixed,
          p.name.startsWith('plesk-')
            ? s.release === 'october'
              ? 'https://support.plesk.com/hc/en-us/articles/44397729587351'
              : SOURCE.pleskPhp
            : s.release === 'october'
              ? 'https://support.cpanel.net/hc/en-us/articles/44397389677335'
              : SOURCE.cpanelPhp,
          'php',
        );
      else
        add(
          'needs_info',
          p.name,
          p.version,
          'Backport exacto del proveedor para ' + branch,
          'La misma versión upstream puede existir antes y después del backport. Falta la revisión corregida completa/ELS y saber qué sitios usan esta rama.',
          p.name.startsWith('plesk-') ? SOURCE.pleskPhp : SOURCE.cpanelPhp,
          'php',
        );
    }
    if (v === 'plesk')
      panel(
        s.release === 'october' ? { 80: 11, 81: 4 } : { 81: 9, 82: 4 },
        'Motor PHP de Plesk (sw-engine)',
        s.release === 'october'
          ? 'https://support.plesk.com/hc/en-us/articles/44397729587351'
          : SOURCE.pleskPhp,
      );
    else if (v === 'cpanel')
      missing(
        'PHP interno de cPanel',
        'Falta versión completa del PHP interno del panel; la versión de los sitios y la de cPanel no acreditan ese intérprete.',
        s.release === 'october'
          ? 'Build cPanel corregido para PHP2Shell'
          : 'PHP 8.4.28 en ramas modernas / 8.1.34 en v110',
      );
    return out;
  }
  missing('Caso sin regla', 'Faltan criterios de comparación específicos.');
  return out;
}
function review(n, assets) {
  const s = specification(n);
  if (!s) return null;
  const results = assets
    .map((a) => ({ alias: a.alias, checks: evaluate(a, s) }))
    .map((r) => ({ ...r, status: aggregate(r.checks) }));
  return {
    checked: s.checked,
    source: s.source,
    sourceVerified: s.sourceVerified !== false,
    sources: [
      ...new Set(
        [s.source, s.extraSource, ...results.flatMap((r) => r.checks.map((c) => c.source))].filter(Boolean),
      ),
    ],
    kind: s.kind,
    scope:
      'Versiones de paquetes administrados e inventario disponible; no verifica procesos cargados, explotación, instalaciones manuales o contenedores.',
    runtime: 'No comprobado: una corrección por versión instalada no acredita la carga efectiva del parche.',
    status: aggregate(results.map((r) => ({ status: r.status }))),
    results,
  };
}
module.exports = { review, evaluate, compare, aggregate, pleskVersion, cpanelVersion };
