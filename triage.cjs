'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  vm = require('node:vm'),
  { createHash } = require('node:crypto'),
  { inventoryFile } = require('./inventory-file.cjs');
// Inventario de partida: ruta en config.local.json (relativa a la raíz del espacio de trabajo).
// Sin workspaceRoot configurado, la raíz es la de siempre (dos niveles sobre la app).
const baselinePath = (config) =>
  path.resolve(
    config.workspaceRoot || path.resolve(__dirname, '../..'),
    config.inventoryBaseline || 'outputs/inventario-seguridad-2026-11-23/inventario-seguridad.json',
  );
const baseFile = baselinePath(require('./config.cjs').loadConfig());
const { forProducts } = require('./review-profiles.cjs');
const { review: reviewVersions } = require('./version-assessment.cjs');
const { classifyAssociation } = require('./association.cjs');
const catalogCache = new WeakMap();
function catalog(a) {
  let c = catalogCache.get(a);
  if (!c) {
    c = new Map(products.filter((p) => p[2]).map((p) => [p[0], a.packages.filter((x) => p[2].test(x.name))]));
    catalogCache.set(a, c);
  }
  return c;
}
const products = [
  ['NGINX', /\bnginx\b/i, /nginx/i],
  ['PHP', /\bphp(?:\s*\d|\b)/i, /^(?:php|plesk-php|alt-php|ea-php)/i],
  [
    'Apache HTTP Server',
    /\bapache(?:\s+http(?:d|\s+server))?\b|\bhttpd\b|mod_http2/i,
    /^(?:httpd|apache2|mod_http2|ea-apache24)/i,
  ],
  ['Plesk', /\bplesk\b/i, /^(?:plesk|psa|sw-cp-server)/i],
  ['cPanel', /\bcpanel\b|easyapache/i, /^(?:cpanel|ea-apache24)/i],
  ['OpenSSH', /\bopenssh\b/i, /^openssh/i],
  ['OpenSSL', /\bopenssl\b/i, /^openssl/i],
  ['MariaDB', /\bmariadb\b/i, /mariadb/i],
  ['MySQL', /\bmysql\b/i, /mysql/i],
  ['PostgreSQL', /\bpostgres(?:ql)?\b/i, /postgres/i],
  ['Redis', /\bredis\b/i, /redis/i],
  ['Exim', /\bexim\b/i, /exim/i],
  ['Dovecot', /\bdovecot\b/i, /dovecot/i],
  ['Roundcube', /\broundcube\b/i, /roundcube/i],
  ['Docker', /\bdocker\b/i, /docker/i],
  ['WordPress', /\bwordpress\b/i, null],
  ['Fortinet / FortiGate', /\bfortinet\b|\bfortigate\b|\bfortios\b/i, null],
  ['Linux', /\blinux kernel\b|\bkernel\b/i, /^kernel|^linux-image/i],
];
function inventory(state) {
  // Sin inventario de seguridad (instalación nueva o clon del repositorio): no hay servidores.
  if (!fs.existsSync(baseFile)) return [];
  const base = JSON.parse(fs.readFileSync(baseFile, 'utf8'));
  return base.assets.map((a) => ({ ...a, ...state.securityInventory?.[a.alias] }));
}
function uiIds(file = inventoryFile()) {
  const box = {};
  vm.runInNewContext(
    fs.readFileSync(file, 'utf8') + ';this.ids=Object.fromEntries(servers.map(s=>[s.name,s.id]));',
    box,
  );
  return box.ids;
}
function validRule(r) {
  return !!(
    r &&
    typeof r.id === 'string' &&
    r.id.length <= 100 &&
    typeof r.product === 'string' &&
    products.some((p) => p[0] === r.product) &&
    typeof r.package === 'string' &&
    /^[a-zA-Z0-9+_.:-]{1,150}$/.test(r.package) &&
    typeof r.os === 'string' &&
    r.os.length >= 4 &&
    r.os.length <= 150 &&
    typeof r.cve === 'string' &&
    /^CVE-\d{4}-\d{4,}$/.test(r.cve) &&
    Array.isArray(r.fixedVersions) &&
    r.fixedVersions.length > 0 &&
    r.fixedVersions.length <= 50 &&
    Array.isArray(r.affectedVersions) &&
    r.affectedVersions.length <= 100 &&
    [...r.fixedVersions, ...r.affectedVersions].every(
      (v) => typeof v === 'string' && v.length > 0 && v.length < 250,
    ) &&
    !r.fixedVersions.some((v) => r.affectedVersions.includes(v)) &&
    Array.isArray(r.conditions) &&
    r.conditions.length <= 20 &&
    r.conditions.every((c) => typeof c === 'string' && c.length < 300) &&
    typeof r.source === 'string' &&
    /^https:\/\//.test(r.source) &&
    r.source.length < 2000 &&
    /^\d{4}-\d{2}-\d{2}$/.test(r.checked)
  );
}
function assessMetadata(n, assets, rules = [], now = new Date().toISOString()) {
  const body = n.title + ' ' + (n.excerpt || ''),
    detected = products.filter((p) => p[1].test(body));
  const matches = [];
  for (const a of assets) {
    const cat = catalog(a),
      hits = detected.filter((p) => p[2] && cat.get(p[0]).length);
    if (!hits.length) continue;
    const missing = [],
      verdicts = [];
    for (const p of hits) {
      const packages = cat.get(p[0]),
        relevant = rules.filter(
          (r) => validRule(r) && r.product === p[0] && (n.cves || []).includes(r.cve) && a.os === r.os,
        );
      if (relevant.length) {
        const uncovered = (n.cves || []).filter((c) => !relevant.some((r) => r.cve === c));
        if (uncovered.length) {
          verdicts.push('needs_info');
          missing.push(`${p[0]}: faltan criterios de revisión para ${uncovered.join(', ')}.`);
        }
        const unscoped = packages.filter((x) => !relevant.some((r) => r.package === x.name));
        if (unscoped.length) {
          verdicts.push('needs_info');
          missing.push(
            `${p[0]}: falta determinar si los otros ${unscoped.length} paquetes/componentes observados están dentro del alcance del aviso (${unscoped
              .slice(0, 8)
              .map((x) => x.name)
              .join(', ')}). No se da por corregido el producto completo.`,
          );
        }
      }
      if (!relevant.length) {
        missing.push(
          `${p[0]}: aviso primario con CVE, nombre del paquete del proveedor, sistema/distribución exactos, revisiones completas afectadas y corregidas, y condiciones de explotación.`,
        );
        verdicts.push('needs_info');
      }
      for (const r of relevant) {
        const installed = packages.filter((x) => x.name === r.package);
        if (!installed.length) {
          missing.push(`${r.cve}: falta inventario del paquete ${r.package}.`);
          verdicts.push('needs_info');
          continue;
        }
        const versions = installed.map((x) => x.version);
        if (versions.every((v) => r.fixedVersions.includes(v))) {
          verdicts.push('patch_installed');
          missing.push(
            `${r.cve} · ${r.package}: paquete corregido según la regla aportada (${r.source}); falta evidencia de que TODOS los procesos/instancias utilizan ese parche. La versión por sí sola no acredita resolución.`,
          );
        } else if (versions.some((v) => r.affectedVersions.includes(v))) {
          verdicts.push(r.conditions.length ? 'needs_info' : 'affected');
          for (const c of r.conditions) missing.push(`${r.cve}: comprobar ${c}`);
        } else {
          verdicts.push('needs_info');
          missing.push(
            `${r.cve} · ${r.package}: la revisión instalada (${versions.join(', ')}) no figura en la tabla exacta aportada; contrastar backports con ${r.source}.`,
          );
        }
      }
    }
    if (hits.some((p) => p[0] === 'NGINX'))
      missing.push(
        'NGINX: configuración efectiva de HTTP/2 por servicio/vhost y versión cargada por los procesos; la configuración parcial no basta.',
      );
    if (hits.some((p) => p[0] === 'PHP'))
      missing.push(
        'PHP: intérprete y extensión utilizados por cada sitio afectado; paquete instalado y FPM activo no identifican cada aplicación.',
      );
    const reviewDates = forProducts(hits.map((p) => p[0]))
      .map((key) => a.componentCheckedAt?.[key])
      .filter((d) => Date.parse(d) > Date.parse(a.checkedAt));
    matches.push({
      alias: a.alias,
      products: hits.map((p) => p[0]),
      packages: a.packages.filter((x) => hits.some((p) => p[2].test(x.name))),
      inventoryAt: a.checkedAt,
      partialCheckedAt: reviewDates.sort().at(-1) || null,
      componentCheckedAt: Object.fromEntries(
        forProducts(hits.map((p) => p[0])).map((key) => [key, a.componentCheckedAt?.[key] || a.checkedAt]),
      ),
      status: verdicts.includes('affected')
        ? 'affected'
        : verdicts.length && verdicts.every((v) => v === 'patch_installed')
          ? 'patch_installed'
          : 'needs_info',
      missing: [...new Set(missing)],
    });
  }
  const missing = [];
  if (!detected.length)
    missing.push(
      'Identificar producto y componente afectados y enlazar el aviso primario. El titular/extracto no permiten identificarlos.',
    );
  for (const p of detected.filter((p) => !p[2]))
    missing.push(
      `${p[0]}: no hay inventario de ese producto. Añadir producto/edición/versión, equipo o sitio y componentes afectados; no se puede concluir ausencia.`,
    );
  if (!matches.length && detected.some((p) => p[2]))
    missing.push(
      'No se observó el producto en los paquetes consultados. Falta comprobar instalaciones manuales, aplicaciones y contenedores antes de descartar afectación.',
    );
  const status = matches.some((m) => m.status === 'affected')
    ? 'affected'
    : matches.length && matches.every((m) => m.status === 'patch_installed')
      ? 'patch_installed'
      : matches.length
        ? 'match'
        : 'needs_info';
  return {
    checkedAt: now,
    inventoryAt:
      assets
        .map((a) => a.checkedAt)
        .sort()
        .at(-1) || null,
    inventoryOldestAt: assets.map((a) => a.checkedAt).sort()[0] || null,
    mode: 'Cruce local de metadatos; no verifica por sí solo el contenido del aviso',
    status,
    products: detected.map((p) => p[0]),
    matches,
    missing,
  };
}
function ruleSet(state) {
  return [
    ...(state.assessmentRules || []),
    ...state.consultations.flatMap((q) => q.answer?.assessmentRules || []),
  ]
    .filter(validRule)
    .slice(0, 3000);
}
function assess(n, assets, rules = [], now = new Date().toISOString()) {
  const result = assessMetadata(n, assets, rules, now),
    versionReview = reviewVersions(n, assets);
  if (!versionReview) return classifyAssociation(n, result, null, assets, rules, validRule);
  result.versionReview = versionReview;
  result.status = versionReview.status;
  result.mode =
    'Comparación de versiones con criterios de fuentes primarias fechadas; ejecución efectiva no comprobada';
  result.missing = [];
  for (const m of result.matches) {
    const verdict = versionReview.results.find((r) => r.alias === m.alias);
    if (verdict) {
      m.status = verdict.status;
      m.missing = verdict.checks
        .filter((c) => c.status === 'needs_info')
        .map((c) => c.component + ': ' + c.reason);
    }
  }
  return classifyAssociation(n, result, versionReview, assets, rules, validRule);
}
function createTriage(store, { now = () => new Date(), inventoryProvider = inventory } = {}) {
  const transient = new Map();
  let stats = {};
  function run(items = [], { ingest = true } = {}) {
    const time = now().toISOString();
    let report;
    store.update((s) => {
      const assets = inventoryProvider(s),
        rules = ruleSet(s),
        all = new Map((s.news || []).map((n) => [n.id, n]));
      for (const n of transient.values()) all.set(n.id, n);
      for (const n of items) all.set(n.id, n);
      const history = [];
      for (const n of all.values()) {
        const previous = s.news.find((x) => x.id === n.id),
          comparison = assess(n, assets, rules, time),
          matched = comparison.association === 'confirmed' && comparison.matches.length > 0,
          entry = { ...n, comparison };
        if (matched || previous?.retainedForMatch) {
          entry.retainedForMatch = true;
          entry.firstMatchedAt = previous?.firstMatchedAt || time;
          entry.events = previous?.events || [];
          const signature = createHash('sha256')
            .update(
              JSON.stringify({
                title: n.title,
                excerpt: n.excerpt,
                cves: n.cves,
                status: comparison.status,
                m: comparison.matches.map((m) => [m.alias, m.status, m.packages]),
                rules: rules.filter((r) => (n.cves || []).includes(r.cve)),
                criteria: comparison.versionReview,
              }),
            )
            .digest('hex');
          if (signature !== previous?.comparisonSignature) {
            entry.events = [
              ...entry.events,
              {
                at: time,
                type: previous ? 'rechecked' : 'matched',
                status: comparison.status,
                inventoryAt: comparison.inventoryAt,
                summary: previous
                  ? 'Reevaluada la coincidencia o sus evidencias.'
                  : 'Primera coincidencia con tecnologías inventariadas.',
              },
            ];
          }
          entry.comparisonSignature = signature;
          history.push(entry);
          transient.delete(n.id);
        } else if (ingest || transient.has(n.id)) transient.set(n.id, entry);
      }
      for (const [id, n] of transient)
        if (Date.parse(n.lastSeen || n.firstSeen || time) < now().getTime() - 48 * 3600e3)
          transient.delete(id);
      while (transient.size > 2000) transient.delete(transient.keys().next().value);
      for (const n of history) {
        for (const m of n.comparison.matches) {
          const a = assets.find((a) => a.alias === m.alias),
            evidenceId = createHash('sha256')
              .update(JSON.stringify([a.os, a.packages]))
              .digest('hex')
              .slice(0, 24);
          store.evidence.put(evidenceId, { os: a.os, packages: a.packages });
          m.evidenceId = evidenceId;
          delete m.packages;
        }
        const e = n.events.at(-1);
        if (e && e.at === time)
          e.evidenceIds = n.comparison.matches.map((m) => ({
            alias: m.alias,
            evidenceId: m.evidenceId,
            inventoryAt: m.inventoryAt,
            componentCheckedAt: m.componentCheckedAt,
          }));
      }
      s.news = history;
      s.triage = {
        lastChecked: time,
        inventoryAt:
          assets
            .map((a) => a.checkedAt)
            .sort()
            .at(-1) || null,
        inventoryOldestAt: assets.map((a) => a.checkedAt).sort()[0] || null,
        historical: history.length,
        temporary: transient.size,
        policy: 'Solo coincidencias persistentes; resto temporal en memoria, máximo 48 h y 2.000 entradas.',
      };
      stats = s.triage;
      report = { ...stats };
    });
    return report;
  }
  function listing({ newsId, detail = false } = {}) {
    const s = store.read().state;
    if (newsId) s.news = s.news.filter((n) => n.id === newsId);
    if (!detail)
      for (const n of s.news)
        if (n.comparison?.versionReview) {
          n.comparison.versionReview.detailsDeferred = true;
          n.comparison.versionReview.results = n.comparison.versionReview.results.map((r) => ({
            alias: r.alias,
            status: r.status,
          }));
        }
    for (const n of s.news)
      for (const m of n.comparison?.matches || []) {
        const evidence = store.evidence.get(m.evidenceId),
          packages = (evidence?.packages || []).filter((p) =>
            products.some((product) => m.products.includes(product[0]) && product[2]?.test(p.name)),
          );
        m.packageCount = packages.length;
        m.packages = packages.slice(0, 12);
      }
    return {
      ...s.triage,
      items: [...transient.values(), ...s.news].sort(
        (a, b) => Date.parse(b.lastSeen || b.firstSeen) - Date.parse(a.lastSeen || a.firstSeen),
      ),
      history: s.news,
      jobs: s.verificationJobs || [],
      inventoryDates: inventoryProvider(s).map((a) => ({ alias: a.alias, checkedAt: a.checkedAt })),
    };
  }
  function ingest(source, items, time, method) {
    const { mergeNews } = require('./collector.cjs');
    const s = store.read().state;
    const scratch = { news: [...transient.values(), ...s.news] };
    const counts = mergeNews(scratch, source, items, time, method);
    run(scratch.news);
    return counts;
  }
  return { run, listing, ingest, inventory: () => inventoryProvider(store.read().state) };
}
module.exports = { assess, inventory, validRule, createTriage, uiIds, baselinePath };
