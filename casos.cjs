'use strict';
// Casos de Prioridades: un caso es un problema de seguridad (familia de paquetes vulnerable según
// OSV, o una noticia) con los servidores afectados dentro. Contrato: docs/Contrato-casos.md.
// buildCases es pura: no lee ni escribe archivos; el historial lo aporta casos-historial.cjs.
const { prioritize, LEVELS } = require('./priority.cjs');
const { mitigationOf } = require('./mitigacion.cjs');

const STATES = ['confirmed', 'unconfirmed', 'pending', 'dismissed', 'dormant', 'informational'];
const SERVER_STATES = ['confirmed', 'unconfirmed', 'pending', 'dismissed'];
const KERNEL_GROUPS = new Set(['kernel', 'linux', 'linux-lowlatency']);
const RUNNING_KERNEL = /^(kernel|kernel-core|kernel-modules|linux-image-.*)$/;
const MAX_CVES = 40;
const MAX_ADVISORIES = 25;
const MAX_TIMELINE = 30;

// Acción propuesta para el administrador (misma lógica que la vista de Prioridades).
function command(f) {
  const pkgs = [...new Set((f.packages || []).map((p) => p.name))].filter((n) =>
    /^[A-Za-z0-9+_.:-]+$/.test(n),
  );
  if (f.type === 'eol')
    return 'Planificar la migración a una versión con soporte (AlmaLinux 8/9 mediante ELevate, o reinstalación).';
  if (f.kernel?.rebootFixes)
    return 'Reiniciar en el núcleo ya instalado (' + f.kernel.newest + ') en una ventana de mantenimiento.';
  if (f.type === 'obsolete')
    return (
      'apt-cache rdepends --installed ' +
      pkgs.join(' ') +
      '   # si nada depende de ellos: apt-get purge ' +
      pkgs.join(' ')
    );
  if (!f.fixAvailable) return 'Sin corrección publicada: vigilar el aviso y valorar mitigaciones.';
  const reboot = f.kernel
    ? '\n# después: reiniciar en una ventana de mantenimiento para cargar el núcleo nuevo'
    : '';
  if (/AlmaLinux|CentOS/.test(f.os || '')) return 'dnf upgrade --refresh ' + pkgs.join(' ') + reboot;
  return 'apt-get update && apt-get install --only-upgrade ' + pkgs.join(' ') + reboot;
}

// Caso OSV al que pertenece un hallazgo.
function osvCaseOf(f) {
  if (f.type === 'eol') return { id: 'osv:eol', title: 'Sistema operativo sin soporte', family: 'eol' };
  if (f.type === 'obsolete')
    return {
      id: 'osv:obsolete',
      title: 'Bibliotecas obsoletas de versiones anteriores del sistema',
      family: 'obsolete',
    };
  if (KERNEL_GROUPS.has(f.group))
    return { id: 'osv:kernel', title: 'Núcleo Linux (kernel)', family: 'kernel' };
  const group = String(f.group || 'otros');
  // Un caso por producto: «mariadb», «mariadb-errmsg» y «mariadb-10.5» son el mismo problema.
  for (const [re, family, title] of PRODUCTS)
    if (re.test(group)) return { id: 'osv:' + family, title, family };
  return { id: 'osv:' + group, title: group, family: group };
}
const PRODUCTS = [
  [/^python3-perf$|^perf$/, 'perf', 'perf (herramienta del núcleo)'],
  [/^mariadb(-[\d.]+|-.*)?$/, 'mariadb', 'MariaDB'],
  [/^mysql(-.*)?$/, 'mysql', 'MySQL'],
  [/^python[23](\.\d+)?$/, 'python', 'Python'],
  [/^php(\d+(\.\d+)?)?$/, 'php', 'PHP'],
  [/^openssl[\d.]*$/, 'openssl', 'OpenSSL'],
  [/^(gnutls|gnutls28|gnutls30)$/, 'gnutls', 'GnuTLS'],
  [/^openssh(-.*)?$/, 'openssh', 'OpenSSH'],
  [/^(glibc|eglibc)$/, 'glibc', 'glibc'],
];

const levelRank = (p) => (p ? LEVELS.indexOf(p) : -1);
const stateRank = (s) => {
  const i = STATES.indexOf(s);
  return i < 0 ? STATES.length : i;
};

function sortCves(cves, kevSet) {
  return [...new Set(cves)].sort(
    (a, b) => Number(kevSet.has(b)) - Number(kevSet.has(a)) || b.localeCompare(a),
  );
}

function sortAdvisories(list) {
  const rank = { critical: 4, important: 3, high: 3, moderate: 2, medium: 2, low: 1 };
  return [...list].sort(
    (a, b) =>
      (rank[b.label] || 0) - (rank[a.label] || 0) || String(b.published).localeCompare(String(a.published)),
  );
}

// Versión que devolvió el servidor al confirmar. El núcleo en uso se comprobó una sola vez como @kernel.
function livePackage(f, name) {
  const rows = (f.confirmation?.packages || []).filter(
    (p) => p.pkg === name || (p.pkg === '@kernel' && f.kernel && RUNNING_KERNEL.test(name)),
  );
  if (!rows.length) return { now: null, verdict: null };
  const order = ['conflict', 'lt', 'nofix', 'ge', 'missing'];
  const row = [...rows].sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict))[0];
  return { now: row.installed || null, verdict: row.verdict || null };
}

function firstPublished(advisories) {
  const dates = (advisories || []).map((a) => a?.published).filter((d) => typeof d === 'string' && d);
  return dates.length ? dates.sort()[0] : null;
}

function osvServer(f, sleeping) {
  const sleep = f.key ? sleeping?.get(f.key) : null;
  const c = f.confirmation || { status: 'pending', reason: 'Aún no se ha comprobado en el servidor.' };
  return {
    alias: f.alias,
    os: f.os || null,
    origin: 'osv',
    state: SERVER_STATES.includes(c.status) ? c.status : 'pending',
    reason: c.reason || '',
    checkedAt: c.checkedAt || null,
    lastError: c.lastError ? { at: c.lastError.at || null, reason: c.lastError.reason || '' } : null,
    priority: f.priority || null,
    score: Number(f.score) || 0,
    reasons: f.reasons || [],
    exposure: f.exposure || null,
    criticality: f.criticality || null,
    kernel: f.kernel
      ? {
          running: f.kernel.running || null,
          newest: f.kernel.newest || null,
          kernelcare: !!f.kernel.kernelcare,
          rebootFixes: !!f.kernel.rebootFixes,
        }
      : null,
    fixAvailable: !!f.fixAvailable,
    packages: (f.packages || []).map((p) => ({
      name: p.name,
      installed: p.installed || null,
      fixed: p.fixed || null,
      // Hallazgos guardados antes de este campo: el aviso más antiguo del grupo.
      published: p.published || firstPublished(f.advisories),
      ...livePackage(f, p.name),
    })),
    command: command(f),
    findingKey: f.key || null,
    detail: f.detail || null,
    newsIds: [],
    ...(sleep
      ? {
          sleep: {
            reason: sleep.reason,
            until: sleep.until,
            mitigation: sleep.mitigation || '',
            noMigration: !!sleep.noMigration,
          },
        }
      : {}),
    ...(f.fixAvailable
      ? {}
      : (() => {
          const m = mitigationOf(f, f.advisories, {
            noMigration: !!sleep?.noMigration,
            applied: sleep?.mitigation || null,
          });
          return m ? { mitigation: m } : {};
        })()),
  };
}

// Estado por servidor de una noticia, a partir de comparison.matches[].status.
function newsServerState(m) {
  if (m.status === 'affected')
    return {
      state: 'unconfirmed',
      reason: 'Afectado según la versión del inventario y la fuente; falta confirmarlo en el servidor.',
    };
  if (m.status === 'patch_installed' || m.status === 'resolved')
    return {
      state: 'dismissed',
      reason:
        m.status === 'resolved'
          ? 'La versión del inventario ya incluye la corrección según la fuente.'
          : (m.missing || [])[0] || 'Parche instalado según el inventario y la fuente.',
    };
  return {
    state: 'unconfirmed',
    reason: (m.missing || [])[0] || 'Falta información para decidir si afecta: revisar a mano.',
  };
}

// Prioridad estimada de una noticia sin hallazgo OSV: hallazgo sintético con sus CVE y la intel.
function estimate(cves, intel, alias, criticality) {
  const config = { criticality: alias && criticality ? { [alias]: criticality } : {} };
  return prioritize(
    { type: 'package', alias, cves, fixAvailable: true, packages: [], advisories: [] },
    { asset: null, intel, config },
  );
}

function sourceName(n, sources) {
  const named = (n.sourceIds || []).map((id) => sources.find((s) => s.id === id)?.name).find(Boolean);
  if (named) return named;
  if (n.source) return typeof n.source === 'string' ? n.source : n.source.name || null;
  try {
    return new URL(n.url).hostname;
  } catch {
    return null;
  }
}

function newsSource(n, { sources, consultations }) {
  const c = n.comparison || {};
  const asked = consultations.filter((q) => q.newsId === n.id).length;
  return {
    type: 'news',
    newsId: n.id,
    title: n.title || '',
    url: n.url || null,
    source: sourceName(n, sources),
    published: n.published || null,
    firstSeen: n.firstSeen || null,
    status: n.status || 'pending',
    association: c.association || 'possible',
    analysisCount: (n.analysisIds || []).length + asked,
    analysisIds: n.analysisIds || [],
  };
}

// Recalcula estado, prioridad y puntuación del caso a partir de sus servidores.
function finish(c, now) {
  c.servers.sort(
    (a, b) =>
      stateRank(a.state) - stateRank(b.state) ||
      levelRank(b.priority) - levelRank(a.priority) ||
      b.score - a.score ||
      String(a.alias).localeCompare(String(b.alias)),
  );
  if (c.servers.length) {
    // Los servidores dormidos no cuentan mientras quede alguno despierto sin descartar.
    const open = c.servers.filter((x) => x.state !== 'dismissed');
    let inState;
    if (open.length && open.every((x) => x.sleep)) {
      c.state = 'dormant';
      inState = open;
    } else {
      const pool = c.servers.filter((x) => !x.sleep || x.state === 'dismissed');
      c.state = SERVER_STATES.find((s) => pool.some((x) => x.state === s));
      inState = pool.filter((x) => x.state === c.state);
    }
    c.priority = inState.reduce(
      (best, x) => (levelRank(x.priority) > levelRank(best) ? x.priority : best),
      null,
    );
    c.score = Math.max(0, ...inState.map((x) => x.score));
    c.priorityEstimated = inState.every((x) => x.origin === 'news');
  } else {
    c.state = 'informational';
  }
  const kevSet = new Set(c.kev.map((k) => k.cve));
  c.cves = sortCves(c.allCves, kevSet);
  c.cveCount = Math.max(c.cves.length, c.cveCount || 0);
  c.cves = c.cves.slice(0, MAX_CVES);
  delete c.allCves;
  c.firstSeen = c.firstSeen || now;
  c.lastChange = c.lastChange || c.firstSeen;
  c.timeline = c.timeline || [];
  return c;
}

function buildCases({
  vulnsResult = null,
  news = [],
  history = null,
  now = new Date().toISOString(),
  intel = { kev: {}, epss: {} },
  sources = [],
  consultations = [],
  sleeping = null,
} = {}) {
  intel = { kev: {}, epss: {}, ...intel };
  const findings = vulnsResult?.findings || [];
  const byId = new Map();
  const osByAlias = new Map((vulnsResult?.coverage || []).map((c) => [c.alias, c.os]));
  const criticality = new Map();
  const cveIndex = new Map(); // CVE -> ids de casos OSV

  // 1. Hallazgos OSV, agrupados por familia en todos los servidores.
  for (const f of findings) {
    if (f.alias && f.os && !osByAlias.has(f.alias)) osByAlias.set(f.alias, f.os);
    if (f.alias && f.criticality) criticality.set(f.alias, f.criticality);
    const meta = osvCaseOf(f);
    let c = byId.get(meta.id);
    if (!c) {
      c = {
        ...meta,
        state: 'pending',
        priority: null,
        priorityEstimated: false,
        score: 0,
        cves: [],
        cveCount: 0,
        kev: [],
        epss: null,
        sources: [{ type: 'osv', advisories: [], advisoryCount: 0 }],
        servers: [],
        firstSeen: null,
        lastChange: null,
        timeline: [],
        allCves: [],
        advisoryMap: new Map(),
      };
      byId.set(meta.id, c);
    }
    c.servers.push(osvServer(f, sleeping));
    c.allCves.push(...(f.cves || []));
    c.cveCount = Math.max(c.cveCount, Number(f.cveCount) || 0);
    for (const k of f.kev || [])
      if (!c.kev.some((x) => x.cve === k.cve))
        c.kev.push({ cve: k.cve, added: k.added || null, ransomware: !!k.ransomware });
    if (typeof f.epss === 'number' && f.epss > 0) c.epss = Math.max(c.epss || 0, f.epss);
    for (const a of f.advisories || [])
      if (a?.id && !c.advisoryMap.has(a.id))
        c.advisoryMap.set(a.id, {
          id: a.id,
          label: a.label || null,
          urgency: a.urgency || null,
          summary: a.summary || '',
          fixed: a.fixed || null,
          published: a.published || null,
        });
    c.sources[0].advisoryCount = Math.max(
      c.sources[0].advisoryCount,
      Number(f.advisoryCount) || 0,
      c.advisoryMap.size,
    );
    for (const cve of [...(f.cves || []), ...(f.kev || []).map((k) => k.cve)]) {
      if (!cveIndex.has(cve)) cveIndex.set(cve, new Set());
      cveIndex.get(cve).add(meta.id);
    }
  }
  for (const c of byId.values()) {
    c.sources[0].advisories = sortAdvisories([...c.advisoryMap.values()]).slice(0, MAX_ADVISORIES);
    c.sources[0].advisoryCount = Math.max(c.sources[0].advisoryCount, c.advisoryMap.size);
    delete c.advisoryMap;
  }

  // 2. Noticias: se unen por CVE a un caso OSV o forman su propio caso.
  const context = { sources, consultations };
  const newsCveIndex = new Map();
  for (const n of news || []) {
    if (!n?.id) continue;
    const comparison = n.comparison || {};
    const cves = (n.cves || []).filter((c) => typeof c === 'string');
    const linked = comparison.association === 'confirmed' ? comparison.matches || [] : [];
    const joined = [...new Set(cves.flatMap((cve) => [...(cveIndex.get(cve) || [])]))];
    const source = newsSource(n, context);
    const est = estimate(cves, intel);
    const newsServer = (m) => {
      const s = newsServerState(m);
      const own = estimate(cves, intel, m.alias, criticality.get(m.alias));
      return {
        alias: m.alias,
        os: osByAlias.get(m.alias) || null,
        origin: 'news',
        state: s.state,
        reason: s.reason,
        checkedAt: null,
        lastError: null,
        priority: own.priority,
        score: own.score,
        reasons: own.reasons,
        exposure: null,
        criticality: own.criticality,
        kernel: null,
        fixAvailable: true,
        packages: (m.packages || []).map((p) => ({
          name: p.name,
          installed: p.version || p.installed || null,
          fixed: null,
          now: null,
          verdict: null,
        })),
        command: null,
        findingKey: null,
        detail: null,
        newsIds: [n.id],
      };
    };
    if (joined.length) {
      for (const id of joined) {
        const c = byId.get(id);
        c.sources.push(source);
        for (const m of linked) {
          const present = c.servers.filter((x) => x.alias === m.alias);
          if (present.length) for (const x of present) x.newsIds.push(n.id);
          else c.servers.push(newsServer(m));
        }
      }
      continue;
    }
    const servers = comparison.association === 'informational' ? [] : linked.map(newsServer);
    // Varias noticias sobre el mismo CVE son un solo caso: se suma la fuente y sus servidores.
    const sibling = cves.map((cve) => newsCveIndex.get(cve)).find(Boolean);
    if (sibling) {
      const c = byId.get(sibling);
      c.sources.push(source);
      c.allCves = [...new Set([...c.allCves, ...cves])];
      for (const cve of cves) newsCveIndex.set(cve, sibling);
      for (const s of servers) {
        const present = c.servers.filter((x) => x.alias === s.alias);
        if (present.length) for (const x of present) x.newsIds.push(n.id);
        else c.servers.push(s);
      }
      if (levelRank(est.priority) > levelRank(c.priority))
        Object.assign(c, { priority: est.priority, score: est.score });
      continue;
    }
    for (const cve of cves) newsCveIndex.set(cve, 'news:' + n.id);
    byId.set('news:' + n.id, {
      id: 'news:' + n.id,
      title: n.title || 'Noticia sin título',
      family: (comparison.products || [])[0] || null,
      state: 'informational',
      priority: est.priority,
      priorityEstimated: true,
      score: est.score,
      cves: [],
      cveCount: 0,
      kev: (est.kev || []).map((k) => ({ cve: k.cve, added: k.added || null, ransomware: !!k.ransomware })),
      epss: est.epss || null,
      sources: [source],
      servers,
      firstSeen: null,
      lastChange: null,
      timeline: [],
      allCves: cves,
    });
  }

  // 3. Estado, prioridad, orden, historial y recuentos.
  const cases = [...byId.values()].map((c) => finish(c, now));
  // Primera vez visto sin historial: la noticia más antigua del caso, o ahora.
  for (const c of cases) {
    const seen = c.sources
      .map((s) => s.firstSeen)
      .filter((d) => d && Date.parse(d))
      .sort()[0];
    if (seen && seen < c.firstSeen) c.firstSeen = c.lastChange = seen;
  }
  if (history) applyHistory(cases, history);
  cases.sort(
    (a, b) =>
      stateRank(a.state) - stateRank(b.state) ||
      levelRank(b.priority) - levelRank(a.priority) ||
      b.score - a.score ||
      a.title.localeCompare(b.title),
  );
  return summarize(cases);
}

function summarize(cases) {
  const counts = Object.fromEntries(
    [...LEVELS]
      .reverse()
      .map((l) => [l, cases.filter((c) => c.state === 'confirmed' && c.priority === l).length]),
  );
  const stateCounts = Object.fromEntries(STATES.map((s) => [s, cases.filter((c) => c.state === s).length]));
  return { counts, stateCounts, cases };
}

// Aplica el historial guardado (casos-historial.cjs) a los casos: primera vez visto, último cambio,
// línea de tiempo (máx. 30, más reciente primero) y primera vez visto de cada servidor.
function applyHistory(cases, history) {
  const stored = history?.cases || {};
  for (const c of cases) {
    const h = stored[c.id];
    if (!h) continue;
    c.firstSeen = h.firstSeen || c.firstSeen;
    c.lastChange = h.lastChange || c.firstSeen;
    c.timeline = [...(h.events || [])]
      .sort((a, b) => String(b.at).localeCompare(String(a.at)))
      .slice(0, MAX_TIMELINE)
      .map((e) => ({ at: e.at, type: e.type, ...(e.alias ? { alias: e.alias } : {}), text: e.text }));
    for (const s of c.servers) {
      const hs = h.servers?.[serverKey(s)];
      if (hs?.firstSeen) s.firstSeen = hs.firstSeen;
    }
  }
  return cases;
}

// Clave estable de un servidor dentro de su caso (un caso OSV puede tener varios hallazgos por servidor).
const serverKey = (s) => s.findingKey || 'news|' + s.alias;

module.exports = {
  buildCases,
  applyHistory,
  command,
  osvCaseOf,
  newsServerState,
  serverKey,
  STATES,
  MAX_TIMELINE,
};
