'use strict';
// Prioridad de cada hallazgo: combina explotación conocida (KEV), probabilidad de explotación
// (EPSS), gravedad (CVSS o etiqueta del proveedor), exposición estimada del servicio y
// criticidad declarada del servidor. El resultado explica qué factores han pesado.
const { criticalityOf } = require('./config.cjs');

const LEVELS = ['baja', 'media', 'alta', 'crítica'];

// ---------- CVSS v3.x: puntuación base a partir del vector ----------
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
function cvss3(vector) {
  const m = Object.fromEntries(
    String(vector || '')
      .split('/')
      .slice(1)
      .map((x) => x.split(':')),
  );
  if (!/^CVSS:3/.test(vector || '') || !m.AV || !m.S) return null;
  const changed = m.S === 'C';
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[m.PR];
  const iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * W.AV[m.AV] * W.AC[m.AC] * PR * W.UI[m.UI];
  if ([PR, iss, exploitability].some((x) => !Number.isFinite(x))) return null;
  if (impact <= 0) return 0;
  const raw = changed
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return Math.ceil(raw * 10 - 1e-9) / 10;
}

// ---------- CVSS v4.0: puntuación base (CVSS-B) a partir del vector ----------
// Traslado fiel del algoritmo oficial de FIRST (macrovectores EQ1–EQ6, tabla de 270
// entradas, distancia de severidad y redondeo a un decimal). Fuente: repositorio
// github.com/FIRSTdotorg/cvss-v4-calculator, commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a
// (rama main, 2024-08-19), archivos cvss_lookup.js, max_composed.js, max_severity.js y
// cvss_score.js (última modificación 2024-06-05); especificación:
// https://www.first.org/cvss/v4.0/specification-document. Licencia del original: BSD-2-Clause
// (Copyright FIRST, Red Hat, and contributors).
// Solo se puntúan las métricas base: las de amenaza, entorno y suplementarias se validan pero se
// tratan como no definidas (X), es decir, E:X → A y CR/IR/AR:X → H, como hace la calculadora.
const CVSS4_TABLE = Object.fromEntries(
  `
  100000:9.8 100001:9.5 100010:9.4 100011:8.7 100020:9.1 100021:8.1 100100:9.4 100101:8.9 100110:8.6 100111:7.4
  100120:7.7 100121:6.4 100200:8.7 100201:7.5 100210:7.4 100211:6.3 100220:6.3 100221:4.9 101000:9.4 101001:8.9
  101010:8.8 101011:7.7 101020:7.6 101021:6.7 101100:8.6 101101:7.6 101110:7.4 101111:5.8 101120:5.9 101121:5
  101200:7.2 101201:5.7 101210:5.7 101211:5.2 101220:5.2 101221:2.5 102001:8.3 102011:7 102021:5.4 102101:6.5
  102111:5.8 102121:2.6 102201:5.3 102211:2.1 102221:1.3 110000:9.5 110001:9 110010:8.8 110011:7.6 110020:7.6
  110021:7 110100:9 110101:7.7 110110:7.5 110111:6.2 110120:6.1 110121:5.3 110200:7.7 110201:6.6 110210:6.8
  110211:5.9 110220:5.2 110221:3 111000:8.9 111001:7.8 111010:7.6 111011:6.7 111020:6.2 111021:5.8 111100:7.4
  111101:5.9 111110:5.7 111111:5.7 111120:4.7 111121:2.3 111200:6.1 111201:5.2 111210:5.7 111211:2.9 111220:2.4
  111221:1.6 112001:7.1 112011:5.9 112021:3 112101:5.8 112111:2.6 112121:1.5 112201:2.3 112211:1.3 112221:0.6
  200000:9.3 200001:8.7 200010:8.6 200011:7.2 200020:7.5 200021:5.8 200100:8.6 200101:7.4 200110:7.4 200111:6.1
  200120:5.6 200121:3.4 200200:7 200201:5.4 200210:5.2 200211:4 200220:4 200221:2.2 201000:8.5 201001:7.5
  201010:7.4 201011:5.5 201020:6.2 201021:5.1 201100:7.2 201101:5.7 201110:5.5 201111:4.1 201120:4.6 201121:1.9
  201200:5.3 201201:3.6 201210:3.4 201211:1.9 201220:1.9 201221:0.8 202001:6.4 202011:5.1 202021:2 202101:4.7
  202111:2.1 202121:1.1 202201:2.4 202211:0.9 202221:0.4 210000:8.8 210001:7.5 210010:7.3 210011:5.3 210020:6
  210021:5 210100:7.3 210101:5.5 210110:5.9 210111:4 210120:4.1 210121:2 210200:5.4 210201:4.3 210210:4.5
  210211:2.2 210220:2 210221:1.1 211000:7.5 211001:5.5 211010:5.8 211011:4.5 211020:4 211021:2.1 211100:6.1
  211101:5.1 211110:4.8 211111:1.8 211120:2 211121:0.9 211200:4.6 211201:1.8 211210:1.7 211211:0.7 211220:0.8
  211221:0.2 212001:5.3 212011:2.4 212021:1.4 212101:2.4 212111:1.2 212121:0.5 212201:1 212211:0.3 212221:0.1
  000000:10 000001:9.9 000010:9.8 000011:9.5 000020:9.5 000021:9.2 000100:10 000101:9.6 000110:9.3 000111:8.7
  000120:9.1 000121:8.1 000200:9.3 000201:9 000210:8.9 000211:8 000220:8.1 000221:6.8 001000:9.8 001001:9.5
  001010:9.5 001011:9.2 001020:9 001021:8.4 001100:9.3 001101:9.2 001110:8.9 001111:8.1 001120:8.1 001121:6.5
  001200:8.8 001201:8 001210:7.8 001211:7 001220:6.9 001221:4.8 002001:9.2 002011:8.2 002021:7.2 002101:7.9
  002111:6.9 002121:5 002201:6.9 002211:5.5 002221:2.7 010000:9.9 010001:9.7 010010:9.5 010011:9.2 010020:9.2
  010021:8.5 010100:9.5 010101:9.1 010110:9 010111:8.3 010120:8.4 010121:7.1 010200:9.2 010201:8.1 010210:8.2
  010211:7.1 010220:7.2 010221:5.3 011000:9.5 011001:9.3 011010:9.2 011011:8.5 011020:8.5 011021:7.3 011100:9.2
  011101:8.2 011110:8 011111:7.2 011120:7 011121:5.9 011200:8.4 011201:7 011210:7.1 011211:5.2 011220:5
  011221:3 012001:8.6 012011:7.5 012021:5.2 012101:7.1 012111:5.2 012121:2.9 012201:6.3 012211:2.9 012221:1.7
`
    .trim()
    .split(/\s+/)
    .map((x) => {
      const [k, v] = x.split(':');
      return [k, Number(v)];
    }),
);
// Vectores de máxima severidad de cada macrovector (max_composed.js).
const CVSS4_MAX_COMPOSED = {
  eq1: {
    0: ['AV:N/PR:N/UI:N/'],
    1: ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'],
    2: ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/'],
  },
  eq2: { 0: ['AC:L/AT:N/'], 1: ['AC:H/AT:N/', 'AC:L/AT:P/'] },
  eq3: {
    0: {
      0: ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'],
      1: ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/'],
    },
    1: {
      0: ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/'],
      1: [
        'VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/',
        'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/',
        'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/',
        'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/',
        'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/',
      ],
    },
    2: { 1: ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/'] },
  },
  eq4: { 0: ['SC:H/SI:S/SA:S/'], 1: ['SC:H/SI:H/SA:H/'], 2: ['SC:L/SI:L/SA:L/'] },
  eq5: { 0: ['E:A/'], 1: ['E:P/'], 2: ['E:U/'] },
};
// Profundidad máxima (+1) de cada macrovector (max_severity.js).
const CVSS4_MAX_SEVERITY = {
  eq1: { 0: 1, 1: 4, 2: 5 },
  eq2: { 0: 1, 1: 2 },
  eq3eq6: { 0: { 0: 7, 1: 6 }, 1: { 0: 8, 1: 8 }, 2: { 1: 10 } },
  eq4: { 0: 6, 1: 5, 2: 4 },
};
// Niveles para la distancia de severidad (cvss_score.js).
const CVSS4_LEVELS = {
  AV: { N: 0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0, L: 0.1, H: 0.2 },
  UI: { N: 0, P: 0.1, A: 0.2 },
  AC: { L: 0, H: 0.1 },
  AT: { N: 0, P: 0.1 },
  VC: { H: 0, L: 0.1, N: 0.2 },
  VI: { H: 0, L: 0.1, N: 0.2 },
  VA: { H: 0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0, M: 0.1, L: 0.2 },
  IR: { H: 0, M: 0.1, L: 0.2 },
  AR: { H: 0, M: 0.1, L: 0.2 },
};
// Métricas y valores permitidos por la especificación (cvss_config.js), en orden canónico.
const CVSS4_BASE = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'];
const CVSS4_ALLOWED = {
  AV: 'NALP',
  AC: 'LH',
  AT: 'NP',
  PR: 'NLH',
  UI: 'NPA',
  VC: 'HLN',
  VI: 'HLN',
  VA: 'HLN',
  SC: 'HLN',
  SI: 'HLN',
  SA: 'HLN',
  E: 'XAPU',
  CR: 'XHML',
  IR: 'XHML',
  AR: 'XHML',
  MAV: 'XNALP',
  MAC: 'XLH',
  MAT: 'XNP',
  MPR: 'XNLH',
  MUI: 'XNPA',
  MVC: 'XHLN',
  MVI: 'XHLN',
  MVA: 'XHLN',
  MSC: 'XHLN',
  MSI: 'XSHLN',
  MSA: 'XSHLN',
  S: 'XNP',
  AU: 'XNY',
  R: 'XAUI',
  V: 'XDC',
  RE: 'XLMH',
  U: ['X', 'Clear', 'Green', 'Amber', 'Red'],
};
function cvss4(vector) {
  const text = String(vector || '').trim();
  if (!text.startsWith('CVSS:4.0/')) return null;
  const sel = {};
  for (const part of text.slice('CVSS:4.0/'.length).split('/')) {
    const [k, v, extra] = part.split(':');
    const allowed = CVSS4_ALLOWED[k];
    if (extra !== undefined || !allowed || !v || Object.hasOwn(sel, k) || !allowed.includes(v)) return null;
    if (typeof allowed === 'string' && v.length !== 1) return null;
    sel[k] = v;
  }
  if (!CVSS4_BASE.every((k) => sel[k])) return null;
  // Solo base: amenaza y entorno quedan en X (E:X → A, CR/IR/AR:X → H, M*:X → valor base).
  const m = { ...Object.fromEntries(CVSS4_BASE.map((k) => [k, sel[k]])), E: 'A', CR: 'H', IR: 'H', AR: 'H' };
  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((k) => m[k] === 'N')) return 0;

  // Macrovector.
  const eq1 =
    m.AV === 'N' && m.PR === 'N' && m.UI === 'N'
      ? 0
      : (m.AV === 'N' || m.PR === 'N' || m.UI === 'N') && m.AV !== 'P'
        ? 1
        : 2;
  const eq2 = m.AC === 'L' && m.AT === 'N' ? 0 : 1;
  const eq3 = m.VC === 'H' && m.VI === 'H' ? 0 : m.VC === 'H' || m.VI === 'H' || m.VA === 'H' ? 1 : 2;
  const eq4 = m.SI === 'S' || m.SA === 'S' ? 0 : m.SC === 'H' || m.SI === 'H' || m.SA === 'H' ? 1 : 2;
  const eq5 = { A: 0, P: 1, U: 2 }[m.E];
  const eq6 =
    (m.CR === 'H' && m.VC === 'H') || (m.IR === 'H' && m.VI === 'H') || (m.AR === 'H' && m.VA === 'H')
      ? 0
      : 1;
  const macro = '' + eq1 + eq2 + eq3 + eq4 + eq5 + eq6;
  let value = CVSS4_TABLE[macro];
  if (value === undefined) return null;
  const at = (a, b, c, d, e, f) => CVSS4_TABLE['' + a + b + c + d + e + f];

  // a. Diferencia máxima con el macrovector inmediatamente inferior de cada EQ (NaN si no existe).
  const lower1 = at(eq1 + 1, eq2, eq3, eq4, eq5, eq6);
  const lower2 = at(eq1, eq2 + 1, eq3, eq4, eq5, eq6);
  let lower36;
  if (eq3 === 0 && eq6 === 0) {
    const left = at(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
    const right = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
    lower36 = left > right ? left : right;
  } else if (eq3 === 1 && eq6 === 0) lower36 = at(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
  else if (eq3 === 2 && eq6 === 1) lower36 = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1);
  else lower36 = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
  const lower4 = at(eq1, eq2, eq3, eq4 + 1, eq5, eq6);
  const lower5 = at(eq1, eq2, eq3, eq4, eq5 + 1, eq6);

  // b. Distancia de severidad respecto a un vector de máxima severidad del mismo macrovector.
  const maxVectors = [];
  for (const a of CVSS4_MAX_COMPOSED.eq1[eq1])
    for (const b of CVSS4_MAX_COMPOSED.eq2[eq2])
      for (const c of CVSS4_MAX_COMPOSED.eq3[eq3][eq6])
        for (const d of CVSS4_MAX_COMPOSED.eq4[eq4])
          for (const e of CVSS4_MAX_COMPOSED.eq5[eq5]) maxVectors.push(a + b + c + d + e);
  const keys = Object.keys(CVSS4_LEVELS);
  let dist;
  for (const mv of maxVectors) {
    const max = Object.fromEntries(
      mv
        .split('/')
        .filter(Boolean)
        .map((x) => x.split(':')),
    );
    dist = Object.fromEntries(keys.map((k) => [k, CVSS4_LEVELS[k][m[k]] - CVSS4_LEVELS[k][max[k]]]));
    // Si alguna es negativa no es el máximo adecuado; basta el primero que valga.
    if (!keys.some((k) => dist[k] < 0)) break;
  }
  const current1 = dist.AV + dist.PR + dist.UI;
  const current2 = dist.AC + dist.AT;
  const current36 = dist.VC + dist.VI + dist.VA + dist.CR + dist.IR + dist.AR;
  const current4 = dist.SC + dist.SI + dist.SA;
  const step = 0.1;
  const parts = [
    [value - lower1, current1 / (CVSS4_MAX_SEVERITY.eq1[eq1] * step)],
    [value - lower2, current2 / (CVSS4_MAX_SEVERITY.eq2[eq2] * step)],
    [value - lower36, current36 / (CVSS4_MAX_SEVERITY.eq3eq6[eq3][eq6] * step)],
    [value - lower4, current4 / (CVSS4_MAX_SEVERITY.eq4[eq4] * step)],
    [value - lower5, 0], // EQ5: la proporción siempre es 0
  ].filter(([available]) => !Number.isNaN(available));
  // c–d. Proporción de la distancia por la diferencia disponible; 2. media de las existentes.
  const mean = parts.length
    ? parts.reduce((s, [available, pct]) => s + available * pct, 0) / parts.length
    : 0;
  // 3. Puntuación del macrovector menos la distancia media, acotada y redondeada a un decimal.
  value = Math.min(10, Math.max(0, value - mean));
  return Math.round(value * 10) / 10;
}

const LABEL_SCORE = {
  critical: 9.5,
  crítica: 9.5,
  important: 8,
  high: 8,
  moderate: 5.5,
  medium: 5.5,
  low: 3,
  negligible: 1,
};

// ---------- Exposición estimada a partir de los puertos en escucha ----------
const EXPOSURE = [
  [
    /^(apache2|httpd|mod_|nginx|php|openssl|libssl|sw-nginx|sw-cp-server|ea-apache24|ea-php)/i,
    [80, 443, 8443, 8880, 7080, 7081],
  ],
  [/^(openssh)/i, [22, 50050]],
  [/^(exim|postfix|dovecot)/i, [25, 465, 587, 110, 143, 993, 995]],
  [/^(bind|named)/i, [53]],
  [/^(mariadb|mysql)/i, [3306]],
  [/^(proftpd|pure-ftpd|vsftpd)/i, [21]],
  [/^(samba)/i, [139, 445]],
];
function exposureOf(finding, asset) {
  const names = [finding.group, ...(finding.packages || []).map((p) => p.name)].filter(Boolean);
  const listeners = (asset?.listeners || []).filter(
    (l) => l.scope === 'wildcard' || l.scope === 'specific-interface',
  );
  if (!listeners.length) return { exposed: null, note: 'Sin datos de puertos en escucha.' };
  for (const [re, ports] of EXPOSURE)
    if (names.some((n) => re.test(n))) {
      const open = [...new Set(listeners.filter((l) => ports.includes(l.port)).map((l) => l.port))];
      return open.length
        ? {
            exposed: true,
            note:
              'Servicio en escucha en ' +
              open.join(', ') +
              ' (estimado; no se ha comprobado el cortafuegos).',
          }
        : { exposed: false, note: 'No hay puertos del servicio en escucha.' };
    }
  return { exposed: null, note: 'Componente sin servicio de red asociado.' };
}

function prioritize(finding, { asset, intel, config }) {
  const reasons = [];
  const criticality = criticalityOf(config, finding.alias, asset?.ip);
  if (finding.type === 'eol') {
    const level = criticality === 'baja' ? 'alta' : 'crítica';
    return {
      ...finding,
      priority: level,
      score: 95,
      criticality,
      reasons: [
        'Sistema sin actualizaciones de seguridad del fabricante.',
        'Criticidad declarada: ' + criticality + '.',
      ],
    };
  }
  if (finding.type === 'obsolete')
    return {
      ...finding,
      priority: 'media',
      score: 45,
      criticality,
      reasons: [
        'Bibliotecas de una versión anterior del sistema: no reciben parches.',
        'Normalmente no las usa ningún servicio, pero conviene confirmarlo y retirarlas.',
      ],
    };
  const kev = finding.cves.map((c) => (intel.kev[c] ? { cve: c, ...intel.kev[c] } : null)).filter(Boolean);
  const epss = Math.max(0, ...finding.cves.map((c) => intel.epss[c]?.[0] || 0));
  // Gravedad de cada aviso: si el proveedor publica CVSS 4.0 se usa ese (es la evaluación más
  // reciente del propio proveedor y distingue requisitos de ataque e impacto en sistemas
  // posteriores, que v3 mezcla); si no, CVSS 3.x; la etiqueta del proveedor es el último recurso.
  // Del hallazgo se toma el aviso más grave.
  let cvss = 0;
  let cvssSource = null;
  for (const a of finding.advisories) {
    const v4 = cvss4(a.vector4);
    const v3 = v4 === null ? cvss3(a.vector) : null;
    const label = LABEL_SCORE[String(a.label || '').toLowerCase()];
    const [value, source] =
      v4 !== null
        ? [v4, 'CVSS 4.0']
        : v3 !== null
          ? [v3, 'CVSS 3.x']
          : [label ?? 0, label ? 'etiqueta del proveedor' : null];
    if (value > cvss) (cvss = value), (cvssSource = source);
  }
  const exposure = exposureOf(finding, asset);
  let score = 0;
  if (kev.length) {
    score += 60;
    reasons.push(
      `Explotado activamente según CISA KEV (${kev
        .slice(0, 4)
        .map((k) => k.cve)
        .join(', ')}${kev.length > 4 ? ` y ${kev.length - 4} más` : ''}).`,
    );
    if (kev.some((k) => k.ransomware)) (score += 10), reasons.push('Usado en campañas de ransomware.');
  }
  if (epss) {
    score += Math.round(epss * 40);
    if (epss >= 0.1)
      reasons.push(`EPSS ${(epss * 100).toFixed(1)} % de probabilidad de explotación en 30 días.`);
  }
  score += Math.round((cvss || 5) * 4);
  reasons.push(
    cvss ? `Gravedad ${cvss.toFixed(1)} (${cvssSource}).` : 'Gravedad no indicada por el proveedor.',
  );
  if (exposure.exposed === true) (score += 12), reasons.push(exposure.note);
  else if (exposure.exposed === false) score -= 8;
  if (criticality === 'alta') (score += 10), reasons.push('Servidor de criticidad alta.');
  if (criticality === 'baja') score -= 10;
  if (!finding.fixAvailable) (score -= 25), reasons.push('El fabricante aún no publica corrección.');
  if (finding.approximate)
    reasons.push('Comparación sin época del paquete (el inventario rpm no la recoge).');
  if (finding.kernel?.rebootFixes)
    reasons.push(
      `Ya está instalado un núcleo corregido (${finding.kernel.newest}): basta con reiniciar en él.`,
    );
  let level = score >= 90 ? 'crítica' : score >= 62 ? 'alta' : score >= 40 ? 'media' : 'baja';
  if (kev.length && LEVELS.indexOf(level) < 2) level = 'alta';
  // Con KernelCare el núcleo se parchea en caliente y uname -r no refleja el nivel real de parche.
  if (finding.kernel?.kernelcare && LEVELS.indexOf(level) > 1) {
    level = 'media';
    reasons.push(
      'KernelCare instalado: el núcleo puede estar parcheado en caliente. Confirmar con «kcarectl --uname» antes de actuar.',
    );
  }
  return { ...finding, priority: level, score, cvss, cvssSource, epss, kev, exposure, criticality, reasons };
}

function atLeast(level, minimum) {
  return LEVELS.indexOf(level) >= LEVELS.indexOf(minimum);
}

module.exports = { prioritize, cvss3, cvss4, exposureOf, atLeast, LEVELS };
