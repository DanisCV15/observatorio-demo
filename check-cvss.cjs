'use strict';
// Puntuación CVSS: v4.0 (algoritmo oficial de FIRST) y v3.x, y su uso en la prioridad. Sin red.
// Las puntuaciones v4.0 esperadas proceden de la calculadora oficial de FIRST
// (github.com/FIRSTdotorg/cvss-v4-calculator, commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a):
// se obtuvieron ejecutando su cvss_score.js con estos mismos vectores. Además, durante el desarrollo
// se comparó cvss4() con ese código en los 104 976 vectores base posibles, sin diferencias.
const assert = require('node:assert/strict');
const { cvss3, cvss4, prioritize } = require('./priority.cjs');

const V4 = [
  // Máximo y mínimo.
  ['AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H', 10],
  ['AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N', 0],
  // Casos habituales.
  ['AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 9.3],
  ['AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.7],
  ['AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N', 8.7],
  ['AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.5],
  ['AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N', 6.9],
  ['AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N', 8.2],
  ['AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N', 5.1],
  ['AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 7],
  ['AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.4],
  // Requisitos de ataque presentes (AT:P).
  ['AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 9.2],
  ['AV:L/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:H/SA:N', 6.9],
  ['AV:A/AC:L/AT:P/PR:L/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:H', 5.6],
  // Impacto en sistemas posteriores (SC/SI/SA).
  ['AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N', 5.3],
  ['AV:N/AC:L/AT:N/PR:L/UI:A/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H', 6.3],
  ['AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H', 9.4],
  ['AV:N/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H', 8.7],
  // Extremos bajos.
  ['AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L', 1],
  ['AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:L', 1],
];
for (const [v, score] of V4) assert.equal(cvss4('CVSS:4.0/' + v), score, v);

// Las métricas de amenaza, entorno y suplementarias se aceptan pero no cambian la puntuación base.
assert.equal(
  cvss4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:L/MAV:P/S:P/U:Red'),
  9.3,
);
assert.equal(cvss4(' CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N '), 9.3);

// Vectores no válidos.
for (const bad of [
  undefined,
  null,
  '',
  'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  'CVSS:4.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
  'AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N', // falta SA
  'CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', // X no vale en base
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:R/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', // UI:R es de v3
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N', // S solo en MSI/MSA
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:C', // métrica de v3
  'CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', // repetida
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:HL/VI:H/VA:H/SC:N/SI:N/SA:N',
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Z',
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/',
  'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N:H',
])
  assert.equal(cvss4(bad), null, String(bad));

// CVSS v3.x sigue igual.
for (const [v, score] of [
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5],
  ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
  ['CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H', 5.5],
  ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
])
  assert.equal(cvss3(v), score, v);
assert.equal(cvss3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);

// Prioridad: v4 si existe, si no v3, y la etiqueta del proveedor como último recurso.
const V3 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const V4_87 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
const run = (...advisories) =>
  prioritize(
    { type: 'package', alias: 'srv', group: 'algo', cves: [], packages: [], fixAvailable: true, advisories },
    { asset: {}, intel: { kev: {}, epss: {} }, config: {} },
  );
const gravedad = (r) => r.reasons.find((x) => /^Gravedad/.test(x));
let r = run({ id: 'A', vector4: V4_87 });
assert.equal(r.cvss, 8.7);
assert.equal(gravedad(r), 'Gravedad 8.7 (CVSS 4.0).');
r = run({ id: 'A', vector: V3, vector4: V4_87, label: 'low' });
assert.equal(r.cvss, 8.7, 'con v3 y v4 en el mismo aviso manda v4');
assert.equal(r.cvssSource, 'CVSS 4.0');
r = run({ id: 'A', vector: V3, vector4: 'CVSS:4.0/AV:N' });
assert.equal(gravedad(r), 'Gravedad 9.8 (CVSS 3.x).', 'un v4 no válido cae a v3');
r = run({ id: 'A', label: 'important' });
assert.equal(gravedad(r), 'Gravedad 8.0 (etiqueta del proveedor).');
r = run(
  { id: 'A', label: 'moderate' },
  { id: 'B', vector4: V4_87 },
  { id: 'C', vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H' },
);
assert.equal(gravedad(r), 'Gravedad 8.7 (CVSS 4.0).', 'del hallazgo se toma el aviso más grave');
r = run({ id: 'A' });
assert.equal(r.cvss, 0);
assert.equal(gravedad(r), 'Gravedad no indicada por el proveedor.');

console.log(
  'OK CVSS: v4.0 oficial de FIRST (' +
    V4.length +
    ' vectores), validación, v3.x y gravedad en la prioridad. Sin red.',
);
