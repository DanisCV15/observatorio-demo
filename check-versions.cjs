'use strict';
// Casos tomados de las pruebas de dpkg y rpm, más versiones reales de los servidores inventariados.
const assert = require('node:assert/strict');
const { compareDpkg, compareRpm } = require('./versions.cjs');
const sign = (n) => Math.sign(n);

const dpkg = [
  ['1.0', '1.0', 0],
  ['1.0', '1.1', -1],
  ['1.0-1', '1.0-2', -1],
  ['1:1.0', '2.0', 1],
  ['1.0~rc1', '1.0', -1],
  ['1.0~rc1', '1.0~rc2', -1],
  ['1.0', '1.0+b1', -1],
  ['1.0a', '1.0', 1],
  ['1.0-1~deb11u1', '1.0-1', -1],
  ['2.4.62-1~deb11u1', '2.4.62-1~deb11u2', -1],
  ['2.4.58-1ubuntu8.19', '2.4.58-1ubuntu8.4', 1],
  ['1:9.16.50-1~deb11u2', '1:9.16.48-1', 1],
  ['3.0.13-0ubuntu3.5', '3.0.13-0ubuntu3.10', -1],
  ['1.2.3', '1.2.3-0', 0],
  ['0.9', '0.10', -1],
];
for (const [a, b, expected] of dpkg) {
  assert.equal(sign(compareDpkg(a, b)), expected, `dpkg ${a} vs ${b}`);
  assert.equal(sign(compareDpkg(b, a)), -expected || 0, `dpkg ${b} vs ${a}`);
}

const rpm = [
  ['1.0', '1.0', 0],
  ['1.0', '2.0', -1],
  ['2.0.1', '2.0', 1],
  ['2.0a', '2.0b', -1],
  ['1.0~rc1', '1.0', -1],
  ['1.0^git1', '1.0', 1],
  ['1.0', '1.0^git1', -1],
  ['5.5p1', '5.5p10', -1],
  ['10b2', '10a1', 1],
  ['1.0010', '1.9', 1],
  ['2.4.37-65.module_el8.10.0+3874+c4b14997.alma', '2.4.37-43.module_el8.5.0+2597+c4b14997.alma', 1],
  ['9.11.36-18.el8_10', '9.11.36-16.el8_10.2', 1],
  ['3.1.2-1.el8_10.1', '3.1.2-1.el8_10', 1],
  ['4.18.0-553.el8_10', '4.18.0-553.5.1.el8_10', -1],
];
for (const [a, b, expected] of rpm) {
  assert.equal(sign(compareRpm(a, b)), expected, `rpm ${a} vs ${b}`);
  assert.equal(sign(compareRpm(b, a)), -expected || 0, `rpm ${b} vs ${a}`);
}
// Época: con ambas, decide; si falta en el inventario, se compara sin ella y se avisa.
assert.equal(sign(compareRpm('1:1.0-1', '2.0-1')), -1);
let ignored = false;
assert.equal(sign(compareRpm('1.0-1', '1:1.1-1', { onEpochIgnored: () => (ignored = true) })), -1);
assert.ok(ignored, 'se informa cuando se ignora la época');
assert.equal(sign(compareRpm('1:1.0-1', '1:1.0-1')), 0);

console.log(`OK versiones: ${dpkg.length} casos dpkg y ${rpm.length} casos rpm, en ambos sentidos, y épocas.`);
