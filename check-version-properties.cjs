'use strict';
// Pruebas basadas en propiedades de los comparadores de versiones (dpkg, rpm, numérico de
// version-assessment y el cruce de rangos de OSV). Sin dependencias: generador propio con
// PRNG de semilla fija (mulberry32) y un reductor sencillo de contraejemplos.
// Uso: node check-version-properties.cjs [semilla] [casos]
const assert = require('node:assert/strict');
const { compareDpkg, compareRpm, rpmvercmp, verrevcmp } = require('./versions.cjs');
const { compare: compareNumeric } = require('./version-assessment.cjs');
const { affectedBy } = require('./osv.cjs');

const SEED = Number(process.argv[2]) || 0x0b5e7a;
const N = Number(process.argv[3]) || 3000;
const sign = (n) => (n === null ? null : Math.sign(n));
let total = 0;
const warnings = [];

// ---------- PRNG y generadores ----------
function mulberry32(a) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rnd = mulberry32(SEED);
const int = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1));
const pick = (xs) => xs[int(0, xs.length - 1)];
const maybe = (p, f, other = '') => (rnd() < p ? f() : other);
const num = () => pick([String(int(0, 9)), String(int(0, 99)), String(int(0, 999)), '0' + int(0, 9), '00']);
const word = () =>
  pick(['ubuntu', 'deb', 'build', 'rc', 'alpha', 'beta', 'git', 'dfsg', 'b', 'a', 'el', 'p', 'fc']);
const randomString = (alphabet, max) => {
  let s = '';
  for (let k = int(0, max); k > 0; k--) s += alphabet[int(0, alphabet.length - 1)];
  return s;
};
const DEB_ALPHA = '0123456789abzAZ.+~';
const RPM_ALPHA = '0123456789abzAZ._+~^';

// Versiones realistas de Debian/Ubuntu: 1:2.4.52-1ubuntu4.6, 3.0.2-0ubuntu1.15, 1.0~rc1, +deb11u1.
function debUpstream() {
  let v = num();
  for (let k = int(0, 3); k > 0; k--) v += '.' + num();
  v += maybe(0.2, () => '~' + word() + maybe(0.7, num));
  v += maybe(0.15, () => '+' + word() + maybe(0.7, num));
  v += maybe(0.1, () => word());
  return v;
}
function debRevision() {
  return pick([
    () => num(),
    () => num() + 'ubuntu' + num() + maybe(0.6, () => '.' + num()),
    () => num() + '+deb' + int(9, 12) + 'u' + int(1, 9),
    () => num() + '~deb' + int(9, 12) + 'u' + int(1, 9),
    () => num() + 'build' + num(),
  ])();
}
function debVersion() {
  if (rnd() < 0.15) return randomString(DEB_ALPHA, 8) || '0';
  return maybe(0.3, () => int(0, 3) + ':') + debUpstream() + maybe(0.8, () => '-' + debRevision());
}
// Versiones realistas de AlmaLinux: 0:5.14.0-427.13.1.el9_4, .module_el8, ^.
function rpmVersionPart() {
  let v = num();
  for (let k = int(0, 3); k > 0; k--) v += pick(['.', '.', '_']) + num();
  v += maybe(0.15, () => '~' + word() + maybe(0.7, num));
  v += maybe(0.15, () => '^' + word() + maybe(0.7, num));
  v += maybe(0.1, () => word() + num());
  return v;
}
function rpmRelease() {
  return pick([
    () => num() + '.el' + int(7, 9) + maybe(0.6, () => '_' + int(0, 10)),
    () => num() + '.' + num() + '.' + num() + '.el9_' + int(0, 6),
    () =>
      num() +
      '.module_el8.' +
      int(0, 10) +
      '.0+' +
      int(1000, 4000) +
      '+' +
      randomString('abcdef0123456789', 8),
    () => num() + '.el8_10' + maybe(0.5, () => '.' + num()),
    () => randomString(RPM_ALPHA, 6) || '1',
  ])();
}
const rpmEVR = () =>
  int(0, 3) +
  ':' +
  (rnd() < 0.15 ? randomString(RPM_ALPHA, 8) || '1' : rpmVersionPart()) +
  '-' +
  rpmRelease();
const rpmVR = () => rpmVersionPart() + '-' + rpmRelease();
const numericVersion = () => {
  let v = num();
  for (let k = int(0, 4); k > 0; k--) v += '.' + num();
  return v + maybe(0.3, () => pick(['-', '+', 'p', '~rc', ' ']) + num());
};

// ---------- Reductor ----------
// Reduce cada cadena del contraejemplo (borrar caracteres, cambiar por '0', 'a' o '.')
// mientras el predicado de fallo siga cumpliéndose.
const rank = (c) => {
  const k = ['0', '1', 'a', '.'].indexOf(c);
  return k < 0 ? 4 : k;
};
function shrink(args, fails) {
  let cur = args.slice(),
    progress = true;
  while (progress) {
    progress = false;
    for (let a = 0; a < cur.length; a++) {
      const s = cur[a];
      const candidates = [];
      for (let k = 0; k < s.length; k++) candidates.push(s.slice(0, k) + s.slice(k + 1));
      for (let k = 0; k < s.length; k++)
        // Solo hacia caracteres «más simples» (rango menor), para que la reducción termine.
        for (const c of ['0', '1', 'a', '.'])
          if (rank(c) < rank(s[k])) candidates.push(s.slice(0, k) + c + s.slice(k + 1));
      for (const cand of candidates) {
        const next = cur.slice();
        next[a] = cand;
        let f = false;
        try {
          f = fails(...next);
        } catch {
          f = false;
        }
        if (f) {
          cur = next;
          progress = true;
          break;
        }
      }
      if (progress) break;
    }
  }
  return cur;
}
// Comprueba una propiedad sobre `n` entradas; si falla, reduce y lanza (o avisa si es conocido).
function forAll(name, n, gen, holds, { known } = {}) {
  for (let k = 0; k < n; k++) {
    const args = gen();
    total++;
    let ok;
    try {
      ok = holds(...args);
    } catch {
      ok = false;
    }
    if (!ok) {
      const min = shrink(args, (...x) => !holds(...x));
      const msg = `${name}: contraejemplo ${JSON.stringify(args)} reducido a ${JSON.stringify(min)}`;
      if (known) {
        warnings.push(`AVISO fallo conocido (${known}) — ${msg}`);
        return;
      }
      assert.fail(msg);
    }
  }
}

// ---------- Propiedades de orden comunes ----------
function orderProperties(label, cmp, gen, n, opts = {}) {
  const s = (a, b) => sign(cmp(a, b));
  forAll(
    `${label} reflexividad`,
    n,
    () => [gen()],
    (a) => s(a, a) === 0,
  );
  forAll(
    `${label} antisimetría`,
    n,
    () => [gen(), gen()],
    (a, b) => s(a, b) === -s(b, a) || (s(a, b) === 0 && s(b, a) === 0),
  );
  // Ternas: para que la transitividad tenga dientes se generan b y c como variaciones de a.
  const near = (a) =>
    rnd() < 0.5 ? gen() : (opts.near || ((x) => mutate(x, opts.alphabet || '0123456789a.~')))(a);
  forAll(
    `${label} transitividad`,
    n,
    () => {
      const a = gen();
      return [a, near(a), near(a)];
    },
    (a, b, c) => {
      const ab = s(a, b),
        bc = s(b, c),
        ac = s(a, c);
      if (ab <= 0 && bc <= 0 && !(ac <= 0)) return false;
      if (ab === 0 && bc === 0 && ac !== 0) return false;
      if (ab >= 0 && bc >= 0 && !(ac >= 0)) return false;
      return true;
    },
    { known: opts.knownTransitivity },
  );
  // Coherencia con sort: dos permutaciones distintas dan la misma secuencia salvo equivalencia,
  // y el resultado está ordenado por pares (orden total; Array#sort es estable).
  forAll(
    `${label} coherencia con sort`,
    Math.ceil(n / 20),
    () => Array.from({ length: int(5, 25) }, gen),
    (...xs) => {
      const one = xs.slice().sort(cmp),
        two = xs.slice().reverse().sort(cmp);
      for (let k = 1; k < one.length; k++) if (s(one[k - 1], one[k]) > 0) return false;
      for (let k = 0; k < one.length; k++) if (s(one[k], two[k]) !== 0) return false;
      // Estabilidad: entre equivalentes se conserva el orden de entrada.
      const tagged = xs.map((v, k) => ({ v, k })).sort((x, y) => cmp(x.v, y.v));
      for (let k = 1; k < tagged.length; k++)
        if (s(tagged[k - 1].v, tagged[k].v) === 0 && tagged[k - 1].k > tagged[k].k) return false;
      return true;
    },
    { known: opts.knownTransitivity },
  );
}
function mutate(v, alphabet) {
  const k = int(0, v.length);
  const c = alphabet[int(0, alphabet.length - 1)];
  return pick([
    () => v.slice(0, k) + c + v.slice(k),
    () => v.slice(0, k) + v.slice(k + 1) || v,
    () => v.slice(0, k) + c + v.slice(k + 1),
    () => v + c,
  ])();
}

// ---------- dpkg ----------
orderProperties('dpkg compareDpkg', compareDpkg, debVersion, N, { alphabet: DEB_ALPHA });
orderProperties('dpkg verrevcmp (cadenas aleatorias)', verrevcmp, () => randomString(DEB_ALPHA, 10), N, {
  alphabet: DEB_ALPHA,
});

// La época domina, y sin época vale 0.
forAll(
  'dpkg la época domina',
  N,
  () => [debUpstream() + '-' + debRevision(), debUpstream() + '-' + debRevision(), int(0, 5), int(1, 5)],
  (x, y, e, d) => sign(compareDpkg(e + d + ':' + x, e + ':' + y)) === 1,
);
forAll(
  'dpkg sin época = 0',
  N,
  () => [debVersion().replace(/^\d+:/, '')],
  (x) => compareDpkg(x, '0:' + x) === 0,
);
assert.equal(sign(compareDpkg('1:0.1', '0:9.9')), 1);
assert.equal(sign(compareDpkg('1:0.1', '9.9')), 1);

// '~' ordena antes que todo, incluso que el final de la cadena: x~s < x para cualquier s.
forAll(
  'dpkg ~ antes que el final',
  N,
  () => [debUpstream(), randomString(DEB_ALPHA, 6)],
  (x, s) => sign(verrevcmp(x + '~' + s, x)) === -1,
);
// Letras antes que no-letras (salvo '~'): x+letra < x+símbolo para '+' y '.'.
forAll(
  'dpkg letras antes que no-letras',
  N,
  () => [debUpstream(), pick('abzAZ'), pick('+.')],
  (x, l, p) => sign(verrevcmp(x + l, x + p)) === -1,
);
// Revisión tras el último guion: el upstream puede contener guiones.
forAll(
  'dpkg revisión tras el último guion',
  N,
  () => [debUpstream(), debUpstream(), debRevision(), debRevision()],
  (u1, u2, r1, r2) => {
    const a = u1 + '-' + u2 + '-' + r1,
      b = u1 + '-' + u2 + '-' + r2;
    return sign(compareDpkg(a, b)) === sign(verrevcmp(r1, r2));
  },
);
// Oráculo independiente de dpkg: clave por trozos (no-dígitos con su peso; dígitos como BigInt).
function dpkgKeyCmp(a, b) {
  const w = (c) =>
    c === undefined ? 0 : c === '~' ? -1 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256;
  const parts = (s) => s.match(/\D*\d*/g).filter((p, k, all) => p || k === 0);
  const pa = parts(a),
    pb = parts(b);
  for (let k = 0; k < Math.max(pa.length, pb.length); k++) {
    const x = pa[k] || '',
      y = pb[k] || '';
    const xs = x.match(/^\D*/)[0],
      ys = y.match(/^\D*/)[0];
    for (let m = 0; m <= Math.max(xs.length, ys.length); m++) {
      const d = w(xs[m]) - w(ys[m]);
      if (d) return Math.sign(d);
    }
    const xn = BigInt(x.slice(xs.length) || '0'),
      yn = BigInt(y.slice(ys.length) || '0');
    if (xn !== yn) return xn < yn ? -1 : 1;
  }
  return 0;
}
forAll(
  'dpkg oráculo por trozos',
  N,
  () => [randomString(DEB_ALPHA, 10), randomString(DEB_ALPHA, 10)],
  (a, b) => sign(verrevcmp(a, b)) === dpkgKeyCmp(a, b),
);

// Vectores de dpkg. Origen: deb-version(7) (orden de ejemplo «~~ < ~~a < ~ < (vacío) < a» y
// regla de letras/no-letras) y Debian Policy §5.6.12; casos de lib/dpkg/t/t-version.c.
const dpkgVectors = [
  ['1.0~~', '1.0~~a', -1], // deb-version(7)
  ['1.0~~a', '1.0~', -1], // deb-version(7)
  ['1.0~', '1.0', -1], // deb-version(7)
  ['1.0', '1.0a', -1], // deb-version(7)
  ['1.0a', '1.0+', -1], // letras antes que no-letras
  ['1.0+', '1.0.', -1], // no-letras por ASCII ('+' < '.')
  ['0:0-0', '0:0-0', 0], // t-version.c
  ['0:0-0', '1:0-0', -1], // t-version.c
  ['0:0-0', '0:0-1', -1], // t-version.c
  ['0:0-00', '0:0-0', 0], // ceros a la izquierda
  ['0:1.0-1', '1.0-1', 0], // época ausente = 0
  ['1.0-1', '1.0.1-1', -1],
  ['1:0.1', '0:9.9', 1],
  ['1.0-1-1', '1.0-1-2', -1], // revisión tras el último guion
  ['1.0-1-2', '1.0-2-1', -1], // el upstream es «1.0-1» frente a «1.0-2»
  ['2.4.52-1ubuntu4.6', '2.4.52-1ubuntu4.10', -1],
  ['3.0.2-0ubuntu1.15', '3.0.2-0ubuntu1.9', 1],
  ['1:2.4.52-1ubuntu4.6', '2.4.99-9', 1],
  ['1.1.1n-0+deb11u5', '1.1.1n-0+deb11u4', 1],
  ['7.74.0-1.3+deb11u11', '7.74.0-1.3+deb11u7', 1],
];
for (const [a, b, e] of dpkgVectors) {
  assert.equal(sign(compareDpkg(a, b)), e, `dpkg ${a} vs ${b}`);
  assert.equal(sign(compareDpkg(b, a)), -e || 0, `dpkg ${b} vs ${a}`);
  total += 2;
}

// ---------- rpm ----------
// compareRpm con EVR completo (época, versión y release presentes en ambos lados).
// La variación cercana muta solo versión o release, para no salir del dominio «E:V-R completo».
const nearEVR = (x) => {
  const m = x.match(/^(\d+:)(.*)-([^-]*)$/);
  const alpha = '0123456789az._~^';
  return rnd() < 0.5
    ? m[1] + (mutate(m[2], alpha) || '0') + '-' + m[3]
    : m[1] + m[2] + '-' + (mutate(m[3], alpha) || '0');
};
orderProperties('rpm compareRpm (E:V-R completo)', compareRpm, rpmEVR, N, { near: nearEVR });
orderProperties('rpm rpmvercmp (cadenas aleatorias)', rpmvercmp, () => randomString(RPM_ALPHA, 10), N, {
  alphabet: RPM_ALPHA,
});
// Con época ausente en uno de los lados, compareRpm la ignora (decisión de diseño de
// Observatorio); eso rompe la transitividad. Se comprueba y se avisa en lugar de fallar.
orderProperties(
  'rpm compareRpm (época y release opcionales)',
  compareRpm,
  () => maybe(0.5, () => int(0, 2) + ':') + rpmVersionPart() + maybe(0.7, () => '-' + rpmRelease()),
  N,
  { alphabet: RPM_ALPHA + ':-', knownTransitivity: 'época/release ausentes: comparación parcial por diseño' },
);

forAll(
  'rpm la época domina',
  N,
  () => [rpmVR(), rpmVR(), int(0, 5), int(1, 5)],
  (x, y, e, d) => sign(compareRpm(e + d + ':' + x, e + ':' + y)) === 1,
);
assert.equal(sign(compareRpm('1:0.1-1', '0:9.9-1')), 1);
// Sin época = 0: rpm lo hace así; compareRpm, no (la ignora y avisa con onEpochIgnored).
{
  let ignored = false;
  const r = sign(compareRpm('1:0.1-1', '9.9-1', { onEpochIgnored: () => (ignored = true) }));
  if (r !== 1)
    warnings.push(
      `AVISO hallazgo (diseño): compareRpm('1:0.1-1','9.9-1') = ${r}; rpm daría 1 (época ausente = 0). onEpochIgnored=${ignored}`,
    );
  assert.ok(ignored, 'compareRpm avisa cuando ignora la época');
  total++;
}
// Reglas de rpmvercmp.
forAll(
  'rpm ~ antes que el final',
  N,
  () => [rpmVersionPart(), randomString(RPM_ALPHA, 6)],
  (x, s) => sign(rpmvercmp(x + '~' + s, x)) === -1,
);
forAll(
  'rpm ^ después del final',
  N,
  () => [rpmVersionPart(), randomString('0123456789abz.', 6)],
  (x, s) => sign(rpmvercmp(x + '^' + s, x)) === 1,
);
forAll(
  'rpm ^ antes que un segmento más',
  N,
  () => [rpmVersionPart(), randomString('0123456789abz', 4), num()],
  (x, s, n) => sign(rpmvercmp(x + '^' + s, x + '.' + n)) === -1,
);
forAll(
  'rpm números > letras',
  N,
  () => [rpmVersionPart(), num(), word()],
  (x, n, w) => sign(rpmvercmp(x + '.' + n, x + '.' + w)) === 1,
);
forAll(
  'rpm ceros a la izquierda',
  N,
  () => [rpmVersionPart(), String(int(0, 999)), int(1, 3)],
  (x, n, z) => rpmvercmp(x + '.' + '0'.repeat(z) + n, x + '.' + n) === 0,
);
forAll(
  'rpm separadores equivalentes',
  N,
  () => [num(), num(), pick(['.', '_', '+', '..', '._'])],
  (a, b, sep) => rpmvercmp(a + '.' + b, a + sep + b) === 0,
);
forAll(
  'rpm release solo si ambos lo tienen',
  N,
  () => [rpmVersionPart(), rpmRelease()],
  (v, r) => compareRpm(v, v + '-' + r) === 0,
);

// Vectores de rpm. Origen: tests/rpmvercmp.at del repositorio oficial de rpm
// (rpm-software-management/rpm), los que equivalen a `rpmdev-vercmp`.
const rpmVectors = [
  ['1.0', '1.0', 0],
  ['1.0', '2.0', -1],
  ['2.0', '1.0', 1],
  ['2.0.1', '2.0.1', 0],
  ['2.0', '2.0.1', -1],
  ['2.0.1a', '2.0.1a', 0],
  ['2.0.1a', '2.0.1', 1],
  ['5.5p1', '5.5p1', 0],
  ['5.5p1', '5.5p2', -1],
  ['5.5p10', '5.5p1', 1],
  ['10xyz', '10.1xyz', -1],
  ['xyz10', 'xyz10.1', -1],
  ['xyz.4', '8', -1],
  ['xyz.4', '2', -1],
  ['5.5p2', '5.6p1', -1],
  ['5.6p1', '6.5p1', -1],
  ['6.0.rc1', '6.0', 1],
  ['10b2', '10a1', 1],
  ['1.0aa', '1.0a', 1],
  ['10.0001', '10.1', 0],
  ['10.0001', '10.0039', -1],
  ['4.999.9', '5.0', -1],
  ['20101121', '20101122', -1],
  ['2_0', '2_0', 0],
  ['2.0', '2_0', 0],
  ['a', 'a', 0],
  ['a+', 'a+', 0],
  ['a+', 'a_', 0],
  ['+a', '_a', 0],
  ['1.0~rc1', '1.0~rc1', 0],
  ['1.0~rc1', '1.0', -1],
  ['1.0~rc1', '1.0~rc2', -1],
  ['1.0~rc1~git123', '1.0~rc1', -1],
  ['1.0^', '1.0^', 0],
  ['1.0^', '1.0', 1],
  ['1.0', '1.0^', -1],
  ['1.0^git1', '1.0^git2', -1],
  ['1.0^git1', '1.01', -1],
  ['1.0^20160101', '1.0.1', -1],
  ['1.0^20160101^git1', '1.0^20160101', 1],
  ['1.0~rc1^git1', '1.0~rc1', 1],
  ['1.0^git1~pre', '1.0^git1', -1],
];
for (const [a, b, e] of rpmVectors) {
  assert.equal(sign(rpmvercmp(a, b)), e, `rpmvercmp ${a} vs ${b}`);
  assert.equal(sign(rpmvercmp(b, a)), -e || 0, `rpmvercmp ${b} vs ${a}`);
  total += 2;
}
// EVR reales de AlmaLinux.
const almaVectors = [
  ['0:5.14.0-427.13.1.el9_4', '0:5.14.0-427.18.1.el9_4', -1],
  ['0:5.14.0-503.11.1.el9_5', '0:5.14.0-427.42.1.el9_4', 1],
  ['0:2.4.37-65.module_el8.10.0+3874+c4b14997', '0:2.4.37-62.module_el8.10.0+3662+a3f2bfd4', 1],
  ['1:3.0.7-27.el9', '0:3.2.2-6.el9', 1],
];
for (const [a, b, e] of almaVectors) {
  assert.equal(sign(compareRpm(a, b)), e, `rpm ${a} vs ${b}`);
  total++;
}

// ---------- Comparador numérico de version-assessment ----------
// compare devuelve null fuera de su dominio (sin prefijo numérico): se lanza para que el
// reductor no se desvíe hacia entradas inválidas.
const numericStrict = (a, b) => {
  const r = compareNumeric(a, b);
  if (r === null) throw new Error('fuera de dominio');
  return r;
};
orderProperties('version-assessment compare', numericStrict, numericVersion, N, {
  near: (x) => {
    const y = mutate(x, '0123456789.');
    return compareNumeric(y, y) === null ? numericVersion() : y;
  },
});
// Pre-releases: '~' (dpkg/rpm) y los sufijos upstream -rc/-beta/-alpha quedan por debajo de la
// versión final, así que una pre-release nunca alcanza un umbral corregido («resolved» falso).
// El resto del sufijo (revisión del paquete: -1.el9, -1ubuntu1, -1~deb12u1, +p…) se ignora.
const numericVectors = [
  ['1.31.9~rc1', '1.31.9', -1],
  ['1:1.31.9~rc1-1', '1.31.9', -1],
  ['1.31.9~', '1.31.9', -1], // como dpkg: x~ < x
  ['1.31.9-rc1', '1.31.9', -1],
  ['1.31.9rc1', '1.31.9', -1],
  ['1.31.9.rc1', '1.31.9', -1],
  ['4.98-RC2', '4.98', -1],
  ['2.4.71-beta', '2.4.71', -1],
  ['2.4.71_alpha3', '2.4.71', -1],
  ['1.31.9~rc1', '1.31.8', 1],
  ['1.31.9~rc1', '1.31.8.999', 1],
  ['1.31.9~rc1', '1.31.9~rc2', -1],
  ['1.31.9~rc1', '1.31.9-rc1', 0],
  ['1.0~alpha1', '1.0~beta1', -1],
  ['1.0~beta2', '1.0~rc1', -1],
  ['1.0.0~rc1', '1.0~rc1', 0],
  // Sin pre-release: igual que antes.
  ['1.31.9-1.el9', '1.31.9', 0],
  ['1.31.9-1~deb12u1', '1.31.9', 0],
  ['2.4.62-1ubuntu1.1', '2.4.62', 0],
  ['1.31.9+p18.0.82.4', '1.31.9', 0],
  ['1.31.9p2', '1.31.9', 0],
  ['1.31.10', '1.31.9', 1],
  ['18.0.82.4', '18.0.82.4', 0],
  ['11.138.0.27', '11.138.0.28', -1],
  ['2.0.26-7.el9_9.1', '2.0.8', 1],
  ['1.6.21-provider', '1.6.20', 1],
  ['1.6.21-precise', '1.6.21', 0], // «pre» solo no es un marcador de pre-release
];
for (const [a, b, e] of numericVectors) {
  assert.equal(sign(compareNumeric(a, b)), e, `version-assessment compare ${a} vs ${b}`);
  assert.equal(sign(compareNumeric(b, a)), -e || 0, `version-assessment compare ${b} vs ${a}`);
  total += 2;
}
assert.equal(compareNumeric('rc1', '1.0'), null, 'sin prefijo numérico sigue fuera de dominio');
forAll(
  'version-assessment compare: x~s < x y x-rcN < x',
  N,
  () => [num() + '.' + num(), pick(['~', '-rc', '-beta', '-alpha', 'rc', '~rc']) + maybe(0.7, num)],
  (x, s) => sign(compareNumeric(x + s, x)) === -1 && sign(compareNumeric(x, x + s)) === 1,
);
// Propiedades de orden también con pre-releases mezcladas.
const preVersion = () =>
  numericVersion() + maybe(0.4, () => pick(['~', '-rc', '-beta', '~alpha', 'rc']) + maybe(0.7, num));
orderProperties('version-assessment compare (pre-releases)', numericStrict, preVersion, N, {
  near: (x) => {
    const y = mutate(x, '0123456789.~');
    return compareNumeric(y, y) === null ? preVersion() : y;
  },
});

// ---------- OSV affectedBy ----------
for (const [label, cmp, gen] of [
  ['deb', compareDpkg, debVersion],
  ['rpm', compareRpm, rpmEVR],
]) {
  const pair = () => {
    let a = gen(),
      b = gen();
    while (cmp(a, b) === 0) b = gen();
    return cmp(a, b) < 0 ? [a, b] : [b, a];
  };
  forAll(
    `osv ${label}: versión = fixed no afectada; = introduced sí`,
    N,
    () => [...pair(), gen()],
    (intro, fixed, other) => {
      if (!(cmp(intro, fixed) < 0)) return true; // precondición (también durante la reducción)
      const entry = { r: [[{ introduced: intro }, { fixed }]] };
      if (affectedBy(fixed, entry, cmp).affected) return false;
      if (!affectedBy(intro, entry, cmp).affected) return false;
      // En OSV, introduced "0" significa «desde siempre», no la versión literal 0.
      const inside = (intro === '0' || cmp(other, intro) >= 0) && cmp(other, fixed) < 0;
      return affectedBy(other, entry, cmp).affected === inside;
    },
  );
  forAll(
    `osv ${label}: introduced "0" y varios rangos`,
    N,
    () => [...pair(), ...pair()],
    (i1, f1, i2, f2) => {
      const [lo, hi] =
        cmp(f1, i2) < 0
          ? [
              [i1, f1],
              [i2, f2],
            ]
          : [
              [i2, f2],
              [i1, f1],
            ];
      if (cmp(lo[1], hi[0]) >= 0) return true; // rangos solapados: no aplica
      // En OSV, introduced "0" literal significa «desde siempre»: el segundo rango abarcaría el primero.
      if (hi[0] === '0') return true;
      const entry = {
        r: [
          [{ introduced: '0' }, { fixed: lo[1] }],
          [{ introduced: hi[0] }, { fixed: hi[1] }],
        ],
      };
      return (
        !affectedBy(lo[1], entry, cmp).affected &&
        affectedBy(lo[0], entry, cmp).affected &&
        affectedBy(hi[0], entry, cmp).affected &&
        !affectedBy(hi[1], entry, cmp).affected
      );
    },
  );
}

for (const w of warnings) console.warn(w);
console.log(`OK propiedades de versiones: ${total} casos (semilla ${SEED}), ${warnings.length} avisos.`);
