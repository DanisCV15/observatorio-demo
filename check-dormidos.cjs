'use strict';
// Pruebas del registro de avisos dormidos (dormidos.cjs). Datos sintéticos, sin red y sin tocar data/.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createSleepStore } = require('./dormidos.cjs');

const DAY = 86400000;
const t0 = new Date('2026-12-03T10:00:00Z');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-dormidos-'));
let n = 0;
function fresh() {
  const clock = { now: t0 };
  const file = path.join(tmp, `d${++n}`, 'dormidos.json');
  const store = createSleepStore({ file, now: () => clock.now });
  return { store, clock, file };
}
const snap = (over = {}) => ({ priority: 'alta', score: 8, cves: ['CVE-1'], kev: false, ...over });
const base = (over = {}) => ({ key: 'atlas|eol', alias: 'atlas', title: 'Sin soporte', reason: 'Necesario', snapshot: snap(), ...over });
const finding = (over = {}) => ({ key: 'atlas|eol', priority: 'alta', cves: ['CVE-1'], kev: false, ...over });
const status = (fn) => {
  try {
    fn();
  } catch (e) {
    return e.status;
  }
  return 'sin error';
};

// Validación
{
  const { store } = fresh();
  assert.equal(status(() => store.sleep(base({ reason: '  ' }))), 400);
  assert.equal(status(() => store.sleep(base({ days: 400 }))), 400);
  assert.equal(status(() => store.sleep(base({ days: 0 }))), 400);
  const e = store.sleep(base());
  assert.equal(e.until, new Date(t0.getTime() + 90 * DAY).toISOString());
  assert.equal(e.noMigration, false);
  assert.equal(status(() => store.sleep(base())), 409);
  assert.equal(store.active().size, 1);
}

// Caducidad y recordatorio
{
  const { store, clock } = fresh();
  store.sleep(base());
  clock.now = new Date(t0.getTime() + 84 * DAY);
  let r = store.evaluate([finding()]);
  assert.equal(r.woken.length, 0);
  assert.deepEqual(r.expiring.map((e) => e.key), ['atlas|eol']);
  clock.now = new Date(t0.getTime() + 89 * DAY);
  r = store.evaluate([finding()]);
  assert.equal(r.woken.length, 0);
  clock.now = new Date(t0.getTime() + 91 * DAY);
  r = store.evaluate([finding()]);
  assert.deepEqual(r.woken.map((w) => w.cause), ['expired']);
  assert.equal(store.active().size, 0);
  const [entry] = store.list();
  assert.equal(entry.cause, 'expired');
  assert.ok(entry.wokenAt);
}

// Prioridad, CVE y KEV
for (const [f, cause] of [
  [finding({ priority: 'crítica' }), 'priority'],
  [finding({ priority: 'media' }), null],
  [finding({ cves: ['CVE-1', 'CVE-2'] }), 'cve'],
  [finding({ kev: true }), 'kev'],
]) {
  const { store } = fresh();
  store.sleep(base());
  const r = store.evaluate([f]);
  assert.deepEqual(r.woken.map((w) => w.cause), cause ? [cause] : [], JSON.stringify(f));
}

// Hallazgo ausente: missing, no despierta; vuelve a aparecer: missing se quita
{
  const { store } = fresh();
  store.sleep(base());
  let r = store.evaluate([]);
  assert.equal(r.woken.length, 0);
  assert.equal(store.list()[0].missing, true);
  assert.equal(store.active().size, 1);
  store.evaluate([finding()]);
  assert.equal(store.list()[0].missing, undefined);
}

// Archivo dañado
{
  const { store, file } = fresh();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, '{');
  const warn = console.warn;
  console.warn = () => {};
  try {
    assert.deepEqual(store.list(), []);
  } finally {
    console.warn = warn;
  }
  assert.ok(fs.existsSync(file + '.danado'));
}

// Claves peligrosas: 400 y sin tocar Object.prototype
{
  const { store } = fresh();
  store.sleep(base());
  for (const key of ['__proto__', 'constructor', 'prototype', '', 'x'.repeat(301), 42]) {
    assert.equal(status(() => store.wake(key)), 400);
    assert.equal(status(() => store.renew(key)), 400);
    assert.equal(status(() => store.sleep(base({ key }))), 400);
  }
  assert.equal(({}).wokenAt, undefined);
  assert.equal(({}).until, undefined);
  assert.equal(store.active().size, 1);
}

// Entradas mal formadas: se ignoran sin tumbar la evaluación; se avisa una sola vez
{
  const { store, file } = fresh();
  store.sleep(base());
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  raw.entries['web1|eol'] = { key: 'web1|eol', until: 'nunca' };
  raw.entries['web2|eol'] = { key: 'otra|eol', until: t0.toISOString() };
  raw.entries['atlas|eol'].history = null;
  fs.writeFileSync(file, JSON.stringify(raw));
  const warn = console.warn;
  let warnings = 0;
  console.warn = () => warnings++;
  try {
    assert.deepEqual([...store.active().keys()], ['atlas|eol']);
    store.evaluate([finding()]);
    store.list();
    assert.equal(store.wake('atlas|eol').history.at(-1).type, 'wake');
  } finally {
    console.warn = warn;
  }
  assert.equal(warnings, 1);
}

// Despertar a mano y renovar dejan historial
{
  const { store, clock } = fresh();
  store.sleep(base({ mitigation: 'Cortafuegos', noMigration: true, days: 30 }));
  clock.now = new Date(t0.getTime() + 25 * DAY);
  const r = store.renew('atlas|eol', 366);
  assert.equal(r.until, new Date(clock.now.getTime() + 366 * DAY).toISOString());
  assert.equal(r.mitigation, 'Cortafuegos');
  assert.equal(r.noMigration, true);
  const w = store.wake('atlas|eol', 'manual');
  assert.equal(w.cause, 'manual');
  assert.deepEqual(w.history.map((h) => h.type), ['sleep', 'renew', 'wake']);
  assert.equal(status(() => store.wake('atlas|eol', 'manual')), 409);
  assert.equal(status(() => store.renew('atlas|eol')), 409);
  // Se puede volver a dormir tras despertar
  const again = store.sleep(base({ reason: 'Otra vez' }));
  assert.equal(again.reason, 'Otra vez');
  assert.ok(again.history.length >= 4);
  // Persiste entre instancias
  const other = createSleepStore({ file: store.file, now: () => clock.now });
  assert.equal(other.active().size, 1);
}

// Correo: nada mientras duerme, aviso al despertar y antes de caducar (notify.cjs + notifySleep).
(async () => {
  const { createNotifier } = require('./notify.cjs');
  const { notifySleep } = require('./dormidos.cjs');
  const mails = [];
  let failing = false;
  const mailer = async (m) => {
    if (failing) throw Error('SMTP caído');
    mails.push(m.subject);
  };
  const { store, clock, file } = fresh();
  const notifier = createNotifier({
    dir: path.dirname(file),
    config: { notifications: { minPriority: 'alta', windows: false, email: { enabled: true, passwordFile: 'x' } } },
    mailer,
    platform: 'linux',
    statFile: () => ({ mode: 0o100600, uid: process.getuid?.() }),
    readFile: () => 'pw',
  });
  const crit = { key: 'atlas|eol', alias: 'atlas', priority: 'crítica', score: 95, cves: [], kev: [], confirmation: { status: 'confirmed' } };
  const other = { ...crit, key: 'web1|eol', alias: 'web1' };
  store.sleep(base({ snapshot: snap({ priority: 'crítica', cves: [] }) }));
  await notifySleep({ store, notifier, findings: [crit, other] });
  assert.equal(mails.length, 1, 'solo el despierto');
  assert.doesNotMatch(mails[0], /atlas/);
  assert.match(mails[0], /1 hallazgo/);

  // CVE nuevo: despierta y avisa una vez; con el SMTP caído se reintenta.
  mails.length = 0;
  failing = true;
  const withCve = { ...crit, cves: ['CVE-2026-9'] };
  let r = await notifySleep({ store, notifier, findings: [withCve, other] });
  assert.match(r.events.email, /^error/);
  assert.equal(mails.length, 0);
  failing = false;
  await notifySleep({ store, notifier, findings: [withCve, other] });
  assert.ok(mails.some((m) => m.startsWith('Observatorio: aviso despertado — atlas')), mails.join(' | '));
  const count = mails.filter((m) => m.startsWith('Observatorio: aviso despertado')).length;
  await notifySleep({ store, notifier, findings: [withCve, other] });
  assert.equal(mails.filter((m) => m.startsWith('Observatorio: aviso despertado')).length, count, 'un solo correo');

  // A 84 días de dormir otro: recordatorio de caducidad, una vez.
  mails.length = 0;
  store.sleep(base({ key: 'web1|eol', alias: 'web1', snapshot: snap({ priority: 'crítica', cves: [] }) }));
  clock.now = new Date(t0.getTime() + 84 * DAY);
  await notifySleep({ store, notifier, findings: [withCve, other] });
  await notifySleep({ store, notifier, findings: [withCve, other] });
  assert.deepEqual(
    mails.filter((m) => m.includes('caduca en 7 días')),
    ['Observatorio: un aviso dormido caduca en 7 días — web1'],
  );

  fs.rmSync(tmp, { recursive: true, force: true });
  console.log('OK dormidos: registro, caducidad, despertar, archivo dañado y correo');
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
