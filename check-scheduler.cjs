'use strict';
// Pruebas de scheduler.cjs con reloj y temporizador simulados.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { createScheduler } = require('./scheduler.cjs');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-sched-'));
const cfg = (enabled) => ({ schedule: { fullInventory: { enabled, hour: 3, timeZone: 'Europe/Madrid' } } });
function rig(enabled, nowIso, active) {
  const r = { t: Date.parse(nowIso), timers: [], calls: [], active };
  r.verifier = {
    start: (...a) => r.calls.push(a),
    status: () => ({ active: r.active }),
  };
  r.file = path.join(dir, 'data', 'schedule-' + Math.random() + '.json');
  r.s = createScheduler({
    config: cfg(enabled),
    verifier: r.verifier,
    aliases: () => ['Demo'],
    now: () => r.t,
    setTimer: (fn, ms) => (r.timers.push({ fn, ms }), r.timers.length),
    clearTimer: () => {},
    file: r.file,
  });
  return r;
}
try {
  // Día del cambio de hora: a las 01:30 UTC ya son las 03:30 en Madrid; la siguiente 03:00 es el día 30.
  let r = rig(true, '2026-03-29T01:30:00Z');
  assert.equal(r.s.nextRun().toISOString(), '2026-03-30T01:00:00.000Z');
  // Antes del salto: las 03:00 de Madrid del día 29 existen y son 01:00 UTC.
  r = rig(true, '2026-03-28T23:00:00Z');
  assert.equal(r.s.nextRun().toISOString(), '2026-03-29T01:00:00.000Z');
  // Invierno (UTC+1)
  r = rig(true, '2026-01-10T12:00:00Z');
  assert.equal(r.s.nextRun().toISOString(), '2026-01-11T02:00:00.000Z');

  // Desactivado: no programa nada.
  r = rig(false, '2026-03-28T23:00:00Z');
  r.s.start();
  assert.equal(r.timers.length, 0);

  // Ejecuta start(null, aliases) y guarda la última ejecución.
  r = rig(true, '2026-03-28T23:00:00Z');
  r.s.start();
  assert.equal(r.timers.length, 1);
  assert.equal(r.timers[0].ms, 2 * 3600 * 1000);
  r.t += r.timers[0].ms;
  r.timers[0].fn();
  assert.deepEqual(r.calls, [[null, ['Demo']]]);
  assert.equal(JSON.parse(fs.readFileSync(r.file, 'utf8')).lastStatus, 'started');
  assert.equal(r.timers.length, 2, 'reprograma la siguiente');

  // Revisión activa: no llama a start, reintenta cada 10 min hasta 3 veces y registra la omisión.
  r = rig(true, '2026-03-28T23:00:00Z', 'verify-x');
  r.s.start();
  r.t += r.timers[0].ms;
  r.timers[0].fn();
  for (let i = 1; i <= 3; i++) {
    assert.equal(r.timers[i].ms, 600000);
    r.timers[i].fn();
  }
  assert.equal(r.calls.length, 0);
  assert.equal(JSON.parse(fs.readFileSync(r.file, 'utf8')).lastStatus, 'skipped');
  assert.equal(r.timers.length, 5, 'tras 3 reintentos reprograma la siguiente noche');

  // Si se libera durante un reintento, ejecuta.
  r = rig(true, '2026-03-28T23:00:00Z', 'verify-x');
  r.s.start();
  r.t += r.timers[0].ms;
  r.timers[0].fn();
  r.active = null;
  r.timers[1].fn();
  assert.equal(r.calls.length, 1);
  // busy() externo (p. ej. confirmación de Prioridades): no arranca y reintenta; al liberarse arranca una vez.
  {
    let busy = true;
    const calls = [],
      timers = [];
    let t = Date.parse('2026-03-28T23:00:00Z');
    const s = createScheduler({
      config: cfg(true),
      verifier: { start: (...a) => calls.push(a), status: () => ({ active: null }) },
      busy: () => busy,
      aliases: () => ['Demo'],
      now: () => t,
      setTimer: (fn, ms) => (timers.push({ fn, ms }), timers.length),
      clearTimer: () => {},
      file: path.join(dir, 'data', 'schedule-busy.json'),
    });
    s.start();
    t += timers[0].ms;
    timers[0].fn();
    assert.equal(calls.length, 0);
    assert.equal(timers[1].ms, 600000);
    busy = false;
    timers[1].fn();
    assert.equal(calls.length, 1);
  }
  // Temporizador que salta 1 ms antes: un solo start, y conserva lastRun al omitir.
  r = rig(true, '2026-03-28T23:00:00Z');
  r.s.start();
  const first = r.timers[0];
  r.t += first.ms - 1;
  first.fn();
  assert.equal(r.calls.length, 0);
  assert.equal(r.timers.length, 2);
  assert.equal(r.timers[1].ms, 1);
  r.t += 1;
  r.timers[1].fn();
  assert.equal(r.calls.length, 1);
  assert.ok(r.timers[2].ms > 20 * 3600 * 1000, 'siguiente al día siguiente');
  const lastRun = JSON.parse(fs.readFileSync(r.file, 'utf8')).lastRun;
  r.active = 'verify-y';
  r.t += r.timers[2].ms;
  r.timers[2].fn();
  for (let i = 3; i <= 5; i++) r.timers[i].fn();
  const st = JSON.parse(fs.readFileSync(r.file, 'utf8'));
  assert.equal(st.lastStatus, 'skipped');
  assert.equal(st.lastRun, lastRun);
  console.log('check-scheduler: OK');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
