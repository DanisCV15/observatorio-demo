'use strict';
// Fallos que no deben pasar en silencio: archivos de estado dañados (confirmations.json,
// notified.json) y errores de verify-readonly.ps1 lanzados antes de su bloque try (sin marcador
// OBSERVATORIO_ERROR). Sin red ni SSH: todo en un directorio temporal.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { readStateJson } = require('./state-json.cjs');
const { createNotifier } = require('./notify.cjs');
const { createVulnService } = require('./vulns.cjs');
const { readFailure } = require('./read-failures.cjs');

const errors = [];
const originalError = console.error;
console.error = (...args) => errors.push(args.join(' '));

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-fallos-'));
  try {
    // ---------- Lector común ----------
    const file = path.join(dir, 'x.json');
    const obj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
    let r = readStateJson(file, { fallback: () => ({}), valid: obj });
    assert.deepEqual(r, { value: {}, damaged: false }, 'si falta, valor por defecto sin aviso');
    assert.equal(errors.length, 0);
    fs.writeFileSync(file, '\uFEFF{"a":1}');
    assert.deepEqual(readStateJson(file, { fallback: () => ({}), valid: obj }).value, { a: 1 }, 'admite BOM');
    for (const bad of ['{"a":', '', '[]', 'null']) {
      fs.rmSync(file + '.danado', { force: true });
      fs.writeFileSync(file, bad);
      const before = errors.length;
      r = readStateJson(file, { fallback: () => ({}), valid: obj, label: 'x.json' });
      assert.equal(r.damaged, true, 'dañado: ' + JSON.stringify(bad));
      assert.deepEqual(r.value, {});
      assert.equal(fs.readFileSync(file + '.danado', 'utf8'), bad, 'se conserva el contenido dañado');
      assert.equal(errors.length, before + 1, 'un error en consola');
      assert.match(errors.at(-1), /x\.json.*dañado.*\.danado/s);
      // La misma versión del archivo no repite el aviso en cada lectura.
      readStateJson(file, { fallback: () => ({}), valid: obj, label: 'x.json' });
      assert.equal(errors.length, before + 1, 'sin repetir el aviso');
      // Pausa para que la siguiente versión tenga otra marca de tiempo.
      await new Promise((ok) => setTimeout(ok, 20));
    }
    // Un error de lectura que no sea «no existe» no se toma por vacío.
    assert.throws(() => readStateJson(dir, { fallback: () => ({}) }), /EISDIR|illegal operation/i);

    // ---------- notified.json ----------
    const notifyDir = path.join(dir, 'osv');
    const notifiedFile = path.join(notifyDir, 'notified.json');
    const toasts = [];
    const notifier = createNotifier({
      dir: notifyDir,
      config: { notifications: { windows: true, minPriority: 'media' } },
      toaster: async (s) => toasts.push(s),
      passwordFile: path.join(dir, 'no-existe.dpapi'),
      platform: 'win32',
    });
    const f = (key, priority = 'alta') => ({
      key,
      alias: 'srv',
      type: 'package',
      group: key,
      priority,
      score: 50,
      packages: [],
      reasons: [],
    });
    let n = await notifier.run([f('a')]);
    assert.equal(n.due, 1);
    assert.equal(toasts.length, 1);
    assert.ok(JSON.parse(fs.readFileSync(notifiedFile, 'utf8')).keys.a.at);
    assert.ok(!fs.existsSync(notifiedFile + '.tmp'), 'escritura atómica sin restos');
    // Dañado (p. ej. escritura cortada): no se reenvía en masa lo ya confirmado.
    const corrupt = '{"keys":{"a":{"priority":"alta","at":"2026-';
    fs.writeFileSync(notifiedFile, corrupt);
    n = await notifier.run([f('a'), f('b'), f('c', 'crítica'), f('d', 'baja')]);
    assert.equal(n.due, 0, 'nada se trata como nuevo');
    assert.equal(n.recovered, 3, 'se reconstruyen los de prioridad avisable (baja queda fuera)');
    assert.equal(toasts.length, 2, 'un único aviso de integridad');
    assert.match(toasts[1].title, /registro de avisos/i);
    assert.match(toasts[1].body, /3/);
    assert.doesNotMatch(toasts[1].text, /\[ALTA\]|\[CRÍTICA\]/, 'no repite el resumen de hallazgos');
    assert.equal(fs.readFileSync(notifiedFile + '.danado', 'utf8'), corrupt);
    assert.ok(errors.some((e) => /notified\.json/.test(e) && /\.danado/.test(e)));
    const rebuilt = JSON.parse(fs.readFileSync(notifiedFile, 'utf8'));
    assert.deepEqual(Object.keys(rebuilt.keys).sort(), ['a', 'b', 'c']);
    assert.equal(
      rebuilt.keys.b.at,
      undefined,
      'sin fecha de envío inventada (el historial no muestra «Aviso enviado»)',
    );
    assert.equal(rebuilt.keys.b.priority, 'alta');
    assert.ok(rebuilt.keys.b.rebuiltAt && rebuilt.rebuiltAt);
    // Siguiente pasada: solo lo realmente nuevo o lo que sube de prioridad.
    n = await notifier.run([f('a', 'crítica'), f('b'), f('c', 'crítica'), f('e')]);
    assert.equal(n.due, 2);
    assert.match(toasts.at(-1).text, /srv · a:/);
    assert.match(toasts.at(-1).text, /srv · e:/);
    assert.doesNotMatch(toasts.at(-1).text, /srv · [bc]:/);
    // Dañado sin hallazgos avisables: se rehace vacío y no se envía nada.
    fs.writeFileSync(notifiedFile, '');
    const sent = toasts.length;
    n = await notifier.run([f('d', 'baja')]);
    assert.equal(n.recovered, 0);
    assert.equal(toasts.length, sent, 'sin aviso de integridad si no había nada que reconstruir');
    assert.deepEqual(JSON.parse(fs.readFileSync(notifiedFile, 'utf8')).keys, {});

    // ---------- avisos según la plataforma ----------
    {
      const sent = [],
        toastsL = [],
        execCalls = [];
      const pwFile = '/etc/observatorio/smtp-password';
      const mk = (over = {}) =>
        createNotifier({
          dir: path.join(dir, 'osv-linux-' + Math.random().toString(36).slice(2)),
          platform: 'linux',
          config: {
            notifications: {
              windows: true,
              minPriority: 'media',
              email: { enabled: true, host: 'smtp.example.org', passwordFile: pwFile },
            },
          },
          toaster: async (s) => toastsL.push(s),
          mailer: async (m) => sent.push(m),
          exec: async (...a) => execCalls.push(a),
          uid: 1000,
          statFile: () => ({ mode: 0o100600, uid: 1000 }),
          readFile: () => 'clave-ficticia\n',
          ...over,
        });
      let r = await mk().run([f('x')]);
      assert.equal(r.email, 'ok');
      assert.equal(r.windows, null, 'en Linux no se llama al toaster');
      assert.equal(toastsL.length, 0);
      assert.equal(execCalls.length, 0, 'sin PowerShell en Linux');
      assert.equal(sent[0].password, 'clave-ficticia', 'contraseña del archivo, sin salto final');
      // Permisos que dejan leer a otros usuarios: error claro, sin enviar.
      for (const mode of [0o100644, 0o100640, 0o100604]) {
        r = await mk({ statFile: () => ({ mode, uid: 1000 }) }).run([f('y' + mode)]);
        assert.match(r.email, /error: .*permisos/i);
        assert.match(r.email, /chmod 600/);
      }
      assert.equal(sent.length, 1, 'no se envía con permisos abiertos');
      r = await mk({ statFile: () => ({ mode: 0o100600, uid: 0 }) }).run([f('z')]);
      assert.match(r.email, /error: .*propietario/i);
      r = await mk({
        statFile: () => {
          throw Object.assign(Error('no existe'), { code: 'ENOENT' });
        },
      }).run([f('w')]);
      assert.match(r.email, /error: .*smtp-password/);
      assert.ok(!JSON.stringify(r).includes('clave-ficticia'));
      // Windows: toast y DPAPI como hasta ahora (powershell vía exec).
      const winExec = [];
      const winFile = path.join(dir, 'smtp.dpapi');
      fs.writeFileSync(winFile, 'x');
      const wn = createNotifier({
        dir: path.join(dir, 'osv-win'),
        platform: 'win32',
        config: {
          notifications: { windows: true, minPriority: 'media', email: { enabled: true, host: 'h' } },
        },
        toaster: async (s) => toastsL.push(s),
        mailer: async (m) => sent.push(m),
        exec: async (...a) => (winExec.push(a), { stdout: 'clave-dpapi' }),
        passwordFile: winFile,
      });
      r = await wn.run([f('v')]);
      assert.equal(r.windows, 'ok');
      assert.equal(r.email, 'ok');
      assert.equal(toastsL.length, 1);
      assert.equal(sent.at(-1).password, 'clave-dpapi');
      assert.equal(winExec.length, 1);

      // tools/fijar-correo.cjs: nunca imprime la contraseña; en Windows se niega.
      const tool = path.join(__dirname, 'tools', 'fijar-correo.cjs');
      const secretFile = path.join(dir, 'smtp-password');
      const run = (args, input) =>
        require('node:child_process').spawnSync(process.execPath, [tool, ...args], {
          input,
          encoding: 'utf8',
        });
      let p = run(['--file', secretFile], 'clave-ficticia\nclave-ficticia\n');
      assert.ok(!(p.stdout + p.stderr).includes('clave-ficticia'), 'no imprime la contraseña');
      if (process.platform === 'win32') {
        assert.notEqual(p.status, 0);
        assert.match(p.stderr, /Configurar-Correo\.ps1/);
        assert.ok(!fs.existsSync(secretFile));
      } else {
        assert.equal(p.status, 0);
        assert.equal(fs.statSync(secretFile).mode & 0o777, 0o600);
        assert.equal(fs.readFileSync(secretFile, 'utf8'), 'clave-ficticia\n');
        p = run(['--file', secretFile], 'a\nb\n');
        assert.notEqual(p.status, 0, 'si no coinciden, error y archivo intacto');
        assert.equal(fs.readFileSync(secretFile, 'utf8'), 'clave-ficticia\n');
      }
      const { saveSecret } = require('./tools/fijar-correo.cjs');
      saveSecret(secretFile, 'otra-ficticia');
      assert.equal(fs.readFileSync(secretFile, 'utf8'), 'otra-ficticia\n');
      if (process.platform !== 'win32') assert.equal(fs.statSync(secretFile).mode & 0o777, 0o600);
    }

    // ---------- confirmations.json ----------
    const vulnDir = path.join(dir, 'vulns');
    fs.mkdirSync(vulnDir, { recursive: true });
    const configFile = path.join(dir, 'config.json');
    fs.writeFileSync(
      configFile,
      JSON.stringify({ sshUser: 'inventario', notifications: { windows: false } }),
    );
    const confirmFile = path.join(vulnDir, 'confirmations.json');
    const damaged = '{"srv":{"checkedAt":"2026-11-26T12:00:00Z","results":{';
    fs.writeFileSync(confirmFile, damaged);
    const before = errors.length;
    const service = createVulnService({ triage: { inventory: () => [] }, dir: vulnDir, configFile });
    const result = await service.refresh({ network: false });
    assert.deepEqual(result.confirmations, {});
    assert.equal(fs.readFileSync(confirmFile + '.danado', 'utf8'), damaged, 'copia del dañado');
    assert.equal(fs.readFileSync(confirmFile, 'utf8'), damaged, 'el original no se toca al leer');
    const logged = errors.slice(before).filter((e) => /confirmations\.json/.test(e));
    assert.equal(logged.length, 1, 'un solo error aunque se lea varias veces por pasada');
    fs.writeFileSync(confirmFile, JSON.stringify([1]));
    await new Promise((ok) => setTimeout(ok, 20));
    await service.refresh({ network: false });
    assert.equal(fs.readFileSync(confirmFile + '.danado', 'utf8'), '[1]', 'un array tampoco es válido');

    // ---------- read-failures: errores de verify-readonly.ps1 antes de su try ----------
    // PowerShell escribe el throw no capturado en stderr, sin OBSERVATORIO_ERROR. Se prueban las
    // dos vistas de error (Windows PowerShell 5.1 y pwsh 7 con el mensaje partido en líneas).
    const ps51 = (msg) => ({
      code: 1,
      stderr: `${msg}\r\nEn C:\\obs\\verify-readonly.ps1: 27 Carácter: 136\r\n+ ... -ne $sshUser){throw '${msg}'}\r\n    + CategoryInfo          : OperationStopped: (${msg}:String) [], RuntimeException\r\n`,
    });
    const pwsh7 = (msg) => ({
      code: 1,
      stderr: `Exception: C:\\obs\\verify-readonly.ps1:27\r\nLine |\r\n  27 |  … -ne $sshUser){throw '${msg.slice(0, 20)} …\r\n     |                  ~~~~~~~~~~~~~~~~~\r\n     | ${msg.replace(/ (\S+ \S+)$/, '\r\n     | $1')}\r\n`,
    });
    const mismatch = 'El destino o usuario no coinciden con el inventario autorizado.';
    for (const view of [ps51, pwsh7]) {
      const r = readFailure(view(mismatch));
      assert.equal(r.code, 'config', 'destino/usuario distinto del inventario: ' + view.name);
      assert.match(r.reason, /HostName|usuario|puerto/i, 'motivo concreto');
      assert.match(r.nextStep, /No se ha conectado/);
      assert.equal(readFailure(view('Destino fuera de los remotos autorizados.')).code, 'config');
      assert.equal(readFailure(view('Falta sshUser en config.local.json.')).code, 'config');
      assert.equal(
        readFailure(
          view('Integridad: la consulta lookup-queries/confirmar.sh no coincide con su huella registrada.'),
        ).code,
        'integrity',
      );
    }
    // El marcador del script manda siempre; sin texto reconocible sigue siendo unknown.
    assert.equal(readFailure({ stderr: 'OBSERVATORIO_ERROR:timeout\n' + mismatch }).code, 'timeout');
    assert.equal(readFailure({ code: 1, stderr: 'algo raro' }).code, 'unknown');
    assert.equal(readFailure({ code: 'ETIMEDOUT', stderr: '' }).code, 'timeout');
    // Dentro del try el diagnóstico de ssh (texto remoto) llega con marcador: no se reinterpreta.
    assert.equal(readFailure({ stderr: 'OBSERVATORIO_ERROR:unknown\n' + mismatch }).code, 'unknown');

    console.error = originalError;
    console.log(
      'OK fallos: estado dañado conservado como .danado y avisado, avisos sin repetir tras reconstruir, errores previos al try de verify-readonly clasificados.',
    );
  } finally {
    console.error = originalError;
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error = originalError;
  console.error(e);
  process.exit(1);
});
