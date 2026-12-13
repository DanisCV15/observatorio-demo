'use strict';
// Inicio de sesión con contraseña común: hash scrypt, cookie de sesión firmada, límite de intentos,
// rutas libres y herramienta para fijar la contraseña. Solo carpetas temporales y datos ficticios.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const http = require('node:http');
const { spawnSync } = require('node:child_process');
const assert = require('node:assert/strict');
const { hashPassword, verifyPassword, createAuth } = require('./auth.cjs');
const { createServer } = require('./preview.cjs');
const { exampleFile } = require('./inventory-file.cjs');

const cert = fs.readFileSync(path.join(__dirname, 'e2e', 'fixtures', 'test-only-cert.pem'), 'utf8');
const key = fs.readFileSync(path.join(__dirname, 'e2e', 'fixtures', 'test-only-key.pem'), 'utf8');
const PASSWORD = 'Contraseña de prueba ñ';
const COOKIE = '__Host-observatorio';

function request(port, { method = 'GET', url = '/api/health', headers = {}, body, secure = true } = {}) {
  return new Promise((resolve, reject) => {
    const lib = secure ? https : http;
    const req = lib.request(
      { host: '127.0.0.1', port, method, path: url, headers, ...(secure ? { ca: cert } : {}) },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (text += c));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, json, text });
        });
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}
const postJson = (port, url, value, headers = {}, secure = true) =>
  request(port, {
    method: 'POST',
    url,
    secure,
    body: JSON.stringify(value),
    headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local', ...headers },
  });
const login = (port, password, headers) => postJson(port, '/api/login', { password }, headers);
const cookieOf = (r) => (r.headers['set-cookie'] || []).find((c) => c.startsWith(COOKIE + '='));
const tokenOf = (r) => cookieOf(r).split(';')[0];

async function withServer(options, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-auth-'));
  const stateFile = path.join(dir, 'datos', 'state.json');
  const server = createServer(stateFile, { inventoryFile: exampleFile, ...options });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await fn(server.address().port, { dir, stateFile });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    server.closeAllConnections?.();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  // ---- hashPassword / verifyPassword ----
  const stored = hashPassword(PASSWORD);
  assert.match(stored, /^scrypt\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$/);
  assert.notEqual(hashPassword(PASSWORD), stored, 'sal distinta en cada hash');
  assert.equal(verifyPassword(PASSWORD, stored), true);
  assert.equal(verifyPassword(PASSWORD + ' ', stored), false);
  assert.equal(verifyPassword('', stored), false);
  const tildes = 'Contraseña con tildes ñ';
  assert.equal(verifyPassword(tildes, hashPassword(tildes)), true);
  // Misma contraseña escrita con caracteres compuestos (NFD) o precompuestos (NFC).
  assert.equal(verifyPassword(tildes.normalize('NFD'), hashPassword(tildes.normalize('NFC'))), true);
  const long = 'á b'.repeat(66) + 'xy'; // 200 caracteres con tildes y espacios
  assert.equal(long.length, 200);
  const longHash = hashPassword(long);
  assert.equal(verifyPassword(long, longHash), true);
  assert.equal(verifyPassword(long.slice(0, 199), longHash), false);
  for (const bad of [null, '', 'scrypt$x', 'bcrypt$aaaa$bbbb', 'scrypt$$', 42])
    assert.equal(verifyPassword(PASSWORD, bad), false, 'hash no válido: ' + bad);
  assert.equal(verifyPassword(null, stored), false);
  assert.throws(() => hashPassword(''), /vacía/);

  // ---- createAuth: clave de sesión en la carpeta de datos, permisos 600 ----
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-auth-secret-'));
    const secretFile = path.join(dir, 'data', 'session-secret');
    const cfg = { enabled: true, passwordHash: stored, sessionHours: 12 };
    createAuth({ config: cfg, secretFile });
    const secret = fs.readFileSync(secretFile, 'utf8');
    assert.ok(secret.trim().length >= 64, 'clave de 32 bytes o más');
    if (process.platform !== 'win32') assert.equal(fs.statSync(secretFile).mode & 0o777, 0o600);
    createAuth({ config: cfg, secretFile });
    assert.equal(fs.readFileSync(secretFile, 'utf8'), secret, 'se reutiliza la clave existente');
    fs.writeFileSync(secretFile, 'corta');
    assert.throws(() => createAuth({ config: cfg, secretFile }), /session-secret/);
    assert.throws(
      () => createAuth({ config: { enabled: true, passwordHash: 'no', sessionHours: 12 }, secretFile }),
      /passwordHash/,
    );
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // ---- Servidor con auth.enabled ----
  let clock = Date.parse('2026-11-30T10:00:00Z');
  const authOptions = {
    tls: { cert, key },
    auth: { enabled: true, passwordHash: stored, sessionHours: 12 },
    authNow: () => clock,
  };
  // Sin TLS no se arranca con inicio de sesión (la cookie es Secure).
  assert.throws(
    () => createServer(path.join(os.tmpdir(), 'no-usado', 'state.json'), { auth: authOptions.auth }),
    /tls/,
  );
  await withServer(authOptions, async (port, { dir, stateFile }) => {
    const secretFile = path.join(path.dirname(stateFile), 'session-secret');
    assert.ok(fs.existsSync(secretFile), 'clave junto a state.json');
    const secret = fs.readFileSync(secretFile, 'utf8').trim();

    // Rutas libres.
    const health = await request(port);
    assert.equal(health.json.auth, true);
    assert.equal(health.json.app, 'observatorio');
    const loginPage = await request(port, { url: '/login' });
    assert.equal(loginPage.status, 200);
    assert.match(loginPage.headers['content-type'], /text\/html/);
    assert.match(loginPage.text, /<form/);
    assert.match(loginPage.headers['content-security-policy'], /script-src 'self'/);
    assert.doesNotMatch(loginPage.text, /<script>(?!<\/script>)|on(submit|click)=/i, 'sin scripts en línea');
    assert.equal((await request(port, { url: '/login.js' })).status, 200);
    assert.equal((await request(port, { url: '/app.css' })).status, 401, 'solo los recursos de login.html');

    // Sin sesión: 401 en /api/*, redirección en páginas.
    for (const url of ['/api/state', '/api/casos', '/api/vulns', '/api/triage', '/api/inventory'])
      assert.equal((await request(port, { url })).status, 401, url);
    assert.equal((await postJson(port, '/api/triage/rules', {})).status, 401);
    for (const r of ['dormir', 'despertar', 'renovar'])
      assert.equal((await postJson(port, '/api/dormidos/' + r, { key: 'x|eol', reason: 'x' })).status, 401, r);
    for (const url of ['/', '/index.html']) {
      const r = await request(port, { url });
      assert.equal(r.status, 303, url);
      assert.equal(r.headers.location, 'login');
    }
    assert.equal((await request(port, { url: '/app.js' })).status, 401);

    // El inicio de sesión exige la cabecera local y JSON, como los demás POST.
    assert.equal(
      (
        await request(port, {
          method: 'POST',
          url: '/api/login',
          body: JSON.stringify({ password: PASSWORD }),
          headers: { 'Content-Type': 'application/json' },
        })
      ).status,
      403,
    );
    assert.equal((await login(port, PASSWORD, { Origin: 'https://evil.example' })).status, 403);

    // Contraseña correcta: cookie HttpOnly, Secure, SameSite=Strict, Max-Age=43200.
    const ok = await login(port, PASSWORD);
    assert.equal(ok.status, 200);
    const cookie = cookieOf(ok);
    assert.ok(cookie, 'cookie de sesión');
    const attrs = cookie.split(';').map((s) => s.trim());
    for (const a of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Max-Age=43200', 'Path=/'])
      assert.ok(attrs.includes(a), 'atributo ' + a + ' en ' + cookie);
    assert.ok(!/Domain=/i.test(cookie));
    const session = { Cookie: tokenOf(ok) };
    assert.equal((await request(port, { url: '/api/state', headers: session })).status, 200);
    for (const r of ['dormir', 'despertar', 'renovar'])
      assert.equal(
        (await postJson(port, '/api/dormidos/' + r, { key: 'x|eol' }, { ...session, Origin: 'https://evil.example' })).status,
        403,
        r,
      );
    assert.equal((await request(port, { url: '/', headers: session })).status, 200);
    const relogin = await request(port, { url: '/login', headers: session });
    assert.equal(relogin.status, 303, 'con sesión, /login lleva al panel');
    assert.equal(relogin.headers.location, './');

    // Nada del hash, la sal ni la clave en las respuestas de /api/*.
    const [, salt, digest] = stored.split('$');
    const leaks = [stored, salt, digest, secret, PASSWORD];
    for (const url of [
      '/api/health',
      '/api/state',
      '/api/casos',
      '/api/vulns',
      '/api/inventory',
      '/api/triage',
      '/api/collector/status',
    ]) {
      const r = await request(port, { url, headers: session });
      for (const leak of leaks) assert.ok(!r.text.includes(leak), url + ' no debe exponer secretos');
    }
    for (const r of [ok, await login(port, 'otra')])
      for (const leak of leaks) assert.ok(!r.text.includes(leak), 'login no expone secretos');

    // Cookie alterada: 401.
    const value = session.Cookie.split('=')[1];
    const flip = (s, i) => s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1);
    for (const i of [3, Math.floor(value.length / 2), value.length - 2])
      assert.equal(
        (await request(port, { url: '/api/state', headers: { Cookie: COOKIE + '=' + flip(value, i) } }))
          .status,
        401,
        'cookie alterada en ' + i,
      );
    assert.equal(
      (await request(port, { url: '/api/state', headers: { Cookie: COOKIE + '=basura' } })).status,
      401,
    );
    assert.equal(
      (await request(port, { url: '/api/state', headers: { Cookie: 'otra=' + value } })).status,
      401,
    );

    // Cookie caducada (12 h): 401.
    clock += 12 * 3600e3 - 1000;
    assert.equal((await request(port, { url: '/api/state', headers: session })).status, 200);
    clock += 2000;
    assert.equal((await request(port, { url: '/api/state', headers: session })).status, 401);

    // Cerrar sesión: borra la cookie y la sesión deja de valer aunque se reenvíe.
    const fresh = { Cookie: tokenOf(await login(port, PASSWORD)) };
    const out = await postJson(port, '/api/logout', {}, fresh);
    assert.equal(out.status, 200);
    assert.match(cookieOf(out), /Max-Age=0/);
    assert.equal((await request(port, { url: '/api/state', headers: fresh })).status, 401);

    // Contraseña incorrecta: 401 sin cookie. Sexto intento en el mismo minuto: 429 aunque sea correcta.
    for (let i = 0; i < 5; i++) {
      const bad = await login(port, 'incorrecta ' + i);
      assert.equal(bad.status, 401, 'intento ' + (i + 1));
      assert.equal(cookieOf(bad), undefined, 'sin cookie al fallar');
    }
    const blocked = await login(port, PASSWORD);
    assert.equal(blocked.status, 429);
    assert.equal(cookieOf(blocked), undefined);
    assert.match(blocked.json.error, /minuto/);
    clock += 61e3;
    assert.equal((await login(port, PASSWORD)).status, 200, 'pasado el minuto vuelve a admitir');

    // Cuerpo malformado o demasiado grande.
    assert.equal((await postJson(port, '/api/login', { password: 7 })).status, 400);
    assert.equal((await postJson(port, '/api/login', { password: 'x'.repeat(5000) })).status, 413);
    void dir;
  });

  // createAuth().limited y check sin servidor.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-auth-unit-'));
    let t = 0;
    const auth = createAuth({
      config: { enabled: true, passwordHash: stored, sessionHours: 1 },
      secretFile: path.join(dir, 'session-secret'),
      now: () => t,
    });
    assert.equal(auth.limited('203.0.113.5'), false);
    assert.equal(auth.check({ headers: {} }), false);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // ---- auth.enabled: false → ninguna ruta pide sesión ----
  await withServer(
    { auth: { enabled: false, passwordHash: null, sessionHours: 12 } },
    async (port, { stateFile }) => {
      const s = false;
      const health = (await request(port, { secure: s })).json;
      // notes depende de que existan las notas de la bóveda en este equipo.
      assert.equal(typeof health.notes, 'boolean');
      delete health.notes;
      assert.deepEqual(health, { app: 'observatorio', version: 4, auth: false, ai: true });
      assert.equal((await request(port, { url: '/api/state', secure: s })).status, 200);
      assert.equal((await request(port, { url: '/', secure: s })).status, 200);
      assert.equal((await request(port, { url: '/app.js', secure: s })).status, 200);
      assert.equal((await postJson(port, '/api/triage/rules', {}, {}, s)).status, 400);
      assert.ok(
        !fs.existsSync(path.join(path.dirname(stateFile), 'session-secret')),
        'sin clave si no hay auth',
      );
    },
  );

  // ---- tools/fijar-contrasena.cjs (entrada no TTY: dos líneas) ----
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-fijar-'));
    const config = path.join(dir, 'config.local.json');
    fs.writeFileSync(
      config,
      JSON.stringify({ port: 8765, auth: { enabled: true, sessionHours: 8 }, x: [1] }),
    );
    const tool = path.join(__dirname, 'tools', 'fijar-contrasena.cjs');
    const run = (input) =>
      spawnSync(process.execPath, [tool, '--config', config], { input, encoding: 'utf8' });
    const pw = '  Clave común con espacios ñ  ';
    const r = run(pw + '\n' + pw + '\n');
    assert.equal(r.status, 0, r.stderr);
    const saved = JSON.parse(fs.readFileSync(config, 'utf8'));
    assert.deepEqual(saved.x, [1]);
    assert.equal(saved.port, 8765);
    assert.equal(saved.auth.enabled, true);
    assert.equal(saved.auth.sessionHours, 8);
    assert.equal(verifyPassword(pw, saved.auth.passwordHash), true);
    for (const text of [r.stdout, r.stderr]) {
      assert.ok(!text.includes(pw.trim()), 'no imprime la contraseña');
      assert.ok(!text.includes(saved.auth.passwordHash.split('$')[2]), 'no imprime el hash');
    }
    // Con CRLF (Windows) también.
    assert.equal(run('Otra ñ\r\nOtra ñ\r\n').status, 0);
    assert.equal(
      verifyPassword('Otra ñ', JSON.parse(fs.readFileSync(config, 'utf8')).auth.passwordHash),
      true,
    );
    const before = fs.readFileSync(config, 'utf8');
    const differ = run('una\notra\n');
    assert.notEqual(differ.status, 0);
    assert.match(differ.stderr, /no coinciden/);
    const empty = run('\n\n');
    assert.notEqual(empty.status, 0);
    assert.match(empty.stderr, /vacía/);
    assert.equal(fs.readFileSync(config, 'utf8'), before, 'sin cambios si se rechaza');
    // Archivo inexistente: lo crea solo con auth.passwordHash.
    const fresh = path.join(dir, 'nuevo.json');
    assert.equal(spawnSync(process.execPath, [tool, '--config', fresh], { input: 'a b\na b\n' }).status, 0);
    assert.equal(verifyPassword('a b', JSON.parse(fs.readFileSync(fresh, 'utf8')).auth.passwordHash), true);
    // JSON no válido: no lo sobrescribe.
    fs.writeFileSync(fresh, '{roto');
    assert.notEqual(spawnSync(process.execPath, [tool, '--config', fresh], { input: 'a\na\n' }).status, 0);
    assert.equal(fs.readFileSync(fresh, 'utf8'), '{roto');
    fs.rmSync(dir, { recursive: true, force: true });
  }

  console.log(
    'OK auth: hash scrypt, cookie de sesión, caducidad, límite de intentos, rutas libres y fijar-contrasena.',
  );
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
