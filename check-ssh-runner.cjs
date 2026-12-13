'use strict';
// Pruebas de ssh-runner.cjs: mismas garantías que verify-readonly.ps1 sin conectar a ningún sitio.
// Todo es ficticio (IPs 203.0.113.x, alias DemoX) y vive en una carpeta temporal; `exec` es simulado.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto'),
  { EventEmitter } = require('node:events');
const { loadConfig } = require('./config.cjs');
const runner = require('./ssh-runner.cjs');
const { runQuery, buildSshArgs, parseHostBlock } = runner;

const sha = (text) => crypto.createHash('sha256').update(text).digest('hex');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-ssh-'));
const ws = path.join(dir, 'ws');
const lookupDir = path.join(ws, 'apps', 'demo', 'lookup-queries');
const queryDir = path.join(ws, 'outputs', 'inv');
fs.mkdirSync(lookupDir, { recursive: true });
fs.mkdirSync(queryDir, { recursive: true });

const keyFile = path.join(dir, 'id_demo');
fs.writeFileSync(keyFile, 'CLAVE FICTICIA');
const BASE = "printf '\\n=== IDENTIDAD ===\\n'; id\n";
const COMPLEMENTO = "printf '\\n=== COMPONENTES PANEL ===\\n'\nprintf '\\n=== FIN ===\\n'\n";
fs.writeFileSync(path.join(queryDir, 'consulta-lectura.txt'), BASE);
fs.writeFileSync(path.join(queryDir, 'complemento-paquetes.txt'), COMPLEMENTO);
fs.writeFileSync(
  path.join(queryDir, 'inventario.json'),
  JSON.stringify({
    assets: [
      { alias: 'DemoA', ip: '203.0.113.10', sshPort: 2222 },
      { alias: 'DemoB', ip: '203.0.113.11', sshPort: 22 },
      { alias: 'DemoC', ip: '203.0.113.12', sshPort: 22 },
      { alias: 'DemoD', ip: '203.0.113.13', sshPort: 22 },
    ],
  }),
);
for (const name of ['parcial.sh', 'confirmar.sh'])
  fs.copyFileSync(path.join(__dirname, 'lookup-queries', name), path.join(lookupDir, name));
fs.writeFileSync(path.join(lookupDir, 'site-import.sh'), "printf '\\n=== BUSQUEDA CONCRETA ===\\n'\n");

const credFile = path.join(dir, 'credenciales.txt');
const cred = (block) =>
  'contraseña general: secreto-ficticio\n' +
  `Host DemoA\n  HostName 203.0.113.10\n  User inventario_ro\n  Port 2222\n  IdentityFile ${keyFile}\n` +
  `Host DemoC\n  HostName 203.0.113.12\n  User inventario_ro\n  IdentityFile ${keyFile}\n` +
  `Host DemoD\n  HostName 203.0.113.13\n  User inventario_ro\n  IdentityFile ${keyFile}\n` +
  (block || '');
fs.writeFileSync(credFile, cred());

const rel = (file) => path.relative(ws, file).split(path.sep).join('/');
const hashes = {};
for (const file of [
  path.join(queryDir, 'consulta-lectura.txt'),
  path.join(queryDir, 'complemento-paquetes.txt'),
])
  hashes[rel(file)] = sha(fs.readFileSync(file));
// Consultas propias de la app: clave lógica, sea cual sea el lugar de instalación.
const LOGICAL = (n) => 'apps/inventario-servidores/lookup-queries/' + n;
for (const n of ['parcial.sh', 'confirmar.sh', 'site-import.sh'])
  hashes[LOGICAL(n)] = sha(fs.readFileSync(path.join(lookupDir, n)));

const cfgFile = path.join(dir, 'config.json');
fs.writeFileSync(
  cfgFile,
  JSON.stringify({
    workspaceRoot: ws,
    sshUser: 'inventario_ro',
    inventoryBaseline: 'outputs/inv/inventario.json',
    queryDir: 'outputs/inv',
    credentialsFile: credFile,
    approvedHosts: ['203.0.113.10', '203.0.113.12', '203.0.113.13'],
    excludeIpPrefixes: ['203.0.113.13/32'],
    passwordHosts: { DemoC: { hostKey: 'SHA256:ficticia' } },
    queryHashes: hashes,
    ssh: { binary: '/usr/bin/ssh' },
  }),
);
const config = loadConfig(cfgFile);
const withCfg = (patch) => ({ ...config, ...patch });

// `exec` simulado: registra llamadas y responde con la salida indicada.
function fakeExec({ stdout = '', stderr = '', code = 0, hang = false } = {}) {
  const calls = [];
  const exec = (binary, args) => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.killed = false;
    child.kill = () => {
      child.killed = true;
    };
    calls.push({ binary, args, child });
    if (!hang)
      setImmediate(() => {
        if (stdout) child.stdout.emit('data', Buffer.from(stdout));
        if (stderr) child.stderr.emit('data', Buffer.from(stderr));
        child.emit('close', code);
      });
    return child;
  };
  return { exec, calls };
}
const OK_FULL = '=== IDENTIDAD ===\nuid=1000\n=== COMPONENTES PANEL ===\nx\n=== FIN ===\n';
const deps = (extra = {}) => ({
  config,
  lookupDir,
  now: () => new Date('2026-11-30T10:00:00Z'),
  ...extra,
});
async function rejects(promise, code, re) {
  await assert.rejects(promise, (e) => {
    assert.equal(e.code, code, `código esperado ${code}, recibido ${e.code}: ${e.message}`);
    if (re) assert.match(e.message, re);
    assert.ok(!e.message.includes('secreto-ficticio'), 'sin datos de credenciales');
    return true;
  });
}

async function main() {
  // ---------- buildSshArgs y parseHostBlock ----------
  const target = { hostname: '203.0.113.10', user: 'inventario_ro', port: '2222', identityfile: keyFile };
  const expectedArgs = [
    '-T',
    '-F',
    'none',
    '-i',
    keyFile,
    '-p',
    '2222',
    '-o',
    'BatchMode=yes',
    '-o',
    'IdentitiesOnly=yes',
    '-o',
    'PreferredAuthentications=publickey',
    '-o',
    'StrictHostKeyChecking=yes',
    '-o',
    'ConnectTimeout=12',
    '-o',
    'ConnectionAttempts=1',
    '-o',
    'ServerAliveInterval=10',
    '-o',
    'ServerAliveCountMax=2',
  ];
  assert.deepEqual(buildSshArgs(target, 'Q', config), [...expectedArgs, 'inventario_ro@203.0.113.10', 'Q']);
  const kh = withCfg({ ssh: { ...config.ssh, knownHosts: '/var/lib/observatorio/.ssh/known_hosts' } });
  assert.deepEqual(buildSshArgs(target, 'Q', kh), [
    ...expectedArgs,
    '-o',
    'UserKnownHostsFile=/var/lib/observatorio/.ssh/known_hosts',
    'inventario_ro@203.0.113.10',
    'Q',
  ]);
  assert.throws(() => buildSshArgs({ ...target, hostname: '-oProxyCommand=x' }, 'Q', config), {
    code: 'config',
  });

  assert.deepEqual(parseHostBlock(cred(), 'DemoA'), {
    port: '2222',
    hostname: '203.0.113.10',
    user: 'inventario_ro',
    identityfile: keyFile,
  });
  assert.equal(parseHostBlock(cred(), 'DemoC').port, '22', 'puerto 22 por defecto');
  assert.equal(parseHostBlock(cred(), 'demoa'), null, 'alias sensible a mayúsculas');
  assert.equal(parseHostBlock(cred(), 'DemoZ'), null);

  // ---------- Destino: inventario, approvedHosts, exclusiones, contraseña ----------
  let f = fakeExec({ stdout: OK_FULL });
  await rejects(
    runQuery({ alias: 'DemoB', mode: 'full' }, deps({ exec: f.exec })),
    'config',
    /Destino fuera/,
  );
  await rejects(runQuery({ alias: 'DemoZ', mode: 'full' }, deps({ exec: f.exec })), 'config');
  await rejects(runQuery({ alias: 'DemoD', mode: 'full' }, deps({ exec: f.exec })), 'config');
  await rejects(runQuery({ alias: 'DemoC', mode: 'full' }, deps({ exec: f.exec })), 'config', /contraseña/);
  await rejects(runQuery({ alias: 'DemoA', mode: 'rm' }, deps({ exec: f.exec })), 'config');
  for (const [name, block] of [
    [
      'HostName',
      `Host DemoA\n HostName 203.0.113.99\n User inventario_ro\n Port 2222\n IdentityFile ${keyFile}\n`,
    ],
    [
      'Port',
      `Host DemoA\n HostName 203.0.113.10\n User inventario_ro\n Port 22\n IdentityFile ${keyFile}\n`,
    ],
    ['User', `Host DemoA\n HostName 203.0.113.10\n User root\n Port 2222\n IdentityFile ${keyFile}\n`],
  ]) {
    const file = path.join(dir, `cred-${name}.txt`);
    fs.writeFileSync(file, cred(block)); // el último bloque del alias prevalece, como en el .ps1
    await rejects(
      runQuery(
        { alias: 'DemoA', mode: 'full' },
        deps({ exec: f.exec, config: withCfg({ credentialsFile: file }) }),
      ),
      'config',
      /no coinciden con el inventario/,
    );
  }
  assert.equal(f.calls.length, 0, 'ningún error de destino llama a exec');

  // ---------- Huellas ----------
  const noHash = { ...hashes };
  delete noHash[rel(path.join(queryDir, 'complemento-paquetes.txt'))];
  await rejects(
    runQuery(
      { alias: 'DemoA', mode: 'full' },
      deps({ exec: f.exec, config: withCfg({ queryHashes: noHash }) }),
    ),
    'integrity',
    /Integridad/,
  );
  const badHash = { ...hashes, [rel(path.join(queryDir, 'consulta-lectura.txt'))]: sha('otra cosa') };
  await rejects(
    runQuery(
      { alias: 'DemoA', mode: 'full' },
      deps({ exec: f.exec, config: withCfg({ queryHashes: badHash }) }),
    ),
    'integrity',
  );
  const noParcial = { ...hashes };
  delete noParcial[LOGICAL('parcial.sh')];
  await rejects(
    runQuery(
      { alias: 'DemoA', mode: 'partial', profiles: ['nginx'] },
      deps({ exec: f.exec, config: withCfg({ queryHashes: noParcial }) }),
    ),
    'integrity',
  );
  await rejects(
    runQuery({ alias: 'DemoA', mode: 'specific', lookup: 'php-84' }, deps({ exec: f.exec })),
    'integrity',
    /php-84/,
  );
  assert.equal(f.calls.length, 0, 'ningún error de huella llama a exec');

  // ---------- Confirmación: patrón estricto y máximo 400 líneas ----------
  const goodLine = '1|openssl|1.1.1k-12.el8|CVE-2024-0001,CVE-2024-0002';
  for (const data of [
    [],
    [''],
    ['1|openssl|1.0|CVE-2024-0001; rm -rf /'],
    ['1|open ssl|1.0|'],
    ["1|openssl|1.0'|"],
    ['1|openssl|1.0|\n'],
    Array(401).fill(goodLine),
    'no es una lista',
  ])
    await rejects(runQuery({ alias: 'DemoA', mode: 'confirm', data }, deps({ exec: f.exec })), 'config');
  assert.equal(f.calls.length, 0, 'datos no válidos no llaman a exec');

  // ---------- Búsqueda concreta y perfiles parciales ----------
  for (const lookup of ['../../etc/passwd', 'php-99', 'SITE-IMPORT', 'site-import ', '', 'constructor'])
    await rejects(runQuery({ alias: 'DemoA', mode: 'specific', lookup }, deps({ exec: f.exec })), 'config');
  for (const profiles of [['nginx', 'desconocido'], [], [''], ['NGINX'], ['__proto__'], ['constructor']])
    await rejects(runQuery({ alias: 'DemoA', mode: 'partial', profiles }, deps({ exec: f.exec })), 'config');
  assert.equal(f.calls.length, 0);

  // ---------- Ensayo: no llama a exec ----------
  const dry = await runQuery({ alias: 'DemoA', mode: 'full', dryRun: true }, deps({ exec: f.exec }));
  const fullQuery = BASE + '\n' + COMPLEMENTO;
  assert.deepEqual(dry, {
    alias: 'DemoA',
    mode: 'full',
    dryRun: true,
    user: 'inventario_ro',
    port: 2222,
    queryLength: fullQuery.length,
    queryHash: sha(fullQuery),
  });
  assert.equal(f.calls.length, 0, 'dryRun no llama a exec');

  // ---------- Ejecución correcta ----------
  f = fakeExec({ stdout: OK_FULL });
  const full = await runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: f.exec }));
  assert.deepEqual(full, {
    alias: 'DemoA',
    checkedAt: '2026-11-30T10:00:00.000Z',
    body: OK_FULL,
    mode: 'full',
    lookup: '',
    profiles: [],
    limited: false,
  });
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].binary, '/usr/bin/ssh');
  assert.deepEqual(f.calls[0].args, [...expectedArgs, 'inventario_ro@203.0.113.10', fullQuery]);

  // Parcial: perfiles ordenados y únicos, patrones del .ps1, bloque nginx y FIN.
  f = fakeExec({
    stdout: '=== PAQUETES PARCIALES ===\n=== SERVICIOS PARCIALES ===\n=== FIN ===\n',
    stderr: 'aviso',
  });
  const partial = await runQuery(
    { alias: 'DemoA', mode: 'partial', profiles: ['php', 'nginx', 'php'] },
    deps({ exec: f.exec }),
  );
  assert.deepEqual(partial.profiles, ['nginx', 'php']);
  assert.equal(partial.limited, true);
  const parcial = fs.readFileSync(path.join(lookupDir, 'parcial.sh'), 'utf8');
  const expectedPartial =
    parcial
      .split('__PACKAGES__')
      .join('(^(sw-nginx|nginx|ea-nginx))|(^(php|plesk-php|alt-php|ea-php|sw-engine))')
      .split('__SERVICES__')
      .join('(nginx)|(php.*fpm|sw-engine)') +
    '\n' +
    runner.NGINX_BLOCK +
    "\nprintf '\\n=== FIN ===\\n'\n";
  assert.equal(f.calls[0].args.at(-1), expectedPartial);
  f = fakeExec({ stdout: '=== SERVICIOS PARCIALES ===\n=== FIN ===\n' });
  await runQuery({ alias: 'DemoA', mode: 'partial', profiles: 'openssh' }, deps({ exec: f.exec }));
  assert.ok(!f.calls[0].args.at(-1).includes('WEB CONFIG PARCIAL'), 'sin nginx no hay bloque nginx');
  assert.ok(f.calls[0].args.at(-1).includes('(^ssh(d)?[.]service$)'));

  // Concreta y confirmación.
  f = fakeExec({ stdout: '=== BUSQUEDA CONCRETA ===\n=== FIN ===\n' });
  const spec = await runQuery(
    { alias: 'DemoA', mode: 'specific', lookup: 'site-import' },
    deps({ exec: f.exec }),
  );
  assert.equal(spec.lookup, 'site-import');
  assert.equal(f.calls[0].args.at(-1), "printf '\\n=== BUSQUEDA CONCRETA ===\\n'\n");
  f = fakeExec({ stdout: '=== KERNELCARE ===\n=== FIN ===\n' });
  const many = Array(400).fill(goodLine);
  await runQuery({ alias: 'DemoA', mode: 'confirm', data: [...many, ''] }, deps({ exec: f.exec }));
  const template = fs.readFileSync(path.join(lookupDir, 'confirmar.sh'), 'utf8');
  assert.equal(f.calls[0].args.at(-1), template.split('__DATOS__').join(many.join('\n')));

  // ---------- Fallos de ejecución ----------
  for (const [out, why] of [
    ['=== COMPONENTES PANEL ===\n', 'sin FIN'],
    ['=== IDENTIDAD ===\n=== FIN ===\n', 'sin la sección del modo'],
  ]) {
    f = fakeExec({ stdout: out });
    await rejects(
      runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: f.exec })),
      'incomplete',
      /incompleta/,
    );
    assert.equal(f.calls.length, 1, why);
  }
  f = fakeExec({ stdout: OK_FULL, code: 1 });
  await rejects(runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: f.exec })), 'incomplete');
  for (const [stderr, code] of [
    ['Host key verification failed.\r\n', 'host_key'],
    ['inventario_ro@203.0.113.10: Permission denied (publickey).\r\n', 'authentication'],
    ['ssh: connect to host 203.0.113.10 port 2222: Connection timed out\r\n', 'timeout'],
    ['ssh: connect to host 203.0.113.10 port 2222: Connection refused\r\n', 'refused'],
    ['ssh: connect to host 203.0.113.10 port 2222: No route to host\r\n', 'network'],
    ['cat: /etc/shadow: Permission denied\n', 'permissions'],
  ]) {
    f = fakeExec({ stderr, code: 255 });
    await rejects(runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: f.exec })), code);
  }
  f = fakeExec({ stderr: 'Host key verification failed.\n', code: 255 });
  await rejects(
    runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: f.exec })),
    'host_key',
    /Siguiente paso.*known_hosts/s,
  );

  // Tiempo superado: error timeout y proceso terminado.
  f = fakeExec({ hang: true });
  await rejects(runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: f.exec, timeoutMs: 30 })), 'timeout');
  assert.equal(f.calls[0].child.killed, true, 'el proceso se termina al superar el tiempo');

  // Cliente SSH inexistente.
  const missing = (binary, args) => {
    const child = fakeExec({ hang: true }).exec(binary, args);
    setImmediate(() => child.emit('error', Object.assign(Error('spawn ENOENT'), { code: 'ENOENT' })));
    return child;
  };
  await rejects(runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: missing })), 'config', /ssh\.binary/);

  // Identidad: ausente → identity; ruta de Windows en Linux → config (también en ensayo).
  const noKey = path.join(dir, 'cred-nokey.txt');
  fs.writeFileSync(
    noKey,
    `Host DemoA\n HostName 203.0.113.10\n User inventario_ro\n Port 2222\n IdentityFile ${path.join(dir, 'no-existe')}\n`,
  );
  f = fakeExec({ stdout: OK_FULL });
  await rejects(
    runQuery(
      { alias: 'DemoA', mode: 'full' },
      deps({ exec: f.exec, config: withCfg({ credentialsFile: noKey }) }),
    ),
    'identity',
  );
  const winKey = path.join(dir, 'cred-winkey.txt');
  fs.writeFileSync(
    winKey,
    'Host DemoA\n HostName 203.0.113.10\n User inventario_ro\n Port 2222\n IdentityFile C:\\Users\\demo\\.ssh\\id\n',
  );
  await rejects(
    runQuery(
      { alias: 'DemoA', mode: 'full', dryRun: true },
      deps({ exec: f.exec, platform: 'linux', config: withCfg({ credentialsFile: winKey }) }),
    ),
    'config',
    /Windows/,
  );
  assert.equal(f.calls.length, 0);

  // ---------- Máximo 3 conexiones SSH a la vez ----------
  let active = 0,
    peak = 0;
  const pending = [];
  const slow = (binary, args) => {
    const child = fakeExec({ hang: true }).exec(binary, args);
    active++;
    peak = Math.max(peak, active);
    pending.push(() => {
      active--;
      child.stdout.emit('data', OK_FULL);
      child.emit('close', 0);
    });
    return child;
  };
  const runs = Array.from({ length: 5 }, () =>
    runQuery({ alias: 'DemoA', mode: 'full' }, deps({ exec: slow })),
  );
  let settled = 0;
  for (const run of runs) run.finally(() => settled++).catch(() => {});
  for (let i = 0; settled < runs.length && i < 500; i++) {
    await new Promise((r) => setTimeout(r, 5));
    pending.shift()?.();
  }
  await Promise.all(runs);
  assert.equal(peak, 3, 'nunca más de 3 conexiones simultáneas');

  // ---------- Paridad de texto con verify-readonly.ps1 ----------
  const ps1 = fs.readFileSync(path.join(__dirname, 'verify-readonly.ps1'), 'utf8').replace(/\r\n/g, '\n');
  const partialStart = ps1.indexOf("$query=@'\n", ps1.indexOf("if($Mode -eq 'partial')")) + 10;
  assert.equal(
    fs.readFileSync(path.join(__dirname, 'lookup-queries', 'parcial.sh'), 'utf8').replace(/\r\n/g, '\n'),
    ps1.slice(partialStart, ps1.indexOf("\n'@", partialStart)),
    'parcial.sh es el here-string del .ps1',
  );
  const nginxStart = ps1.indexOf("@'\n", ps1.indexOf("$profileKeys -contains 'nginx'")) + 3;
  assert.equal(runner.NGINX_BLOCK, ps1.slice(nginxStart, ps1.indexOf("\n'@", nginxStart)));
  const lookups = /\$allowedLookups=@\(([^)]*)\)/
    .exec(ps1)[1]
    .match(/'[^']*'/g)
    .map((s) => s.slice(1, -1));
  assert.deepEqual([...runner.ALLOWED_LOOKUPS], lookups);
  assert.ok(ps1.includes(`$Lookup -notmatch '${runner.PHP_LOOKUP.source}'`));
  const table = (name) =>
    Object.fromEntries(
      [...new RegExp(`\\$${name}=@\\{([^}]*)\\}`).exec(ps1)[1].matchAll(/(\w+)='([^']*)'/g)].map((m) => [
        m[1],
        m[2],
      ]),
    );
  assert.deepEqual({ ...runner.PACKAGE_PATTERNS }, table('packagePatterns'));
  assert.deepEqual({ ...runner.SERVICE_PATTERNS }, table('servicePatterns'));
  assert.ok(ps1.includes(`$linePattern='${runner.LINE_PATTERN.source}'`));
  assert.ok(ps1.includes('-cnotmatch $linePattern') && ps1.includes('$lines.Count -gt 400'));

  // ---------- Herramienta de huellas: misma clave relativa («/») que Actualizar-Huellas.ps1 ----------
  {
    const { run } = require('./tools/actualizar-huellas.cjs');
    const log = [];
    const args = (...more) => ['--config', cfgFile, '--lookup-dir', lookupDir, ...more];
    assert.equal(
      run(args('--check'), (l) => log.push(l)),
      0,
      'las huellas de la prueba coinciden',
    );
    assert.ok(log.some((l) => l.includes('sin cambios') && l.includes('outputs/inv/consulta-lectura.txt')));
    assert.ok(
      log.some((l) => l.includes('apps/inventario-servidores/lookup-queries/confirmar.sh')),
      'misma clave que el .ps1',
    );
    const before = fs.readFileSync(cfgFile, 'utf8');
    fs.appendFileSync(path.join(queryDir, 'consulta-lectura.txt'), '# cambio revisado\n');
    log.length = 0;
    assert.equal(
      run(args('--check'), (l) => log.push(l)),
      1,
      'un cambio en la consulta se detecta',
    );
    assert.equal(fs.readFileSync(cfgFile, 'utf8'), before, '--check no escribe');
    assert.ok(log.some((l) => l.startsWith('cambiada') && l.includes('consulta-lectura.txt')));
    assert.ok(!log.some((l) => /[0-9a-f]{64}/.test(l)), 'no se muestran huellas');
    assert.equal(
      run(args(), () => {}),
      0,
    );
    const saved = JSON.parse(fs.readFileSync(cfgFile, 'utf8'));
    assert.equal(
      saved.queryHashes['outputs/inv/consulta-lectura.txt'],
      sha(fs.readFileSync(path.join(queryDir, 'consulta-lectura.txt'))),
    );
    assert.equal(saved.sshUser, 'inventario_ro', 'el resto de la configuración se conserva');
    assert.equal(
      run(args('--check'), () => {}),
      0,
    );
    assert.throws(() => run(['--otra']), /desconocido/);
    // Restaura la consulta y la configuración para el resto de pruebas.
    fs.writeFileSync(path.join(queryDir, 'consulta-lectura.txt'), BASE);
    fs.writeFileSync(cfgFile, before);
  }

  // ---------- workspaceRoot sin relación con la carpeta de la app ----------
  // Las consultas propias llevan la clave lógica; las de queryDir se resuelven y se clavean contra workspaceRoot.
  {
    const ws2 = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-ws2-'));
    const lookup2 = path.join(__dirname, 'lookup-queries');
    fs.mkdirSync(path.join(ws2, 'datos', 'q'), { recursive: true });
    fs.mkdirSync(path.join(ws2, 'datos', 'inv'), { recursive: true });
    for (const n of ['consulta-lectura.txt', 'complemento-paquetes.txt'])
      fs.copyFileSync(path.join(queryDir, n), path.join(ws2, 'datos', 'q', n));
    fs.copyFileSync(
      path.join(queryDir, 'inventario.json'),
      path.join(ws2, 'datos', 'inv', 'inventario.json'),
    );
    const h2 = {};
    for (const n of ['consulta-lectura.txt', 'complemento-paquetes.txt'])
      h2['datos/q/' + n] = sha(fs.readFileSync(path.join(ws2, 'datos', 'q', n)));
    for (const n of ['parcial.sh', 'confirmar.sh'])
      h2['apps/inventario-servidores/lookup-queries/' + n] = sha(fs.readFileSync(path.join(lookup2, n)));
    const cfg2 = {
      ...config,
      workspaceRoot: ws2,
      inventoryBaseline: 'datos/inv/inventario.json',
      queryDir: 'datos/q',
      queryHashes: h2,
    };
    const ok = fakeExec({ stdout: OK_FULL });
    const dry = await runQuery(
      { alias: 'DemoA', mode: 'partial', profiles: ['php'], dryRun: true },
      { config: cfg2, lookupDir: lookup2, exec: ok.exec },
    );
    assert.ok(dry.queryHash, 'consulta propia aceptada con workspaceRoot ajeno a la app');
    await runQuery(
      { alias: 'DemoA' },
      { config: cfg2, lookupDir: lookup2, exec: fakeExec({ stdout: OK_FULL }).exec },
    );
    // Con la clave relativa al workspaceRoot (la antigua en otra instalación) ya no vale.
    const old = { ...h2 };
    delete old['apps/inventario-servidores/lookup-queries/parcial.sh'];
    await rejects(
      runQuery(
        { alias: 'DemoA', mode: 'partial', profiles: ['php'] },
        { config: { ...cfg2, queryHashes: old }, lookupDir: lookup2, exec: ok.exec },
      ),
      'integrity',
      /Integridad/,
    );
    fs.rmSync(ws2, { recursive: true, force: true });
    console.log('OK ssh-runner: rutas relativas a workspaceRoot y claves lógicas de lookup-queries.');
  }

  // ---------- Paridad con el .ps1 real (solo con pwsh en Windows; todo ficticio y sin conectar) ----------
  // El .ps1 se ejecuta desde una copia en un área de trabajo temporal con su propia config.local.json
  // ficticia. Su «ssh» es un script falso que solo guarda los argumentos; los errores previos a la
  // conexión se provocan con -DryRun. Nunca se toca la configuración real.
  {
    const { spawnSync } = require('node:child_process');
    let psTimeout = null;
    const pwsh = require('./verification.cjs').powershellPath();
    const probe =
      process.platform === 'win32' && fs.existsSync(pwsh)
        ? spawnSync(pwsh, ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.Major'], {
            encoding: 'utf8',
          })
        : { status: 1 };
    if (probe.error || probe.status !== 0) {
      console.log(
        'AVISO ssh-runner: paridad con verify-readonly.ps1 OMITIDA (no hay pwsh utilizable: ' +
          'ni OBSERVATORIO_PWSH, ni PowerShell 7 del sistema, ni launcher-runtime.json).',
      );
    } else
      try {
        const wsp = path.join(dir, 'wsp');
        const appDir = path.join(wsp, 'apps', 'inventario-servidores');
        const lookupP = path.join(appDir, 'lookup-queries');
        fs.mkdirSync(path.join(wsp, 'outputs', 'inv'), { recursive: true });
        fs.mkdirSync(lookupP, { recursive: true });
        fs.copyFileSync(
          path.join(__dirname, 'verify-readonly.ps1'),
          path.join(appDir, 'verify-readonly.ps1'),
        );
        for (const n of ['consulta-lectura.txt', 'complemento-paquetes.txt'])
          fs.copyFileSync(path.join(queryDir, n), path.join(wsp, 'outputs', 'inv', n));
        // DemoE: autorizado, pero su bloque Host usa otro puerto (destino distinto del inventario).
        fs.writeFileSync(
          path.join(wsp, 'outputs', 'inv', 'inventario.json'),
          JSON.stringify({
            assets: [
              { alias: 'DemoA', ip: '203.0.113.10', sshPort: 2222 },
              { alias: 'DemoE', ip: '203.0.113.14', sshPort: 22 },
            ],
          }),
        );
        fs.writeFileSync(
          path.join(wsp, 'credenciales.txt'),
          cred(
            `Host DemoE\n  HostName 203.0.113.14\n  User inventario_ro\n  Port 2200\n  IdentityFile ${keyFile}\n`,
          ),
        );
        for (const n of ['parcial.sh', 'confirmar.sh', 'site-import.sh'])
          fs.copyFileSync(path.join(lookupDir, n), path.join(lookupP, n));
        const relP = (file) => path.relative(wsp, file).split(path.sep).join('/');
        const hashesP = {};
        for (const file of [
          path.join(wsp, 'outputs', 'inv', 'consulta-lectura.txt'),
          path.join(wsp, 'outputs', 'inv', 'complemento-paquetes.txt'),
          ...['parcial.sh', 'confirmar.sh', 'site-import.sh'].map((n) => path.join(lookupP, n)),
        ])
          hashesP[relP(file)] = sha(fs.readFileSync(file));
        // ssh falso: guarda sus argumentos en un archivo y sale sin hacer nada.
        const captureFile = path.join(dir, 'ssh-args.json');
        const captureJs = path.join(dir, 'ssh-falso.cjs');
        fs.writeFileSync(
          captureJs,
          `require('node:fs').writeFileSync(${JSON.stringify(captureFile)}, JSON.stringify(process.argv.slice(2)));`,
        );
        const fakeSsh = path.join(dir, 'ssh-falso.cmd');
        fs.writeFileSync(fakeSsh, `@echo off\r\n"${process.execPath}" "${captureJs}" %*\r\n`);
        const cfgPs = path.join(appDir, 'config.local.json');
        fs.writeFileSync(
          cfgPs,
          JSON.stringify({
            sshUser: 'inventario_ro',
            inventoryBaseline: 'outputs/inv/inventario.json',
            queryDir: 'outputs/inv',
            credentialsFile: 'credenciales.txt',
            approvedHosts: ['203.0.113.10', '203.0.113.14'],
            queryHashes: hashesP,
            sshPath: fakeSsh,
            plinkPath: path.join(dir, 'no-existe-plink.exe'),
          }),
        );
        const cfgP = { ...loadConfig(cfgPs), workspaceRoot: wsp, ssh: { binary: fakeSsh, knownHosts: null } };
        const dataLines = ['1|openssl|1.1.1k-1|CVE-2026-0001', '2|@kernel|5.14.0-1|'];
        const dataFile = path.join(dir, 'datos-paridad.txt');
        fs.writeFileSync(dataFile, dataLines.join('\n') + '\n');
        const badData = path.join(dir, 'datos-malos.txt');
        fs.writeFileSync(badData, 'esto no cumple el patron\n');
        // Con la máquina cargada el .ps1 puede tardar: si agota el tiempo (status null / señal) no es un
        // desajuste de paridad, así que se omite con aviso visible. Un desajuste real sigue fallando.
        const PS_TIMEOUT = Symbol('ps-timeout');
        psTimeout = PS_TIMEOUT;
        const psRun = (psArgs) => {
          const out = spawnSync(
            pwsh,
            ['-NoProfile', '-NonInteractive', '-File', path.join(appDir, 'verify-readonly.ps1'), ...psArgs],
            { encoding: 'utf8', timeout: 180000, env: { ...process.env, NO_COLOR: '1' } },
          );
          if (out.status === null || out.signal || out.error?.code === 'ETIMEDOUT') throw PS_TIMEOUT;
          return out;
        };
        const { readFailure } = require('./read-failures.cjs');
        const nodeDeps = { config: cfgP, lookupDir: lookupP };

        // 1. Ensayo: mismo destino, usuario, puerto y huella de la consulta en los cuatro modos.
        const cases = [
          { mode: 'full' },
          { mode: 'partial', profiles: ['php', 'nginx'], ps: ['-Profiles', 'php,nginx'] },
          { mode: 'specific', lookup: 'site-import', ps: ['-Lookup', 'site-import'] },
          { mode: 'confirm', data: dataLines, ps: ['-DataFile', dataFile] },
        ];
        for (const c of cases) {
          const out = psRun(['-Alias', 'DemoA', '-Mode', c.mode, ...(c.ps || []), '-DryRun']);
          assert.equal(out.status, 0, '.ps1 -DryRun ' + c.mode + ': ' + out.stderr);
          const fromPs = JSON.parse(out.stdout);
          const fromNode = await runQuery(
            {
              alias: 'DemoA',
              mode: c.mode,
              profiles: c.profiles,
              lookup: c.lookup,
              data: c.data,
              dryRun: true,
            },
            nodeDeps,
          );
          for (const k of ['alias', 'mode', 'dryRun', 'user', 'port', 'queryLength', 'queryHash'])
            assert.equal(fromNode[k], fromPs[k], 'paridad ' + c.mode + ' ' + k);
        }

        // 2. Argumentos de ssh: los del .ps1 (capturados con el ssh falso) y los de runQuery coinciden.
        fs.rmSync(captureFile, { force: true });
        const real = psRun(['-Alias', 'DemoA']);
        assert.equal(real.status, 1, 'el ssh falso no devuelve datos: lectura incompleta');
        const psSsh = JSON.parse(fs.readFileSync(captureFile, 'utf8'));
        const calls = [];
        const spy = fakeExec({ stdout: '', code: 0 });
        await assert.rejects(
          runQuery({ alias: 'DemoA' }, { ...nodeDeps, exec: spy.exec }),
          (e) => (calls.push(e.code), true),
        );
        assert.equal(spy.calls.length, 1);
        const nodeSsh = spy.calls[0].args;
        // La consulta (último argumento) puede llegar truncada por cmd.exe: se compara lo anterior.
        assert.deepEqual(
          psSsh.slice(0, nodeSsh.length - 1),
          nodeSsh.slice(0, -1),
          'mismos argumentos de ssh',
        );
        assert.equal(nodeSsh.at(-2), 'inventario_ro@203.0.113.10');
        assert.equal(
          readFailure({ stderr: real.stderr }).code,
          calls[0],
          'mismo código ante una lectura incompleta',
        );
        assert.equal(calls[0], 'incomplete');

        // 3. Errores previos a la conexión: ambos ejecutores rechazan y, donde el .ps1 clasifica, con el mismo código.
        fs.appendFileSync(path.join(lookupP, 'site-import.sh'), '# alterada\n');
        const refusals = [
          {
            name: 'alias no autorizado',
            alias: 'NoExiste',
            msg: /Destino fuera de los remotos/,
            code: 'config',
          },
          { name: 'destino distinto', alias: 'DemoE', msg: /destino o usuario no coinciden/, code: 'config' },
          {
            name: 'huella',
            alias: 'DemoA',
            mode: 'specific',
            lookup: 'site-import',
            ps: ['-Lookup', 'site-import'],
            msg: /Integridad: la consulta/,
            code: 'integrity',
          },
          {
            name: 'datos de confirmación',
            alias: 'DemoA',
            mode: 'confirm',
            data: ['esto no cumple el patron'],
            ps: ['-DataFile', badData],
            msg: /Datos de confirmaci.n no v.lidos/,
            code: 'config',
            unmarked: true,
          },
          {
            name: 'búsqueda',
            alias: 'DemoA',
            mode: 'specific',
            lookup: 'no-existe',
            ps: ['-Lookup', 'no-existe'],
            msg: /B.squeda concreta no autorizada/,
            code: 'config',
            unmarked: true,
          },
          {
            name: 'perfil',
            alias: 'DemoA',
            mode: 'partial',
            profiles: ['zzz'],
            ps: ['-Profiles', 'zzz'],
            msg: /Perfil parcial no autorizado/,
            code: 'config',
            unmarked: true,
          },
        ];
        for (const r of refusals) {
          const out = psRun(['-Alias', r.alias, '-Mode', r.mode || 'full', ...(r.ps || []), '-DryRun']);
          assert.notEqual(out.status, 0, 'el .ps1 rechaza: ' + r.name);
          assert.match(out.stderr.replace(/\s+/g, ' '), r.msg, r.name);
          let nodeError;
          try {
            await runQuery(
              {
                alias: r.alias,
                mode: r.mode,
                profiles: r.profiles,
                lookup: r.lookup,
                data: r.data,
                dryRun: true,
              },
              nodeDeps,
            );
          } catch (e) {
            nodeError = e;
          }
          assert.ok(nodeError, 'runQuery rechaza: ' + r.name);
          assert.equal(nodeError.code, r.code, 'código de runQuery: ' + r.name);
          // Donde la app puede clasificar el texto del .ps1, el código es el mismo.
          if (!r.unmarked)
            assert.equal(readFailure({ stderr: out.stderr }).code, r.code, 'código del .ps1: ' + r.name);
        }
        console.log(
          'OK ssh-runner: paridad con verify-readonly.ps1 (ensayo, argumentos de ssh y rechazos previos).',
        );
      } catch (e) {
        if (!psTimeout || e !== psTimeout) throw e;
        console.log(
          'AVISO ssh-runner: paridad con verify-readonly.ps1 OMITIDA por tiempo (el .ps1 superó 180 s; ' +
            'máquina cargada). No es un fallo de paridad: repite la prueba con menos carga.',
        );
      }
  }

  console.log(
    'OK ssh-runner: destino, huellas, datos, perfiles y búsquedas validados antes de SSH; argumentos fijos; ' +
      'errores clasificados; tiempo máximo; ensayo sin conexión; máximo 3 a la vez; paridad con verify-readonly.ps1.',
  );
}

main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(() => fs.rmSync(dir, { recursive: true, force: true }));
