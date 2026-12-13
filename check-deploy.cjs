'use strict';
// Pruebas del despliegue en el servidor Plesk: scripts de shell (sintaxis y contenido), unidad systemd,
// exportación del acceso SSH (tools/exportar-ssh.cjs) y migración de datos (deploy/migrar-datos.cjs).
// Solo datos ficticios en carpetas temporales; no conecta a nada ni ejecuta los scripts de instalación.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const app = __dirname;
const read = (rel) => fs.readFileSync(path.join(app, rel), 'utf8');
const LINUX_KEY = '/var/lib/observatorio/.ssh/id_inventario';

// ---------- Archivos y finales de línea ----------
const scripts = ['deploy/instalar.sh', 'deploy/actualizar.sh', 'deploy/alta-servidor.sh'];
for (const rel of [
  ...scripts,
  'deploy/observatorio.service',
  'deploy/migrar-datos.cjs',
  'tools/exportar-ssh.cjs',
])
  assert.ok(fs.existsSync(path.join(app, rel)), 'falta ' + rel);
for (const rel of [...scripts, 'deploy/observatorio.service']) {
  assert.ok(!read(rel).includes('\r'), rel + ' debe tener finales de línea LF');
  if (rel.endsWith('.sh')) assert.match(read(rel), /^#!\/usr\/bin\/env bash\n/, rel + ': shebang de bash');
}

// ---------- bash -n (si hay bash; en Windows, el de Git) ----------
function findBash() {
  const candidates =
    process.platform === 'win32'
      ? ['C:\\Program Files\\Git\\bin\\bash.exe', 'C:\\Program Files (x86)\\Git\\bin\\bash.exe']
      : ['/usr/bin/bash', '/bin/bash'];
  return candidates.find((p) => fs.existsSync(p)) || null;
}
const bash = findBash();
if (!bash) console.log('AVISO deploy: no hay bash; se omite bash -n.');
else
  for (const rel of scripts) {
    const r = spawnSync(bash, ['-n', path.join(app, rel).split(path.sep).join('/')], { encoding: 'utf8' });
    assert.equal(r.status, 0, `bash -n ${rel}: ${r.stderr}`);
  }

// ---------- Unidad systemd ----------
const unit = read('deploy/observatorio.service');
const directives = new Set(
  unit
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('[')),
);
for (const d of [
  'User=observatorio',
  'Group=observatorio',
  'NoNewPrivileges=yes',
  'ProtectSystem=strict',
  'ReadWritePaths=/var/lib/observatorio/datos',
  'PrivateTmp=yes',
  'CapabilityBoundingSet=',
  'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX',
  'ProtectClock=yes',
  'ProtectKernelLogs=yes',
  'ProtectHostname=yes',
  'RestrictNamespaces=yes',
  'RestrictRealtime=yes',
  'SystemCallArchitectures=native',
  'ProtectProc=invisible',
  'Restart=on-failure',
  'WorkingDirectory=/opt/observatorio',
  'ExecStart=/opt/plesk/node/22/bin/node /opt/observatorio/preview.cjs',
  'WantedBy=multi-user.target',
])
  assert.ok(directives.has(d), 'la unidad debe contener ' + d);
assert.ok(
  ![...directives].some(
    (d) => /^ReadWritePaths=/.test(d) && d !== 'ReadWritePaths=/var/lib/observatorio/datos',
  ),
  'solo /var/lib/observatorio/datos es escribible',
);

// ---------- Contenido de los scripts ----------
const install = read('deploy/instalar.sh');
for (const needle of [
  'set -euo pipefail',
  '--dry-run',
  'NODE_DIR=/opt/plesk/node/22/bin',
  'useradd --system',
  '--shell /sbin/nologin',
  '/opt/observatorio',
  '/var/lib/observatorio',
  'https://github.com/DanisCV15/observatorio-demo.git',
  'openssl req -x509 -newkey rsa:3072',
  '-days 825',
  '/CN=192.0.2.10',
  'subjectAltName=IP:192.0.2.10',
  'rule family=ipv4 source address=192.0.2.0/24 port port=8765 protocol=tcp accept',
  'id_inventario',
  'ssh_config',
  'known_hosts',
  'systemctl is-active',
  'firewalld',
  '/var/lib/observatorio/datos',
  '/opt/observatorio/.deploy',
  'git init',
  'remote add origin',
  'checkout -b',
  'UserKnownHostsFile="/opt/observatorio/.deploy/known_hosts"',
  'StrictHostKeyChecking=yes',
  'IdentitiesOnly=yes',
  "'/.deploy'",
  'chmod 700 "$DEPLOY_DIR"',
])
  assert.ok(install.includes(needle), 'instalar.sh debe contener: ' + needle);
assert.doesNotMatch(
  install,
  /ssh-keygen|\bsudo\b|firewall-cmd --reload|plesk bin/,
  'instalar.sh no genera claves ni toca Plesk',
);
const update = read('deploy/actualizar.sh');
for (const needle of [
  'set -euo pipefail',
  'git fetch',
  'git rev-parse HEAD',
  'git reset --hard origin/',
  'runuser -u observatorio',
  'npm test',
  'HOME=',
  'systemctl restart observatorio',
  '/api/health',
  'exit 1',
  'OBSERVATORIO_SKIP_REAL_DATA=1',
  '/var/lib/observatorio/.actualizar.lock',
  '/var/lib/observatorio/tmp',
  'rev-parse --abbrev-ref HEAD',
  'trap ',
])
  assert.ok(update.includes(needle), 'actualizar.sh debe contener: ' + needle);
assert.doesNotMatch(update, /\bsudo\b|plesk bin/, 'actualizar.sh no usa sudo ni toca Plesk');
assert.doesNotMatch(
  update,
  /OBSERVATORIO_RAMA|chmod 755 deploy/,
  'rama actual y sin chmod que corte el script',
);
assert.doesNotMatch(install, /openssl req[^\n]*2>\/dev\/null/, 'los errores de openssl se muestran');

// ---------- Solo se escribe en lo que permite AGENTS.md (excepción del 2026-11-30) ----------
// Nada en /root, /tmp, /run ni /etc (salvo la unidad; /etc/os-release solo se lee).
const guide = read('docs/Despliegue-Plesk.md');
const outside =
  /(^|[\s'"=(:>`])\/(root|tmp|run)\b|(^|[\s'"=(:>`])\/etc\/(?!systemd\/system\/observatorio\.service|os-release)/m;
for (const [name, text] of [
  ['instalar.sh', install],
  ['actualizar.sh', update],
  ['Despliegue-Plesk.md', guide],
])
  assert.doesNotMatch(text, outside, name + ' no debe usar rutas fuera del alcance autorizado');
assert.doesNotMatch(guide, /shred|sin red/i, 'la guía no usa shred ni promete pruebas sin red');
assert.doesNotMatch(update, /sin red/i, 'actualizar.sh no promete pruebas sin red');
assert.match(guide, /bash -s --/, 'el instalador se ejecuta sin copiarlo al servidor');
assert.match(guide, /03:00/, 'la guía avisa de no actualizar durante el inventario de las 03:00');
assert.match(guide, /\/opt\/observatorio\/\.deploy/, 'acceso al repositorio en /opt/observatorio/.deploy');

// ---------- check-version-assessment.cjs sin datos reales ----------
const va = spawnSync(process.execPath, [path.join(app, 'check-version-assessment.cjs')], {
  encoding: 'utf8',
  env: { ...process.env, OBSERVATORIO_SKIP_REAL_DATA: '1' },
});
assert.equal(va.status, 0, 'check-version-assessment: ' + va.stderr);
assert.match(va.stdout, /AVISO versiones: OBSERVATORIO_SKIP_REAL_DATA=1/);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-deploy-'));
(async () => {
  try {
    // ---------- tools/exportar-ssh.cjs ----------
    const ws = path.join(tmp, 'espacio');
    fs.mkdirSync(path.join(ws, 'boveda'), { recursive: true });
    const password = 'ContrasenaFicticia-9x7';
    fs.writeFileSync(
      path.join(ws, 'boveda', 'credenciales.txt'),
      [
        '# Archivo de prueba (ficticio)',
        'Host DemoA',
        '  HostName 203.0.113.10',
        '  User inventario_ro',
        '  Port 2222',
        '  IdentityFile C:\\Users\\demo\\.ssh\\id_inventario',
        '  Password ' + password,
        '  ProxyCommand nc %h %p',
        'Host DemoNoAutorizado',
        '  HostName 203.0.113.11',
        '  User inventario_ro',
        '  IdentityFile ~/.ssh/id_inventario',
        'Host DemoClave',
        '  HostName 203.0.113.12',
        '  User inventario_ro',
        '  # contraseña: ' + password,
        'Host DemoClaveOtroAlias',
        '  HostName 203.0.113.12',
        '  User inventario_ro',
        '  IdentityFile ~/.ssh/id_inventario',
        'Host DemoD',
        '  HostName 203.0.113.13',
        '  User inventario_ro',
        '  IdentityFile ~/.ssh/id_inventario',
        'DemoNoAutorizado: contraseña ' + password,
        '',
      ].join('\r\n'),
    );
    const cfgFile = path.join(tmp, 'config.local.json');
    fs.writeFileSync(
      cfgFile,
      JSON.stringify({
        workspaceRoot: ws,
        credentialsFile: 'boveda/credenciales.txt',
        approvedHosts: ['203.0.113.10', '203.0.113.12', '203.0.113.13'],
        passwordHosts: { DemoClave: { hostKey: 'SHA256:ficticia' } },
        excludeIpPrefixes: ['192.168.0.0/16'],
      }),
    );
    const hashed = (name, salt = crypto.randomBytes(20)) =>
      '|1|' + salt.toString('base64') + '|' + crypto.createHmac('sha1', salt).update(name).digest('base64');
    const keyA = 'ssh-ed25519 AAAAC3NzaFicticiaA';
    const khLines = {
      plainA: '[203.0.113.10]:2222 ' + keyA,
      wrongPortA: '203.0.113.10 ssh-ed25519 AAAAC3NzaPuertoMalo',
      unauthorized: '203.0.113.11 ssh-ed25519 AAAAC3NzaNoAutorizado',
      unauthorizedHashed: hashed('203.0.113.11') + ' ssh-ed25519 AAAAC3NzaNoAutorizado2',
      passwordHost: '203.0.113.12 ssh-ed25519 AAAAC3NzaContrasena',
      hashedD: hashed('203.0.113.13') + ' ecdsa-sha2-nistp256 AAAAE2VjZFicticiaD',
      listD: 'demo.example,203.0.113.13 ssh-rsa AAAAB3NzaFicticiaD',
      wildcard: '203.0.113.* ssh-ed25519 AAAAC3NzaComodin',
      revokedD: '@revoked 203.0.113.13 ssh-ed25519 AAAAC3NzaRevocada',
    };
    const khFile = path.join(tmp, 'known_hosts');
    fs.writeFileSync(khFile, '# comentario\n\n' + Object.values(khLines).join('\n') + '\n');
    const out = path.join(tmp, 'salida');
    const run = spawnSync(
      process.execPath,
      [
        path.join(app, 'tools', 'exportar-ssh.cjs'),
        '--config',
        cfgFile,
        '--known-hosts',
        khFile,
        '--salida',
        out,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(run.status, 0, 'exportar-ssh: ' + run.stderr + run.stdout);
    const printed = run.stdout + run.stderr;
    for (const secret of [password, 'DemoA', 'DemoD', '203.0.113', 'AAAA'])
      assert.ok(!printed.includes(secret), 'la salida por pantalla solo da recuentos, no ' + secret);
    assert.match(run.stdout, /2 bloque/, 'recuento de bloques Host');
    assert.match(run.stdout, /4 línea/, 'recuento de líneas de known_hosts');
    const sshConfig = fs.readFileSync(path.join(out, 'ssh_config'), 'utf8');
    assert.ok(!sshConfig.includes(password), 'ssh_config sin contraseña');
    assert.ok(
      !sshConfig.includes('DemoNoAutorizado') && !sshConfig.includes('203.0.113.11'),
      'sin alias no autorizado',
    );
    assert.ok(!sshConfig.includes('DemoClave'), 'sin el servidor que entra con contraseña');
    assert.ok(!sshConfig.includes('203.0.113.12'), 'ni otro alias con la IP de un servidor con contraseña');
    assert.match(run.stdout, /3 descartado/, 'recuento de descartados');
    assert.ok(!/ProxyCommand|Password|C:\\/i.test(sshConfig), 'solo HostName, User, Port e IdentityFile');
    assert.equal(
      sshConfig,
      [
        'Host DemoA',
        '  HostName 203.0.113.10',
        '  User inventario_ro',
        '  Port 2222',
        '  IdentityFile ' + LINUX_KEY,
        '',
        'Host DemoD',
        '  HostName 203.0.113.13',
        '  User inventario_ro',
        '  Port 22',
        '  IdentityFile ' + LINUX_KEY,
        '',
      ].join('\n'),
    );
    const { parseHostBlock } = require('./ssh-runner.cjs');
    assert.deepEqual(parseHostBlock(sshConfig, 'DemoA'), {
      hostname: '203.0.113.10',
      user: 'inventario_ro',
      port: '2222',
      identityfile: LINUX_KEY,
    });
    const knownHosts = fs.readFileSync(path.join(out, 'known_hosts'), 'utf8');
    assert.equal(
      knownHosts,
      [khLines.plainA, khLines.hashedD, khLines.listD, khLines.revokedD, ''].join('\n'),
      'solo las entradas de las IP y puertos autorizados (incluidas las cifradas |1|)',
    );
    // Sin sobrescribir lo ya exportado.
    const again = spawnSync(
      process.execPath,
      [
        path.join(app, 'tools', 'exportar-ssh.cjs'),
        '--config',
        cfgFile,
        '--known-hosts',
        khFile,
        '--salida',
        out,
      ],
      { encoding: 'utf8' },
    );
    assert.notEqual(again.status, 0, 'no sobrescribe una exportación existente');
    assert.match(again.stderr, /ya existe/);

    // ---------- deploy/migrar-datos.cjs ----------
    const src = path.join(tmp, 'data-windows');
    const files = {
      'state.json': '{"v":1}',
      'osv/case-history.json': '{"cases":{}}',
      'osv/confirmations.json': '{"hosts":{}}',
      'osv/notified.json': JSON.stringify({
        keys: {
          'k-a': { priority: 'alta', at: '2026-11-29T10:00:00Z' },
          'k-b': { priority: 'crítica', at: '2026-11-29T10:00:00Z' },
        },
      }),
      'consultas/c1.json': '{"q":1}',
      'consultas/sub/c2.json': '{"q":2}',
      'inventory.js': 'window.INVENTORY=[]',
      'smtp-password.dpapi': 'cifrado',
      'session-secret': 'secreto',
      'osv/result.json': '{}',
      'osv/intel.json': '{}',
      'startup-error.log': 'x',
    };
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(src, rel)), { recursive: true });
      fs.writeFileSync(path.join(src, rel), text);
    }
    const dest = path.join(tmp, 'migrado');
    const mig = spawnSync(
      process.execPath,
      [path.join(app, 'deploy', 'migrar-datos.cjs'), '--origen', src, '--destino', dest],
      {
        encoding: 'utf8',
      },
    );
    assert.equal(mig.status, 0, 'migrar-datos: ' + mig.stderr + mig.stdout);
    const listAll = (dir, base = '') =>
      fs
        .readdirSync(dir, { withFileTypes: true })
        .flatMap((e) =>
          e.isDirectory() ? listAll(path.join(dir, e.name), base + e.name + '/') : [base + e.name],
        );
    assert.deepEqual(listAll(dest).sort(), [
      'consultas/c1.json',
      'consultas/sub/c2.json',
      'osv/case-history.json',
      'osv/confirmations.json',
      'osv/notified.json',
      'state.json',
    ]);
    for (const rel of listAll(dest))
      assert.equal(fs.readFileSync(path.join(dest, rel), 'utf8'), files[rel], 'copia exacta de ' + rel);
    const migAgain = spawnSync(
      process.execPath,
      [path.join(app, 'deploy', 'migrar-datos.cjs'), '--origen', src, '--destino', dest],
      {
        encoding: 'utf8',
      },
    );
    assert.notEqual(migAgain.status, 0, 'no sobrescribe datos del destino');
    assert.match(migAgain.stderr, /ya existe/);

    // Tras migrar, un ciclo del notificador con los hallazgos ya avisados no envía nada.
    const { createNotifier } = require('./notify.cjs');
    const sent = [];
    const notifier = createNotifier({
      dir: path.join(dest, 'osv'),
      platform: 'linux',
      config: {
        notifications: {
          windows: false,
          minPriority: 'alta',
          email: {
            enabled: true,
            host: 'smtp.example.org',
            passwordFile: '/var/lib/observatorio/datos/smtp-password',
          },
        },
      },
      mailer: async (m) => sent.push(m),
      uid: 1000,
      statFile: () => ({ mode: 0o100600, uid: 1000 }),
      readFile: () => 'clave-ficticia\n',
    });
    const finding = (key, priority) => ({
      key,
      alias: 'DemoA',
      type: 'package',
      group: key,
      priority,
      score: 60,
      packages: [],
      reasons: [],
    });
    const r = await notifier.run([finding('k-a', 'alta'), finding('k-b', 'crítica')]);
    assert.equal(r.due, 0, 'nada nuevo que avisar');
    assert.equal(sent.length, 0, 'no se envía ningún correo');

    console.log('check-deploy: ok (scripts, unidad, exportación SSH y migración de datos)');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
