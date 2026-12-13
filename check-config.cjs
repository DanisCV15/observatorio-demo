'use strict';
// Pruebas de config.cjs: valores por defecto seguros, booleanos estrictos y reglas excludeIpPrefixes.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { loadConfig, ipExcluded, parseExclusion, isWindows, criticalityOf } = require('./config.cjs');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-config-'));
let n = 0;
const load = (value, platform) => {
  const file = path.join(dir, `config-${n++}.json`);
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return loadConfig(file, platform);
};

try {
  // Criticidad: por alias, si no por IP; valor no válido o ausente → media.
  const crit = { criticality: { web1: 'baja', '203.0.113.9': 'alta', web2: 'urgente' } };
  assert.equal(criticalityOf(crit, 'web1', '203.0.113.9'), 'baja');
  assert.equal(criticalityOf(crit, 'otro', '203.0.113.9'), 'alta');
  assert.equal(criticalityOf(crit, 'web2', '203.0.113.9'), 'media');
  assert.equal(criticalityOf(crit, 'otro'), 'media');
  assert.equal(criticalityOf({}, 'constructor', 'toString'), 'media');

  // Sin archivo o sin confirmation: confirmación automática desactivada.
  assert.equal(loadConfig(path.join(dir, 'no-existe.json')).confirmation.auto, false);
  assert.equal(load({}).confirmation.auto, false);
  assert.equal(load({ confirmation: {} }).confirmation.auto, false);
  assert.equal(load({ confirmation: { auto: true } }).confirmation.auto, true);
  assert.equal(load({ confirmation: { auto: false } }).confirmation.auto, false);
  for (const bad of ['false', 'true', 0, 1, null])
    assert.throws(() => load({ confirmation: { auto: bad } }), /confirmation\.auto/, JSON.stringify(bad));
  assert.throws(() => load({ confirmation: 'no' }), /confirmation en config\.local\.json debe ser un objeto/);

  // Notificaciones: fusión anidada y booleanos estrictos.
  const notif = load({ notifications: { minPriority: 'media' } }).notifications;
  assert.deepEqual(notif, { windows: true, email: false, minPriority: 'media' });
  assert.equal(load({ notifications: { windows: false } }).notifications.windows, false);
  assert.throws(() => load({ notifications: { windows: 'false' } }), /notifications\.windows/);
  assert.throws(() => load({ notifications: { email: 'false' } }), /notifications\.email/);
  assert.throws(
    () => load({ notifications: { email: { enabled: 'false' } } }),
    /notifications\.email\.enabled/,
  );
  assert.equal(
    load({ notifications: { email: { enabled: true, host: 'smtp.example.org' } } }, 'win32').notifications.email
      .enabled,
    true,
  );
  assert.throws(() => load({ sshUser: 'root; id' }), /sshUser/);
  assert.throws(() => load('{no es json'), /no es un JSON válido/);

  // excludeIpPrefixes: el valor por defecto excluye la red local.
  const def = load({});
  assert.ok(ipExcluded(def, '192.168.1.10'));
  assert.ok(!ipExcluded(def, '172.16.1.10'));
  // Prefijo terminado en punto: compatibilidad con '192.168.' y sin falsos positivos.
  const dotted = load({ excludeIpPrefixes: ['10.1.', '192.168.'] });
  assert.ok(ipExcluded(dotted, '10.1.5.5'));
  assert.ok(!ipExcluded(dotted, '10.10.5.5'), '10.1. no excluye 10.10.x');
  assert.ok(ipExcluded(dotted, '192.168.0.1'));
  // CIDR IPv4.
  const cidr = load({ excludeIpPrefixes: ['10.1.0.0/16'] });
  assert.ok(ipExcluded(cidr, '10.1.5.5'));
  assert.ok(!ipExcluded(cidr, '10.10.5.5'));
  assert.ok(!ipExcluded(cidr, '10.2.0.1'));
  assert.ok(!ipExcluded(cidr, 'servidor.example.org'), 'un nombre no casa con un CIDR');
  assert.ok(!ipExcluded(cidr, '::1'), 'familias distintas no casan');
  assert.ok(ipExcluded(load({ excludeIpPrefixes: ['10.1.200.7/16'] }), '10.1.0.1'), 'bits de host ignorados');
  assert.ok(ipExcluded(load({ excludeIpPrefixes: ['203.0.113.10/32'] }), '203.0.113.10'));
  assert.ok(!ipExcluded(load({ excludeIpPrefixes: ['203.0.113.10/32'] }), '203.0.113.11'));
  assert.ok(ipExcluded(load({ excludeIpPrefixes: ['0.0.0.0/0'] }), '198.51.100.1'));
  assert.ok(!ipExcluded(load({ excludeIpPrefixes: [] }), '192.168.1.1'));
  // CIDR IPv6.
  const v6 = load({ excludeIpPrefixes: ['fd00::/8', '2001:db8::/32'] });
  assert.ok(ipExcluded(v6, 'fd12:3456::1'));
  assert.ok(ipExcluded(v6, '2001:0db8:0000:0000:0000:0000:0000:0001'));
  assert.ok(!ipExcluded(v6, '2001:db9::1'));
  assert.ok(!ipExcluded(v6, '10.1.5.5'));
  // Reglas inválidas: se rechazan al cargar, nunca se adivinan.
  for (const bad of [
    '10.1',
    '10',
    '192.168',
    '10.1.0.0/33',
    '10.1.0.0/',
    '300.1.',
    '10.1.0/16',
    'fd00::/129',
    '1:2:3:4:5:6:7:8:9/64',
    'abc',
    '',
    5,
    null,
  ])
    assert.throws(
      () => load({ excludeIpPrefixes: [bad] }),
      /excludeIpPrefixes no válido/,
      JSON.stringify(bad),
    );
  assert.throws(() => load({ excludeIpPrefixes: '192.168.' }), /debe ser una lista/);
  assert.equal(parseExclusion('10.1'), null);

  // Plataforma: valores por defecto (Windows conserva el comportamiento actual).
  const plat = loadConfig(path.join(dir, 'no-existe.json'), 'win32');
  assert.equal(plat.workspaceRoot, path.resolve(__dirname, '../..'));
  assert.deepEqual(plat.listen, { host: '127.0.0.1', port: 8765 });
  assert.equal(plat.tls, null);
  assert.deepEqual(plat.auth, { enabled: false, passwordHash: null, sessionHours: 12 });
  assert.deepEqual(plat.allowedHosts, ['127.0.0.1:8765', 'localhost:8765']);
  assert.deepEqual(plat.schedule, { fullInventory: { enabled: false, hour: 3, timeZone: 'Europe/Madrid' } });
  assert.deepEqual(plat.ai, { enabled: true, mode: 'codex-queue', api: {} });
  assert.throws(() => load({ ai: { mode: 'openai' } }), /ai.mode/);
  assert.throws(() => load({ ai: { mode: 'api', api: { model: 'gpt-5' } } }), /ai.api.model/);
  assert.throws(() => load({ ai: { api: { effort: 'turbo' } } }), /ai.api.effort/);
  assert.throws(() => load({ ai: { api: { maxSearches: 50 } } }), /ai.api.maxSearches/);
  assert.equal(load({ ai: { mode: 'api', api: { model: 'claude-opus-5-5', effort: 'high' } } }).ai.mode, 'api');
  assert.equal(plat.ssh.executor, 'powershell', 'Windows conserva el .ps1 por defecto');
  assert.equal(loadConfig(path.join(dir, 'no-existe.json'), 'linux').ssh.executor, 'node');
  fs.writeFileSync(path.join(dir, 'ejec.json'), JSON.stringify({ ssh: { executor: 'node' } }));
  assert.equal(loadConfig(path.join(dir, 'ejec.json'), 'win32').ssh.executor, 'node', 'lo explícito manda');
  assert.ok(/System32.OpenSSH.ssh\.exe$/i.test(plat.ssh.binary), plat.ssh.binary);
  assert.equal(plat.ssh.knownHosts, null);
  assert.equal(loadConfig(path.join(dir, 'no-existe.json'), 'linux').ssh.binary, '/usr/bin/ssh');
  assert.equal(isWindows('win32'), true);
  assert.equal(isWindows('linux'), false);
  assert.equal(typeof isWindows(), 'boolean');
  // El puerto de escucha y allowedHosts siguen a port.
  assert.deepEqual(load({ port: 9000 }).listen, { host: '127.0.0.1', port: 9000 });
  assert.deepEqual(load({ port: 9000 }).allowedHosts, ['127.0.0.1:9000', 'localhost:9000']);

  // Configuración de servidor válida.
  const server = {
    listen: { host: '0.0.0.0' },
    tls: { cert: '/etc/ssl/obs.crt', key: '/etc/ssl/obs.key' },
    auth: { enabled: true, passwordHash: 'scrypt$x$y' },
    allowedHosts: ['192.0.2.10:8765'],
    schedule: { fullInventory: { enabled: true } },
    ai: { enabled: false },
    ssh: { knownHosts: '/var/lib/observatorio/known_hosts' },
  };
  const srv = load(server);
  assert.equal(srv.listen.host, '0.0.0.0');
  assert.equal(srv.listen.port, 8765);
  assert.equal(srv.auth.sessionHours, 12);
  assert.deepEqual(srv.allowedHosts, ['192.0.2.10:8765']);
  assert.equal(srv.schedule.fullInventory.hour, 3);
  assert.equal(srv.ai.enabled, false);
  assert.equal(srv.ssh.knownHosts, '/var/lib/observatorio/known_hosts');

  // Validación estricta de la plataforma.
  assert.throws(
    () => load({ auth: { enabled: true }, tls: server.tls }),
    /auth\.enabled necesita passwordHash/,
  );
  assert.throws(() => load({ auth: { enabled: true, passwordHash: 'h' } }), /auth\.enabled necesita tls/);
  assert.throws(() => load({ auth: { enabled: 'true', passwordHash: 'h' } }), /auth\.enabled/);
  assert.throws(() => load({ listen: { host: '0.0.0.0' } }), /listen\.host .* auth\.enabled/);
  assert.throws(() => load({ listen: { port: 70000 } }), /listen\.port/);
  assert.throws(() => load({ auth: { sessionHours: 0 } }), /auth\.sessionHours/);
  assert.throws(() => load({ schedule: { fullInventory: { hour: 24 } } }), /schedule\.fullInventory\.hour/);
  assert.throws(() => load({ schedule: { fullInventory: { hour: -1 } } }), /schedule\.fullInventory\.hour/);
  assert.throws(
    () => load({ schedule: { fullInventory: { enabled: 'si' } } }),
    /schedule\.fullInventory\.enabled/,
  );
  assert.throws(() => load({ ssh: { executor: 'bash' } }), /ssh\.executor/);
  assert.throws(() => load({ ai: { enabled: 'no' } }), /ai\.enabled/);
  assert.throws(() => load({ tls: { cert: 'a' } }), /tls/);
  assert.throws(() => load({ allowedHosts: 'x' }), /allowedHosts/);
  assert.throws(() => load({ allowedHosts: [5] }), /allowedHosts/);
  assert.throws(() => load({ workspaceRoot: '' }), /workspaceRoot/);
  assert.throws(() => load({ auth: 'si' }), /auth en config\.local\.json debe ser un objeto/);

  // Rutas de Windows en un servidor Linux.
  const winPath = (extra) => {
    const file = path.join(dir, `config-${n++}.json`);
    fs.writeFileSync(file, JSON.stringify(extra));
    return () => loadConfig(file, 'linux');
  };
  assert.throws(winPath({ ssh: { binary: 'C:\\Windows\\ssh.exe' } }), /ruta de Windows en un servidor Linux/);
  assert.throws(
    winPath({ credentialsFile: 'C:\\x\\credenciales.txt' }),
    /ruta de Windows en un servidor Linux/,
  );
  assert.doesNotThrow(winPath({ credentialsFile: '/etc/observatorio/credenciales.txt' }));
  const winFile = path.join(dir, 'config-win.json');
  fs.writeFileSync(winFile, JSON.stringify({ credentialsFile: 'C:\\x\\credenciales.txt' }));
  assert.doesNotThrow(() => loadConfig(winFile, 'win32'), 'en Windows se permite');

  // Correo en Linux: passwordFile absoluto y obligatorio si el correo está activo.
  const email = (e, p = 'linux') => {
    const file = path.join(dir, `config-${n++}.json`);
    fs.writeFileSync(file, JSON.stringify({ notifications: { email: e } }));
    return () => loadConfig(file, p);
  };
  assert.throws(email({ enabled: true, host: 'smtp.example.org' }), /passwordFile/);
  assert.throws(email({ enabled: true, passwordFile: 'relativo/clave' }), /passwordFile.*absoluta/);
  assert.throws(email({ enabled: true, passwordFile: 5 }), /passwordFile/);
  assert.doesNotThrow(email({ enabled: true, passwordFile: '/etc/observatorio/smtp-password' }));
  assert.doesNotThrow(email({ enabled: false }), 'sin correo activo no se exige');
  assert.doesNotThrow(email({ enabled: true, host: 'smtp.example.org' }, 'win32'), 'en Windows no se exige');

  // La plantilla del servidor es una configuración válida en Linux.
  const tpl = loadConfig(path.join(__dirname, 'config.server.example.json'), 'linux');
  assert.equal(tpl.listen.host, '192.0.2.10');
  assert.equal(tpl.auth.enabled, true);
  assert.equal(tpl.ai.enabled, false);
  assert.equal(tpl.confirmation.auto, true);
  assert.equal(tpl.notifications.windows, false);
  assert.equal(tpl.schedule.fullInventory.enabled, true);

  console.log('check-config: ok (valores por defecto, booleanos estrictos, CIDR, prefijos y plataforma)');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
