// Servicio local: noticias públicas y conexión nativa a un único chat. Sin SSH ni API de pago.
'use strict';
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const defaultRoot = path.resolve(__dirname, '../..');
const { createStore, validState } = require('./state.cjs');
const { createCollector } = require('./collector.cjs');
const { createBridge } = require('./bridge.cjs');
const { createTriage, validRule } = require('./triage.cjs');
const { createVerifier } = require('./verification.cjs');
const { createScheduler, remoteAliases } = require('./scheduler.cjs');
const { ipExcluded } = require('./config.cjs');
const { createVulnService } = require('./vulns.cjs');
const { buildCases, osvCaseOf } = require('./casos.cjs');
const { createSleepStore } = require('./dormidos.cjs');
const { createCaseHistory } = require('./casos-historial.cjs');
const intel = require('./intel.cjs');
const { inventoryFile } = require('./inventory-file.cjs');
const { uiServers } = require('./seudonimos.cjs');
const { createAuth } = require('./auth.cjs');
// Scripts de views/, en el orden en que los carga index.html (check.cjs comprueba que coinciden).
const viewScripts = [
  'views/comun.js',
  'views/busquedas.js',
  'views/contraste.js',
  'views/comprobar-servidores.js',
  'views/evidencias.js',
];
const files = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/login', ['login.html', 'text/html; charset=utf-8']],
  ...[
    ['index.html', 'text/html; charset=utf-8'],
    ['inventory.js', 'text/javascript; charset=utf-8'],
    ['app.js', 'text/javascript; charset=utf-8'],
    ['news.js', 'text/javascript; charset=utf-8'],
    ['app.css', 'text/css; charset=utf-8'],
    // Vistas del contraste con el inventario, en el orden de carga de index.html.
    ...viewScripts.map((name) => [name, 'text/javascript; charset=utf-8']),
    ['ssh-selector.js', 'text/javascript; charset=utf-8'],
    ['vulns.js', 'text/javascript; charset=utf-8'],
    ['login.html', 'text/html; charset=utf-8'],
    ['login.js', 'text/javascript; charset=utf-8'],
  ].map(([name, type]) => ['/' + name, [name, type]]),
]);
const notes = new Set([
  'CVE-2026-119618 - Inventario y parcheo de servidores.md',
  'Informes de servidores - Estado y acceso de inventario.md',
]);
function createServer(stateFile = path.join(__dirname, 'data', 'state.json'), options = {}) {
  if (options.auth?.enabled && !options.tls)
    throw Error('auth.enabled necesita tls: la cookie de sesión es Secure y solo viaja por HTTPS.');
  const store = createStore(stateFile);
  const triage = createTriage(store, options.triageOptions);
  const collector = createCollector(store, { ...options.collectorOptions, triage });
  const verifier = createVerifier(store, triage, options.verifierOptions);
  const bridge = createBridge(store, {
    ai: options.ai || {},
    // Seudónimos: inventario de seguridad (alias, IP, cuenta) y ficha del navegador (id, hostname).
    assets: () => triage.inventory(),
    servers: () => uiServers(options.inventoryFile || inventoryFile()),
    ...options.bridgeOptions,
    onImport: () => triage.run(),
  });
  const osvDir = path.join(path.dirname(stateFile), 'osv');
  const caseHistory = createCaseHistory(path.join(osvDir, 'case-history.json'));
  // Avisos dormidos: junto a state.json (data/dormidos.json en producción).
  const sleepStore = createSleepStore({ file: path.join(path.dirname(stateFile), 'dormidos.json') });
  const vulns = createVulnService({
    triage,
    dir: osvDir,
    sshBusy: () => !!verifier.status().active,
    sleepStore,
    ...options.vulnOptions,
  });
  // Con auth.enabled: la clave de firma vive junto a state.json (data/session-secret en producción).
  const auth = options.auth?.enabled
    ? createAuth({
        config: options.auth,
        secretFile: path.join(path.dirname(stateFile), 'session-secret'),
        now: options.authNow,
      })
    : null;
  let lastManual = 0,
    lastVulnRefresh = 0;
  const scheme = options.tls ? 'https' : 'http';
  // IA (Codex) activa salvo ai.enabled: false. Notas de la bóveda: solo si existen en este equipo.
  const aiEnabled = options.ai?.enabled !== false;
  const root = options.config?.workspaceRoot || defaultRoot;
  const notesDir = options.notesDir || path.join(root, 'boveda', 'Agente');
  const noteFile = (name) => path.join(notesDir, name);
  const notesAvailable = () => [...notes].every((name) => fs.existsSync(noteFile(name)));
  const handler = (req, res) => {
    const port = req.socket.localPort;
    // Sin allowedHosts explícito: solo bucle local en el puerto de escucha.
    const hosts = new Set(
      (options.allowedHosts || ['127.0.0.1:' + port, 'localhost:' + port]).map((h) =>
        String(h).toLowerCase(),
      ),
    );
    const originAllowed = (origin) => [...hosts].some((h) => origin === scheme + '://' + h);
    const send = (status, value) => {
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(JSON.stringify(value));
    };
    if (!hosts.has(String(req.headers.host).toLowerCase())) return send(403, { error: 'Host no permitido' });
    let route;
    try {
      route = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
    } catch {
      return send(400, { error: 'URL no válida' });
    }
    if (route === '/api/health' && req.method === 'GET')
      return send(200, {
        app: 'observatorio',
        version: 4,
        auth: !!auth,
        ai: aiEnabled,
        notes: notesAvailable(),
      });
    // Inicio de sesión: sin sesión solo quedan libres la página de entrada, sus recursos y el POST
    // de /api/login (y /api/logout, que solo borra la cookie). El resto: 401 en /api/*, /login en páginas.
    const loginPage = route === '/login' || route === '/login.html';
    // Redirecciones relativas: funcionan en la raíz y tras un proxy en una subruta (/observatorio/).
    const up = '../'.repeat(Math.max(0, route.split('/').length - 2));
    if (loginPage && req.method === 'GET' && (!auth || auth.check(req))) {
      res.writeHead(303, { Location: up + './', 'Cache-Control': 'no-store' });
      return res.end();
    }
    const open =
      loginPage ||
      route === '/login.js' ||
      (req.method === 'POST' && (route === '/api/login' || route === '/api/logout'));
    if (auth && !open && !auth.check(req)) {
      if (
        !route.startsWith('/api/') &&
        ['GET', 'HEAD'].includes(req.method) &&
        (route === '/' || route.endsWith('.html'))
      ) {
        res.writeHead(303, { Location: up + 'login', 'Cache-Control': 'no-store' });
        return res.end();
      }
      return send(401, { error: 'Sesión no iniciada o caducada. Vuelve a entrar.' });
    }
    if (route.startsWith('/api/')) {
      if (req.method === 'GET' && route === '/api/triage') {
        const revision = store.revision();
        if (new URL(req.url, 'http://localhost').searchParams.get('revision') === String(revision)) {
          res.writeHead(304, { 'Cache-Control': 'no-store' });
          return res.end();
        }
        return send(200, { ...triage.listing(), revision });
      }
      if (req.method === 'GET' && /^\/api\/evidence\/[a-f0-9]{24}$/.test(route)) {
        const evidence = store.evidence.get(route.split('/').at(-1));
        return evidence ? send(200, evidence) : send(404, { error: 'Evidencia no disponible' });
      }
      if (req.method === 'GET' && route === '/api/inventory')
        return send(200, { assets: triage.inventory() });
      if (req.method === 'GET' && /^\/api\/case\/news-[a-f0-9]{20}$/.test(route)) {
        const id = route.split('/').at(-1),
          entry = triage.listing({ newsId: id, detail: true }).items.find((n) => n.id === id);
        return entry ? send(200, entry) : send(404, { error: 'Caso no encontrado' });
      }
      if (req.method === 'GET' && route === '/api/collector/status') {
        try {
          return send(200, { ...collector.status(), collection: store.read().state.collection });
        } catch {
          return send(500, { error: 'No se pudo leer el estado de recogida.' });
        }
      }
      if (req.method === 'GET' && route === '/api/vulns') {
        const result = vulns.read();
        return send(200, { ...(result || { findings: [], coverage: [], counts: {} }), ...vulns.status() });
      }
      if (req.method === 'GET' && route === '/api/casos') {
        if (req.headers.origin && !originAllowed(req.headers.origin))
          return send(403, { error: 'Origen no permitido' });
        try {
          const now = new Date().toISOString();
          const result = vulns.read();
          const { findings, ...meta } = result || {};
          const state = store.read().state;
          const built = buildCases({
            vulnsResult: result,
            news: triage.listing().history,
            now,
            intel: intel.load(osvDir),
            sources: state.sources || [],
            consultations: state.consultations || [],
            sleeping: sleepStore.active(),
          });
          caseHistory.update(built.cases, now, {
            consultations: state.consultations || [],
            analyses: state.analyses || [],
            complete: { osv: !!result, news: true },
          });
          return send(200, {
            generatedAt: now,
            vulns: { ...meta, ...vulns.status() },
            ...built,
            dormidos: sleepStore.list(),
          });
        } catch (e) {
          console.error('Casos: ' + e.message);
          return send(500, { error: 'No se pudieron preparar los casos.' });
        }
      }
      if (req.method === 'GET' && route === '/api/chat/status') {
        if (!aiEnabled)
          return send(200, { available: false, disabled: true, account: 'Desactivada en este servidor' });
        bridge.status().then(
          (v) => send(200, v),
          () => send(503, { available: false }),
        );
        return;
      }
    }
    if (
      [
        '/api/state',
        '/api/collector/run',
        '/api/chat/send',
        '/api/chat/prompt',
        '/api/chat/restore',
        '/api/triage/run',
        '/api/triage/rules',
        '/api/verification/start',
        '/api/vulns/refresh',
        '/api/vulns/confirm',
        '/api/vulns/test-notification',
        '/api/vulns/criticality',
        '/api/dormidos/dormir',
        '/api/dormidos/despertar',
        '/api/dormidos/renovar',
        '/api/login',
        '/api/logout',
      ].includes(route)
    ) {
      if (req.method === 'GET' && route === '/api/state') {
        try {
          const known = new URL(req.url, 'http://localhost').searchParams.get('revision');
          if (known !== null && Number(known) === store.revision()) {
            res.writeHead(304, { 'Cache-Control': 'no-store' });
            return res.end();
          }
          return send(200, store.read());
        } catch {
          return send(500, { error: 'No se pudo leer el estado; no se sobrescribe.' });
        }
      }
      if (req.method !== 'POST') return send(405, { error: 'Método no permitido' });
      if (
        req.headers['x-observatorio'] !== 'local' ||
        !String(req.headers['content-type']).startsWith('application/json')
      )
        return send(403, { error: 'Solicitud local no válida' });
      if (req.headers.origin && !originAllowed(req.headers.origin))
        return send(403, { error: 'Origen no permitido' });
      let body = '',
        size = 0,
        tooLarge = false;
      // El inicio y cierre de sesión solo necesitan unos bytes; los dormidos, unos KB.
      const small =
        route === '/api/login' || route === '/api/logout' || route.startsWith('/api/dormidos/');
      const limit = route.startsWith('/api/dormidos/') ? 65536 : small ? 4096 : 12e6;
      req.setEncoding('utf8');
      req.on('data', (chunk) => {
        size += Buffer.byteLength(chunk, 'utf8');
        if (size > limit) {
          if (!tooLarge) send(413, { error: small ? 'Solicitud demasiado grande' : 'Máximo 12 MB' });
          tooLarge = true;
          return;
        }
        body += chunk;
      });
      req.on('end', () => {
        if (tooLarge) return;
        let payload;
        try {
          payload = JSON.parse(body);
        } catch {
          return send(400, { error: 'JSON no válido' });
        }
        if (!payload || typeof payload !== 'object' || Array.isArray(payload))
          return send(400, { error: 'Se requiere un objeto JSON.' });
        if (route === '/api/login') {
          if (!auth) return send(404, { error: 'El inicio de sesión no está activado.' });
          auth.login(req, res, payload).catch(() => send(500, { error: 'No se pudo iniciar sesión.' }));
          return;
        }
        if (route === '/api/logout') {
          if (!auth) return send(200, { ok: true });
          return auth.logout(req, res);
        }
        if (route === '/api/triage/run') {
          try {
            const result = triage.run();
            if (Date.now() - lastManual > 60000) {
              lastManual = Date.now();
              collector.run({ force: true }).catch(() => {});
            }
            return send(200, result);
          } catch {
            return send(500, { error: 'No se pudo contrastar con el inventario.' });
          }
        }
        if (route === '/api/triage/rules') {
          if (!Array.isArray(payload.rules) || payload.rules.length > 1000 || !payload.rules.every(validRule))
            return send(400, {
              error:
                'Reglas no válidas: indicar producto admitido, paquete, sistema exacto, CVE, revisiones completas afectadas/corregidas, condiciones, fuente https y fecha. No se admiten comandos.',
            });
          store.update((s) => {
            s.assessmentRules = payload.rules;
          });
          return send(200, triage.run());
        }
        if (route === '/api/verification/start') {
          if (vulns.status().confirming)
            return send(409, {
              error: 'Hay una confirmación de Prioridades en curso. Espera a que termine.',
            });
          try {
            return send(
              202,
              verifier.start(payload.newsId, payload.aliases, payload.mode, {
                component: payload.component,
                components: payload.components,
                missingOnly: payload.missingOnly,
              }),
            );
          } catch (e) {
            return send(400, { error: e.message });
          }
        }
        if (route === '/api/collector/run') {
          if (Date.now() - lastManual < 60000)
            return send(429, { error: 'Espera un minuto antes de otra recogida manual.' });
          lastManual = Date.now();
          collector.run({ force: true }).then(
            (v) => send(200, v),
            (e) => send(500, { error: e.message }),
          );
          return;
        }
        if (route === '/api/vulns/confirm') {
          const aliases = Array.isArray(payload.aliases) ? payload.aliases.map(String) : null;
          try {
            vulns.confirm({ aliases }).catch((e) => console.error('Confirmación: ' + e.message));
          } catch (e) {
            return send(409, { error: e.message });
          }
          return send(202, { started: true });
        }
        if (route === '/api/vulns/refresh') {
          if (Date.now() - lastVulnRefresh < 60000)
            return send(429, { error: 'Espera un minuto antes de otra actualización manual.' });
          lastVulnRefresh = Date.now();
          const force = payload.full === true ? 'full' : true;
          vulns.refresh({ force }).catch((e) => console.error('Vulnerabilidades: ' + e.message));
          return send(202, { started: true, full: force === 'full' });
        }
        if (route === '/api/vulns/test-notification') {
          vulns.testNotification().then(
            (v) => send(200, v),
            (e) => send(500, { error: e.message }),
          );
          return;
        }
        // Dormir, despertar y renovar avisos concretos (findingKey). Ver dormidos.cjs.
        if (route.startsWith('/api/dormidos/')) {
          const key = typeof payload.key === 'string' ? payload.key : '';
          try {
            if (route === '/api/dormidos/dormir') {
              const f = (vulns.read()?.findings || []).find((x) => x.key === key);
              if (!f) return send(404, { error: 'Ese aviso no está entre los actuales.' });
              return send(
                200,
                sleepStore.sleep({
                  key,
                  alias: f.alias,
                  title: osvCaseOf(f).title,
                  reason: payload.reason,
                  mitigation: payload.mitigation,
                  days: payload.days,
                  noMigration: payload.noMigration === true,
                  snapshot: {
                    priority: f.priority,
                    score: f.score,
                    cves: f.cves || [],
                    kev: (f.kev || []).length > 0,
                  },
                }),
              );
            }
            if (route === '/api/dormidos/despertar') return send(200, sleepStore.wake(key, 'manual'));
            return send(200, sleepStore.renew(key, payload.days));
          } catch (e) {
            if (e.status) return send(e.status, { error: e.message });
            console.error('Dormidos: ' + e.message);
            return send(500, { error: 'No se pudo guardar el aviso dormido.' });
          }
        }
        if (route === '/api/vulns/criticality') {
          vulns.setCriticality(String(payload.alias || ''), String(payload.level || '')).then(
            (v) => send(200, { counts: v.counts }),
            (e) => send(400, { error: e.message }),
          );
          return;
        }
        // Copiar al chat y pegar la respuesta funcionan aunque la IA automática esté desactivada:
        // es el flujo manual del servidor. Lo que sale va seudonimizado; lo que vuelve, restaurado.
        if (route === '/api/chat/prompt') {
          try {
            return send(200, { text: bridge.prompt(String(payload.consultationId || '')) });
          } catch (e) {
            return send(400, { error: e.message });
          }
        }
        if (route === '/api/chat/restore') {
          if (!payload.response || typeof payload.response !== 'object')
            return send(400, { error: 'Respuesta no válida.' });
          try {
            return send(200, { response: bridge.restore(payload.response) });
          } catch (e) {
            return send(400, { error: e.message });
          }
        }
        if (route === '/api/chat/send') {
          if (!aiEnabled) return send(409, { error: 'La IA está desactivada en este servidor.' });
          bridge.send(payload.consultationId).then(
            (v) => send(200, v),
            (e) => send(400, { error: e.message }),
          );
          return;
        }
        if (!validState(payload.state) || !Number.isSafeInteger(payload.revision))
          return send(400, { error: 'Formato no válido' });
        try {
          const current = store.read().state;
          for (const key of [
            'news',
            'triage',
            'verificationJobs',
            'securityInventory',
            'inventoryEvidence',
          ]) {
            if (current[key] !== undefined) payload.state[key] = current[key];
            else delete payload.state[key];
          }
          const r = store.save(payload.state, payload.revision);
          return send(200, { revision: r.revision });
        } catch (e) {
          return send(e.code === 'CONFLICT' ? 409 : 500, {
            error: e.code === 'CONFLICT' ? e.message : 'No se pudo guardar el estado',
          });
        }
      });
      return;
    }
    if (!['GET', 'HEAD'].includes(req.method)) return send(405, { error: 'Método no permitido' });
    let file, type;
    if (files.has(route)) {
      const row = files.get(route);
      // /inventory.js se sirve desde data/inventory.js (real, fuera de git) o, si no existe, desde el ejemplo.
      file =
        route === '/inventory.js' ? options.inventoryFile || inventoryFile() : path.join(__dirname, row[0]);
      type = row[1];
    } else if (route.startsWith('/boveda/Agente/') && notes.has(route.split('/').at(-1))) {
      file = noteFile(route.split('/').at(-1));
      type = 'text/plain; charset=utf-8';
    } else return send(404, { error: 'No encontrado' });
    fs.readFile(file, (err, data) => {
      if (err)
        return send(err.code === 'ENOENT' ? 404 : 500, {
          error: err.code === 'ENOENT' ? 'No encontrado' : 'Archivo no disponible',
        });
      res.writeHead(200, {
        'Content-Type': type,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy':
          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      });
      res.end(req.method === 'HEAD' ? undefined : data);
    });
  };
  const server = options.tls
    ? https.createServer({ cert: options.tls.cert, key: options.tls.key }, handler)
    : http.createServer(handler);
  server.observatorio = { store, collector, bridge, triage, verifier, vulns };
  const scheduler =
    options.config &&
    createScheduler({
      config: options.config,
      verifier,
      busy: () => !!verifier.status().active || !!vulns.status().confirming,
      aliases: () => remoteAliases(options.config, triage, ipExcluded),
      file: path.join(path.dirname(stateFile), 'schedule.json'),
    });
  server.on('close', () => {
    scheduler?.stop();
    collector.stop();
    bridge.stop();
    vulns.stop();
  });
  if (options.background)
    server.on('listening', () => {
      triage.run();
      store.update((s) => {
        for (const job of s.verificationJobs || [])
          if (job.status === 'running') {
            job.status = 'interrupted';
            job.finishedAt = new Date().toISOString();
          }
      });
      collector.start();
      if (aiEnabled) bridge.start();
      vulns.start();
      scheduler?.start();
    });
  return server;
}
// Lee certificado y clave (rutas de config.tls). Devuelve null si no hay TLS; falla con un mensaje claro.
function readTls(tls) {
  if (!tls) return null;
  const out = {};
  for (const name of ['cert', 'key']) {
    try {
      out[name] = fs.readFileSync(tls[name], 'utf8');
    } catch (e) {
      throw Error('No se puede leer tls.' + name + ' (' + tls[name] + '): ' + (e.code || e.message));
    }
  }
  return out;
}
if (require.main === module) {
  const config = require('./config.cjs').loadConfig();
  const { host, port } = config.listen;
  let tls;
  try {
    tls = readTls(config.tls);
  } catch (e) {
    console.error('No se pudo iniciar: ' + e.message);
    process.exit(1);
  }
  let server;
  try {
    server = createServer(undefined, {
      background: true,
      tls,
      allowedHosts: config.allowedHosts,
      auth: config.auth,
      ai: config.ai,
      config,
    });
  } catch (e) {
    console.error('No se pudo iniciar: ' + e.message);
    process.exit(1);
  }
  server.listen(port, host, () =>
    console.log('Local: ' + (tls ? 'https' : 'http') + '://' + host + ':' + port),
  );
  server.on('error', (e) => {
    console.error('No se pudo iniciar: ' + e.message);
    process.exitCode = 1;
  });
}
module.exports = { createServer, validState, viewScripts, readTls };
