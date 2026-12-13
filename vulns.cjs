'use strict';
// Servicio de vulnerabilidades: sincroniza OSV, KEV y EPSS, cruza con el inventario, prioriza,
// guarda el resultado en data/osv/result.json y avisa de los hallazgos nuevos.
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const osv = require('./osv.cjs'),
  intel = require('./intel.cjs');
const { prioritize, LEVELS } = require('./priority.cjs');
const { createNotifier } = require('./notify.cjs');
const { notifySleep } = require('./dormidos.cjs');
const { loadConfig } = require('./config.cjs');
const sshRunner = require('./ssh-runner.cjs');
const confirmation = require('./confirm.cjs');
const { readFailure } = require('./read-failures.cjs');
const { readStateJson, isObject } = require('./state-json.cjs');
const { promisify } = require('node:util');
const execute = promisify(require('node:child_process').execFile);

// Estado de confirmación de un hallazgo:
//   confirmed   comprobado en el servidor: afecta (es lo único que avisa)
//   dismissed   comprobado en el servidor: no afecta (actualizado, desinstalado, KernelCare…)
//   unconfirmed comprobado, pero el resultado no es concluyente: revisar a mano
//   pending     todavía no se ha comprobado (o cambió el aviso desde la última comprobación)
// Un sistema sin soporte (eol) se da por confirmado: sale de /etc/os-release del propio servidor.
function attachConfirmation(f, confirmations) {
  if (f.type === 'eol')
    return {
      ...f,
      confirmation: {
        status: 'confirmed',
        reason: 'Sistema sin soporte según /etc/os-release del servidor.',
      },
    };
  const entry = confirmations[f.alias];
  const saved = entry?.results?.[f.key];
  if (saved && saved.signature === confirmation.signatureOf(f))
    return {
      ...f,
      confirmation: {
        status: saved.status,
        reason: saved.reason,
        checkedAt: entry.checkedAt,
        kernelPatched: !!saved.kernelPatched,
        packages: (saved.packages || []).slice(0, 30),
      },
    };
  return {
    ...f,
    confirmation: {
      status: 'pending',
      reason: saved
        ? 'El aviso cambió desde la última comprobación.'
        : 'Aún no se ha comprobado en el servidor.',
      lastError: entry?.error || null,
    },
  };
}

// Un núcleo antiguo puede acumular más de mil CVE: el panel muestra los más relevantes y el total.
function trim(f) {
  const kevSet = new Set((f.kev || []).map((k) => k.cve));
  const cves = [...(f.cves || [])].sort(
    (a, b) => Number(kevSet.has(b)) - Number(kevSet.has(a)) || b.localeCompare(a),
  );
  const rank = { critical: 4, important: 3, high: 3, moderate: 2, medium: 2, low: 1 };
  const advisories = [...(f.advisories || [])].sort(
    (a, b) =>
      (rank[b.label] || 0) - (rank[a.label] || 0) || String(b.published).localeCompare(String(a.published)),
  );
  return {
    ...f,
    cves: cves.slice(0, 40),
    cveCount: cves.length,
    advisories: advisories.slice(0, 25),
    advisoryCount: advisories.length,
  };
}

function createVulnService({
  triage,
  dir,
  configFile = path.join(__dirname, 'config.local.json'),
  fetcher,
  notifierOptions = {},
  checkEveryMs = 3600e3,
  inventoryCheckMs = 5 * 60e3,
  exec,
  powershell,
  executor,
  runQuery,
  sshExec,
  sshBusy = () => false,
  autoConfirmEveryMs = 12 * 3600e3,
  sleepStore = null,
}) {
  const resultFile = path.join(dir, 'result.json');
  const confirmFile = path.join(dir, 'confirmations.json');
  let running = null,
    timers = [],
    lastInventory = null,
    confirming = null,
    progress = null;
  const config = () => loadConfig(configFile);
  const inventorySignature = (assets) =>
    crypto
      .createHash('sha256')
      .update(JSON.stringify(assets.map((a) => [a.alias, a.checkedAt, a.lastFullAt, a.componentCheckedAt])))
      .digest('hex');

  function read() {
    try {
      return JSON.parse(fs.readFileSync(resultFile, 'utf8'));
    } catch {
      return null;
    }
  }
  const writeJson = (file, value) => {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(file + '.tmp', JSON.stringify(value));
    fs.renameSync(file + '.tmp', file);
  };
  const write = (result) => writeJson(resultFile, result);
  // Veredictos por servidor. Si el archivo está dañado se conserva como .danado (la siguiente
  // confirmación lo sobrescribe con lo nuevo) y los hallazgos quedan «pendientes»: nunca avisan ni
  // se descartan sin una comprobación válida.
  function readConfirmations() {
    return readStateJson(confirmFile, {
      fallback: () => ({}),
      valid: (v) => isObject(v) && Object.values(v).every(isObject),
      label: 'El registro de confirmaciones (confirmations.json)',
      action:
        'Los hallazgos quedan pendientes hasta la siguiente confirmación; los veredictos anteriores pueden recuperarse de la copia.',
    }).value;
  }

  // Cruce y prioridad con los datos ya descargados (rápido, sin red).
  function evaluate(assets, cfg = config()) {
    const { findings, coverage } = osv.evaluate(dir, assets);
    const data = intel.load(dir);
    const confirmations = readConfirmations();
    const prioritized = findings
      .map((f) => prioritize(f, { asset: assets.find((a) => a.alias === f.alias), intel: data, config: cfg }))
      .map((f) => attachConfirmation(f, confirmations))
      .sort((a, b) => LEVELS.indexOf(b.priority) - LEVELS.indexOf(a.priority) || b.score - a.score);
    return { prioritized, coverage, intel: data, cves: new Set(findings.flatMap((f) => f.cves)) };
  }

  async function refresh({ force = false, network = true } = {}) {
    if (running) return running;
    running = (async () => {
      const cfg = config();
      const assets = triage.inventory();
      const previous = read();
      const sync = { osv: [], intel: [] };
      if (network) sync.osv = await osv.sync(dir, assets, { force, fetcher });
      let evaluation = evaluate(assets, cfg);
      if (network) {
        sync.intel = await intel.sync(dir, evaluation.cves, { force: !!force, fetcher });
        evaluation = evaluate(assets, cfg);
      }
      lastInventory = inventorySignature(assets);
      const notifier = createNotifier({ dir, config: cfg, ...notifierOptions });
      // Solo avisa de lo comprobado en el servidor: nunca de un hallazgo pendiente o descartado.
      // Con avisos dormidos (dormidos.cjs): lo dormido no se avisa; sí al despertar y antes de caducar.
      const notification = sleepStore
        ? await notifySleep({ store: sleepStore, notifier, findings: evaluation.prioritized })
        : await notifier.run(evaluation.prioritized.filter((f) => f.confirmation.status === 'confirmed'));
      const confirmationCounts = {};
      for (const f of evaluation.prioritized)
        confirmationCounts[f.confirmation.status] = (confirmationCounts[f.confirmation.status] || 0) + 1;
      const result = {
        generatedAt: new Date().toISOString(),
        inventoryAt:
          assets
            .map((a) => a.checkedAt)
            .sort()
            .at(-1) || null,
        sync: network ? { at: new Date().toISOString(), ...sync } : previous?.sync || null,
        intel: {
          kevAt: evaluation.intel.kevAt,
          kevEntries: Object.keys(evaluation.intel.kev || {}).length,
          epssAt: evaluation.intel.epssAt,
          epssDate: evaluation.intel.epssDate,
        },
        coverage: evaluation.coverage,
        // Recuento por prioridad de lo confirmado; confirmationCounts dice cuánto queda por comprobar.
        counts: Object.fromEntries(
          LEVELS.map((l) => [
            l,
            evaluation.prioritized.filter((f) => f.priority === l && f.confirmation.status === 'confirmed')
              .length,
          ]),
        ),
        confirmationCounts,
        confirmations: Object.fromEntries(
          Object.entries(readConfirmations()).map(([alias, e]) => [
            alias,
            { checkedAt: e.checkedAt, error: e.error },
          ]),
        ),
        notification:
          notification.due || notification.recovered ? notification : previous?.notification || null,
        findings: evaluation.prioritized.map(trim),
      };
      write(result);
      return result;
    })().finally(() => {
      running = null;
    });
    return running;
  }

  // Confirmación en servidor: lanza lookup-queries/confirmar.sh (solo lectura, huella verificada por
  // verify-readonly.ps1) en cada servidor con hallazgos y guarda el veredicto de cada uno.
  // Las comprobaciones previas lanzan el error al momento (la API responde 409); el trabajo sigue en segundo plano.
  function confirm({ aliases = null } = {}) {
    if (confirming) return confirming;
    if (sshBusy()) throw Error('Hay una revisión SSH en curso. Espera a que termine.');
    const cfg = config();
    const assets = triage.inventory();
    const { prioritized } = evaluate(assets, cfg);
    const byAlias = new Map();
    for (const f of prioritized)
      if ((!aliases || aliases.includes(f.alias)) && confirmation.checksOf(f).length)
        byAlias.set(f.alias, [...(byAlias.get(f.alias) || []), f]);
    const targets = [...byAlias.keys()].sort();
    if (!targets.length) throw Error('No hay hallazgos que confirmar.');
    progress = {
      startedAt: new Date().toISOString(),
      total: targets.length,
      done: [],
      failed: [],
      current: [],
    };
    const viaNode =
      require('./verification.cjs').chooseExecutor({ executor, exec, powershell, runQuery }, cfg) === 'node';
    confirming = (async () => {
      const workDir = path.join(dir, 'confirm');
      if (!viaNode) fs.mkdirSync(workDir, { recursive: true });
      let next = 0;
      const worker = async () => {
        while (next < targets.length) {
          const alias = targets[next++];
          progress.current.push(alias);
          const data = confirmation.buildData(byAlias.get(alias));
          const dataFile = path.join(workDir, alias.replace(/[^A-Za-z0-9.-]/g, '_') + '.txt');
          let entry;
          try {
            let raw;
            if (viaNode) {
              // Los datos van como lista: el ejecutor los valida con el mismo patrón y no usa archivos.
              raw = await (runQuery || sshRunner.runQuery)(
                { alias, mode: 'confirm', data: data.lines },
                { config: cfg, exec: sshExec },
              );
            } else {
              fs.writeFileSync(dataFile, data.lines.join('\n') + '\n');
              const args = [
                '-NoProfile',
                '-NonInteractive',
                '-File',
                path.join(__dirname, 'verify-readonly.ps1'),
              ];
              args.push('-Mode', 'confirm', '-DataFile', dataFile, '-Alias', alias);
              const { stdout } = await (exec || execute)(
                powershell || require('./verification.cjs').powershellPath(),
                args,
                {
                  windowsHide: true,
                  timeout: 170000, // el script admite hasta 150 s en modo confirmación
                  maxBuffer: 4e6,
                },
              );
              raw = JSON.parse(stdout.replace(/^﻿/, ''));
            }
            if (raw.alias !== alias || typeof raw.body !== 'string') throw Error('Respuesta incorrecta.');
            // Igual que el inventario: la lectura debe venir de la cuenta de inventario, nunca de root.
            const user = String(cfg.sshUser).replace(/[^A-Za-z0-9_.-]/g, '');
            if (!new RegExp('uid=\\d+\\(' + user + '\\)').test(raw.body) || /uid=0\b/.test(raw.body))
              throw Error('Identidad incorrecta en la respuesta.');
            const parsed = confirmation.parse(raw.body);
            const results = {};
            for (const f of byAlias.get(alias)) {
              const v = confirmation.judge(f, data, parsed);
              results[f.key] = { ...v, signature: confirmation.signatureOf(f) };
            }
            entry = { checkedAt: parsed.checkedAt || raw.checkedAt, results };
            progress.done.push(alias);
          } catch (e) {
            const failure =
              e.stderr !== undefined || e.code ? readFailure(e) : { code: 'unknown', reason: e.message };
            entry = {
              ...(readConfirmations()[alias] || {}),
              error: { at: new Date().toISOString(), code: failure.code, reason: failure.reason },
            };
            progress.failed.push(alias);
          } finally {
            progress.current = progress.current.filter((a) => a !== alias);
            fs.rmSync(dataFile, { force: true });
          }
          const all = readConfirmations();
          all[alias] = entry;
          writeJson(confirmFile, all);
        }
      };
      const concurrency = Math.max(1, Math.min(3, Number(cfg.maxConcurrentSessions) || 3));
      await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, worker));
      progress.finishedAt = new Date().toISOString();
      await (running || Promise.resolve());
      return refresh({ network: false });
    })().finally(() => {
      confirming = null;
    });
    return confirming;
  }

  // Tras cada pasada, confirma sola los servidores con hallazgos pendientes, como mucho cada 12 h por
  // servidor (también tras un error, para no insistir contra un servidor caído). Solo con
  // confirmation.auto === true: cualquier otro valor la deja desactivada.
  function autoConfirm() {
    const cfg = config();
    if (cfg.confirmation?.auto !== true || confirming || sshBusy()) return;
    const result = read();
    const saved = readConfirmations();
    const stale = (alias) => {
      const e = saved[alias];
      const last = Math.max(Date.parse(e?.checkedAt || 0) || 0, Date.parse(e?.error?.at || 0) || 0);
      return Date.now() - last > autoConfirmEveryMs;
    };
    const aliases = [
      ...new Set(
        (result?.findings || [])
          .filter((f) => f.confirmation?.status === 'pending' && stale(f.alias))
          .map((f) => f.alias),
      ),
    ];
    if (aliases.length) confirm({ aliases }).catch((e) => console.error('Confirmación: ' + e.message));
  }

  function start() {
    const tick = () =>
      refresh()
        .then(autoConfirm)
        .catch((e) => console.error('Vulnerabilidades: ' + e.message));
    // Primera pasada poco después de arrancar; luego cada hora (cada módulo decide si descarga).
    timers.push(setTimeout(tick, 30000), setInterval(tick, checkEveryMs));
    // Si cambia el inventario (revisión SSH completada), se recalcula sin descargar.
    timers.push(
      setInterval(() => {
        try {
          if (running || !lastInventory) return;
          if (inventorySignature(triage.inventory()) !== lastInventory)
            refresh({ network: false })
              .then(autoConfirm)
              .catch((e) => console.error('Vulnerabilidades: ' + e.message));
        } catch {}
      }, inventoryCheckMs),
    );
    for (const t of timers) t.unref?.();
  }
  function stop() {
    for (const t of timers) clearTimeout(t), clearInterval(t);
    timers = [];
  }

  async function testNotification() {
    const cfg = config();
    const notifier = createNotifier({
      dir: path.join(dir, 'test-notification'),
      passwordFile: path.join(dir, '..', 'smtp-password.dpapi'),
      config: cfg,
      ...notifierOptions,
    });
    fs.rmSync(path.join(dir, 'test-notification'), { recursive: true, force: true });
    return notifier
      .run([
        {
          key: 'prueba|' + Date.now(),
          alias: 'Prueba',
          type: 'package',
          group: 'aviso de prueba',
          priority: 'crítica',
          score: 100,
          packages: [],
          reasons: ['Esto es una prueba de los avisos de Observatorio. No hay ningún hallazgo real.'],
        },
      ])
      .finally(() => fs.rmSync(path.join(dir, 'test-notification'), { recursive: true, force: true }));
  }

  // Criticidad declarada por servidor (alta | media | baja), guardada en config.local.json.
  function setCriticality(alias, level, assets = triage.inventory()) {
    if (!assets.some((a) => a.alias === alias)) throw Error('Servidor desconocido.');
    if (!['alta', 'media', 'baja'].includes(level)) throw Error('Criticidad no válida.');
    const raw = JSON.parse(fs.readFileSync(configFile, 'utf8').replace(/^﻿/, ''));
    raw.criticality = { ...(raw.criticality || {}), [alias]: level };
    fs.writeFileSync(configFile + '.tmp', JSON.stringify(raw, null, 2) + '\n');
    fs.renameSync(configFile + '.tmp', configFile);
    return refresh({ network: false });
  }

  return {
    refresh,
    read,
    start,
    stop,
    confirm,
    autoConfirm,
    testNotification,
    setCriticality,
    status: () => ({ running: !!running, confirming: !!confirming, confirmProgress: progress }),
  };
}

module.exports = { createVulnService };
