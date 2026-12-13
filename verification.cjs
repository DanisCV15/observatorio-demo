'use strict';
const path = require('node:path'),
  fs = require('node:fs'),
  { execFile } = require('node:child_process'),
  { promisify } = require('node:util'),
  { randomUUID } = require('node:crypto');
const execute = promisify(execFile);
const { forProducts } = require('./review-profiles.cjs'),
  { mergePartial } = require('./partial-snapshot.cjs');
const { capability, mergeSpecific } = require('./targeted-lookups.cjs');
const { readFailure } = require('./read-failures.cjs');
const { loadConfig, ipExcluded } = require('./config.cjs');
const sshRunner = require('./ssh-runner.cjs');
// ¿Con qué ejecutor se lee? runQuery inyectado: Node. executor explícito: ese. exec o powershell
// inyectados (solo los usa el .ps1): .ps1. Si no, ssh.executor de la configuración (por defecto «node»).
function chooseExecutor({ executor, exec, powershell, runQuery }, config) {
  if (runQuery) return 'node';
  if (executor) return executor;
  if (exec || powershell) return 'powershell';
  return (config?.ssh?.executor ?? (process.platform === 'win32' ? 'powershell' : 'node')) === 'powershell'
    ? 'powershell'
    : 'node';
}
// verify-readonly.ps1 necesita PowerShell 7 (ProcessStartInfo.ArgumentList). Se prefiere la
// instalación del sistema, que no cambia de ruta con las actualizaciones de Codex.
function powershellPath() {
  if (process.env.OBSERVATORIO_PWSH) return process.env.OBSERVATORIO_PWSH;
  const system = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'PowerShell', '7', 'pwsh.exe');
  if (fs.existsSync(system)) return system;
  try {
    const p = JSON.parse(
      fs.readFileSync(path.join(__dirname, 'data/launcher-runtime.json'), 'utf8'),
    ).powershellPath;
    if (typeof p === 'string' && fs.existsSync(p) && path.basename(p).toLowerCase() === 'pwsh.exe') return p;
  } catch {}
  return 'pwsh.exe';
}
function parseSnapshot(result, previous) {
  const parts = result.body.split(/^=== ([^\r\n=]+) ===\r?\n/m),
    s = {};
  for (let i = 1; i < parts.length; i += 2) s[parts[i]] = parts[i + 1].trim();
  if (
    !s.IDENTIDAD ||
    !/^uid=\d+\(inventario_ro\)/m.test(s.IDENTIDAD) ||
    /^uid=0\b/m.test(s.IDENTIDAD) ||
    !s['PAQUETES SEGURIDAD'] ||
    !Object.hasOwn(s, 'COMPONENTES PANEL')
  )
    throw Error('Identidad o evidencia incompleta.');
  const packages = [
    ...new Map(
      (s['PAQUETES SEGURIDAD'] + '\n' + s['COMPONENTES PANEL'])
        .split(/\r?\n/)
        .map((l) => l.split('\t'))
        .filter((p) => p.length >= 3 && /^[a-zA-Z0-9][a-zA-Z0-9+_.:-]*$/.test(p[0]))
        // Campos añadidos al final de la línea: epoch=N (rpm) y source=nombre (dpkg).
        .map(([name, version, architecture, , extra = '']) => {
          const p = { name, version, architecture };
          const epoch = extra.match(/^epoch=(\d+)$/)?.[1];
          const source = extra.match(/^source=([a-z0-9][a-z0-9+.-]*)$/)?.[1];
          if (epoch !== undefined) p.epoch = epoch;
          if (source) p.source = source;
          return [name + '|' + architecture, p];
        }),
    ).values(),
  ];
  if (!packages.length) throw Error('No hay paquetes verificables.');
  const lines = s.IDENTIDAD.split(/\r?\n/),
    at = lines.findIndex((l) => l.startsWith('uid='));
  // Un servidor recién dado de alta (tools/anadir-servidor.cjs) aún no tiene nombre: la primera
  // revisión lo toma del propio servidor, cuya identidad ya garantiza la huella de known_hosts.
  if (!lines[at + 1] || (previous.hostname && lines[at + 1] !== previous.hostname))
    throw Error('La identidad del servidor cambió; requiere revisión.');
  const service = (l) =>
    l
      .split(/\r?\n/)
      .map((l) => l.trim().split(/\s+/))
      .filter((p) => p[0]?.endsWith('.service'))
      .map(([unit, load, active, sub]) => ({ unit, load, active, sub }));
  const activeServices = service(s['SERVICIOS ACTIVOS'] || '');
  const listeners = (s.ESCUCHAS || '')
    .split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => ['tcp', 'udp'].includes(p[0]) && p.length >= 6)
    .map((p) => ({
      protocol: p[0],
      state: p[1],
      local: p[4],
      port: Number(p[4].match(/:(\d+)$/)?.[1]) || null,
      scope: /^(?:0\.0\.0\.0|\[::\]|\*):/.test(p[4])
        ? 'wildcard'
        : /^(?:127\.|\[::1\])/.test(p[4])
          ? 'loopback'
          : 'specific-interface',
    }));
  let kind = 'blocks';
  const disks = [];
  for (const line of (s['DISPONIBILIDAD DISCO'] || '').split(/\r?\n/)) {
    if (/Filesystem|S\.ficheros/.test(line)) {
      kind = /Inodes|Nodos-i/.test(line) ? 'inodes' : 'blocks';
      continue;
    }
    const p = line.trim().split(/\s+/);
    if (p.length >= 6 && /^\d+%$/.test(p[4]))
      disks.push({
        kind,
        device: p[0],
        total: p[1],
        used: p[2],
        available: p[3],
        percent: Number(p[4].slice(0, -1)),
        mount: p.slice(5).join(' '),
      });
  }
  const failedUnits = (s['UNIDADES FALLIDAS'] || '')
    .split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/)[0])
    .filter((l) => /\.(service|socket)$/.test(l));
  return {
    ...previous,
    checkedAt: result.checkedAt,
    serverUtc: lines[0],
    identity: lines[at],
    hostname: previous.hostname || lines[at + 1],
    runningKernel: lines[at + 2],
    os: s.IDENTIDAD.match(/^PRETTY_NAME="?([^"\r\n]+)/m)?.[1] || previous.os,
    packages,
    panel: (s.PANELES || '').split(/\r?\n/).filter(Boolean),
    activeServices,
    activePhp: activeServices.filter((x) => /php.*fpm/i.test(x.unit)),
    securityServices: activeServices.filter((x) =>
      /firewall|nftables|iptables|fail2ban|audit|imunify|wazuh|clam|cphulk|ssh|kcare|kernelcare/i.test(
        x.unit,
      ),
    ),
    phpRuntimes: packages.filter((p) =>
      /^(?:(?:plesk|alt)-php\d\d|ea-php\d\d-php(?:-cli|-fpm)?|php\d*(?:\.\d+)?(?:-cli|-fpm)?)$/.test(p.name),
    ),
    corePackages: packages.filter((p) =>
      /^(?:sw-nginx|nginx|ea-nginx|sw-cp-server|sw-engine|httpd|apache2|mod_http2|ea-apache24|openssh-server|openssl|sudo)(?::[^ ]+)?$/.test(
        p.name,
      ),
    ),
    failedUnits,
    listeners,
    disks,
    rebootMarker: (s['INDICADOR REINICIO'] || '').includes('=present'),
    sshConfigPartial: s['SSH CONFIG PARCIAL'] || '',
    webConfigPartial: s['WEB CONFIG PARCIAL'] || '',
    evidence: {
      origin: 'Botón de verificación SSH de Observatorio',
      readOnly: true,
      limited: result.limited,
    },
    limitations: previous.limitations,
    observations: [
      ...failedUnits.map((unit) => ({
        kind: 'failed-service',
        text: 'Unidad fallida pendiente de revisión: ' + unit,
      })),
      ...disks
        .filter((d) => d.percent >= 80)
        .map((d) => ({
          kind: 'disk',
          text: 'Ocupación de ' + d.mount + ' (' + d.kind + '): ' + d.percent + ' %.',
        })),
      ...((s['INDICADOR REINICIO'] || '').includes('=present')
        ? [{ kind: 'reboot-marker', text: 'Indicador reboot-required presente; no se ha reiniciado.' }]
        : []),
    ],
  };
}
function packageDiff(before, after) {
  const old = new Map(before.packages.map((p) => [p.name + '|' + p.architecture, p.version])),
    current = new Map(after.packages.map((p) => [p.name + '|' + p.architecture, p.version]));
  return [...new Set([...old.keys(), ...current.keys()])]
    .filter((k) => old.get(k) !== current.get(k))
    .map((k) => ({ package: k, previous: old.get(k) || null, current: current.get(k) || null }));
}
function createVerifier(store, triage, options = {}) {
  const { config = loadConfig(), sshExec, runQuery = sshRunner.runQuery } = options;
  const executor = chooseExecutor(options, config);
  const exec = options.exec || execute;
  const powershell = options.powershell || (executor === 'powershell' ? powershellPath() : undefined);
  let active = null;
  // El alcance acordado fija un máximo de tres conexiones simultáneas; la configuración solo puede bajarlo.
  const concurrency = Math.max(1, Math.min(3, Number(config.maxConcurrentSessions) || 3));
  async function work(id, newsId, targets, mode, plans, specificPlan) {
    let index = 0;
    const worker = async () => {
      while (index < targets.length) {
        const target = targets[index++];
        const tasks = mode === 'specific' ? specificPlan.byAlias[target.alias] : [null];
        for (const task of tasks) {
          const previous = store.read().state.securityInventory?.[target.alias] || target;
          try {
            let raw;
            if (executor === 'node') {
              raw = await runQuery(
                {
                  alias: previous.alias,
                  mode: task ? 'specific' : mode === 'partial' ? 'partial' : 'full',
                  profiles: mode === 'partial' ? plans[previous.alias] : [],
                  lookup: task ? task.id : '',
                },
                { config, exec: sshExec },
              );
            } else {
              const args = [
                '-NoProfile',
                '-NonInteractive',
                '-File',
                path.join(__dirname, 'verify-readonly.ps1'),
              ];
              if (mode === 'partial')
                args.push('-Mode', 'partial', '-Profiles', plans[previous.alias].join(','));
              if (task) args.push('-Mode', 'specific', '-Lookup', task.id);
              args.push('-Alias', previous.alias);
              const { stdout } = await exec(powershell, args, {
                windowsHide: true,
                timeout: 105000,
                maxBuffer: 4e6,
              });
              raw = JSON.parse(stdout.replace(/^\uFEFF/, ''));
            }
            if (raw.alias !== previous.alias || !Number.isFinite(Date.parse(raw.checkedAt)))
              throw Error('Respuesta incorrecta');
            const concrete = task ? mergeSpecific(raw, previous, task.id) : null;
            const fresh = concrete
                ? concrete.fresh
                : mode === 'partial'
                  ? mergePartial(raw, previous, plans[previous.alias])
                  : { ...parseSnapshot(raw, previous), componentCheckedAt: {}, lastFullAt: raw.checkedAt },
              changes = packageDiff(previous, fresh);
            store.update((s) => {
              s.securityInventory = s.securityInventory || {};
              s.securityInventory[previous.alias] = fresh;
              const job = s.verificationJobs.find((j) => j.id === id);
              job.results.push({
                alias: previous.alias,
                component: task?.component,
                ok: true,
                checkedAt: raw.checkedAt,
                reviewType: mode,
                profiles: plans[previous.alias] || [],
                found: concrete?.found,
                data: concrete?.summary,
                changes,
              });
            });
          } catch (error) {
            const failure = readFailure(error);
            store.update((s) =>
              s.verificationJobs
                .find((j) => j.id === id)
                .results.push({
                  alias: previous.alias,
                  component: task?.component,
                  ok: false,
                  checkedAt: new Date().toISOString(),
                  failure,
                  error: failure.reason,
                }),
            );
          }
        }
      }
    };
    try {
      await Promise.all(Array.from({ length: concurrency }, worker));
      triage.run();
      store.update((s) => {
        const job = s.verificationJobs.find((j) => j.id === id);
        job.status = job.results.every((r) => r.ok)
          ? job.results.some((r) => r.found === false)
            ? 'needs_info'
            : 'completed'
          : 'partial';
        job.finishedAt = new Date().toISOString();
        for (const n of s.news.filter(
          (n) =>
            n.id === newsId ||
            (mode === 'partial' &&
              job.newsIds.includes(n.id) &&
              n.comparison.matches.some((m) => targets.some((t) => t.alias === m.alias))),
        )) {
          n.events.push({
            at: job.finishedAt,
            type: 'verification',
            status: n.comparison.status,
            summary: `Revisión SSH ${mode === 'specific' ? 'concreta' : mode === 'partial' ? 'parcial' : 'completa'}: ${job.results.filter((r) => r.ok).length}/${job.totalTasks || targets.length} ${mode === 'specific' ? 'consultas' : 'equipos'} leídos. Las versiones corregidas requieren confirmar su carga efectiva.`,
            jobId: id,
          });
          n.lastVerification = id;
        }
      });
    } finally {
      active = null;
    }
  }
  function start(newsId, selectedAliases, requestedMode, specificRequest) {
    if (active) throw Error('Ya hay una revisión SSH en curso. Espera a que termine.');
    triage.run();
    const s = store.read().state,
      n = newsId ? s.news.find((n) => n.id === newsId) : null;
    if (newsId && !n?.retainedForMatch) throw Error('No hay una coincidencia guardada para revisar.');
    const mode = requestedMode || (newsId ? 'partial' : 'full');
    if (!['full', 'partial', 'specific'].includes(mode)) throw Error('Tipo de revisión no válido.');
    const remote = triage
      .inventory()
      .filter((a) => a.account === config.sshUser && !ipExcluded(config, a.ip));
    let aliases;
    if (selectedAliases !== undefined) {
      if (
        !Array.isArray(selectedAliases) ||
        !selectedAliases.length ||
        selectedAliases.length > remote.length ||
        selectedAliases.some((alias) => typeof alias !== 'string' || !remote.some((a) => a.alias === alias))
      )
        throw Error(`Selecciona entre uno y ${remote.length} servidores remotos autorizados.`);
      aliases = new Set(selectedAliases);
    } else {
      if (!n) throw Error('Selecciona los servidores que quieres revisar.');
      aliases = new Set(n.comparison.matches.map((m) => m.alias));
    }
    const plans = {},
      cases =
        mode === 'partial'
          ? (n ? [n] : s.news.filter((n) => n.retainedForMatch)).filter(
              (c) =>
                !['informational', 'unknown-products', 'windows'].includes(c.comparison?.versionReview?.kind),
            )
          : [];
    for (const a of remote)
      plans[a.alias] = forProducts([
        ...new Set(
          cases.flatMap(
            (c) =>
              c.comparison?.matches
                ?.filter(
                  (m) => m.alias === a.alias && !['not_applicable', 'informational'].includes(m.status),
                )
                .flatMap((m) => m.products) || [],
          ),
        ),
      ]);
    const targets = remote.filter((a) => aliases.has(a.alias));
    if (!targets.length) throw Error('No hay servidores remotos autorizados relacionados.');
    if (mode === 'partial' && targets.some((a) => !plans[a.alias].length))
      throw Error(
        'La revisión parcial requiere coincidencias con un perfil de lectura disponible para cada servidor seleccionado.',
      );
    let specificPlan = null,
      components = [];
    if (mode === 'specific') {
      const batch = specificRequest?.components !== undefined,
        input = batch ? specificRequest.components : [specificRequest?.component];
      if (
        !n ||
        !Array.isArray(input) ||
        !input.length ||
        input.length > 100 ||
        input.some((c) => typeof c !== 'string' || !c.trim() || c.length > 200)
      )
        throw Error('Selecciona entre uno y 100 datos pendientes de este caso.');
      components = [...new Set(input)];
      const covered = new Set(),
        byAlias = {};
      for (const target of targets) {
        byAlias[target.alias] = [];
        for (const component of components) {
          const check = n.comparison?.versionReview?.results
            ?.find((r) => r.alias === target.alias)
            ?.checks?.find((c) => c.component === component && c.status === 'needs_info');
          const plan = check ? capability(check) : null;
          if (!plan?.id) {
            if (batch) continue;
            throw Error(
              'El dato no tiene una lectura segura disponible o ya no está pendiente en ' +
                target.alias +
                '.',
            );
          }
          const alreadyRead =
            target.specificChecks?.[plan.id]?.status === 'found' ||
            (s.verificationJobs || []).some(
              (j) =>
                j.reviewType === 'specific' &&
                j.newsId === newsId &&
                (j.results || []).some(
                  (r) =>
                    r.alias === target.alias &&
                    r.ok &&
                    r.found !== false &&
                    (r.component === component || (!r.component && j.requestedComponent === component)),
                ),
            );
          if (specificRequest.missingOnly === true && alreadyRead) continue;
          byAlias[target.alias].push({ ...plan, component });
          covered.add(component);
        }
        if (!byAlias[target.alias].length)
          throw Error('No hay datos seleccionados pendientes con lectura segura en ' + target.alias + '.');
      }
      if (components.some((c) => !covered.has(c)))
        throw Error('Algún dato seleccionado ya no está pendiente o no tiene una lectura segura disponible.');
      specificPlan = {
        byAlias,
        label: components.length === 1 ? components[0] : components.length + ' datos pendientes',
      };
    }
    const totalTasks = specificPlan
      ? Object.values(specificPlan.byAlias).reduce((sum, tasks) => sum + tasks.length, 0)
      : targets.length;
    const id = 'verify-' + randomUUID();
    active = id;
    store.update((s) => {
      s.verificationJobs = s.verificationJobs || [];
      s.verificationJobs.push({
        id,
        newsId: newsId || null,
        newsIds: cases.map((c) => c.id),
        reviewType: mode,
        specificLookup: specificPlan,
        requestedComponent: components.join(', ') || null,
        requestedComponents: components,
        totalTasks,
        profilesByAlias: mode === 'partial' ? plans : {},
        scope: newsId ? 'news' : 'selection',
        startedAt: new Date().toISOString(),
        status: 'running',
        targets: targets.map((a) => a.alias),
        results: [],
        readOnly: true,
        maxConcurrent: concurrency,
      });
    });
    void work(id, newsId, targets, mode, plans, specificPlan).catch(() => {
      active = null;
    });
    return { id, status: 'running', reviewType: mode, totalTasks, targets: targets.map((a) => a.alias) };
  }
  return { start, status: () => ({ active }) };
}
module.exports = { createVerifier, parseSnapshot, packageDiff, powershellPath, chooseExecutor };
