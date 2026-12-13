'use strict';
// Avisos de hallazgos nuevos o que suben de prioridad: notificación de Windows y correo.
// Se envía un único resumen por pasada y se recuerda lo ya avisado en data/notified.json.
const fs = require('node:fs'),
  path = require('node:path'),
  { execFile } = require('node:child_process'),
  { promisify } = require('node:util');
const { atLeast, LEVELS } = require('./priority.cjs');
const { sendMail } = require('./smtp.cjs');
const { isWindows } = require('./config.cjs');
const { readStateJson, isObject } = require('./state-json.cjs');
const execute = promisify(execFile);

const POWERSHELL = path.join(
  process.env.SystemRoot || 'C:\\Windows',
  'System32',
  'WindowsPowerShell',
  'v1.0',
  'powershell.exe',
);
const APP_ID = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';
const xml = (s) =>
  String(s).replace(
    /[<>&"']/g,
    (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' })[c],
  );

// El texto viaja en una variable de entorno: nunca se interpola en el comando de PowerShell.
const TOAST_SCRIPT = [
  '$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]',
  '$null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]',
  '$doc = New-Object Windows.Data.Xml.Dom.XmlDocument',
  '$doc.LoadXml($env:OBSERVATORIO_TOAST)',
  `[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('${APP_ID}').Show([Windows.UI.Notifications.ToastNotification]::new($doc))`,
].join('; ');

async function windowsToast({ title, body, url }, { exec = execute } = {}) {
  const toast = `<toast activationType="protocol" launch="${xml(url)}"><visual><binding template="ToastGeneric"><text>${xml(title)}</text><text>${xml(body)}</text></binding></visual></toast>`;
  await exec(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', TOAST_SCRIPT], {
    windowsHide: true,
    timeout: 20000,
    env: { ...process.env, OBSERVATORIO_TOAST: toast },
  });
}

// La contraseña SMTP la guarda Configurar-Correo.ps1 cifrada con DPAPI (solo este usuario de Windows).
async function smtpPassword(file, { exec = execute } = {}) {
  if (!fs.existsSync(file)) return '';
  const script =
    '$s = Get-Content -LiteralPath $env:OBSERVATORIO_SECRET | ConvertTo-SecureString; ' +
    '[Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)))';
  const { stdout } = await exec(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', script], {
    windowsHide: true,
    timeout: 20000,
    env: { ...process.env, OBSERVATORIO_SECRET: file },
  });
  return stdout;
}

// En Linux la contraseña SMTP está en un archivo de texto (notifications.email.passwordFile) que solo
// puede leer su propietario: se exige modo sin bits de grupo/otros (0o077) y que sea del usuario actual.
function linuxSmtpPassword(
  file,
  { statFile = fs.statSync, readFile = (f) => fs.readFileSync(f, 'utf8'), uid = process.getuid?.() } = {},
) {
  let st;
  try {
    st = statFile(file);
  } catch (e) {
    throw Error(
      `No se puede leer el archivo de la contraseña SMTP (${file}): ${e.code || e.message}. Créalo con node tools/fijar-correo.cjs.`,
    );
  }
  if (st.mode & 0o077)
    throw Error(
      `Permisos inseguros en el archivo de la contraseña SMTP (${file}): otros usuarios podrían leerlo. Ejecuta chmod 600 sobre él.`,
    );
  if (uid !== undefined && st.uid !== uid)
    throw Error(
      `El propietario del archivo de la contraseña SMTP (${file}) no es el usuario que ejecuta Observatorio. Ejecuta chown sobre él.`,
    );
  return readFile(file).replace(/\r?\n$/, '');
}

// Registro de lo ya avisado. Si está dañado (p. ej. escritura cortada), damaged: true; run() no lo
// toma por vacío para no repetir en masa los avisos ya enviados.
function loadNotified(file) {
  return readStateJson(file, {
    fallback: () => ({ keys: {} }),
    valid: (v) => isObject(v) && isObject(v.keys),
    label: 'El registro de avisos enviados (notified.json)',
    action:
      'Se reconstruye dando por avisado lo confirmado actualmente, sin reenviarlo; se manda un único aviso de integridad.',
  });
}
function saveNotified(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file + '.tmp', JSON.stringify(state, null, 2));
  fs.renameSync(file + '.tmp', file);
}

// Aviso único tras reconstruir el registro: informa sin repetir el resumen de hallazgos.
function integrityNotice(count, file, url) {
  const title = 'Observatorio: registro de avisos dañado';
  const body = `Se reconstruyó sin reenviar ${count} hallazgo(s) confirmados. Revisa Prioridades por si alguno era nuevo.`;
  return {
    title,
    body,
    text: `${title}\n\nEl archivo ${file} no se podía leer; se ha guardado una copia en ${file}.danado.\nPara no repetir avisos ya enviados, los ${count} hallazgo(s) confirmados de la prioridad configurada se han dado por avisados sin enviarlos de nuevo. Si alguno apareció justo en esta pasada, no ha tenido aviso propio: revisa Prioridades.\nLos avisos futuros (hallazgos nuevos o que suben de prioridad) funcionan con normalidad.\n\nDetalle: ${url}\n\nAviso generado por Observatorio en este equipo.`,
    url,
  };
}

function summary(items, url) {
  const counts = LEVELS.slice()
    .reverse()
    .map((l) => [l, items.filter((i) => i.priority === l).length])
    .filter(([, n]) => n);
  const title = `Observatorio: ${items.length} hallazgo(s) nuevo(s) de prioridad ${counts.map(([l]) => l).join('/')}`;
  const lines = items
    .slice()
    .sort((a, b) => b.score - a.score)
    .map((i) => {
      const what =
        i.type === 'eol'
          ? i.title
          : i.type === 'obsolete'
            ? i.title
            : `${i.group}: ${(i.packages || [])
                .map((p) => `${p.name} ${p.installed}${p.fixed ? ' → ' + p.fixed : ''}`)
                .slice(0, 2)
                .join('; ')}`;
      return `[${i.priority.toUpperCase()}] ${i.alias} · ${what}\n   ${(i.reasons || []).slice(0, 3).join(' ')}`;
    });
  const body = items
    .slice(0, 3)
    .map((i) => `${i.alias}: ${i.group || i.title}`)
    .join(' · ');
  return {
    title,
    body: body + (items.length > 3 ? ` y ${items.length - 3} más` : ''),
    text: `${title}\n\n${lines.join('\n\n')}\n\nDetalle: ${url}\n\nAviso generado por Observatorio en este equipo. Los hallazgos se basan en el último inventario de solo lectura y en los avisos públicos de OSV, CISA KEV y EPSS; confirma antes de actuar.`,
    url,
  };
}

// passwordFile: por defecto data\smtp-password.dpapi, junto a data\osv (dir). El aviso de prueba usa
// otro dir y debe pasarlo explícito.
function createNotifier({
  dir,
  config,
  exec = execute,
  mailer = sendMail,
  toaster = windowsToast,
  passwordFile = path.join(dir, '..', 'smtp-password.dpapi'),
  platform = process.platform,
  statFile,
  readFile,
  uid,
}) {
  const windows = isWindows(platform);
  const file = path.join(dir, 'notified.json');
  function context() {
    const settings = config.notifications || {};
    // Enlace del aviso: la dirección pública configurada (servidor) o el bucle local (Windows).
    const url =
      (config.tls ? 'https' : 'http') +
      '://' +
      (config.allowedHosts?.[0] || `127.0.0.1:${config.port || 8765}`) +
      '/#prioridades';
    const email = settings.email;
    async function deliver(s, result) {
      if (windows && settings.windows !== false)
        try {
          await toaster(s, { exec });
          result.windows = 'ok';
        } catch (e) {
          result.windows = 'error: ' + e.message;
        }
      if (email && email.enabled)
        try {
          const password = windows
            ? await smtpPassword(passwordFile, { exec })
            : linuxSmtpPassword(email.passwordFile, { statFile, readFile, uid });
          await mailer({ ...email, password, subject: s.title, text: s.text });
          result.email = 'ok';
        } catch (e) {
          result.email = 'error: ' + e.message;
        }
    }
    // Se marca como avisado si al menos un canal ha funcionado (o no hay ninguno activo).
    const delivered = (result) =>
      result.windows === 'ok' ||
      result.email === 'ok' ||
      ((!windows || settings.windows === false) && !email?.enabled);
    return { settings, url, deliver, delivered };
  }
  async function run(prioritized) {
    const { settings, url, deliver, delivered } = context();
    const wanted = String(settings.minPriority || '')
      .toLowerCase()
      .replace('critica', 'crítica');
    const min = LEVELS.includes(wanted) ? wanted : 'alta';
    const { value: state, damaged } = loadNotified(file);
    const eligible = prioritized.filter((f) => atLeast(f.priority, min));
    // Registro dañado: no se sabe qué se avisó ya. Reenviarlo todo repetiría avisos (y correos) ya
    // enviados; se da por avisado lo que hay ahora, sin «at» (no se inventa una fecha de envío para
    // el historial de casos), y se manda un único aviso de integridad. Lo nuevo de pasadas
    // siguientes y las subidas de prioridad se avisan con normalidad.
    if (damaged) {
      const now = new Date().toISOString();
      for (const f of eligible) state.keys[f.key] = { priority: f.priority, rebuiltAt: now };
      state.rebuiltAt = now;
      saveNotified(file, state);
      const result = { due: 0, recovered: eligible.length, windows: null, email: null };
      if (eligible.length) await deliver(integrityNotice(eligible.length, file, url), result);
      result.lastResult = { at: now, ...result };
      return result;
    }
    const due = eligible.filter((f) => {
      const previous = state.keys[f.key];
      return !previous || LEVELS.indexOf(f.priority) > LEVELS.indexOf(previous.priority);
    });
    const result = { due: due.length, windows: null, email: null };
    if (!due.length) return result;
    await deliver(summary(due, url), result);
    if (delivered(result)) {
      const now = new Date().toISOString();
      for (const f of due) state.keys[f.key] = { priority: f.priority, at: now };
      state.lastSent = now;
      saveNotified(file, state);
    }
    result.lastResult = { at: new Date().toISOString(), ...result };
    return result;
  }
  // Avisos dormidos (dormidos.cjs): despertados y a punto de caducar. Se envían siempre, sin
  // umbral de prioridad. Cada evento se avisa una vez (notified.json, events[clave|tipo|fecha]);
  // si ningún canal funciona no se marca y se reintenta en la siguiente pasada.
  async function runEvents(events = []) {
    const { url, deliver, delivered } = context();
    const { value: state, damaged } = loadNotified(file);
    const result = { due: 0, windows: null, email: null };
    if (damaged) return result;
    state.events = isObject(state.events) ? state.events : {};
    const idOf = (ev) => `${ev.entry.key}|${ev.type}|${ev.type === 'woken' ? ev.entry.wokenAt : ev.entry.until}`;
    const due = events.filter((ev) => ev?.entry?.key && !state.events[idOf(ev)]);
    result.due = due.length;
    for (const ev of due) {
      const one = { windows: null, email: null };
      await deliver(eventNotice(ev, url), one);
      if (one.email) result.email = one.email;
      if (one.windows) result.windows = one.windows;
      if (delivered(one)) {
        state.events[idOf(ev)] = { at: new Date().toISOString() };
        saveNotified(file, state);
      }
    }
    if (due.length) result.lastResult = { at: new Date().toISOString(), ...result };
    return result;
  }
  return { run, runEvents, summary };
}

const CAUSE_TEXT = {
  expired: 'ha llegado la fecha hasta la que estaba dormido',
  priority: 'su prioridad ha subido respecto a la que tenía al dormirlo',
  cve: 'ha aparecido un CVE que no estaba cuando se durmió',
  kev: 'uno de sus CVE ha entrado en la lista de vulnerabilidades explotadas activamente (CISA KEV)',
  manual: 'alguien lo ha despertado desde el panel',
};
function eventNotice(ev, url) {
  const e = ev.entry;
  const what = e.title ? `${e.alias} · ${e.title}` : e.alias;
  if (ev.type === 'woken') {
    const title = `Observatorio: aviso despertado — ${e.alias}`;
    const text = `${title}

${what}

Ha despertado porque ${CAUSE_TEXT[ev.cause || e.cause] || 'ha cambiado'}.
Se durmió el ${String(e.sleptAt).slice(0, 10)} con este motivo: ${e.reason}${e.snapshot?.priority ? `
Prioridad al dormirlo: ${e.snapshot.priority}.` : ''}

Vuelve a estar en Prioridades. Detalle: ${url}

Aviso generado por Observatorio.`;
    return { title, body: what, text, url };
  }
  const title = `Observatorio: un aviso dormido caduca en 7 días — ${e.alias}`;
  const text = `${title}

${what}

Duerme hasta el ${String(e.until).slice(0, 10)}. Motivo: ${e.reason}
Si sigue siendo válido, renuévalo en la pestaña Dormidos: ${url}
Si no, despertará solo en esa fecha.

Aviso generado por Observatorio.`;
  return { title, body: what, text, url };
}

module.exports = { createNotifier, windowsToast, summary };
