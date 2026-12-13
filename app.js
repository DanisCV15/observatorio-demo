'use strict';
const $ = (id) => document.getElementById(id);
// Sesión caducada o cerrada (servidor con inicio de sesión): cualquier 401 de /api lleva a /login.
// La promesa queda pendiente para que la vista no muestre errores mientras el navegador cambia de página.
let goingToLogin = false;
if (location.protocol !== 'file:' && typeof window.fetch === 'function') {
  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    if (goingToLogin) return new Promise(() => {});
    const response = await nativeFetch(...args);
    if (response.status !== 401) return response;
    if (!goingToLogin) {
      goingToLogin = true;
      location.replace('login');
    }
    return new Promise(() => {});
  };
}
const STORE = 'observatorio-v2';
const seedSources = [
  [
    'Wordfence',
    'https://www.wordfence.com/blog',
    'Investigación',
    'WordPress, plugins, temas, alojamiento',
    true,
  ],
  [
    'cPanel · Security',
    'https://support.cpanel.net/hc/en-us/sections/360007088193-Security',
    'Fabricante',
    'cPanel, EasyApache, PHP, NGINX',
    true,
  ],
  [
    'Fortinet · PSIRT Blogs',
    'https://www.fortinet.com/blog/psirt-blogs',
    'Fabricante',
    'FortiGate, FortiOS, VPN',
    true,
  ],
  [
    'Cyber Security News',
    'https://cybersecuritynews.com/category/cyber-security/',
    'Medio',
    'Ciberseguridad general',
    true,
  ],
  [
    'Plesk · Security',
    'https://support.plesk.com/hc/en-us/sections/43383903365655-Security',
    'Fabricante',
    'Plesk, PHP, NGINX, hosting',
    true,
  ],
  [
    'NGINX · Security advisories',
    'https://nginx.org/en/security_advisories.html',
    'Fabricante',
    'NGINX, HTTP/2, HTTP/3',
    false,
  ],
  ['PHP · Noticias y versiones', 'https://www.php.net/', 'Proyecto', 'PHP', false],
  ['Apache · Security', 'https://httpd.apache.org/security/', 'Proyecto', 'Apache HTTP Server', false],
  [
    'Ubuntu · Security notices',
    'https://ubuntu.com/security/notices',
    'Distribución',
    'Ubuntu, paquetes',
    false,
  ],
  [
    'Debian · Security tracker',
    'https://security-tracker.debian.org/tracker/',
    'Distribución',
    'Debian, paquetes',
    false,
  ],
  ['AlmaLinux · Errata', 'https://errata.almalinux.org/', 'Distribución', 'AlmaLinux, paquetes', false],
  [
    'CISA · KEV',
    'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    'Organismo',
    'Explotación conocida, general',
    false,
  ],
  ['CVE · Registros', 'https://www.cve.org/', 'Registro', 'CVE, general', false],
  [
    'Cyderes · Howler Cell',
    'https://www.cyderes.com/howler-cell',
    'Investigación',
    'Amenazas, malware, VPN',
    false,
  ],
].map((r, i) => ({
  id: 'src-' + (i + 1),
  name: r[0],
  url: r[1],
  type: r[2],
  topics: r[3],
  priority: r[4] ? 'Alta' : 'Normal',
  enabled: true,
  checked: r[4] ? '2026-11-20' : '',
  checkScope: r[4] ? 'Página consultada manualmente' : 'Registro de catálogo; pendiente de consulta',
  collection: 'No configurada',
}));
const seedAnalyses = [
  {
    id: 'nginx-http2',
    title: 'NGINX / HTTP/2: noticia vinculada a dos CVE',
    technology: 'NGINX',
    cves: ['CVE-2026-123007', 'CVE-2026-123633'],
    verdict: 'Contrastado con fabricante',
    patchStatus: 'Disponible',
    checked: '2026-11-20',
    publication: '2026-11-18',
    summary:
      'Un fallo en el servidor web puede permitir que alguien ejecute código sin iniciar sesión. Actualizar WordPress o sus plugins no corrige el servidor NGINX.',
    impact:
      'Riesgo para los sitios y los datos accesibles al proceso de NGINX. Tener una versión afectada no prueba que el servidor haya sufrido una intrusión.',
    applicability:
      'Pendiente en los 16 activos: faltan paquetes completos, proveedor y configuración HTTP/2. No se asigna afectación automáticamente por el titular.',
    patch:
      'NGINX original: 1.30.7 o 1.31.9. Plesk: 18.0.82 Update 4 o 18.0.81 Update 9 para sw-nginx y sw-cp-server. cPanel publica ea-nginx 1.31.9. Confirmar el paquete de cada proveedor antes de actuar.',
    technical:
      'CVE-2026-123007: corrupción de memoria en control de flujo HTTP/2. CVE-2026-123633: uso de memoria liberada en HTTP/2, con reenvío a backend. La ejecución inicial utiliza los permisos del trabajador. Obtener root requiere condiciones adicionales o una escalada independiente. Los backports pueden mantener números de versión antiguos.',
    contrast:
      'La publicación de Wordfence identifica los dos CVE y remite a NGINX. El aviso de NGINX confirma las versiones corregidas; Plesk y cPanel documentan sus propios paquetes. Cambio frente a la revisión anterior: el parche de Plesk ya figura publicado.',
    unknown:
      'No se ha verificado la instalación ni el reinicio en nuestros servidores. Las distintas publicaciones no constituyen vulnerabilidades adicionales.',
    sources: [
      {
        label: 'Wordfence · noticia contrastada',
        url: 'https://www.wordfence.com/blog/2026/11/nginx-http2-vulnerabilities-wordpress/',
        role: 'Publicación de contexto',
      },
      {
        label: 'NGINX · versiones corregidas',
        url: 'https://nginx.org/en/security_advisories.html',
        role: 'Fuente primaria',
      },
      {
        label: 'Plesk · paquetes y versiones del panel',
        url: 'https://support.plesk.com/hc/en-us/articles/45139407796119',
        role: 'Fabricante del paquete',
      },
      {
        label: 'cPanel · ea-nginx',
        url: 'https://support.cpanel.net/hc/en-us/articles/45136220741399',
        role: 'Fabricante del paquete',
      },
    ],
  },
  {
    id: 'php-releases',
    title: 'PHP: del anuncio al parche publicado',
    technology: 'PHP',
    cves: [],
    verdict: 'Parche confirmado por proveedor',
    patchStatus: 'Disponible',
    checked: '2026-11-20',
    publication: '2026-11-19',
    summary:
      'Ya hay actualizaciones de PHP publicadas para Plesk. Hay que comprobar todas las versiones que utilizan las webs y el propio panel.',
    impact:
      'La severidad máxima anunciada es crítica. No implica que cualquier configuración sea explotable: hay que revisar las condiciones de cada fallo.',
    applicability:
      'Los intérpretes usados por cada sitio no están inventariados. No se confirma afectación ni corrección por activo.',
    patch:
      'Plesk documenta PHP 8.5.13, 8.4.28, 8.3.37 y 8.2.36 para sitios, y actualizaciones del panel 18.0.82 Update 4 o 18.0.81 Update 9. Revisar la rama y el paquete completo.',
    technical:
      'El changelog de PHP detalla las correcciones por rama. Esta ficha agrupa el lanzamiento, no representa un CVE único ni una lista exhaustiva de fallos. Las versiones PHP de sistema, sitio y motor del panel son componentes distintos.',
    contrast:
      'El aviso inicial anunciaba un lanzamiento. El artículo de Plesk consultado ahora declara paquetes corregidos publicados. Se separa la existencia del parche de su instalación efectiva.',
    unknown:
      'Falta desglosar las vulnerabilidades individuales del lanzamiento y contrastar las configuraciones afectadas. No se reutilizan los CVE de octubre como si fueran este lanzamiento.',
    sources: [
      {
        label: 'Plesk · lanzamiento y tabla de paquetes',
        url: 'https://support.plesk.com/hc/en-us/articles/45146523211671',
        role: 'Fabricante del paquete',
      },
      {
        label: 'PHP · changelog por versión',
        url: 'https://www.php.net/ChangeLog-8.php',
        role: 'Fuente primaria',
      },
    ],
  },
  {
    id: 'fortigate-credentials',
    title: 'FortiGate: credenciales VPN y campaña tcherber',
    technology: 'FortiGate',
    cves: [],
    verdict: 'Informe original consultado',
    patchStatus: 'Sin parche específico para credenciales',
    checked: '2026-11-19',
    publication: '2026-11-17',
    summary:
      'Una contraseña VPN robada o débil puede permitir entrar en la red como un usuario legítimo. Este aviso trata de una campaña, no de un nuevo fallo exclusivo de equipos en alta disponibilidad.',
    impact:
      'Acceso no autorizado, reconocimiento interno y despliegue de malware. Cambiar una contraseña no elimina una intrusión ya establecida.',
    applicability:
      'No hay dispositivos FortiGate inventariados en este conjunto. Su presencia y el uso de VPN siguen pendientes.',
    patch:
      'Para este mecanismo no existe un parche que invalide por sí solo las credenciales robadas. Revisar MFA, cuentas, sesiones y registros; mantener el firmware actualizado por separado.',
    technical:
      'Cyderes relaciona credenciales FortiGate, herramientas de acceso VPN y operaciones de malware. No se asigna un CVE artificial ni se equipara todo el caso a otros incidentes como FortiBleed.',
    contrast:
      'La afirmación se contrastó con la investigación original de Cyderes. El catálogo de Fortinet PSIRT Blogs queda añadido como fuente adicional; no se presenta su página general como validación específica de tcherber.',
    unknown:
      'No se han revisado nuestros accesos VPN ni hay evidencia de compromiso en los datos disponibles.',
    sources: [
      {
        label: 'Cyderes · investigación original',
        url: 'https://www.cyderes.com/howler-cell/exposing-tcherber',
        role: 'Investigación primaria',
      },
    ],
  },
];
function blankState() {
  return {
    schema: 2,
    sources: structuredClone(seedSources),
    analyses: structuredClone(seedAnalyses),
    consultations: [],
    serverExtra: {},
  };
}
let state = blankState(),
  revision = 0,
  storageMode = 'browser',
  storageReady = false;
// Capacidades del servidor (GET /api/health): sin IA o sin notas de la bóveda se ocultan sus accesos.
let aiEnabled = true,
  notesAvailable = true;
let view = 'overview',
  query = '',
  osFilter = '',
  statusFilter = '',
  selected = null,
  columnsAll = false,
  sourcePage = 1,
  sourceQuery = '',
  sourceType = '';
let visibleColumns = new Set(['name', 'os', 'status', 'date']);
const content = $('content');
const fields = [
  ['name', 'Servidor'],
  ['os', 'Sistema operativo'],
  ['status', 'Estado del inventario'],
  ['date', 'Fecha de evidencia'],
  ['evidence', 'Evidencia completa'],
  ['finding', 'Observaciones de seguridad'],
  ['next', 'Siguiente paso'],
  ['nginx', 'NGINX'],
  ['php', 'PHP'],
  ['access', 'Acceso de inventario'],
  ['system', 'Sistema y recursos'],
  ['network', 'Red y exposición'],
  ['services', 'Servicios'],
  ['runtimes', 'Runtimes'],
  ['packages', 'Paquetes'],
  ['web', 'Web, panel y dominios'],
  ['databases', 'Bases de datos'],
  ['containers', 'Contenedores'],
  ['security', 'Controles de seguridad'],
  ['backups', 'Copias de seguridad'],
  ['monitoring', 'Monitorización'],
  ['other', 'Otra información'],
];
const sections = [
  ['system', 'Sistema y recursos'],
  ['network', 'Red, puertos y exposición'],
  ['services', 'Servicios y procesos'],
  ['runtimes', 'Runtimes y tecnologías'],
  ['packages', 'Paquetes y versiones completas'],
  ['web', 'Web, panel y dominios'],
  ['databases', 'Bases de datos'],
  ['containers', 'Contenedores y virtualización'],
  ['security', 'Controles y configuración de seguridad'],
  ['backups', 'Copias y recuperación'],
  ['monitoring', 'Monitorización y registros'],
  ['other', 'Otra información autorizada'],
];
const text = (v) => (typeof v === 'object' ? JSON.stringify(v, null, 2) : String(v ?? ''));
function toast(message) {
  $('toast').textContent = message;
  $('toast').style.display = 'block';
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => ($('toast').style.display = 'none'), 6500);
}
function safeUrl(value) {
  try {
    const u = new URL(String(value));
    if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password) return '';
    u.hash = '';
    return u.href;
  } catch {
    return '';
  }
}
function link(url, label) {
  const u = safeUrl(url);
  return u
    ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(label || u)}</a>`
    : esc(label || url);
}
function sourceKey(url) {
  return safeUrl(url).replace(/\/$/, '');
}
function newId(prefix) {
  return (
    prefix +
    '-' +
    (globalThis.crypto?.randomUUID?.() || Date.now().toString(36) + '-' + Math.random().toString(36).slice(2))
  );
}
function paragraph(v) {
  return `<div class="text-block">${esc(text(v))}</div>`;
}
const expandedConsultationText = new Set();
function consultationText(value, key) {
  const full = text(value);
  if (full.length <= 600 && full.split('\n').length <= 10) return paragraph(full);
  const first = full.slice(0, 380),
    boundary = first.lastIndexOf(' '),
    preview = first.slice(0, boundary > 280 ? boundary : 380).trimEnd() + '…';
  return `<details class="consultation-expand" data-consult-expand="${esc(key)}" ${expandedConsultationText.has(key) ? 'open' : ''}><summary><span class="consultation-preview text-block">${esc(preview)}</span><span class="expand-more">Más información · ver texto completo</span><span class="expand-less">Menos información · contraer</span></summary><div class="inside">${paragraph(full)}</div></details>`;
}
document.addEventListener(
  'toggle',
  (e) => {
    const key = e.target.dataset?.consultExpand;
    if (key) {
      if (e.target.open) expandedConsultationText.add(key);
      else expandedConsultationText.delete(key);
    }
  },
  true,
);
function normalizeState(raw) {
  if (
    !raw ||
    raw.schema !== 2 ||
    !Array.isArray(raw.sources) ||
    !Array.isArray(raw.analyses) ||
    !Array.isArray(raw.consultations) ||
    raw.sources.length > 5000 ||
    raw.analyses.length > 3000 ||
    raw.consultations.length > 3000
  )
    throw Error('Formato de copia no válido o tamaño excesivo.');
  const clean = JSON.parse(JSON.stringify(raw));
  clean.serverExtra =
    clean.serverExtra && typeof clean.serverExtra === 'object' && !Array.isArray(clean.serverExtra)
      ? clean.serverExtra
      : {};
  const ids = new Set(),
    keys = new Set();
  clean.sources = clean.sources
    .map((s) => {
      if (!s || typeof s.name !== 'string' || !safeUrl(s.url)) throw Error('Fuente no válida.');
      const k = sourceKey(s.url);
      if (keys.has(k)) return null;
      keys.add(k);
      return {
        ...s,
        id: typeof s.id === 'string' && !ids.has(s.id) ? (ids.add(s.id), s.id) : newId('src'),
        name: s.name.slice(0, 250),
        url: safeUrl(s.url),
        enabled: s.enabled !== false,
      };
    })
    .filter(Boolean);
  const analysisIds = new Set();
  for (const a of clean.analyses) {
    if (
      !a ||
      typeof a.id !== 'string' ||
      analysisIds.has(a.id) ||
      typeof a.title !== 'string' ||
      !Array.isArray(a.sources) ||
      !Array.isArray(a.cves) ||
      a.cves.some((v) => typeof v !== 'string') ||
      a.sources.some((s) => !s || typeof s.label !== 'string' || !safeUrl(s.url))
    )
      throw Error('Análisis no válido.');
    analysisIds.add(a.id);
    for (const k of [
      'technology',
      'verdict',
      'patchStatus',
      'checked',
      'publication',
      'summary',
      'impact',
      'applicability',
      'patch',
      'technical',
      'contrast',
      'unknown',
    ]) {
      if (a[k] === undefined) a[k] = 'No indicado';
      else if (typeof a[k] !== 'string') throw Error('Los campos del análisis deben ser texto.');
    }
  }
  const queryIds = new Set();
  for (const c of clean.consultations) {
    if (
      !c ||
      typeof c.id !== 'string' ||
      queryIds.has(c.id) ||
      typeof c.title !== 'string' ||
      typeof c.question !== 'string' ||
      typeof c.created !== 'string' ||
      !Array.isArray(c.urls) ||
      c.urls.some((u) => !safeUrl(u))
    )
      throw Error('Consulta no válida.');
    queryIds.add(c.id);
    if (c.answer) c.answer = validateAnswer({ consultationId: c.id, answer: c.answer }, c.id);
  }
  return clean;
}
function mergeSeeds() {
  const urls = new Set(state.sources.map((s) => sourceKey(s.url)));
  for (const s of seedSources) if (!urls.has(sourceKey(s.url))) state.sources.push(structuredClone(s));
}
async function init() {
  let firstSave = false;
  try {
    const local = localStorage.getItem(STORE);
    if (local) state = normalizeState(JSON.parse(local));
  } catch {
    toast('No se pudo recuperar el almacenamiento del navegador. Puedes importar una copia.');
  }
  if (location.protocol !== 'file:') {
    try {
      const r = await fetch('api/state', { cache: 'no-store' });
      if (r.ok) {
        const data = await r.json();
        if (data.state) state = normalizeState(data.state);
        else firstSave = true;
        revision = data.revision || 0;
        storageMode = 'server';
      }
    } catch {}
  }
  mergeSeeds();
  storageReady = true;
  updateStorageLabel();
  render();
  if (firstSave) await persist();
}
function updateStorageLabel() {
  const local = ['localhost', '127.0.0.1', ''].includes(location.hostname);
  $('rail-place').textContent = local ? 'Este equipo' : 'Servidor de Observatorio';
  $('storage-mode').textContent =
    storageMode === 'server' ? (local ? 'Guardado en este equipo' : 'Guardado en el servidor') : 'Guardado en este navegador';
}
let saving = false;
async function persist() {
  if (saving) {
    toast('Espera a que termine el guardado anterior.');
    return false;
  }
  saving = true;
  try {
    if (storageMode === 'server') {
      const r = await fetch('api/state', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
        body: JSON.stringify({ revision, state }),
      });
      if (r.status === 409)
        throw Error('Hay cambios externos. Actualiza las respuestas antes de guardar; conserva tu texto.');
      if (!r.ok) throw Error('No se pudo guardar en la carpeta local.');
      revision = (await r.json()).revision;
    } else {
      localStorage.setItem(STORE, JSON.stringify(state));
    }
    return true;
  } catch (e) {
    toast(e.message + ' Descarga una copia para conservar los datos.');
    return false;
  } finally {
    saving = false;
  }
}
async function mutate(fn) {
  if (saving) {
    toast('Espera a que termine el guardado anterior.');
    return false;
  }
  const before = structuredClone(state);
  try {
    fn();
  } catch (e) {
    toast(e.message);
    return false;
  }
  if (await persist()) return true;
  state = before;
  return false;
}
function heading(title, sub) {
  return `<div class="page-head"><h1>${title}</h1><p class="sub">${sub}</p></div>`;
}
// «Búsquedas y resultados» (lecturas SSH de cada servidor) y «Consultas con IA» son entradas
// separadas del menú; ya no comparten pestañas.
function consultTabs() {
  return '';
}
// Estado de cada servidor: se calcula con su última revisión SSH (state.securityInventory) y no se
// edita a mano. Sustituye a los estados fijos de inventory.js («alcance limitado» confundía).
const DISK_LIMIT = 85;
delete states.observed;
Object.assign(states, {
  attention: { label: 'Revisar observaciones', tone: 'amber' },
  clear: { label: 'Sin observaciones', tone: 'green' },
  pending: { label: 'Pendiente de revisión', tone: '' },
});
function serverObservations(alias, sec) {
  const found = [];
  if (sec.rebootMarker) found.push('Reinicio pendiente.');
  if (sec.failedUnits?.length) found.push('Servicios con fallo: ' + sec.failedUnits.join(', ') + '.');
  for (const d of sec.disks || [])
    if (d.percent >= DISK_LIMIT)
      found.push(`Disco ${d.mount} al ${d.percent} %${d.kind === 'inodes' ? ' de nodos-i' : ''}.`);
  const last = (state.verificationJobs || [])
    .flatMap((j) => j.results || [])
    .filter((r) => r.alias === alias && !r.component)
    .sort((a, b) => String(b.checkedAt).localeCompare(String(a.checkedAt)))[0];
  if (last && !last.ok && String(last.checkedAt) > String(sec.checkedAt))
    found.push('La última revisión falló: ' + (last.error || 'sin causa registrada') + '.');
  return found;
}
function applyStatuses() {
  for (const s of servers) {
    const sec = state.securityInventory?.[s.name];
    s.observations = sec?.checkedAt ? serverObservations(s.name, sec) : [];
    s.status = !sec?.checkedAt ? 'pending' : s.observations.length ? 'attention' : 'clear';
  }
}
function metrics() {
  return `<div class="metrics"><div class="metric"><span class="label">Activos documentados</span><span class="num">${servers.length}</span><small>Remotos · local excluido</small></div><div class="metric"><span class="label">Activos con observaciones</span><span class="num">${count('attention')}</span><small>Prioridades para revisar</small></div><div class="metric"><span class="label">Fuentes del catálogo</span><span class="num">${state.sources.length}</span><small>Revisa el estado en Fuentes</small></div><div class="metric"><span class="label">Consultas por resolver</span><span class="num">${state.consultations.filter((c) => !c.answer).length}</span><small>Intercambio con este chat</small></div></div>`;
}
function serverValue(s, key) {
  const extra = state.serverExtra[String(s.id)] || {};
  if (Object.hasOwn(s, key)) return s[key];
  return s.inventory?.[key] ?? extra.inventory?.[key] ?? 'Pendiente de inventario';
}
function table(rows, full = false) {
  const chosen = full ? fields.filter(([key]) => columnsAll || visibleColumns.has(key)) : fields.slice(0, 4);
  return `<div class="table-wrap ${full ? 'wide-table' : ''}"><table><thead><tr>${chosen.map(([, label]) => `<th scope="col">${label}</th>`).join('')}<th scope="col">Ficha</th></tr></thead><tbody>${rows.map((s) => `<tr>${chosen.map(([key]) => `<td class="${key === 'name' ? 'name' : ''}">${key === 'status' ? badge(s.status) : esc(text(serverValue(s, key)))}</td>`).join('')}<td><button data-detail="${s.id}">Ver ficha</button></td></tr>`).join('')}</tbody></table></div>${!rows.length ? '<div class="empty">Sin resultados con estos filtros.</div>' : ''}`;
}
// Registro de vistas. Cada script registra las suyas con registerView(nombre, dibujar) y, si
// necesita completar la de otro, con addViewHook(nombre, complemento): se ejecuta tras dibujarla.
// render() es el único punto de entrada: marca la navegación y despacha a la vista activa (view).
const viewRegistry = new Map();
function registerView(name, draw) {
  if (viewRegistry.has(name)) throw Error('Vista registrada dos veces: ' + name);
  viewRegistry.set(name, { draw, hooks: [] });
}
function addViewHook(name, hook) {
  const entry = viewRegistry.get(name);
  if (!entry) throw Error('Vista no registrada: ' + name);
  entry.hooks.push(hook);
}
function render() {
  // Vista desconocida (o de un script que aún no se ha cargado): se vuelve a la vista general.
  if (!viewRegistry.has(view)) {
    console.warn('Vista no registrada: ' + view + '; se muestra la vista general.');
    view = 'overview';
  }
  document.querySelectorAll('[data-view]').forEach((b) => {
    b.classList.toggle('active', b.dataset.view === view);
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  // El hash de la URL sigue a la vista (#servers, #prioridades…). replaceState no crea entradas
  // de historial ni dispara hashchange, así que no hay bucle con openViewFromHash.
  if (viewRoutingReady && location.hash !== '#' + view) history.replaceState(null, '', '#' + view);
  const entry = viewRegistry.get(view);
  entry.draw();
  for (const hook of entry.hooks) hook();
  markThinking();
}
// Consulta «pensando»: enviada a Codex (en cola o enviándose) y aún sin respuesta.
function isThinking(c) {
  return !c.answer && ['queued', 'sending'].includes(c.delivery?.status);
}
// Distintivo «● Pensando» en el menú lateral (Consultas y el grupo «Consultas con IA») mientras
// alguna consulta piensa; se actualiza al dibujar y en cada sondeo, en cualquier vista. Cuando una
// deja de pensar se avisa de si llegó la respuesta o si el envío falló.
let thinkingIds = new Set();
function markThinking() {
  const list = state.consultations || [];
  const now = new Set(list.filter(isThinking).map((c) => c.id));
  for (const id of thinkingIds) {
    if (now.has(id)) continue;
    const c = list.find((x) => x.id === id);
    if (c?.answer) toast('Consulta respondida: ' + c.title);
    else if (c?.delivery?.status === 'error') toast('La consulta se ha parado sin respuesta: ' + c.title);
  }
  thinkingIds = now;
  const n = now.size;
  const text = n === 1 ? '1 consulta pensando' : n + ' consultas pensando';
  for (const el of document.querySelectorAll('[data-view="consult"]')) {
    let badge = el.querySelector('.thinking-badge');
    if (!n) {
      badge?.remove();
      continue;
    }
    if (!badge) {
      badge = document.createElement('span');
      badge.className = 'thinking-badge';
      badge.setAttribute('role', 'status');
      // En el grupo va antes de la flecha, que queda siempre al final.
      const arrow = el.querySelector(':scope > span[aria-hidden="true"]');
      if (arrow) el.insertBefore(badge, arrow);
      else el.append(badge);
    }
    badge.innerHTML = `<span class="thinking-dot" aria-hidden="true"></span>${n > 1 ? n + ' pensando' : 'Pensando'}`;
    badge.title = text;
    badge.setAttribute('aria-label', text);
  }
}
// Enrutado por hash: se activa cuando ya se han cargado todos los scripts (DOMContentLoaded llega
// tras los <script> del final de index.html), para que el hash pueda nombrar vistas de cualquiera
// de ellos y los render() de la carga no lo sobrescriban antes de leerlo.
let viewRoutingReady = false;
// Vistas retiradas cuyos enlaces guardados (#alerts, #history) abren ahora Prioridades.
const retiredViews = { alerts: 'prioridades', history: 'prioridades' };
function openViewFromHash() {
  let name = '';
  try {
    name = decodeURIComponent(location.hash.slice(1));
  } catch {}
  if (Object.hasOwn(retiredViews, name)) name = retiredViews[name];
  if (viewRegistry.has(name) && name !== view) {
    view = name;
    render();
    return;
  }
  // Ya en esa vista, o hash vacío o desconocido: se mantiene la vista actual y solo se corrige el hash.
  if (location.hash !== '#' + view) history.replaceState(null, '', '#' + view);
}
document.addEventListener('DOMContentLoaded', () => {
  viewRoutingReady = true;
  openViewFromHash();
});
window.addEventListener?.('hashchange', openViewFromHash);
registerView('overview', renderOverview);
registerView('servers', renderServers);
registerView('reports', renderReports);
// Recuadro «Lo más urgente ahora» de la vista general: los tres casos abiertos de Prioridades
// con más prioridad (A actuar antes que Por revisar) y la última revisión SSH. Se calcula solo.
const URGENT_RANK = { crítica: 4, alta: 3, media: 2, baja: 1 };
const URGENT_TONE = { crítica: 'red', alta: 'amber', media: 'blue', baja: '' };
function lastReviewLine() {
  const job = [...(state.verificationJobs || [])]
    .filter((j) => j.results?.length)
    .sort((a, b) => String(b.startedAt || b.started).localeCompare(String(a.startedAt || a.started)))[0];
  if (!job) return '<p class="note">Aún no hay revisiones SSH registradas.</p>';
  const failed = job.results.filter((r) => !r.ok).length,
    when = new Date(job.startedAt || job.started || job.results[0].checkedAt);
  return `<p class="note">Última revisión SSH: ${esc(isNaN(when) ? '—' : when.toLocaleString('es-ES', { dateStyle: 'short', timeStyle: 'short' }))} · ${job.results.length - failed} correctas${failed ? ` · <a href="#searches">${failed} con fallo</a>` : ''}.</p>`;
}
async function fillUrgentCases() {
  const host = $('urgent-cases');
  if (!host) return;
  let cases, asleep;
  try {
    const r = await fetch('api/casos', { cache: 'no-store' });
    if (!r.ok) throw Error();
    const json = await r.json();
    cases = json.cases || [];
    asleep = (json.dormidos || []).filter((e) => !e.wokenAt).length;
  } catch {
    host.innerHTML = '<p class="note">No se han podido cargar las prioridades.</p>';
    return;
  }
  const open = cases
    .filter((c) => c.state === 'confirmed' || c.state === 'unconfirmed')
    .sort(
      (a, b) =>
        (b.state === 'confirmed') - (a.state === 'confirmed') ||
        (URGENT_RANK[b.priority] || 0) - (URGENT_RANK[a.priority] || 0) ||
        String(b.lastChange || '').localeCompare(String(a.lastChange || '')),
    )
    .slice(0, 3);
  if (!$('urgent-cases')) return;
  host.innerHTML = open.length
    ? `<ul class="urgent-list">${open
        .map((c) => {
          const n = new Set((c.servers || []).map((x) => x.alias)).size;
          return `<li><strong>${esc(c.title)}</strong><span>${c.priority ? `<span class="pill ${URGENT_TONE[c.priority] || ''}">${esc(c.priority)}</span> ` : ''}<span class="pill">${c.state === 'confirmed' ? 'A actuar' : 'Por revisar'}</span> ${n} servidor${n === 1 ? '' : 'es'} · ${c.fixAvailable ? 'con corrección publicada' : 'sin corrección publicada'}</span></li>`;
        })
        .join('')}</ul>`
    : '<p>No hay casos abiertos en Prioridades.</p>';
  // Lo dormido no cuenta como urgente, pero queda a la vista.
  if (asleep)
    host.insertAdjacentHTML(
      'beforeend',
      `<p class="note"><button data-go="prioridades" data-vuln-state-go="dormant">${asleep} ${asleep === 1 ? 'aviso dormido' : 'avisos dormidos'}</button></p>`,
    );
}
function renderOverview() {
  applyStatuses();
  setTimeout(fillUrgentCases);
  content.innerHTML =
    heading(
      'Seguridad con contexto',
      'Del inventario a la noticia contrastada, con evidencias y decisiones pendientes.',
    ) +
    `<div class="notice"><strong>Inventario de seguridad por SSH.</strong> Las noticias se recogen por canales públicos. Recogida SSH puntual de solo lectura: ${servers.length} remotos, máximo tres conexiones simultáneas; servidor local excluido. Cada análisis conserva sus fuentes y fecha.</div>` +
    metrics() +
    `<div class="grid"><section class="card"><div class="card-head"><h2>Qué requiere atención</h2><span class="pill amber">Inventario de seguridad</span></div>${table(servers.filter((s) => s.status === 'attention'))}<p class="caption">Observaciones de inventario; no confirman una vulnerabilidad ni una intrusión.</p></section><section class="card"><span class="eyebrow">Lo más urgente ahora</span><div id="urgent-cases" class="urgent-cases"><p class="note">Cargando prioridades…</p></div>${lastReviewLine()}<button data-go="prioridades">Ver prioridades</button><div class="action"><h3>Tu catálogo, sin límites por tecnología</h3><p>Añade fuentes generales y especializadas. El inventario ayuda a priorizar sin descartar otras noticias.</p><button data-go="sources">Gestionar fuentes</button></div></section></div>`;
}
function renderServers() {
  applyStatuses();
  content.innerHTML =
    heading(
      'Servidores',
      'Vista de seguridad o inventario ampliado. Todo lo disponible, sin ocultar los huecos.',
    ) +
    `<div class="filters"><input id="search" type="search" placeholder="Buscar en todos los datos disponibles…" aria-label="Buscar servidor" value="${esc(query)}"><select id="os" aria-label="Sistema operativo"><option value="">Todos los sistemas</option>${['AlmaLinux', 'Ubuntu', 'Debian', 'CentOS'].map((x) => `<option ${osFilter === x ? 'selected' : ''}>${x}</option>`).join('')}</select><select id="status" aria-label="Estado del inventario"><option value="">Todos los estados</option>${Object.entries(
      states,
    )
      .map(([k, v]) => `<option value="${k}" ${statusFilter === k ? 'selected' : ''}>${v.label}</option>`)
      .join(
        '',
      )}</select><button id="reset">Limpiar</button></div><section class="card"><div class="card-head"><h2>Inventario disponible</h2><div class="tabs-row"><button id="compact" aria-pressed="${!columnsAll}">Vista resumida</button><button id="all-columns" aria-pressed="${columnsAll}">Mostrar todas las columnas</button></div></div><details><summary>Elegir columnas</summary><div class="inside check-list">${fields.map(([key, label]) => `<label><input type="checkbox" data-column="${key}" ${columnsAll || visibleColumns.has(key) ? 'checked' : ''} ${key === 'name' ? 'disabled' : ''}>${label}</label>`).join('')}</div></details><p class="search-info">La búsqueda incluye evidencias y datos ampliados. Desplázate horizontalmente si muestras todas las columnas.</p><div id="results"></div></section>`;
  updateRows();
  $('search').oninput = (e) => {
    query = e.target.value;
    updateRows();
  };
  $('os').onchange = (e) => {
    osFilter = e.target.value;
    updateRows();
  };
  $('status').onchange = (e) => {
    statusFilter = e.target.value;
    updateRows();
  };
  $('reset').onclick = () => {
    query = osFilter = statusFilter = '';
    render();
  };
  $('compact').onclick = () => {
    columnsAll = false;
    visibleColumns = new Set(['name', 'os', 'status', 'date']);
    render();
  };
  $('all-columns').onclick = () => {
    columnsAll = true;
    render();
  };
  document.querySelectorAll('[data-column]').forEach(
    (el) =>
      (el.onchange = () => {
        if (columnsAll) visibleColumns = new Set(fields.map((x) => x[0]));
        columnsAll = false;
        if (el.checked) visibleColumns.add(el.dataset.column);
        else visibleColumns.delete(el.dataset.column);
        updateRows();
        $('all-columns').setAttribute('aria-pressed', 'false');
      }),
  );
}
function updateRows() {
  const q = query.toLocaleLowerCase('es');
  const rows = servers.filter(
    (s) =>
      JSON.stringify({ ...s, extra: state.serverExtra[String(s.id)] })
        .toLocaleLowerCase('es')
        .includes(q) &&
      (!osFilter || s.os.startsWith(osFilter)) &&
      (!statusFilter || s.status === statusFilter),
  );
  $('results').innerHTML =
    `<p class="statusline" role="status">${rows.length} de ${servers.length} servidores</p>` +
    table(rows, true);
}
function showDetail(id) {
  applyStatuses();
  selected = servers.find((x) => x.id === Number(id));
  if (!selected) return;
  const s = selected,
    extra = state.serverExtra[String(s.id)] || {};
  $('detail-title').textContent = s.name;
  $('detail-body').innerHTML =
    `<div class="tagline">${badge(s.status)}<span class="pill">Evidencia: ${s.date}</span></div><div class="detail-grid"><div><small>Sistema operativo</small><strong>${esc(s.os)}</strong></div><div><small>Acceso de inventario</small><strong>${esc(s.access)}</strong></div></div><h3 style="margin-top:24px">Lo importante para seguridad</h3>${s.observations.length ? `<ul>${s.observations.map((o) => `<li>${esc(o)}</li>`).join('')}</ul>` : `<p>${s.status === 'pending' ? 'Aún no hay una revisión completa correcta de este servidor.' : 'La última revisión no encontró nada que revisar.'}</p>`}<div class="notice"><strong>Siguiente paso:</strong> ${esc(s.next)}</div><div class="mini-grid"><div class="mini-card"><strong>Estado</strong><span>${states[s.status].label}</span></div><div class="mini-card"><strong>NGINX y PHP</strong><span>Paquetes en la ficha ampliada; exposición no confirmada</span></div><div class="mini-card"><strong>Seguridad global</strong><span>No evaluada completamente</span></div></div><details><summary>Ampliar: toda la información del servidor</summary><div class="inside"><dl class="key-values">${fields.map(([key, label]) => `<div><dt>${label}</dt><dd>${esc(text(serverValue(s, key)))}</dd></div>`).join('')}</dl>${sections.map(([key, label]) => `<details><summary>${label}</summary><div class="inside">${paragraph(s.inventory?.[key] ?? extra.inventory?.[key] ?? 'Sin datos en el alcance autorizado.')}</div></details>`).join('')}<details><summary>Registro completo · formato técnico</summary><div class="inside evidence"><pre style="white-space:pre-wrap">${esc(JSON.stringify({ ...s, aportaciones: extra }, null, 2))}</pre></div></details><p class="note">No se han revisado todos los archivos, aplicaciones ni contenedores. Los permisos de lectura pueden limitar la cobertura.</p></div></details><details><summary>Incorporar información ampliada de una revisión</summary><div class="inside"><p class="note">Pega un objeto JSON con las secciones conocidas. No incluyas contraseñas, claves privadas ni datos personales de clientes. Estos datos se guardan como aportación, no como revisión automática.</p><div class="field"><label for="extra-json">Secciones del inventario</label><textarea id="extra-json" spellcheck="false">${esc(JSON.stringify(extra.inventory || { system: '', network: '', services: '', runtimes: '', packages: '', web: '', databases: '', containers: '', security: '', backups: '', monitoring: '', other: '' }, null, 2))}</textarea></div><button class="primary" data-save-extra>Guardar información aportada</button></div></details><div class="report-actions"><button data-single>Descargar ficha completa</button>${aiEnabled ? `<button data-ask-server="${s.id}">Preparar consulta de seguridad</button>` : ''}<button data-print>Imprimir ficha</button></div>`;
  if (!$('detail').open) $('detail').showModal();
}
function sourceList(sources) {
  return `<ul class="evidence-list">${sources.map((s) => `<li>${link(s.url, s.label)}<small>${esc(s.role || 'Referencia aportada')}</small></li>`).join('')}</ul>`;
}
async function addSources(e) {
  e.preventDefault();
  const lines = $('source-urls')
    .value.split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (lines.length > 2000) {
    toast('Añade hasta 2.000 direcciones por lote.');
    return;
  }
  const existing = new Set(state.sources.map((s) => sourceKey(s.url)));
  const added = [],
    invalid = [];
  for (const line of lines) {
    const url = safeUrl(line);
    if (!url) {
      invalid.push(line);
      continue;
    }
    const key = sourceKey(url);
    if (existing.has(key)) continue;
    existing.add(key);
    added.push({
      id: newId('src'),
      name: new URL(url).hostname,
      url,
      type: $('source-new-type').value,
      topics: $('source-topics').value.trim(),
      priority: $('source-priority').value,
      enabled: true,
      automatic: true,
      checked: '',
      checkScope: 'Sin consultar',
      collection: 'No configurada',
    });
  }
  if (state.sources.length + added.length > 5000) {
    toast('El catálogo local admite hasta 5.000 fuentes.');
    return;
  }
  if (await mutate(() => state.sources.push(...added))) {
    renderSources();
    toast(
      `${added.length} fuentes añadidas; ${lines.length - added.length - invalid.length} duplicadas; ${invalid.length} URL no válidas.`,
    );
  }
}
function consultationCard(c) {
  const a = c.answer;
  return `<article class="consultation"><div class="tagline"><span class="pill ${a ? 'teal' : 'amber'}">${a ? 'Respuesta incorporada' : 'Pendiente de respuesta'}</span><span class="note">${esc(c.created)}</span></div><h3>${esc(c.title)}</h3><p class="note">ID: ${esc(c.id)}${c.serverId ? ' · ' + esc(servers.find((s) => s.id === c.serverId)?.name || 'Activo no identificado') : ''}</p>${consultationText(c.question, c.id + ':question')}${(c.urls || []).length ? sourceList(c.urls.map((url) => ({ url, label: url, role: 'Referencia de la consulta' }))) : ''}<div class="report-actions"><button data-copy-query="${esc(c.id)}">Copiar consulta para el chat</button><button data-download-query="${esc(c.id)}">Descargar consulta</button><button data-answer="${esc(c.id)}">${a ? 'Actualizar' : 'Incorporar'} respuesta</button></div>${a ? `<div class="response"><span class="pill">${esc(a.verdict || 'Respuesta aportada')}</span><h3>Respuesta sencilla</h3>${consultationText(a.summary, c.id + ':summary')}<h3 class="section-space">¿Nos afecta?</h3>${paragraph(a.applicability || 'Pendiente de evaluar')}<h3 class="section-space">Parche o medida</h3>${paragraph(a.patch || 'No especificado')}<p class="note">Fecha declarada de contraste: ${esc(a.checked || 'No indicada')} · ${esc(a.provenance || 'Respuesta importada; autoría no autenticada por la app')}</p><details><summary>Ampliar detalle técnico</summary><div class="inside">${paragraph(a.technical || 'No aportado')}</div></details><details><summary>Fuentes y límites de la respuesta</summary><div class="inside">${sourceList(a.sources || [])}${paragraph(a.unknown || 'No se aportaron límites adicionales.')}</div></details></div>` : ''}</article>`;
}
// El texto para el chat lo prepara el servidor, seudonimizado (seudonimos.cjs): nombres,
// hostnames, IP y cuentas del inventario no salen en claro.
async function chatPost(route, body) {
  if (storageMode !== 'server')
    throw Error('Abre Observatorio con su servidor: el texto para la IA se anonimiza allí.');
  const r = await fetch(route, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
    body: JSON.stringify(body),
  });
  const result = await r.json().catch(() => ({}));
  if (!r.ok) throw Error(result.error || 'No se pudo preparar la consulta.');
  return result;
}
async function queryPrompt(c) {
  return (await chatPost('api/chat/prompt', { consultationId: c.id })).text;
}
function showAnswerForm(id) {
  const c = state.consultations.find((c) => c.id === id);
  if (!c) return;
  $('detail-title').textContent = 'Incorporar respuesta';
  $('detail-body').innerHTML =
    `<p>Consulta: <strong>${esc(c.title)}</strong></p><p class="note">Pega el JSON de respuesta del chat. La app valida el formato, pero no autentica quién lo escribió ni realiza una nueva verificación de sus afirmaciones.</p><div class="field"><label for="answer-json">Respuesta estructurada JSON</label><textarea id="answer-json" spellcheck="false" style="min-height:300px">${esc(JSON.stringify({ consultationId: c.id, answer: c.answer || { summary: '', technical: '', applicability: '', patch: '', verdict: '', checked: '', sources: [], unknown: '' } }, null, 2))}</textarea></div><div class="report-actions"><button class="primary" data-save-answer="${esc(id)}">Guardar respuesta</button><label class="inline-file">Cargar JSON <input type="file" id="answer-file" accept=".json,application/json"></label></div>`;
  $('detail').showModal();
  $('answer-file').onchange = async (e) => {
    const f = e.target.files[0];
    if (f) {
      if (f.size > 2e6) {
        toast('Archivo demasiado grande.');
        return;
      }
      $('answer-json').value = await f.text();
    }
  };
}
function validateAnswer(raw, id) {
  if (
    !raw ||
    raw.consultationId !== id ||
    !raw.answer ||
    typeof raw.answer.summary !== 'string' ||
    !raw.answer.summary.trim()
  )
    throw Error('El identificador no coincide o falta un resumen.');
  const a = raw.answer;
  for (const key of ['technical', 'applicability', 'patch', 'verdict', 'checked', 'unknown'])
    if (a[key] !== undefined && typeof a[key] !== 'string')
      throw Error('Los campos de respuesta deben ser texto.');
  if (a.checked && !/^\d{4}-\d{2}-\d{2}$/.test(a.checked))
    throw Error('La fecha debe tener formato AAAA-MM-DD.');
  if (
    !Array.isArray(a.sources) ||
    a.sources.some((s) => !s || typeof s.label !== 'string' || !safeUrl(s.url))
  )
    throw Error('Las fuentes deben incluir nombre y URL http/https.');
  return {
    ...a,
    sources: a.sources.map((s) => ({
      label: s.label,
      url: safeUrl(s.url),
      role: typeof s.role === 'string' ? s.role : 'Referencia aportada',
    })),
    provenance: 'Respuesta importada del chat; autoría no autenticada por la app',
  };
}
function askAboutServer(id) {
  $('detail').close();
  view = 'consult';
  render();
  const s = servers.find((s) => s.id === Number(id));
  $('consult-title').value = 'Revisar seguridad de ' + s.name;
  $('consult-question').value =
    'Con los datos disponibles, identifica los riesgos confirmados, los pendientes y los parches aplicables. Indica qué información de lectura falta antes de concluir.';
  $('consult-server').value = String(id);
}
function renderReports() {
  content.innerHTML =
    heading('Informes y copias', 'Inventario completo, análisis y consultas, con sus fuentes y fechas.') +
    `<section class="card"><h2>Inventario y fichas</h2><p>Descarga todos los datos documentados y aportados, sin depender de los filtros de pantalla.</p><div class="report-actions"><button class="primary" data-export="md">Informe Markdown</button><button data-export="csv">Inventario CSV</button><button data-export="json">Inventario JSON</button><button data-print>Imprimir / PDF</button></div></section><section class="card"><h2>Copia completa de tu trabajo</h2><p>Conserva fuentes, análisis, consultas, respuestas e información ampliada. La copia puede contener datos internos: guárdala con los mismos permisos que la bóveda.</p><div class="report-actions"><button id="backup">Descargar copia JSON</button><label class="inline-file file-picker"><span>Elegir copia para importar</span><input id="restore" class="visually-hidden" type="file" accept=".json,application/json" aria-label="Elegir copia JSON para importar"></label></div><p id="restore-filename" class="note file-selection" role="status">Ningún archivo seleccionado.</p><p class="note">La importación restaura fuentes, análisis, consultas y aportaciones, tras mostrar un resumen y pedir confirmación. Los inventarios verificados, las revisiones SSH y el histórico actuales se mantienen.</p></section>${notesAvailable ? `<section class="card"><h2>Documentación de origen</h2><p><a href="${source}">Inventario de seguridad · 23/11/2026</a></p><p><a href="${summary}">Estado y acuerdos de acceso</a></p><p class="note">Recogida SSH puntual completada en lectura. Sin cambios remotos ni API de pago. ${storageMode === 'server' ? 'El estado se guarda en apps/inventario-servidores/data/state.json.' : 'El estado se guarda en este navegador. Exporta una copia antes de cambiar de navegador o borrar sus datos.'}</p></section>` : ''}`;
  $('backup').onclick = () =>
    saveFile('observatorio-copia.json', JSON.stringify(state, null, 2), 'application/json');
  $('restore').onchange = restore;
}
async function restore(e) {
  const f = e.target.files[0];
  if (!f) return;
  try {
    if (f.size > 12e6) throw Error('Máximo 12 MB.');
    const next = normalizeState(JSON.parse(await f.text()));
    if (
      !confirm(
        `Reemplazar el estado por ${next.sources.length} fuentes, ${next.analyses.length} análisis y ${next.consultations.length} consultas. ¿Continuar?`,
      )
    )
      return;
    const before = state;
    state = next;
    mergeSeeds();
    if (await persist()) {
      render();
      toast('Copia importada.');
    } else state = before;
  } catch (err) {
    toast('No se importó: ' + err.message);
  }
}
function saveFile(name, data, mime) {
  const url = URL.createObjectURL(new Blob([data], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function markdown(rows) {
  return (
    '# Observatorio · Informe de inventario\n\nEvidencias SSH de solo lectura: ' + servers.length + ' remotos; local excluido. Aportaciones del usuario conservadas por separado. No certifica seguridad global.\n\n' +
    rows
      .map(
        (s) =>
          `## ${s.name}\n\n${fields.map(([k, l]) => '- ' + l + ': ' + text(serverValue(s, k))).join('\n')}\n\n### Información ampliada aportada\n\n\x60\x60\x60json\n${JSON.stringify(state.serverExtra[String(s.id)] || {}, null, 2)}\n\x60\x60\x60\n`,
      )
      .join('\n')
  );
}
function download(format, rows = servers) {
  if (format === 'json') {
    saveFile(
      'observatorio-inventario.json',
      JSON.stringify(
        {
          schema: 2,
          scope: 'Instantánea documental; sin revisión global en directo',
          servers: rows.map((s) => ({ ...s, extra: state.serverExtra[String(s.id)] || {} })),
        },
        null,
        2,
      ),
      'application/json',
    );
    return;
  }
  if (format === 'csv') {
    const cell = (v) =>
      '"' + (/^[=+@\-\t\r]/.test(String(v)) ? "'" : '') + String(v).replace(/"/g, '""') + '"';
    const data = [
      fields.map((f) => f[1]).concat('Información ampliada'),
      ...rows.map((s) =>
        fields
          .map(([k]) => text(serverValue(s, k)))
          .concat(JSON.stringify(state.serverExtra[String(s.id)] || {})),
      ),
    ];
    saveFile(
      'observatorio-inventario.csv',
      '\ufeff' + data.map((r) => r.map(cell).join(';')).join('\r\n'),
      'text/csv;charset=utf-8',
    );
    return;
  }
  saveFile(
    rows.length === 1 ? 'observatorio-ficha-' + rows[0].id + '.md' : 'observatorio-informe.md',
    markdown(rows),
    'text/markdown;charset=utf-8',
  );
}
async function copyQuery(id) {
  const c = state.consultations.find((c) => c.id === id);
  if (!c) return;
  let text;
  try {
    text = await queryPrompt(c);
  } catch (e) {
    toast(e.message);
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    toast('Consulta copiada (anonimizada). Pégala en el chat.');
  } catch {
    saveFile(c.id + '.txt', text, 'text/plain;charset=utf-8');
    toast('El navegador no permite copiar; se descargó la consulta.');
  }
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (!b || b.disabled) return;
  try {
    if (b.dataset.view || b.dataset.go || b.dataset.consultTab) {
      view = b.dataset.view || b.dataset.go || b.dataset.consultTab;
      render();
    }
    if (b.dataset.detail) showDetail(b.dataset.detail);
    if (b.dataset.export) download(b.dataset.export);
    if (b.hasAttribute('data-single') && selected) download('md', [selected]);
    if (b.hasAttribute('data-print')) window.print();
    if (b.dataset.sourcePage) {
      sourcePage += Number(b.dataset.sourcePage);
      updateSources();
    }
    if (b.dataset.sourceEdit) editSource(b.dataset.sourceEdit);
    if (b.dataset.askServer) askAboutServer(b.dataset.askServer);
    if (b.dataset.copyQuery) await copyQuery(b.dataset.copyQuery);
    if (b.dataset.downloadQuery) {
      const c = state.consultations.find((c) => c.id === b.dataset.downloadQuery);
      try {
        saveFile(c.id + '.txt', await queryPrompt(c), 'text/plain;charset=utf-8');
      } catch (e) {
        toast(e.message);
      }
    }
    if (b.dataset.answer) showAnswerForm(b.dataset.answer);
    if (b.dataset.saveAnswer) {
      const id = b.dataset.saveAnswer;
      // Los seudónimos (SRV01, DOM01…) vuelven a ser los nombres reales antes de validar y guardar.
      const pasted = JSON.parse($('answer-json').value);
      const raw =
        storageMode === 'server' && pasted && typeof pasted === 'object'
          ? (await chatPost('api/chat/restore', { response: pasted })).response
          : pasted;
      const a = validateAnswer(raw, id);
      if (
        await mutate(() => {
          state.consultations.find((c) => c.id === id).answer = a;
        })
      ) {
        $('detail').close();
        renderConsult();
        toast('Respuesta incorporada.');
      }
    }
    if (b.hasAttribute('data-save-extra') && selected) {
      const data = JSON.parse($('extra-json').value);
      if (!data || Array.isArray(data) || typeof data !== 'object')
        throw Error('Introduce un objeto JSON con secciones del inventario.');
      const sid = String(selected.id);
      if (
        await mutate(() => {
          state.serverExtra[sid] = {
            inventory: data,
            recorded: new Date().toISOString(),
            origin: 'Información aportada; no verificada automáticamente',
          };
        })
      ) {
        showDetail(sid);
        toast('Información ampliada guardada.');
      }
    }
  } catch (err) {
    toast('No se completó: ' + err.message);
  }
});
document.addEventListener('change', async (e) => {
  const el = e.target;
  if (el.dataset.sourceToggle) {
    const s = state.sources.find((s) => s.id === el.dataset.sourceToggle);
    const enabled = el.checked;
    if (
      await mutate(() => {
        s.enabled = enabled;
      })
    )
      updateSources();
    else el.checked = !enabled;
  }
});
$('close-detail').onclick = () => $('detail').close();
$('export-top').onclick = () => download('csv');
// «Cerrar sesión» solo aparece si el servidor pide contraseña.
if (location.protocol !== 'file:')
  fetch('api/health', { cache: 'no-store' })
    .then((r) => (r.ok ? r.json() : null))
    .then((health) => {
      if (health) {
        const ai = health.ai !== false,
          notes = health.notes !== false;
        $('rail-ai').textContent = ai ? 'Consultas con IA activas' : 'Sin consultas con IA';
        if (ai !== aiEnabled || notes !== notesAvailable) {
          aiEnabled = ai;
          notesAvailable = notes;
          render();
        }
      }
      if (health?.auth !== true) return;
      const button = $('logout');
      button.hidden = false;
      button.onclick = async () => {
        button.disabled = true;
        try {
          await fetch('api/logout', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
            body: '{}',
          });
        } catch {}
        location.replace('login');
      };
    })
    .catch(() => {});
render();
init();
document.addEventListener('click', (e) => {
  const button = e.target.closest('button');
  if (button && !button.disabled && button.dataset.sourcePage)
    window.scrollTo?.({ top: 0, left: 0, behavior: 'auto' });
});

document.addEventListener('change', (e) => {
  if (e.target.id === 'restore') {
    const label = $('restore-filename');
    if (label)
      label.textContent = e.target.files?.[0]
        ? 'Archivo seleccionado: ' + e.target.files[0].name
        : 'Ningún archivo seleccionado.';
  }
});
