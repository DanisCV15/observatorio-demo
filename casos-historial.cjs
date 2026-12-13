'use strict';
// Historial de los casos de Prioridades (data/osv/case-history.json): primera vez visto de cada
// caso y servidor, último estado conocido y línea de tiempo. Escritura atómica (tmp + rename).
// Si el archivo falta o está dañado se empieza vacío; el dañado se conserva como .danado.
const fs = require('node:fs'),
  path = require('node:path');
const { serverKey, applyHistory } = require('./casos.cjs');

const MAX_EVENTS = 200;
const MAX_CASES = 3000;
const LABEL = {
  confirmed: 'confirmado en el servidor',
  unconfirmed: 'por revisar',
  pending: 'pendiente de comprobar',
  dismissed: 'descartado',
};

function createCaseHistory(file, { notifiedFile = path.join(path.dirname(file), 'notified.json') } = {}) {
  function read() {
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!data || typeof data !== 'object' || typeof data.cases !== 'object' || Array.isArray(data.cases))
        throw Error('Formato no válido');
      return data;
    } catch (e) {
      if (e.code !== 'ENOENT')
        try {
          fs.copyFileSync(file, file + '.danado');
        } catch {}
      return { version: 1, cases: {} };
    }
  }
  function write(data) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file + '.tmp', JSON.stringify(data));
    fs.renameSync(file + '.tmp', file);
  }
  function readNotified() {
    try {
      return JSON.parse(fs.readFileSync(notifiedFile, 'utf8')).keys || {};
    } catch {
      return {};
    }
  }

  // cases: los de buildCases. Opciones:
  //   consultations, analyses: de state.json, para los eventos «consulted».
  //   complete: { osv, news } false si esa fuente no estaba disponible (no se dan casos por desaparecidos).
  // Devuelve los mismos casos con firstSeen, lastChange y timeline del historial.
  function update(
    cases,
    now = new Date().toISOString(),
    { consultations = [], analyses = [], complete = { osv: true, news: true } } = {},
  ) {
    const data = read();
    const before = JSON.stringify(data);
    const notified = readNotified();
    const seen = new Set();
    for (const c of cases) {
      seen.add(c.id);
      let h = data.cases[c.id];
      if (h) {
        h.events = Array.isArray(h.events) ? h.events : [];
        h.servers = h.servers && typeof h.servers === 'object' ? h.servers : {};
        h.newsIds = Array.isArray(h.newsIds) ? h.newsIds : [];
      }
      const add = (e) => {
        if (!e.at || h.events.some((x) => x.key === e.key)) return;
        h.events.push(e);
      };
      if (!h) {
        h = data.cases[c.id] = {
          firstSeen: c.firstSeen && c.firstSeen < now ? c.firstSeen : now,
          lastChange: null,
          state: c.state,
          servers: {},
          newsIds: [],
          events: [],
        };
        const n = c.servers.length;
        add({
          key: 'detected|' + now,
          at: h.firstSeen,
          type: 'detected',
          text:
            c.state === 'informational'
              ? 'Noticia sin servidores relacionados.'
              : 'Caso detectado en ' + n + (n === 1 ? ' servidor' : ' servidores') + '.',
        });
        for (const s of c.servers)
          h.servers[serverKey(s)] = { alias: s.alias, firstSeen: h.firstSeen, state: s.state };
      } else if (h.state === 'gone') {
        add({ key: 'reopened|' + now, at: now, type: 'reopened', text: 'El caso vuelve a aparecer.' });
      }
      h.state = c.state;

      // Servidores nuevos, cambios de estado y servidores que ya no aparecen.
      const current = new Set();
      for (const s of c.servers) {
        const key = serverKey(s);
        current.add(key);
        const prev = h.servers[key];
        if (!prev) {
          h.servers[key] = { alias: s.alias, firstSeen: now, state: s.state };
          add({
            key: 'detected|' + key + '|' + now,
            at: now,
            type: 'detected',
            alias: s.alias,
            text:
              s.alias +
              ' se añade al caso (' +
              LABEL[s.state] +
              (s.origin === 'news' ? ', por una noticia' : '') +
              ').',
          });
          continue;
        }
        if (prev.state !== s.state) {
          const back = prev.state === 'gone';
          const type = s.state === 'pending' ? 'reopened' : s.state;
          add({
            key: type + '|' + key + '|' + now,
            at: now,
            type,
            alias: s.alias,
            text:
              s.alias +
              (back ? ' vuelve a aparecer: ' : ': ') +
              (LABEL[prev.state] && !back ? LABEL[prev.state] + ' → ' : '') +
              LABEL[s.state] +
              '. ' +
              (s.reason || ''),
          });
          prev.state = s.state;
        }
      }
      for (const [key, prev] of Object.entries(h.servers))
        if (!current.has(key) && prev.state !== 'gone') {
          add({
            key: 'gone|' + key + '|' + now,
            at: now,
            type: 'dismissed',
            alias: prev.alias,
            text:
              prev.alias +
              ' ya no aparece en el análisis (paquete actualizado o retirado, o noticia sin relación).',
          });
          prev.state = 'gone';
        }

      // Noticias nuevas en el caso (la propia noticia de un caso de noticia ya es su «detected»).
      for (const src of c.sources.filter((x) => x.type === 'news')) {
        if (!h.newsIds.includes(src.newsId)) {
          h.newsIds.push(src.newsId);
          if (c.id !== 'news:' + src.newsId)
            add({
              key: 'news|' + src.newsId,
              at: src.firstSeen && src.firstSeen < now ? src.firstSeen : now,
              type: 'news',
              text: 'Noticia relacionada: ' + src.title,
            });
        }
        // Consultas al chat y análisis de la noticia.
        for (const q of consultations.filter((q) => q.newsId === src.newsId)) {
          const title = q.title || src.title;
          if (q.delivery?.queuedAt)
            add({
              key: 'consulted|' + q.id + '|queued',
              at: q.delivery.queuedAt,
              type: 'consulted',
              text: 'Consulta enviada al chat: ' + title,
            });
          if (q.delivery?.answeredAt)
            add({
              key: 'consulted|' + q.id + '|answered',
              at: q.delivery.answeredAt,
              type: 'consulted',
              text: 'Consulta respondida: ' + title,
            });
        }
        for (const id of src.analysisIds || []) {
          const a = analyses.find((x) => x.id === id);
          if (a)
            add({
              key: 'consulted|analysis|' + id,
              at: /^\d{4}-\d\d-\d\d/.test(a.checked || '') ? a.checked : now,
              type: 'consulted',
              text: 'Análisis: ' + (a.title || id),
            });
        }
      }

      // Avisos enviados (notify.cjs guarda la clave del hallazgo y cuándo se avisó).
      for (const s of c.servers) {
        const n = s.findingKey && notified[s.findingKey];
        if (n?.at)
          add({
            key: 'notified|' + s.findingKey + '|' + n.at,
            at: n.at,
            type: 'notified',
            alias: s.alias,
            text: 'Aviso enviado de ' + s.alias + ' (prioridad ' + (n.priority || '—') + ').',
          });
      }

      if (h.events.length > MAX_EVENTS)
        h.events = h.events.sort((a, b) => String(a.at).localeCompare(String(b.at))).slice(-MAX_EVENTS);
      const latest = h.events
        .map((e) => e.at)
        .sort()
        .at(-1);
      h.lastChange = latest && latest > (h.lastChange || '') ? latest : h.lastChange || h.firstSeen;
    }

    // Casos que ya no aparecen (solo si su fuente estaba disponible en esta pasada).
    for (const [id, h] of Object.entries(data.cases)) {
      if (seen.has(id) || h.state === 'gone') continue;
      if (id.startsWith('osv:') ? complete.osv === false : complete.news === false) continue;
      h.state = 'gone';
      for (const s of Object.values(h.servers || {})) s.state = 'gone';
      h.events.push({
        key: 'gone|' + now,
        at: now,
        type: 'dismissed',
        text: 'El caso ya no aparece en el análisis.',
      });
      h.events = h.events.slice(-MAX_EVENTS);
      h.lastChange = now;
    }
    // Límite de casos guardados: se olvidan primero los desaparecidos más antiguos.
    const ids = Object.keys(data.cases);
    if (ids.length > MAX_CASES)
      for (const id of ids
        .filter((id) => data.cases[id].state === 'gone')
        .sort((a, b) => String(data.cases[a].lastChange).localeCompare(String(data.cases[b].lastChange)))
        .slice(0, ids.length - MAX_CASES))
        delete data.cases[id];

    if (JSON.stringify(data) !== before) write(data);
    applyHistory(cases, data);
    return cases;
  }

  return { read, update, file };
}

module.exports = { createCaseHistory, MAX_EVENTS };
