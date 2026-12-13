'use strict';
const fs = require('node:fs'),
  path = require('node:path');
function validState(s) {
  return (
    s &&
    s.schema === 2 &&
    Array.isArray(s.sources) &&
    s.sources.length <= 5000 &&
    Array.isArray(s.analyses) &&
    s.analyses.length <= 3000 &&
    Array.isArray(s.consultations) &&
    s.consultations.length <= 3000 &&
    s.serverExtra &&
    typeof s.serverExtra === 'object' &&
    !Array.isArray(s.serverExtra)
  );
}
function migrate(s) {
  s.news = Array.isArray(s.news) ? s.news : [];
  s.collection = { enabled: true, intervalMinutes: 60, ...s.collection };
  s.collection.intervalMinutes = Math.max(30, Math.min(1440, Number(s.collection.intervalMinutes) || 60));
  for (const source of s.sources) {
    if (source.url === 'https://www.fortinet.com/blog/psirt-blogs' && !source.feedUrl) {
      source.feedUrl = 'https://filestore.fortinet.com/fortiguard/rss/ir.xml';
      source.channelNote =
        'RSS de avisos PSIRT de Fortinet; no son las entradas del blog, cuya política no admite este recolector.';
      if (source.name === 'Fortinet · PSIRT Blogs') source.name = 'Fortinet · Avisos PSIRT';
    }
    if (source.automatic === undefined)
      source.automatic =
        /wordfence\.com\/blog|support\.cpanel\.net\/hc\/|fortinet\.com\/blog\/psirt-blogs|cybersecuritynews\.com\/category\/cyber-security|support\.plesk\.com\/hc\//.test(
          source.url,
        );
  }
  return s;
}
// La evidencia completa de paquetes (listas de varios cientos de KB por servidor) se guarda
// aparte, un archivo por identificador, para que state.json no crezca sin límite.
// Los identificadores son el hash del contenido: un archivo escrito no cambia nunca.
function createEvidenceStore(dir) {
  const valid = (id) => typeof id === 'string' && /^[a-f0-9]{24}$/.test(id);
  const cache = new Map();
  function get(id) {
    if (!valid(id)) return undefined;
    if (cache.has(id)) return cache.get(id);
    try {
      const value = JSON.parse(fs.readFileSync(path.join(dir, id + '.json'), 'utf8'));
      if (cache.size > 200) cache.delete(cache.keys().next().value);
      cache.set(id, value);
      return value;
    } catch (e) {
      if (e.code === 'ENOENT') return undefined;
      throw e;
    }
  }
  function put(id, value) {
    if (!valid(id)) throw Error('Identificador de evidencia no válido');
    const target = path.join(dir, id + '.json');
    if (cache.has(id) || fs.existsSync(target)) return;
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(target + '.tmp', JSON.stringify(value), { mode: 0o600 });
    fs.renameSync(target + '.tmp', target);
  }
  return { get, put, dir };
}
function createStore(file = path.join(__dirname, 'data', 'state.json')) {
  const evidence = createEvidenceStore(path.join(path.dirname(file), 'evidence'));
  let known = null; // { stamp, revision } para responder a consultas de revisión sin leer todo
  const stampOf = () => {
    const st = fs.statSync(file);
    return st.mtimeMs + ':' + st.size;
  };
  function read() {
    try {
      const r = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!Number.isSafeInteger(r.revision) || !validState(r.state)) throw Error('Estado no válido');
      r.state = migrate(r.state);
      // Migración: la evidencia antigua incrustada pasa al almacén separado en el siguiente guardado.
      if (r.state.inventoryEvidence) for (const [id, v] of Object.entries(r.state.inventoryEvidence)) evidence.put(id, v);
      delete r.state.inventoryEvidence;
      try {
        known = { stamp: stampOf(), revision: r.revision };
      } catch {}
      return r;
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
      const seed = JSON.parse(fs.readFileSync(path.join(__dirname, 'seed-state.json'), 'utf8'));
      return { revision: 0, state: migrate(seed) };
    }
  }
  function save(state, expected) {
    const current = read();
    if (expected !== undefined && current.revision !== expected) {
      const e = Error('Hay cambios externos. Actualiza antes de guardar.');
      e.code = 'CONFLICT';
      throw e;
    }
    if (!validState(state)) throw Error('Formato no válido');
    if (state.inventoryEvidence) {
      for (const [id, v] of Object.entries(state.inventoryEvidence)) evidence.put(id, v);
      delete state.inventoryEvidence;
    }
    const record = { revision: current.revision + 1, state: migrate(state) };
    const data = JSON.stringify(record);
    if (Buffer.byteLength(data) > 12e6)
      throw Error('El estado supera 12 MB. Exporta el histórico de coincidencias y revisa su tamaño.');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file + '.tmp', data, { mode: 0o600 });
    fs.renameSync(file + '.tmp', file);
    try {
      known = { stamp: stampOf(), revision: record.revision };
    } catch {}
    return record;
  }
  function update(fn) {
    const r = read();
    fn(r.state);
    return save(r.state, r.revision);
  }
  // Revisión actual sin parsear el estado completo si el archivo no ha cambiado.
  function revision() {
    try {
      if (known && known.stamp === stampOf()) return known.revision;
    } catch (e) {
      if (e.code === 'ENOENT') return 0;
    }
    return read().revision;
  }
  return { read, save, update, revision, evidence, file };
}
module.exports = { createStore, createEvidenceStore, validState, migrate };
