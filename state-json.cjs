'use strict';
// Lectura de archivos JSON de estado (data/osv/confirmations.json, notified.json…).
//   - Si el archivo no existe: valor por defecto, sin aviso (primer arranque).
//   - Si existe pero no se puede interpretar o no tiene el formato esperado: se conserva una copia
//     en <archivo>.danado, se registra un error claro en consola (una vez por versión del archivo,
//     no en cada lectura) y se devuelve damaged: true para que quien llama elija un comportamiento
//     seguro (no tratarlo como «vacío» sin más).
//   - Cualquier otro error de lectura (bloqueo, permisos) se lanza: un archivo que no se ha podido
//     leer no se puede dar por vacío ni sobrescribir.
const fs = require('node:fs');

const reported = new Set();

function readStateJson(
  file,
  {
    fallback = () => ({}),
    valid = () => true,
    label = file,
    action = 'Se continúa con un estado vacío.',
  } = {},
) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return { value: fallback(), damaged: false };
    throw e;
  }
  try {
    const value = JSON.parse(text.replace(/^﻿/, ''));
    if (!valid(value)) throw Error('formato no válido');
    return { value, damaged: false };
  } catch (e) {
    let stamp = '';
    try {
      const st = fs.statSync(file);
      stamp = st.mtimeMs + ':' + st.size;
    } catch {}
    const id = file + '|' + stamp;
    if (!reported.has(id)) {
      reported.add(id);
      let copy = '';
      try {
        fs.copyFileSync(file, file + '.danado');
        copy = `Copia conservada en ${file}.danado.`;
      } catch (c) {
        copy = `No se pudo guardar la copia ${file}.danado: ${c.message}.`;
      }
      console.error(`Observatorio: ${label} está dañado (${e.message}). ${copy} ${action}`);
    }
    return { value: fallback(), damaged: true, error: e.message };
  }
}

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

module.exports = { readStateJson, isObject };
