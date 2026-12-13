#!/usr/bin/env node
'use strict';
// Copia al servidor solo el estado que evita repetir trabajo y avisos: state.json, osv/case-history.json,
// osv/confirmations.json, osv/notified.json y la carpeta consultas/. Nada más: ni inventory.js, ni
// *.dpapi (DPAPI solo vale en ese Windows), ni session-secret, ni descargas de OSV, ni registros.
//
// Uso: node deploy/migrar-datos.cjs --origen <carpeta data de Windows> --destino <carpeta nueva o vacía>
// No sobrescribe: si algún archivo ya existe en el destino, se detiene antes de copiar nada.
// Solo muestra recuentos.
const fs = require('node:fs');
const path = require('node:path');

const FILES = ['state.json', 'osv/case-history.json', 'osv/confirmations.json', 'osv/notified.json'];
const DIRS = ['consultas'];

// Archivos normales bajo una carpeta (rutas relativas con /). Los enlaces simbólicos se ignoran.
function walk(root, rel = '') {
  const dir = path.join(root, rel);
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const child = rel ? rel + '/' + e.name : e.name;
    if (e.isDirectory()) return walk(root, child);
    return e.isFile() ? [child] : [];
  });
}

function plan(src) {
  const list = [];
  for (const rel of FILES) {
    const st = fs.lstatSync(path.join(src, rel), { throwIfNoEntry: false });
    if (st?.isFile()) list.push(rel);
  }
  for (const d of DIRS) {
    const st = fs.lstatSync(path.join(src, d), { throwIfNoEntry: false });
    if (st?.isDirectory()) list.push(...walk(src, d));
  }
  return list;
}

function migrate(src, dest) {
  if (!fs.statSync(src, { throwIfNoEntry: false })?.isDirectory())
    throw Error('La carpeta de origen no existe: ' + src);
  const list = plan(src);
  const clash = list.filter((rel) => fs.existsSync(path.join(dest, rel)));
  if (clash.length)
    throw Error(
      `${clash.length} archivo(s) ya existe(n) en el destino. No se ha copiado nada; usa una carpeta nueva.`,
    );
  for (const rel of list) {
    const to = path.join(dest, rel);
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.copyFileSync(path.join(src, rel), to, fs.constants.COPYFILE_EXCL);
  }
  return { copied: list.length, missing: FILES.filter((f) => !list.includes(f)).length };
}

if (require.main === module) {
  try {
    const argv = process.argv.slice(2);
    const get = (name) => {
      const i = argv.indexOf(name);
      return i >= 0 && argv[i + 1] ? path.resolve(argv[i + 1]) : null;
    };
    const src = get('--origen'),
      dest = get('--destino');
    if (!src || !dest)
      throw Error('Uso: node deploy/migrar-datos.cjs --origen <carpeta data> --destino <carpeta>');
    const r = migrate(src, dest);
    console.log(`Copiados ${r.copied} archivo(s) a ${dest}.`);
    if (r.missing)
      console.log(`AVISO: ${r.missing} de los ${FILES.length} archivos de estado no estaban en el origen.`);
  } catch (e) {
    console.error(e.message);
    process.exitCode = 2;
  }
}
module.exports = { migrate, plan, FILES, DIRS };
