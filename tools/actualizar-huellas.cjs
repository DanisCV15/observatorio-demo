#!/usr/bin/env node
'use strict';
// Recalcula las huellas SHA256 de las consultas SSH fijas y las guarda en queryHashes de
// config.local.json. Equivale a Actualizar-Huellas.ps1 y sirve en cualquier sistema.
//
//   node tools/actualizar-huellas.cjs            reescribe queryHashes
//   node tools/actualizar-huellas.cjs --check    solo compara; código 1 si hay diferencias
//   --config <archivo>   otra configuración (pruebas)    --lookup-dir <carpeta>   otras búsquedas
//
// Ejecútalo SOLO después de revisar a mano un cambio intencionado en las consultas: Observatorio se
// niega a ejecutar una consulta cuya huella no coincide. Muestra nombres y estado, nunca las huellas.
const fs = require('node:fs'),
  path = require('node:path'),
  crypto = require('node:crypto');
const { loadConfig } = require('./../config.cjs');

const APP_DIR = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const opts = { check: false, config: path.join(APP_DIR, 'config.local.json'), lookupDir: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--check') opts.check = true;
    else if (arg === '--config' || arg === '--lookup-dir') {
      if (!argv[i + 1]) throw Error(`Falta el valor de ${arg}.`);
      opts[arg === '--config' ? 'config' : 'lookupDir'] = path.resolve(argv[++i]);
    } else
      throw Error(
        `Argumento desconocido: ${arg}. Uso: actualizar-huellas.cjs [--check] [--config <archivo>]`,
      );
  }
  return opts;
}

// Consultas fijas que se ejecutan: las dos de inventario y las búsquedas de lookup-queries/*.sh.
function queryFiles(config, lookupDir) {
  const root = path.resolve(config.workspaceRoot);
  const queryDir = path.resolve(root, config.queryDir);
  const lookups = fs
    .readdirSync(lookupDir)
    .filter((n) => n.endsWith('.sh'))
    .sort()
    .map((n) => path.join(lookupDir, n));
  return [
    path.join(queryDir, 'consulta-lectura.txt'),
    path.join(queryDir, 'complemento-paquetes.txt'),
    ...lookups,
  ].map((full) => ({
    full,
    // Las consultas propias de la app llevan siempre la clave lógica, estén donde estén instaladas.
    rel: lookups.includes(full)
      ? `apps/inventario-servidores/lookup-queries/${path.basename(full)}`
      : path.relative(root, full).split(path.sep).join('/'),
  }));
}

function run(argv, out = console.log) {
  const opts = parseArgs(argv);
  const config = loadConfig(opts.config);
  if (typeof config.queryDir !== 'string' || !config.queryDir)
    throw Error('Falta queryDir en la configuración.');
  const raw = JSON.parse(fs.readFileSync(opts.config, 'utf8').replace(/^﻿/, ''));
  const current = raw.queryHashes && typeof raw.queryHashes === 'object' ? raw.queryHashes : {};
  const hashes = {};
  const state = [];
  for (const { full, rel } of queryFiles(config, opts.lookupDir || path.join(APP_DIR, 'lookup-queries'))) {
    hashes[rel] = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    state.push([
      rel,
      !Object.hasOwn(current, rel) ? 'nueva' : current[rel] === hashes[rel] ? 'sin cambios' : 'cambiada',
    ]);
  }
  for (const rel of Object.keys(current)) if (!Object.hasOwn(hashes, rel)) state.push([rel, 'sobra']);
  for (const [rel, s] of state) out(`${s.padEnd(11)} ${rel}`);
  const differences = state.filter(([, s]) => s !== 'sin cambios').length;
  if (opts.check) {
    out(differences ? `Hay ${differences} diferencia(s) con queryHashes.` : 'Las huellas coinciden.');
    return differences ? 1 : 0;
  }
  raw.queryHashes = hashes;
  const tmp = opts.config + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(raw, null, 2) + '\n');
  fs.renameSync(tmp, opts.config);
  out(`Huellas actualizadas: ${Object.keys(hashes).length}`);
  return 0;
}

if (require.main === module) {
  try {
    process.exitCode = run(process.argv.slice(2));
  } catch (e) {
    console.error(e.message);
    process.exitCode = 2;
  }
}
module.exports = { run, queryFiles };
