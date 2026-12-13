'use strict';
// Fija la contraseña común de Observatorio: la pide dos veces sin mostrarla y guarda solo su hash
// scrypt en auth.passwordHash de config.local.json, sin tocar el resto del archivo.
// Uso: node tools/fijar-contrasena.cjs [--config <archivo>]
// Sin terminal (pruebas): lee dos líneas de la entrada estándar.
const fs = require('node:fs');
const path = require('node:path');
const { hashPassword } = require('../auth.cjs');
const { fail, readSecrets } = require('./entrada.cjs');

const args = process.argv.slice(2);
const i = args.indexOf('--config');
const configFile = path.resolve(
  i >= 0 && args[i + 1] ? args[i + 1] : path.join(__dirname, '..', 'config.local.json'),
);

async function main() {
  const [first, second] = await readSecrets(['Contraseña: ', 'Repite la contraseña: ']);
  if (first === '' || second === '') fail('La contraseña no puede estar vacía. No se ha cambiado nada.');
  if (first !== second) fail('Las contraseñas no coinciden. No se ha cambiado nada.');

  let config = {};
  try {
    config = JSON.parse(fs.readFileSync(configFile, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    if (e.code !== 'ENOENT')
      fail(path.basename(configFile) + ' no es un JSON válido; corrígelo antes. No se ha cambiado nada.');
  }
  if (!config || typeof config !== 'object' || Array.isArray(config))
    fail(path.basename(configFile) + ' debe contener un objeto JSON. No se ha cambiado nada.');
  if (
    config.auth !== undefined &&
    (typeof config.auth !== 'object' || config.auth === null || Array.isArray(config.auth))
  )
    fail('auth en ' + path.basename(configFile) + ' debe ser un objeto. No se ha cambiado nada.');

  let hash;
  try {
    hash = hashPassword(first);
  } catch (e) {
    fail(e.message + ' No se ha cambiado nada.');
  }
  config.auth = { ...(config.auth || {}), passwordHash: hash };

  // Escritura atómica conservando los permisos del archivo original (600 en el servidor).
  let mode = 0o600;
  try {
    mode = fs.statSync(configFile).mode & 0o777;
  } catch {}
  const tmp = configFile + '.' + process.pid + '.tmp';
  try {
    fs.writeFileSync(tmp, JSON.stringify(config, null, 2) + '\n', { mode, flag: 'wx' });
    fs.renameSync(tmp, configFile);
  } catch (e) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {}
    fail('No se pudo guardar ' + configFile + ': ' + (e.code || e.message));
  }
  process.stdout.write(
    'Contraseña guardada como hash en ' +
      configFile +
      '.\n' +
      (config.auth.enabled === true
        ? 'Reinicia Observatorio para aplicarla.\n'
        : 'Para pedirla al entrar, pon "auth": { "enabled": true } (necesita tls) y reinicia Observatorio.\n'),
  );
}

main();
