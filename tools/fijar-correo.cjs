'use strict';
// Guarda la contraseña SMTP de Observatorio en un archivo de texto con permisos 600 (solo Linux).
// La ruta es notifications.email.passwordFile; en Windows se usa Configurar-Correo.ps1 (DPAPI).
// Uso: node tools/fijar-correo.cjs --file <ruta absoluta>
// Sin terminal (pruebas): lee dos líneas de la entrada estándar. Nunca muestra la contraseña.
const fs = require('node:fs');
const path = require('node:path');
const { fail, readSecrets } = require('./entrada.cjs');

// Escritura atómica: el archivo temporal nace ya con 600 y reemplaza al anterior.
function saveSecret(file, secret) {
  const tmp = file + '.' + process.pid + '.tmp';
  try {
    fs.writeFileSync(tmp, secret + '\n', { mode: 0o600, flag: 'wx' });
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, file);
  } catch (e) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {}
    fail('No se pudo guardar ' + file + ': ' + (e.code || e.message));
  }
}

async function main() {
  if (process.platform === 'win32')
    fail(
      'En Windows la contraseña SMTP se guarda con Configurar-Correo.ps1 (cifrada con DPAPI). No se ha cambiado nada.',
    );
  const args = process.argv.slice(2);
  const i = args.indexOf('--file');
  const target = i >= 0 ? args[i + 1] : '';
  if (!target || !path.isAbsolute(target))
    fail(
      'Indica la ruta absoluta de notifications.email.passwordFile: node tools/fijar-correo.cjs --file <ruta>.',
    );
  const file = path.resolve(target);

  const [first, second] = await readSecrets(['Contraseña SMTP: ', 'Repite la contraseña: ']);
  if (first === '' || second === '') fail('La contraseña no puede estar vacía. No se ha cambiado nada.');
  if (first !== second) fail('Las contraseñas no coinciden. No se ha cambiado nada.');

  saveSecret(file, first);
  process.stdout.write('Contraseña SMTP guardada en ' + file + ' (permisos 600).\n');
}

if (require.main === module) main();
module.exports = { saveSecret };
