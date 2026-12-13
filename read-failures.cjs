'use strict';
const descriptions = {
  timeout: [
    'Se agotó el tiempo de espera de la lectura.',
    'Comprobar conectividad y disponibilidad SSH; reintentar solo el dato pendiente.',
  ],
  authentication: [
    'El servidor rechazó la autenticación de la cuenta de inventario.',
    'Un administrador debe comprobar el acceso de inventario_ro y su clave o método autorizado; no se ha usado sudo.',
  ],
  host_key: [
    'La identidad SSH del servidor no coincide o no está verificada.',
    'Verificar la huella con el administrador por un canal conocido; no desactivar la comprobación de identidad.',
  ],
  refused: [
    'La conexión SSH fue rechazada.',
    'Comprobar que el servicio y puerto SSH autorizados estén disponibles y que el acceso esté permitido.',
  ],
  network: [
    'No se pudo alcanzar o resolver el destino SSH.',
    'Comprobar red, VPN y resolución del destino autorizado.',
  ],
  identity: [
    'No está disponible el archivo de identidad SSH autorizado.',
    'Revisar en este equipo la referencia a la clave de inventario, sin compartir su contenido.',
  ],
  permissions: [
    'El usuario no pudo leer el dato con sus permisos actuales.',
    'Aportar el dato desde el panel o mediante el administrador; no elevar privilegios ni cambiar permisos.',
  ],
  incomplete: [
    'La lectura no devolvió una evidencia completa y validable.',
    'Revisar el acceso y la disponibilidad del metadato; aportar desde el panel si no resulta legible.',
  ],
  integrity: [
    'Una consulta SSH fija ha cambiado y su huella ya no coincide con la registrada.',
    'No se ha conectado. Revisar a mano el cambio en la consulta; si es intencionado, ejecutar node tools/actualizar-huellas.cjs (o Actualizar-Huellas.ps1 en Windows).',
  ],
  config: [
    'La configuración local no autoriza este destino o está incompleta.',
    'Revisar config.local.json (servidores autorizados, rutas y usuario). No se ha conectado.',
  ],
  unknown: [
    'No se completó la lectura y no quedó registrada una causa técnica precisa.',
    'Comprobar acceso, identidad y conectividad; una nueva lectura registrará una categoría segura si puede determinarse.',
  ],
};
// Comprobaciones locales de verify-readonly.ps1 que se lanzan ANTES de su bloque try: PowerShell
// escribe el error no capturado en stderr sin el marcador OBSERVATORIO_ERROR. Son textos fijos del
// propio script (sin acentos, para no depender de la codificación de la consola) y nunca salida
// remota, que solo llega dentro del try y siempre con marcador. pwsh 7 puede partir el mensaje en
// varias líneas con «     | » delante: se normaliza antes de buscar.
const localChecks = [
  [
    /El destino o usuario no coinciden con el inventario autorizado/,
    'config',
    'El destino SSH configurado para este servidor (HostName, Port o User de su bloque Host) no coincide con la IP y el puerto del inventario autorizado o con sshUser.',
    'Revisar en este equipo el bloque Host del alias en el archivo de credenciales SSH, el inventario base y sshUser de config.local.json. No se ha conectado.',
  ],
  [/Destino fuera de los remotos autorizados/, 'config'],
  [/config\.local\.json/, 'config'],
  [/Integridad: la consulta .+ no coincide con su huella registrada/, 'integrity'],
];
function readFailure(error) {
  const stderr = String(error?.stderr || '');
  const marker = stderr.match(/OBSERVATORIO_ERROR:(\w+)/)?.[1];
  if (Object.hasOwn(descriptions, marker)) {
    const [reason, nextStep] = descriptions[marker];
    return { code: marker, reason, nextStep };
  }
  const text = stderr.replace(/\s*\r?\n[ \t]*(?:\|[ \t]*)?/g, ' ');
  const local = localChecks.find(([pattern]) => pattern.test(text));
  if (local) {
    const [, code, reason = descriptions[code][0], nextStep = descriptions[code][1]] = local;
    return { code, reason, nextStep };
  }
  // Ejecutor en Node (ssh-runner.cjs): el Error ya trae un código de esta lista. Solo el texto de
  // «config» se conserva (es fijo, escrito por el ejecutor y sin salida remota).
  if (typeof error?.code === 'string' && Object.hasOwn(descriptions, error.code)) {
    const [reason, nextStep] = descriptions[error.code];
    return {
      code: error.code,
      reason: error.code === 'config' && error.message ? error.message : reason,
      nextStep,
    };
  }
  const code =
    error?.code === 'ETIMEDOUT' || error?.killed
      ? 'timeout'
      : error?.code === 'ENOENT'
        ? 'identity'
        : 'unknown';
  const [reason, nextStep] = descriptions[code];
  return { code, reason, nextStep };
}
module.exports = { readFailure, descriptions };
