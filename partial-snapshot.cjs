'use strict';
const { profiles, matches } = require('./review-profiles.cjs');
function mergePartial(raw, previous, keys) {
  const parts = raw.body.split(/^=== ([^\r\n=]+) ===\r?\n/m),
    s = {};
  for (let i = 1; i < parts.length; i += 2) s[parts[i]] = parts[i + 1].trim();
  if (
    raw.mode !== 'partial' ||
    !Array.isArray(raw.profiles) ||
    JSON.stringify([...raw.profiles].sort()) !== JSON.stringify([...keys].sort()) ||
    keys.some((k) => !profiles[k]) ||
    !s.IDENTIDAD ||
    !Object.hasOwn(s, 'PAQUETES PARCIALES') ||
    !Object.hasOwn(s, 'SERVICIOS PARCIALES') ||
    !Object.hasOwn(s, 'FIN')
  )
    throw Error('Evidencia parcial incompleta.');
  const identity = s.IDENTIDAD.split(/\r?\n/),
    at = identity.findIndex((l) => /^uid=\d+\(inventario_ro\)/.test(l));
  if (at < 0 || /^uid=0\b/.test(identity[at]) || identity[at + 1] !== previous.hostname)
    throw Error('Identidad no válida.');
  const incoming = s['PAQUETES PARCIALES']
    .split(/\r?\n/)
    .filter(Boolean)
    .map((l) => l.split('\t'))
    .filter((p) => p.length >= 3)
    .map(([name, version, architecture]) => ({ name, version, architecture }));
  if (incoming.some((p) => !matches(keys, 'packages', p.name))) throw Error('Paquete fuera de alcance.');
  const packages = [...previous.packages.filter((p) => !matches(keys, 'packages', p.name)), ...incoming];
  if (keys.includes('kernel') && !identity[at + 2]) throw Error('Kernel activo no disponible.');
  const incomingServices = s['SERVICIOS PARCIALES']
    .split(/\r?\n/)
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p[0]?.endsWith('.service'))
    .map(([unit, load, active, sub]) => ({ unit, load, active, sub }));
  if (incomingServices.some((p) => !matches(keys, 'services', p.unit)))
    throw Error('Servicio fuera de alcance.');
  const activeServices = [
      ...(previous.activeServices || []).filter((p) => !matches(keys, 'services', p.unit)),
      ...incomingServices,
    ],
    componentCheckedAt = { ...previous.componentCheckedAt };
  for (const key of keys) componentCheckedAt[key] = raw.checkedAt;
  return {
    ...previous,
    ...(keys.includes('kernel') ? { runningKernel: identity[at + 2] } : {}),
    packages,
    activeServices,
    activePhp: activeServices.filter((p) => /php.*fpm/i.test(p.unit)),
    phpRuntimes: packages.filter((p) =>
      /^(?:(?:plesk|alt)-php\d\d|ea-php\d\d-php(?:-cli|-fpm)?|php\d*(?:\.\d+)?(?:-cli|-fpm)?)$/.test(p.name),
    ),
    corePackages: packages.filter((p) =>
      /^(?:sw-nginx|nginx|ea-nginx|sw-cp-server|sw-engine|httpd|apache2|mod_http2|ea-apache24|openssh-server|openssl|sudo)(?::[^ ]+)?$/.test(
        p.name,
      ),
    ),
    componentCheckedAt,
    lastPartialAt: raw.checkedAt,
    lastPartialProfiles: keys,
    partialEvidence: { checkedAt: raw.checkedAt, profiles: keys, readOnly: true, limited: raw.limited },
    ...(keys.includes('nginx')
      ? { webConfigPartial: s['WEB CONFIG PARCIAL'] || 'Sin acceso a la configuración parcial.' }
      : {}),
  };
}
module.exports = { mergePartial };
