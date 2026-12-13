'use strict';
// Apartado «Mitigación» de los avisos sin corrección: texto de la fuente (workaround), pautas
// generales según el tipo de aviso y la mitigación aplicada que anotó el usuario al dormirlo.
// Las pautas son generales, no un hecho comprobado en el servidor: la interfaz las etiqueta así.

const EOL = [
  'Reducir los servicios expuestos a internet',
  'Limitar el acceso por IP',
  'Copias de seguridad verificadas',
  'Vigilar los registros',
];
const MIGRATION = 'Plan de migración con fecha';
const PACKAGE = ['Desactivar o desinstalar el componente si no se usa', 'Limitar su exposición a internet'];
const MAX_SOURCE = 600;

function sourceOf(advisories) {
  for (const a of advisories || []) {
    const text = String(a?.details || a?.summary || '');
    const para = text.split(/\n\s*\n/).find((p) => /workaround|mitigat/i.test(p));
    if (para) {
      const t = para.trim();
      return {
        text: t.length > MAX_SOURCE ? t.slice(0, MAX_SOURCE - 1) + '…' : t,
        url: a.url || null,
        id: a.id || null,
      };
    }
  }
  return null;
}

// server: { type?, fixAvailable, sleep? } · advisories: los del hallazgo.
function mitigationOf(server, advisories = [], { type, noMigration = false, applied = null } = {}) {
  const kind = type || server.type;
  if (server.fixAvailable !== false || kind === 'obsolete') return null;
  const guidance = kind === 'eol' ? [...EOL, ...(noMigration ? [] : [MIGRATION])] : [...PACKAGE];
  return { source: sourceOf(advisories), guidance, applied: applied || null };
}

module.exports = { mitigationOf };
