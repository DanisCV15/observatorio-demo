'use strict';
const { componentScope } = require('./component-scope.cjs');
// Mentions nominate topics. Only explicit scope evidence can bind an asset.
const scopedProducts = {
  php: ['PHP', 'Plesk', 'cPanel'],
  nginx: ['NGINX', 'Plesk', 'cPanel'],
  apache: ['Apache HTTP Server', 'cPanel'],
  plesk: ['Plesk'],
  cpanel: ['cPanel'],
  extension: ['Plesk'],
  rest: ['Plesk'],
  openssl: ['OpenSSL'],
  roundcube: ['Roundcube', 'Plesk', 'cPanel'],
  upload: ['Roundcube', 'Plesk', 'cPanel'],
  toolkit: ['cPanel'],
  exim: ['Exim', 'cPanel'],
  accelerate: ['cPanel'],
};
function classifyAssociation(n, result, review, assets, rules, validRule) {
  const candidates = result.matches,
    confirmed = [],
    possible = [];
  const specialized =
      /\b(?:pan-os|panorama|palo alto|fortigate|fortios|fortinet|routeros|cisco|vmware|vcenter|esxi|netweaver|apache roller)\b/i.test(
        n.title + ' ' + (n.excerpt || ''),
      ),
    primaryPanel = /^https:\/\/support\.(?:plesk\.com|cpanel\.net)\//i.test(n.url || '');
  result.componentPossibilities = [];
  for (const m of candidates) {
    const asset = assets.find((a) => a.alias === m.alias),
      verdict = review?.results.find((r) => r.alias === m.alias),
      allowed = scopedProducts[review?.kind] || [],
      scope = componentScope(n, asset),
      curated =
        scope.present &&
        (!specialized || primaryPanel) &&
        review?.sourceVerified &&
        allowed.length &&
        verdict &&
        !['not_applicable', 'informational'].includes(verdict.status);
    if (
      review?.sourceVerified &&
      !scope.present &&
      verdict?.status !== 'informational' &&
      !verdict?.checks.some((c) => c.component === 'Ámbito del proveedor') &&
      allowed.length
    )
      result.componentPossibilities.push({
        required: scope.required,
        missing: scope.missing || scope.required,
        reason:
          'El componente necesario no consta en el inventario. Tener el panel no demuestra que esté instalado ni que se utilice.',
      });
    const supported = m.products.filter(
      (product) =>
        (curated && allowed.includes(product)) ||
        (rules || []).some(
          (r) =>
            validRule(r) &&
            r.product === product &&
            (n.cves || []).includes(r.cve) &&
            r.os === asset?.os &&
            asset.packages.some((p) => p.name === r.package) &&
            (!review || scope.present),
        ),
    );
    if (supported.length) {
      const packages = (m.packages || []).filter((p) =>
        supported.some((product) => {
          const original = m.products.includes(product);
          return (
            original &&
            (rules || []).some(
              (r) =>
                validRule(r) &&
                r.product === product &&
                r.package === p.name &&
                r.os === asset.os &&
                (n.cves || []).includes(r.cve),
            )
          );
        }),
      );
      confirmed.push({
        ...m,
        products: supported,
        packages: curated ? m.packages : packages,
        associationEvidence: {
          basis: curated
            ? 'Criterio de producto/proveedor contrastado y componente inventariado'
            : 'Regla exacta aportada: producto, paquete, SO y CVE',
          source: curated ? review.source : null,
          components: curated
            ? scope.evidence
            : packages.map((p) => ({ component: p.name, version: p.version })),
          limits:
            'Confirma la relación del caso con el producto inventariado; no confirma explotación ni corrección efectiva.',
        },
      });
    }
    for (const product of m.products.filter((p) => !supported.includes(p))) possible.push(product);
  }
  result.componentPossibilities = [
    ...new Map(result.componentPossibilities.map((p) => [JSON.stringify(p), p])).values(),
  ];
  result.possibleRelations = [
    ...new Set([
      ...possible,
      ...result.products.filter((p) => !confirmed.some((m) => m.products.includes(p))),
    ]),
  ].map((product) => ({
    product,
    reason:
      'Mención de tecnología sin criterio suficiente que vincule el aviso con un activo concreto. Hay que confirmar producto/proveedor, componente y alcance del CVE.',
  }));
  result.matches = confirmed;
  result.association = confirmed.length ? 'confirmed' : 'possible';
  result.associationLabel = confirmed.length
    ? 'Coincidencia respaldada por criterio e inventario'
    : 'Posible relación · sin servidores asociados';
  if (review?.kind === 'informational') {
    result.association = 'informational';
    result.status = 'informational';
    result.matches = [];
  } else if (!confirmed.length) {
    result.status = 'possible_relation';
    result.missing = [
      ...result.missing,
      'Validar el producto y el componente afectados con el aviso primario, antes de seleccionar servidores. Una mención genérica no acredita relación con los activos.',
    ];
  }
  if (review) {
    result.versionReview = {
      ...review,
      results: review.results.filter((r) => confirmed.some((m) => m.alias === r.alias)),
    };
    if (!confirmed.length) result.versionReview.status = result.status;
  }
  return result;
}
module.exports = { classifyAssociation };
