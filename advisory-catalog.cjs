'use strict';
// Hechos contrastados con las fuentes primarias el 24-11-2026. No contiene comandos.
const catalog = {
  45221939870871: {
    kind: 'upload',
    vendor: 'plesk',
    roundcube: '1.6.20',
    missing:
      'Ghostscript: falta el paquete completo y su revisión corregida por el proveedor del sistema; actualizar Roundcube no demuestra que Ghostscript esté corregido.',
  },
  45170603881111: {
    kind: 'cpanel',
    fixed: { 110: '11.110.0.164', 134: '11.134.0.77', 136: '11.136.0.54', 138: '11.138.0.28' },
    affected:
      'Ramas soportadas anteriores a la corrección; explotación mediante revendedores con permiso SSL.',
  },
  45152249350423: { kind: 'php', vendor: 'cpanel', release: 'november' },
  45146523211671: { kind: 'php', vendor: 'plesk', release: 'november' },
  45139407796119: {
    kind: 'nginx',
    vendor: 'plesk',
    fixedPlesk: { 81: 9, 82: 4 },
    affected: 'sw-nginx hasta 1.30.6; componentes de Plesk anteriores a 18.0.81.9 / 18.0.82.4.',
  },
  45136220741399: {
    kind: 'nginx',
    vendor: 'cpanel',
    affected: 'ea-nginx 1.31.8-1.2.1 y anteriores.',
    fixed: '1.31.9',
  },
  45133380394135: {
    kind: 'cpanel',
    requiredComponents: ['WP Toolkit'],
    fixed: { 110: '11.110.0.159', 134: '11.134.0.72', 136: '11.136.0.52', 138: '11.138.0.25' },
    affected: 'Revisiones anteriores al parche del proxy de WP Toolkit; no basta actualizar solo el Toolkit.',
  },
  44958593582103: { kind: 'apache', vendor: 'cpanel' },
  44915912496535: {
    kind: 'plesk',
    fixedPlesk: { 81: 8, 82: 3 },
    affected: 'Plesk Linux 18.0.77–18.0.81.7 y 18.0.82–18.0.82.2.',
  },
  44831088501527: {
    kind: 'extension',
    vendor: 'plesk',
    components: [['Site Import', '1.13.2']],
    affected: 'Site Import 1.13.1 y anteriores.',
  },
  44587312166551: {
    kind: 'roundcube',
    vendor: 'cpanel',
    fixed: '1.6.20',
    affected: 'Roundcube anterior a 1.6.20 (rama 1.6) o 1.7.5 (rama 1.7).',
  },
  44567591006743: {
    kind: 'windows',
    vendor: 'plesk',
    affected: 'PHP para Windows con Brotli integrado; no es un aviso de PHP Linux.',
  },
  44488655369367: {
    kind: 'php',
    vendor: 'cpanel',
    release: 'november',
    extraSource: 'https://www.php.net/ChangeLog-8.php',
    note: 'El aviso de cPanel seguía sin tabla; el changelog primario de PHP del 19-11 ya identifica CVE-2026-115560.',
  },
  44397729587351: { kind: 'php', vendor: 'plesk', release: 'october' },
  44397389677335: { kind: 'php', vendor: 'cpanel', release: 'october' },
  44377842609303: {
    kind: 'roundcube',
    vendor: 'plesk',
    fixed: '1.6.20',
    affected: 'Plesk 18.0.81.0–18.0.81.4 / Roundcube anterior a 1.6.20.',
  },
  44356591132439: {
    kind: 'cpanel',
    fixed: { 134: '11.134.0.67', 136: '11.136.0.51', 138: '11.138.0.19' },
    affected: 'cPanel desde v124, antes de los parches por rama.',
  },
  44356595655703: {
    kind: 'cpanel',
    fixed: { 110: '11.110.0.154', 134: '11.134.0.67', 136: '11.136.0.51', 138: '11.138.0.19' },
    affected: 'cPanel desde v78, antes de los parches por rama.',
  },
  44352894204311: {
    kind: 'roundcube',
    vendor: 'cpanel',
    fixed: '1.6.20',
    affected:
      'Roundcube anterior a 1.6.20 / 1.7.5. El cuerpo del aviso ya confirma disponibilidad, pese al título antiguo.',
  },
  44210952567575: {
    kind: 'toolkit',
    vendor: 'cpanel',
    fixed: '6.11.5',
    affected: 'WP Toolkit 6.11.4 y anteriores.',
  },
  43644058632983: {
    kind: 'rest',
    vendor: 'plesk',
    fixedPlesk: { 80: 8, 81: 1 },
    affected: 'Plesk 18.0.34–18.0.80.7 / 18.0.81.0; extensión REST API 2.4.2–2.4.6.',
    components: [['RESTful API', '2.4.7']],
  },
  43641151026583: {
    kind: 'extension',
    vendor: 'plesk',
    components: [['Site Import', '1.12.2']],
    affected: 'Site Import 1.12.1 y anteriores.',
  },
  43591715125271: {
    kind: 'cpanel',
    fixed: { 134: '11.134.0.57', 136: '11.136.0.41', 138: '11.138.0.8' },
    affected: 'cPanel v120 y posteriores, antes de los parches por rama.',
  },
  43502940099991: {
    kind: 'cpanel',
    fixed: { 134: '11.134.0.57', 136: '11.136.0.41', 138: '11.138.0.8' },
    affected: 'cPanel v120 y posteriores, antes de los parches por rama.',
  },
  43473204617239: {
    kind: 'extension',
    vendor: 'plesk',
    components: [
      ['Node.js Toolkit', '2.5.0'],
      ['Ruby', '1.6.6'],
    ],
    affected: 'Node.js Toolkit hasta 2.4.11; Ruby hasta 1.6.5.',
  },
  43248932867351: {
    kind: 'plesk',
    fixedPlesk: { 79: 11, 80: 7 },
    affected: 'Plesk Linux 18.0.79 hasta Update 10 y 18.0.80 hasta Update 6.',
    cves: ['CVE-2026-68488'],
  },
  43248841638551: {
    kind: 'plesk',
    fixedPlesk: { 79: 11, 80: 7 },
    affected: 'Plesk Linux 18.0.79 hasta Update 10 y 18.0.80 hasta Update 6.',
    cves: ['CVE-2026-68487'],
  },
  43187903921559: {
    kind: 'cpanel',
    fixed: { 110: '11.110.0.143', 134: '11.134.0.55', 136: '11.136.0.39', 138: '11.138.0.4' },
    affected: 'Revisiones de cPanel anteriores al parche de EmailTrack.',
  },
  42959571221527: {
    kind: 'cpanel',
    fixed: { 110: '11.110.0.141', 134: '11.134.0.53', 136: '11.136.0.37', 138: '11.138.0.2' },
    affected: 'Revisiones anteriores al parche de Domain Parking.',
  },
  42285884685207: {
    kind: 'exim',
    vendor: 'cpanel',
    fixed: '4.99.5',
    affected: 'Exim anterior a 4.99.5; configuración de transporte y permisos condicionan la explotación.',
  },
  40073787579671: {
    kind: 'cpanel',
    fixed: {
      110: '11.110.0.97',
      118: '11.118.0.63',
      124: '11.124.0.35',
      126: '11.126.0.54',
      130: '11.130.0.19',
      132: '11.132.0.29',
      134: '11.134.0.20',
      136: '11.136.0.5',
    },
    laterBranches: true,
    affected: 'cPanel después de 11.40, antes de los parches de autenticación por rama.',
  },
  37315592578071: {
    kind: 'accelerate',
    vendor: 'cpanel',
    fixed: '1.9-38',
    affected: 'AccelerateWP 1.9-37 o anterior con Object Cache y fichero de respaldo generado.',
  },
};
const info = new Set([
  '42498642264087',
  '40898946273687',
  '40628972811031',
  '32172261842327',
  '31531370644119',
  '12376956934167',
  '8400728164631',
  '4574620651927',
  '4414054885655',
  '1500007449661',
  '1500006547941',
  '1500000825782',
  '360055310013',
]);
function specification(n) {
  const u = new URL(n.url),
    primary = /^support\.(?:plesk\.com|cpanel\.net)$/.test(u.hostname),
    id = primary ? n.url.match(/\/articles\/(\d+)/)?.[1] : null;
  if (catalog[id]) return { ...catalog[id], source: n.url, checked: '2026-11-24' };
  if (info.has(id))
    return { kind: 'informational', source: n.url, checked: '2026-11-24', sourceVerified: false };
  const path = new URL(n.url).pathname;
  if (path.includes('cisa-warns-vmware-sap-cisco-apache-roller'))
    return {
      kind: 'unknown-products',
      source: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
      missing:
        'Inventario de VMware vCenter, SAP NetWeaver, Cisco Expressway y Apache Roller. Apache Roller es una aplicación distinta de Apache HTTP Server.',
      checked: '2026-11-24',
      sourceVerified: false,
    };
  if (path.includes('palo-alto-confirms-nginx'))
    return {
      kind: 'unknown-products',
      source: 'https://security.paloaltonetworks.com/CVE-2026-123633',
      missing:
        'Faltan los productos PAN-OS/Panorama, sus versiones exactas y la configuración HTTP/2. El aviso del fabricante es para equipos Palo Alto, no para los NGINX de Plesk.',
      checked: '2026-11-24',
    };
  if (path.includes('FG-IR-26-'))
    return {
      kind: 'unknown-products',
      source: n.url,
      extraSource: path.endsWith('188')
        ? 'https://access.redhat.com/security/cve/CVE-2026-98432'
        : 'https://nginx.org/en/security_advisories.html',
      missing: path.endsWith('188')
        ? 'El PSIRT de Fortinet no se pudo recuperar (HTTP 403). Para evaluar además el kernel Linux se necesita la revisión corregida del proveedor para cada sistema y el estado de parches del kernel activo, incluido KernelCare si corresponde.'
        : 'El PSIRT de Fortinet no se pudo recuperar (HTTP 403). Faltan producto/versión de Fortinet y tabla de correcciones. No se trasladan versiones de FortiOS a NGINX de Plesk.',
      checked: '2026-11-24',
      sourceVerified: false,
    };
  if ((n.cves || []).includes('CVE-2026-121481'))
    return {
      kind: 'openssl',
      source: 'https://access.redhat.com/security/cve/cve-2026-121481',
      affected:
        'Solo líneas OpenSSL 4.0/4.1 en la declaración primaria; OpenSSL 3.5 y anteriores fuera del rango.',
      checked: '2026-11-24',
    };
  if (path.includes('upload2shell'))
    return {
      kind: 'upload',
      source:
        'https://support.plesk.com/hc/en-us/articles/45221939870871-Vulnerability-CVE-2026-125396-and-CVE-2026-114727-Upload2Shell-Remote-code-execution-via-image-processing-in-Roundcube-shipped-with-Plesk-for-Linux',
      roundcube: '1.6.20',
      missing:
        'Ghostscript: falta inventario completo y revisión corregida del proveedor (upstream 10.08.0). Faltan además las aplicaciones de imagen/documentos que lo utilizan; Roundcube actualizado no resuelve por sí solo el aviso completo.',
      checked: '2026-11-24',
    };
  if ((n.cves || []).includes('CVE-2026-119618'))
    return {
      kind: 'apache',
      source: 'https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2026-119618',
      checked: '2026-11-24',
    };
  if (path.includes('nginx2root') || path.includes('nginx-http2-vulnerabilities'))
    return {
      kind: 'nginx',
      source: 'https://nginx.org/en/security_advisories.html',
      extraSource: 'https://support.plesk.com/hc/en-us/articles/45139407796119',
      fixedPlesk: { 81: 9, 82: 4 },
      checked: '2026-11-24',
    };
  if ((n.cves || []).includes('CVE-2026-129289'))
    return {
      kind: 'php',
      release: 'november',
      source: 'https://www.php.net/ChangeLog-8.php',
      extraSource: 'https://support.plesk.com/hc/en-us/articles/45146523211671',
      checked: '2026-11-24',
    };
  return null;
}
module.exports = { specification };
