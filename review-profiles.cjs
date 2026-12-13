'use strict';
const profiles = {
  nginx: { products: ['NGINX'], packages: /^(?:sw-nginx|nginx|ea-nginx)/i, services: /nginx/i },
  php: {
    products: ['PHP'],
    packages: /^(?:php|plesk-php|alt-php|ea-php|sw-engine)/i,
    services: /php.*fpm|sw-engine/i,
  },
  apache: {
    products: ['Apache HTTP Server'],
    packages: /^(?:httpd|apache2|mod_http2|mod_ssl|ea-apache24)/i,
    services: /httpd|apache2/i,
  },
  plesk: {
    products: ['Plesk'],
    packages: /^(?:plesk|psa|sw-cp-server|sw-engine)/i,
    services: /psa|sw-cp-server|sw-engine/i,
  },
  cpanel: {
    products: ['cPanel'],
    packages: /^(?:cpanel|ea-apache24)/i,
    services: /cpanel|cpsrvd|cphulk|httpd/i,
  },
  openssh: { products: ['OpenSSH'], packages: /^openssh/i, services: /^ssh(?:d)?\.service$/i },
  openssl: { products: ['OpenSSL'], packages: /^(?:openssl|libssl)/i, services: /$a/ },
  database: {
    products: ['MariaDB', 'MySQL', 'PostgreSQL'],
    packages: /mariadb|mysql|postgres/i,
    services: /mariadb|mysql|postgres/i,
  },
  redis: { products: ['Redis'], packages: /redis/i, services: /redis/i },
  exim: { products: ['Exim'], packages: /exim/i, services: /exim/i },
  dovecot: { products: ['Dovecot'], packages: /dovecot/i, services: /dovecot/i },
  roundcube: { products: ['Roundcube'], packages: /roundcube/i, services: /$a/ },
  docker: { products: ['Docker'], packages: /^(?:docker|containerd|runc)/i, services: /docker|containerd/i },
  kernel: {
    products: ['Linux'],
    packages: /^(?:kernel|linux-image|kernelcare|kcare)/i,
    services: /kcare|kernelcare/i,
  },
};
function forProducts(products) {
  return Object.keys(profiles).filter((key) => profiles[key].products.some((p) => products.includes(p)));
}
function matches(keys, kind, name) {
  return keys.some((key) => profiles[key]?.[kind].test(name));
}
module.exports = { profiles, forProducts, matches };
