'use strict';
// Ruta del inventario de servidores: el real (data/inventory.js, fuera de git) o, si no existe, el ejemplo versionado.
const fs = require('node:fs');
const path = require('node:path');
const realFile = path.join(__dirname, 'data', 'inventory.js');
const exampleFile = path.join(__dirname, 'inventory.example.js');
function inventoryFile() {
  return fs.existsSync(realFile) ? realFile : exampleFile;
}
module.exports = { inventoryFile, realFile, exampleFile };
