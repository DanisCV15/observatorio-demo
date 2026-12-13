'use strict';
const { createStore } = require('./state.cjs');
const { createCollector } = require('./collector.cjs');
createCollector(createStore(), { log: (message) => console.error(message) })
  .run({ force: process.argv.includes('--force') })
  .then((r) => console.log(JSON.stringify(r, null, 2)))
  .catch((e) => {
    console.error(e.message);
    process.exitCode = 1;
  });
