'use strict';
// Señales de explotación: catálogo CISA KEV (fallos explotados activamente) y puntuación EPSS
// (probabilidad de explotación en 30 días). Se descargan una vez al día y se guardan reducidas.
const fs = require('node:fs'),
  path = require('node:path'),
  readline = require('node:readline');
const download = require('./download.cjs');

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const EVERY_MS = 20 * 3600e3;

function load(dir) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, 'intel.json'), 'utf8'));
  } catch {
    return { kev: {}, epss: {}, kevAt: null, epssAt: null, epssDate: null };
  }
}
function save(dir, data) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'intel.json');
  fs.writeFileSync(file + '.tmp', JSON.stringify(data));
  fs.renameSync(file + '.tmp', file);
}

// wantedCves: solo se guarda EPSS de los CVE que aparecen en los avisos locales (son ~300.000 en total).
async function sync(dir, wantedCves, { force = false, fetcher = download, now = Date.now } = {}) {
  const data = load(dir),
    results = [];
  if (force || !data.kevAt || now() - Date.parse(data.kevAt) > EVERY_MS) {
    try {
      const kev = JSON.parse(await fetcher.text(KEV_URL, { maxBytes: 20e6 }));
      data.kev = {};
      for (const v of kev.vulnerabilities || [])
        if (/^CVE-\d{4}-\d{4,}$/.test(v.cveID))
          data.kev[v.cveID] = {
            added: v.dateAdded,
            due: v.dueDate,
            ransomware: v.knownRansomwareCampaignUse === 'Known',
            name: String(v.vulnerabilityName || '').slice(0, 160),
          };
      data.kevAt = new Date(now()).toISOString();
      data.kevVersion = kev.catalogVersion || null;
      results.push({ source: 'kev', entries: Object.keys(data.kev).length });
    } catch (e) {
      results.push({ source: 'kev', error: e.message });
    }
  }
  if (force || !data.epssAt || now() - Date.parse(data.epssAt) > EVERY_MS || data.epssWanted !== wantedCves.size) {
    const file = path.join(dir, 'epss.csv');
    try {
      await fetcher.toFile(EPSS_URL, file, { maxBytes: 200e6, gunzip: true });
      const epss = {};
      let date = null;
      const lines = readline.createInterface({ input: fs.createReadStream(file), crlfDelay: Infinity });
      for await (const line of lines) {
        if (line.startsWith('#')) {
          date = line.match(/score_date:(\S+)/)?.[1] || date;
          continue;
        }
        const [cve, score, percentile] = line.split(',');
        if (wantedCves.has(cve)) epss[cve] = [Number(score), Number(percentile)];
      }
      data.epss = epss;
      data.epssDate = date;
      data.epssWanted = wantedCves.size;
      data.epssAt = new Date(now()).toISOString();
      results.push({ source: 'epss', entries: Object.keys(epss).length });
    } catch (e) {
      results.push({ source: 'epss', error: e.message });
    } finally {
      fs.rmSync(file, { force: true });
      fs.rmSync(file + '.part', { force: true });
    }
  }
  save(dir, data);
  return results;
}

module.exports = { sync, load, KEV_URL, EPSS_URL };
