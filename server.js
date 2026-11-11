// Azure audit viewer. Local, read-only.
//
// Read-only by construction:
//   - Two Azure endpoints are called, both query-only (POST, but nothing is written):
//       Resource Graph   - what exists and how it is configured
//       Cost Management  - what it cost in the last 30 days
//   - Every KQL string is a constant in Q below. Browser input never enters KQL.
//     The subscription id goes into the request's `subscriptions` scope field,
//     resource group names are only used to filter rows in memory.
//   - Subscription and resource groups must appear in lists fetched from Azure first.
//   - The server only answers GET, only on 127.0.0.1.
//
// Auth: reuses your `az login` session. No app registration, no secrets on disk.
//
// Run:  node server.js   then open http://localhost:4173

const http = require('http');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const { TYPES, runChecks, defenderRows } = require('./checks');
const { SUSPECT_TYPES, findSuspects } = require('./suspects');

const PORT = Number(process.env.PORT) || 4173;
const TTL = 5 * 60 * 1000; // how long fetched data is reused
const MAX_RGS = 20; // one table column per resource group; more than this is unreadable

const ARG_URL =
  'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01';

const Q = {
  subs: `resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name | order by name asc`,
  rgs: `resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | project name`,
  rgCounts: `resources | summarize n = count() by resourceGroup`,
  // Resources the checks need, with full properties. The type list lives in checks.js.
  net: `resources | where type in~ (${TYPES.map((t) => `'${t}'`).join(', ')}) | project id, name, type, resourceGroup, location, sku, identity, properties`,
  // Extra types for the "suspected" tab. The type list lives in suspects.js.
  extra: `resources | where type in~ (${SUSPECT_TYPES.map((t) => `'${t}'`).join(', ')}) | project id, name, type, resourceGroup, location, sku, managedBy, properties`,
  // Defender for Cloud: one row per assessed resource per recommendation.
  defender: `securityresources | where type =~ 'microsoft.security/assessments' | project resourceGroup, key = name, title = tostring(properties.displayName), severity = tostring(properties.metadata.severity), status = tostring(properties.status.code), since = tostring(properties.status.statusChangeDate), resourceId = tostring(properties.resourceDetails.Id), resourceName = tostring(properties.resourceDetails.ResourceName)`,
  // Every resource, light columns: input for the compare tab.
  all: `resources | project id, name, type, resourceGroup, location, kind, sku, tags`,
};

// ---- token (cached in memory until 5 min before expiry) ----
let token = null; // { value, expires }
function getToken() {
  if (token && token.expires - Date.now() > 5 * 60 * 1000) return Promise.resolve(token.value);
  return new Promise((resolve, reject) => {
    exec(
      'az account get-access-token --resource https://management.azure.com/ -o json',
      { windowsHide: true, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) return reject(new Error('az token failed. Run `az login`. ' + (stderr || err.message).trim()));
        try {
          const j = JSON.parse(stdout);
          const expires = j.expires_on ? j.expires_on * 1000 : Date.parse(j.expiresOn);
          token = { value: j.accessToken, expires: expires || Date.now() + 10 * 60 * 1000 };
          resolve(token.value);
        } catch (e) {
          reject(new Error('Could not parse az token output: ' + e.message));
        }
      }
    );
  });
}

// ---- Resource Graph query (handles paging). subscriptions omitted = everything you can see. ----
async function arg(query, subscriptions) {
  const bearer = await getToken();
  const rows = [];
  let skipToken;
  let retries = 0;
  do {
    const res = await fetch(ARG_URL, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        query,
        ...(subscriptions ? { subscriptions } : {}),
        options: { resultFormat: 'objectArray', $top: 1000, ...(skipToken ? { $skipToken: skipToken } : {}) },
      }),
    });
    const text = await res.text();
    // Resource Graph throttles bursts (429). Wait as told, retry the same page, max 3 times.
    if (res.status === 429 && retries++ < 3) {
      const wait = Math.min(Number(res.headers.get('retry-after')) || 2, 10);
      await new Promise((r) => setTimeout(r, wait * 1000));
      skipToken = skipToken || null; // null keeps the loop alive on the first page
      continue;
    }
    if (!res.ok) throw new Error(`Resource Graph ${res.status}: ${text.slice(0, 500)}`);
    const j = JSON.parse(text);
    rows.push(...j.data);
    skipToken = j.$skipToken || undefined;
  } while (skipToken !== undefined);
  return rows;
}

// ---- cache: key -> { at, promise }. Concurrent callers share one fetch. ----
const cache = new Map();
function cached(key, fn, refresh, ttl = TTL) {
  const hit = cache.get(key);
  if (hit && !refresh && Date.now() - hit.at < ttl) return hit.promise;
  const promise = fn();
  cache.set(key, { at: Date.now(), promise });
  promise.catch(() => cache.delete(key));
  return promise;
}

const lower = (s) => String(s || '').toLowerCase();

const listSubs = (refresh) => cached('subs', () => arg(Q.subs), refresh);

const listRgs = (sub, refresh) =>
  cached('rgs:' + sub, async () => {
    const [rgs, counts] = await Promise.all([arg(Q.rgs, [sub]), arg(Q.rgCounts, [sub])]);
    const byRg = Object.fromEntries(counts.map((c) => [lower(c.resourceGroup), c.n]));
    return rgs.map((r) => ({ name: r.name, count: byRg[lower(r.name)] || 0 })).sort((a, b) => a.name.localeCompare(b.name));
  }, refresh);

const fetchSub = (sub, refresh) =>
  cached('data:' + sub, async () => {
    // Defender needs its own read permission. If it fails, the rest of the audit still runs.
    const [net, all, extra, defender] = await Promise.all([
      arg(Q.net, [sub]), arg(Q.all, [sub]), arg(Q.extra, [sub]),
      arg(Q.defender, [sub]).catch((e) => ({ error: e.message })),
    ]);
    return { net, all, extra, defender, fetchedAt: new Date().toISOString() };
  }, refresh);

// ---- Cost Management: actual cost of the last 30 days, grouped by one dimension ----
// Slow (3-5 s per query) and rate limited, so it has its own route and a long cache.
// Azure refreshes cost data every few hours; asking more often returns the same numbers.
// The period includes resources that were deleted during those 30 days.
const COST_DAYS = 30;
const COST_TTL = 60 * 60 * 1000;
const COST_HOST = 'https://management.azure.com/';

async function costBy(sub, dimension) {
  const bearer = await getToken();
  const day = (ms) => new Date(ms).toISOString().slice(0, 10) + 'T00:00:00Z';
  const body = JSON.stringify({
    type: 'ActualCost',
    timeframe: 'Custom',
    timePeriod: { from: day(Date.now() - COST_DAYS * 86400000), to: day(Date.now()) },
    dataset: {
      granularity: 'None',
      aggregation: { totalCost: { name: 'Cost', function: 'Sum' } },
      grouping: [{ type: 'Dimension', name: dimension }],
    },
  });
  const out = [];
  let url = `${COST_HOST}subscriptions/${sub}/providers/Microsoft.CostManagement/query?api-version=2023-11-01`;
  let retries = 0;
  while (url) {
    const res = await fetch(url, { method: 'POST', headers: { Authorization: 'Bearer ' + bearer, 'Content-Type': 'application/json' }, body });
    const text = await res.text();
    if (res.status === 429 && retries++ < 2) {
      const hint = [...res.headers].find(([k]) => k.endsWith('retry-after'));
      await new Promise((r) => setTimeout(r, Math.min(Number(hint && hint[1]) || 5, 20) * 1000));
      continue;
    }
    if (!res.ok) throw new Error(`Cost Management ${res.status}: ${text.slice(0, 500)}`);
    const p = JSON.parse(text).properties || {};
    const col = (name) => (p.columns || []).findIndex((c) => c.name === name);
    const [iCost, iKey, iCur] = [col('Cost'), col(dimension), col('Currency')];
    for (const r of p.rows || []) out.push({ key: lower(r[iKey]), cost: r[iCost], currency: r[iCur] });
    // Next page: only ever follow a link back to Azure itself, the token goes with it.
    url = p.nextLink && p.nextLink.startsWith(COST_HOST) ? p.nextLink : null;
  }
  return out;
}

const fetchCost = (sub, refresh) =>
  cached('cost:' + sub, async () => {
    const [groups, resources] = await Promise.all([costBy(sub, 'ResourceGroup'), costBy(sub, 'ResourceId')]);
    const round = (v) => Math.round(v * 100) / 100;
    const list = (rows, field) => rows.map((r) => ({ [field]: r.key, cost: round(r.cost) })).sort((a, b) => b.cost - a.cost);
    return {
      days: COST_DAYS,
      currency: (groups[0] || resources[0] || {}).currency || '',
      total: round(groups.reduce((a, g) => a + g.cost, 0)),
      groups: list(groups, 'name'),       // names come back lowercase
      resources: list(resources, 'id'),   // ids come back lowercase; child resources have their own row
      fetchedAt: new Date().toISOString(),
    };
  }, refresh, COST_TTL);

// Short column label per resource group: dev / stg / prod when the name says so, else the name.
function makeEnvs(rgs) {
  const guess = (rg) => {
    const m = /(?:^|[-_])(dev|development|stg|stage|staging|prod|production|prd)(?:$|[-_])/i.exec(rg);
    if (!m) return rg;
    const t = lower(m[1]);
    return t.startsWith('dev') ? 'dev' : t.startsWith('st') ? 'stg' : 'prod';
  };
  const keys = rgs.map(guess);
  return rgs.map((rg, i) => ({ key: keys.indexOf(keys[i]) === keys.lastIndexOf(keys[i]) ? keys[i] : rg, rg }));
}

class BadRequest extends Error {}

async function validSub(sub) {
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(sub || '')) throw new BadRequest('sub must be a subscription id');
  if (!(await listSubs()).some((s) => lower(s.subscriptionId) === lower(sub))) throw new BadRequest('unknown subscription');
  return lower(sub);
}

async function audit(params) {
  const t0 = Date.now();
  const sub = await validSub(params.get('sub'));
  const asked = (params.get('rgs') || '').split(',').filter(Boolean);
  if (!asked.length || asked.length > MAX_RGS) throw new BadRequest(`pick 1 to ${MAX_RGS} resource groups`);
  const known = new Map((await listRgs(sub)).map((r) => [lower(r.name), r.name]));
  const rgs = [...new Set(asked.map((r) => {
    if (!known.has(lower(r))) throw new BadRequest('unknown resource group: ' + r.slice(0, 90));
    return known.get(lower(r));
  }))];

  const data = await fetchSub(sub, params.has('refresh'));
  const envs = makeEnvs(rgs);
  const wanted = new Set(rgs.map(lower));
  return {
    envs,
    checks: [...runChecks(data.net, envs), ...defenderRows(data.defender, envs)],
    suspects: findSuspects([...data.net, ...data.extra]), // whole subscription
    rows: data.all.filter((r) => wanted.has(lower(r.resourceGroup))),
    fetchedAt: data.fetchedAt,
    ms: Date.now() - t0,
  };
}

const routes = {
  '/api/subscriptions': (p) => listSubs(p.has('refresh')),
  '/api/rgs': async (p) => listRgs(await validSub(p.get('sub')), p.has('refresh')),
  '/api/audit': audit,
  '/api/cost': async (p) => fetchCost(await validSub(p.get('sub')), p.has('refresh')),
};

const server = http.createServer(async (req, res) => {
  // Local only: block other hosts (DNS rebinding) and anything that is not GET.
  const host = (req.headers.host || '').split(':')[0];
  if (host !== 'localhost' && host !== '127.0.0.1') return res.writeHead(403).end('forbidden');
  if (req.method !== 'GET') return res.writeHead(405).end('GET only');

  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    return fs.createReadStream(path.join(__dirname, 'index.html')).pipe(res);
  }
  const route = routes[url.pathname];
  if (!route) return res.writeHead(404).end('not found');
  try {
    const body = await route(url.searchParams);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  } catch (e) {
    res.writeHead(e instanceof BadRequest ? 400 : 500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: e.message }));
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`listening http://localhost:${PORT}`);
  listSubs().catch((e) => console.error(e.message)); // warm token + subscription list
});
