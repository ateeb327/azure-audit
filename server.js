// Azure audit viewer. Local, read-only.
//
// Read-only by construction:
//   - Two Azure endpoints are called, both query-only (POST, but nothing is written):
//       Resource Graph   - what exists and how it is configured
//       Cost Management  - what it cost in the last 30 days
//     plus GETs: Azure Monitor metrics - whether resources were used at all
//                database settings  - auditing, encryption, diagnostic settings, Postgres parameters
//                resource lists     - when each resource in the selected groups was created (risk acceptances)
//                locks              - which resource groups are locked against deletion
//     Every GET path is built from a resource id that came from Resource Graph, or from a resource group
//     name that was matched against Azure's own list first. Never from raw browser input.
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
const { TYPES, runChecks, defenderRows, orderByBlock } = require('./checks');
const { SUSPECT_TYPES, findSuspects } = require('./suspects');
const { USAGE_RULES, judge, idInfo } = require('./usage');
const { buildTopology } = require('./topology');
const { PG_SETTINGS, STORAGE_METRICS, PG_METRICS, sqlMetrics, runDbChecks, pendingRows, placeRows } = require('./dbsettings');

const PORT = Number(process.env.PORT) || 4173;
// DEMO=1: serve the fake subscription in demo/fixture.js instead of Azure (for recordings). No az login needed.
const DEMO = process.env.DEMO === '1';
const demo = DEMO ? require('./demo/fixture') : null;
const TTL = 5 * 60 * 1000; // how long fetched data is reused
const MAX_RGS = 100; // limit for a hand-picked list (keeps the URL short). "all=1" has no limit.

const ARG_URL =
  'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01';

const Q = {
  subs: `resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name | order by name asc`,
  rgs: `resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | project name`,
  rgCounts: `resources | summarize n = count() by resourceGroup`,
  // Resources the checks need, with full properties. The type list lives in checks.js.
  net: `resources | where type in~ (${TYPES.map((t) => `'${t}'`).join(', ')}) | project id, name, type, resourceGroup, location, kind, sku, identity, properties`,
  // Extra types for the "suspected" tab. The type list lives in suspects.js.
  extra: `resources | where type in~ (${SUSPECT_TYPES.map((t) => `'${t}'`).join(', ')}) | project id, name, type, resourceGroup, location, sku, managedBy, properties`,
  // Defender for Cloud: one row per assessed resource per recommendation.
  defender: `securityresources | where type =~ 'microsoft.security/assessments' | project resourceGroup, key = name, title = tostring(properties.displayName), severity = tostring(properties.metadata.severity), status = tostring(properties.status.code), since = tostring(properties.status.statusChangeDate), resourceId = tostring(properties.resourceDetails.Id), resourceName = tostring(properties.resourceDetails.ResourceName)`,
  // Who holds which role where. Gives ids and types (user, group, service), not people's names.
  roles: `authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | project scope = tostring(properties.scope), principalId = tostring(properties.principalId), principalType = tostring(properties.principalType), roleDefinitionId = tostring(properties.roleDefinitionId), createdOn = tostring(properties.createdOn)`,
  // Role id -> role name. Built-in roles live at tenant level, so this one runs without a subscription scope.
  roleDefs: `authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' | project id, roleName = tostring(properties.roleName)`,
  // SQL databases, for the database settings checks. "master" is Azure's own system database.
  sqlDbs: `resources | where type =~ 'microsoft.sql/servers/databases' | where name !~ 'master' | project id, name, type, resourceGroup, sku, properties`,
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

// Role names change rarely: one fetch per hour for all subscriptions.
const listRoleNames = () =>
  cached('roledefs', async () => new Map((await arg(Q.roleDefs)).map((d) => [lower(d.id).split('/').pop(), d.roleName])), false, 60 * 60 * 1000);

// Role assignments of one subscription, with the role id replaced by its name.
async function loadRoles(sub) {
  const [rows, names] = await Promise.all([arg(Q.roles, [sub]), listRoleNames()]);
  return rows.map((r) => {
    const guid = lower(r.roleDefinitionId).split('/').pop();
    return { scope: r.scope, principalId: r.principalId, principalType: r.principalType, role: names.get(guid) || 'role ' + guid, createdOn: r.createdOn };
  });
}

const fetchSub = (sub, refresh) =>
  cached('data:' + sub, async () => {
    // Defender and role assignments need their own read permission. If one fails, the rest of the audit still runs.
    const [net, all, extra, defender, roles] = await Promise.all([
      arg(Q.net, [sub]), arg(Q.all, [sub]), arg(Q.extra, [sub]),
      arg(Q.defender, [sub]).catch((e) => ({ error: e.message })),
      loadRoles(sub).catch((e) => ({ error: e.message })),
    ]);
    return { net, all, extra, defender, roles, fetchedAt: new Date().toISOString() };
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

// ---- Azure Monitor metrics: was a costly resource used in the last 30 days? ----
// One GET per resource, 1-6 s each. So only resources that cost real money are checked,
// a few at a time, and the result is cached as long as the cost data.
// The rules (which metric, what counts as idle) live in usage.js.
const USAGE_MIN_COST = 5;  // skip resources cheaper than this in the period (currency of the bill)
const USAGE_MAX = 60;      // never check more than this many, costliest first
const USAGE_PARALLEL = 8;

async function metricsOf(id, names) {
  const bearer = await getToken();
  const span = new Date(Date.now() - COST_DAYS * 86400000).toISOString() + '/' + new Date().toISOString();
  const url = `${COST_HOST}${encodeURI(id.slice(1))}/providers/Microsoft.Insights/metrics?api-version=2023-10-01` +
    `&metricnames=${encodeURIComponent(names.join(','))}&timespan=${encodeURIComponent(span)}` +
    '&interval=P1D&aggregation=total,average,maximum&AutoAdjustTimegrain=true';
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(url, { headers: { Authorization: 'Bearer ' + bearer } });
    const text = await res.text();
    if (res.status === 429 && attempt < 2) {
      await new Promise((r) => setTimeout(r, Math.min(Number(res.headers.get('retry-after')) || 5, 20) * 1000));
      continue;
    }
    if (res.status === 404) return null; // resource was deleted during the period
    if (!res.ok) throw new Error(`Monitor ${res.status}: ${text.slice(0, 200)}`);
    const out = {};
    for (const v of JSON.parse(text).value || []) {
      const points = ((v.timeseries || [])[0] || {}).data || [];
      const seen = points.filter((x) => x.total != null || x.average != null || x.maximum != null);
      if (!seen.length) continue; // Azure has no data for this metric
      out[v.name.value] = {
        total: seen.reduce((a, x) => a + (x.total || 0), 0),
        max: Math.max(...seen.map((x) => x.maximum || 0)),
        avg: seen.reduce((a, x) => a + (x.average || 0), 0) / seen.length,
      };
    }
    return out;
  }
}

// Run fn over items, at most `size` at a time. Keeps order.
async function pool(items, size, fn) {
  const out = [];
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

const fetchUsage = (sub, refresh) =>
  cached('usage:' + sub, async () => {
    const [cost, data] = await Promise.all([fetchCost(sub), fetchSub(sub)]);
    const byId = new Map(data.net.map((r) => [lower(r.id), r])); // configuration, for rules that need it
    // Ids come from Azure's cost data, never from the browser. Still: only this subscription.
    const candidates = cost.resources
      .map((r) => ({ ...r, ...idInfo(r.id) }))
      .filter((r) => r.id.startsWith(`/subscriptions/${sub}/`) && r.cost >= USAGE_MIN_COST && USAGE_RULES[r.type])
      .slice(0, USAGE_MAX);
    const items = await pool(candidates, USAGE_PARALLEL, async (r) => {
      try {
        const metrics = await metricsOf(r.id, USAGE_RULES[r.type].metrics);
        return metrics && { ...r, ...judge(r.type, metrics, byId.get(r.id)) };
      } catch (e) {
        return { ...r, state: 'unknown', detail: e.message };
      }
    });
    return { days: COST_DAYS, minCost: USAGE_MIN_COST, currency: cost.currency, items: items.filter(Boolean), fetchedAt: new Date().toISOString() };
  }, refresh, COST_TTL);

// ---- Database settings: one GET per setting, rules in dbsettings.js ----
// About 5 calls per database and 1 per storage account, so it has its own route and loads after the audit.
// A failed call becomes { error } on that one fact; the other facts still count.
const SQL_API = 'api-version=2021-11-01';
const DIAG_API = 'api-version=2021-05-01-preview';
const PG_API = 'api-version=2022-12-01';
const LOCK_API = 'api-version=2020-05-01';
const BLOB_API = 'api-version=2023-01-01';
const DB_PARALLEL = 4; // resources at a time; each resource runs its own few calls in parallel

// GET one Azure resource path. path = a Resource Graph id plus a fixed suffix.
async function armGet(path) {
  const bearer = await getToken();
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(COST_HOST + encodeURI(path.slice(1)), { headers: { Authorization: 'Bearer ' + bearer } });
    const text = await res.text();
    if (res.status === 429 && attempt < 2) {
      await new Promise((r) => setTimeout(r, Math.min(Number(res.headers.get('retry-after')) || 5, 20) * 1000));
      continue;
    }
    let j = {};
    try { j = JSON.parse(text); } catch {}
    return res.ok ? j : { error: `HTTP ${res.status} ${j.error?.code || ''}`.trim() };
  }
}
const safely = (p) => p.then((v) => v || { error: 'not found' }, (e) => ({ error: e.message }));

const fetchDbSettings = (sub, rgs, refresh) =>
  cached('db:' + sub + ':' + rgs.map(lower).sort().join(','), async () => {
    const [data, dbs] = await Promise.all([fetchSub(sub), arg(Q.sqlDbs, [sub])]);
    const wanted = new Set(rgs.map(lower));
    const here = (rows, type) => rows.filter((r) => lower(r.type) === type && wanted.has(lower(r.resourceGroup)));
    const sqlDbs = here(dbs, 'microsoft.sql/servers/databases');
    // Server auditing applies to all its databases: read it once per server.
    const servers = [...new Set(sqlDbs.map((d) => d.id.split('/databases/')[0]))];
    const serverAudit = new Map(await pool(servers, DB_PARALLEL, async (id) => [lower(id), await safely(armGet(`${id}/auditingSettings/default?${SQL_API}`))]));
    const diag = (id) => safely(armGet(`${id}/providers/Microsoft.Insights/diagnosticSettings?${DIAG_API}`));
    const metrics = (id, names) => safely(metricsOf(id, names));
    // Locks: one GET per resource group (names checked against Azure's list in pickRgs).
    const locks = Object.fromEntries(await pool(rgs, DB_PARALLEL, async (rg) =>
      [lower(rg), await safely(armGet(`/subscriptions/${sub}/resourceGroups/${rg}/providers/Microsoft.Authorization/locks?${LOCK_API}`))]));
    const [sqlFacts, pgFacts, stFacts] = await Promise.all([
      pool(sqlDbs, DB_PARALLEL, async (r) => {
        const [dbAudit, tde, d, m] = await Promise.all([
          safely(armGet(`${r.id}/auditingSettings/default?${SQL_API}`)),
          safely(armGet(`${r.id}/transparentDataEncryption/current?${SQL_API}`)),
          diag(r.id), metrics(r.id, sqlMetrics(r)),
        ]);
        return { r, serverAudit: serverAudit.get(lower(r.id.split('/databases/')[0])), dbAudit, tde, diag: d, metrics: m };
      }),
      pool(here(data.net, 'microsoft.dbforpostgresql/flexibleservers'), DB_PARALLEL, async (r) => {
        const [d, m, ...values] = await Promise.all([diag(r.id), metrics(r.id, PG_METRICS),
          ...PG_SETTINGS.map((name) => safely(armGet(`${r.id}/configurations/${name}?${PG_API}`)))]);
        return { r, diag: d, metrics: m, config: Object.fromEntries(PG_SETTINGS.map((name, i) => [name, values[i]])) };
      }),
      pool(here(data.net, 'microsoft.storage/storageaccounts'), DB_PARALLEL, async (r) => {
        const [m, blob] = await Promise.all([metrics(r.id, STORAGE_METRICS), safely(armGet(`${r.id}/blobServices/default?${BLOB_API}`))]);
        return { r, metrics: m, blob };
      }),
    ]);
    return { sqlDbs: sqlFacts, pgs: pgFacts, storages: stFacts, locks, sub, fetchedAt: new Date().toISOString() };
  }, refresh, COST_TTL);

// ---- Creation time of every resource in the selected groups ----
// One paged GET per resource group. The page uses it for risk acceptances (rules in risk.js):
// an acceptance made before a resource was deleted and created again no longer holds.
const RES_API = 'api-version=2021-04-01';

async function armList(path) {
  const bearer = await getToken();
  const out = [];
  let url = COST_HOST + path.slice(1), retries = 0;
  while (url) {
    const res = await fetch(url, { headers: { Authorization: 'Bearer ' + bearer } });
    const text = await res.text();
    if (res.status === 429 && retries++ < 2) {
      await new Promise((r) => setTimeout(r, Math.min(Number(res.headers.get('retry-after')) || 5, 20) * 1000));
      continue;
    }
    if (!res.ok) throw new Error(`Resource list ${res.status}: ${text.slice(0, 200)}`);
    const j = JSON.parse(text);
    out.push(...(j.value || []));
    // Next page: only ever follow a link back to Azure itself, the token goes with it.
    url = j.nextLink && j.nextLink.startsWith(COST_HOST) ? j.nextLink : null;
  }
  return out;
}

// { lowercased resource id: ISO creation time }. Resource group names were checked against Azure's list (pickRgs).
const fetchCreated = (sub, rgs, refresh) =>
  cached('created:' + sub + ':' + rgs.map(lower).sort().join(','), async () => {
    const lists = await pool(rgs, DB_PARALLEL, (rg) =>
      armList(`/subscriptions/${sub}/resourceGroups/${encodeURIComponent(rg)}/resources?$expand=createdTime&${RES_API}`));
    return Object.fromEntries(lists.flat().filter((r) => r.createdTime).map((r) => [lower(r.id), r.createdTime]));
  }, refresh);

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

// The resource groups asked for, each checked against the list fetched from Azure.
async function pickRgs(sub, params) {
  const known = new Map((await listRgs(sub)).map((r) => [lower(r.name), r.name]));
  // all=1: every resource group of the subscription. No names in the URL, so no length limit.
  const all = params.has('all');
  const asked = all ? [...known.values()] : (params.get('rgs') || '').split(',').filter(Boolean);
  if (!asked.length || (!all && asked.length > MAX_RGS)) throw new BadRequest(`pick 1 to ${MAX_RGS} resource groups, or select all`);
  return [...new Set(asked.map((r) => {
    if (!known.has(lower(r))) throw new BadRequest('unknown resource group: ' + r.slice(0, 90));
    return known.get(lower(r));
  }))];
}

async function audit(params) {
  const t0 = Date.now();
  if (DEMO && params.has('refresh')) demo.advance(); // "Fetch fresh" moves the demo data one step, for "Since last audit"
  const sub = await validSub(params.get('sub'));
  const rgs = await pickRgs(sub, params);

  // Creation times may fail on their own (permissions): the audit still runs, the page then pauses risk acceptances.
  const [data, created] = await Promise.all([
    fetchSub(sub, params.has('refresh')),
    fetchCreated(sub, rgs, params.has('refresh')).then((times) => ({ times }), (e) => ({ error: e.message })),
  ]);
  const envs = makeEnvs(rgs);
  const wanted = new Set(rgs.map(lower));
  return {
    envs,
    // Database settings rows come as "loading" placeholders; the page fills them from /api/dbsettings.
    checks: [
      // Blocks kept together (one category = one merged block in Excel); Defender rows stay last.
      ...orderByBlock(placeRows(runChecks(data.net, envs, { sub, roles: data.roles, allIds: data.all.map((r) => lower(r.id)) }), pendingRows(envs))),
      ...defenderRows(data.defender, envs),
    ],
    suspects: findSuspects([...data.net, ...data.extra]), // whole subscription
    rows: data.all.filter((r) => wanted.has(lower(r.resourceGroup))),
    topology: buildTopology(data.net, envs), // network map, one per resource group
    created,
    fetchedAt: data.fetchedAt,
    ms: Date.now() - t0,
  };
}

const routes = {
  '/api/mode': () => ({ demo: DEMO }),
  '/api/subscriptions': (p) => listSubs(p.has('refresh')),
  '/api/rgs': async (p) => listRgs(await validSub(p.get('sub')), p.has('refresh')),
  '/api/audit': audit,
  '/api/cost': async (p) => fetchCost(await validSub(p.get('sub')), p.has('refresh')),
  '/api/usage': async (p) => fetchUsage(await validSub(p.get('sub')), p.has('refresh')),
  '/api/dbsettings': async (p) => {
    const sub = await validSub(p.get('sub'));
    const rgs = await pickRgs(sub, p);
    const facts = await fetchDbSettings(sub, rgs, p.has('refresh'));
    return { checks: runDbChecks(facts, makeEnvs(rgs)), fetchedAt: facts.fetchedAt };
  },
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
  // The page's Excel writer and risk rules. Fixed file names: no path from the URL ever reaches the disk.
  const script = { '/xlsx.js': 'xlsx.js', '/risk.js': 'risk.js', '/history.js': 'history.js' }[url.pathname];
  if (script) {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
    return fs.createReadStream(path.join(__dirname, script)).pipe(res);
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

// Demo mode: every Azure call is answered from demo/fixture.js. Nothing leaves the machine.
if (DEMO) {
  getToken = async () => 'demo';
  arg = async (query, subscriptions) => demo.query(Object.keys(Q).find((k) => Q[k] === query), subscriptions);
  costBy = async (sub, dimension) => demo.cost(sub, dimension);
  metricsOf = async (id) => demo.metrics(id);
  armGet = async (path) => demo.get(path);
  armList = async (path) => demo.list(path);
}

server.listen(PORT, '127.0.0.1', () => {
  console.log(`listening http://localhost:${PORT}${DEMO ? '  (DEMO DATA, no Azure calls)' : ''}`);
  listSubs().catch((e) => console.error(e.message)); // warm token + subscription list
});
