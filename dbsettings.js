// Database and storage settings that Resource Graph does not carry.
// Sheet questions answered here:
//   Security      · Databases        · Postgres / SQL : Auditing / Diagnostic Settings Enabled ?
//   Security      · Databases        · Postgres / SQL : Encryption Enabled ?
//   Security      · Storage Accounts · Blob Storage   : No Unncessary storage Account exists ?
//   Optimizations · Databases        · SQL            : How much can we reduce ? / Optimized Specs ?
//   Optimizations · Databases        · Postgres       : Query performance insights enabled?
//   Optimizations · Databases        · Postgres       : How much can we reduce ?
//   Security      · Data protection  · Deletion protection (Prod) : resource group lock, blob soft delete
// Not answered: SQL "Query performance insights enabled?" - Query Store has no Azure (ARM) API,
// it can only be read by connecting to the database.
//
// The server reads the facts with GET calls (fetchDbSettings in server.js) and hands them here.
// Rules only read the facts handed to them. No Azure calls happen here.
//
// Facts, per resource, for the selected resource groups. Any fact can be { error } instead:
//   sqlDbs:   { r, serverAudit, dbAudit, tde, diag, metrics }   r = the database's Resource Graph row
//   pgs:      { r, diag, metrics, config: { [parameter name]: configuration } }
//   storages: { r, metrics, blob }   blob = the account's blobServices/default settings
//   locks:    { [lowercased resource group name]: Azure's locks list for that group }
//   sub:      subscription id
// diag = Azure's diagnosticSettings list. metrics = { name: { total, max, avg } } over 30 days.
//
// Result format and statuses: same as checks.js.

const { judge } = require('./usage');
const { severityOf } = require('./checks');

const lower = (s) => String(s || '').toLowerCase();
const res = (status, answer, items = []) => ({ status, answer, items });
const n = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
const pct = (v) => (v == null ? '?' : v.toFixed(1) + '%');
const failed = (f) => !f || f.error;
const errItem = (r, f) => ({ name: r.name, id: r.id, bad: false, error: true, detail: 'could not read: ' + ((f && f.error) || 'no answer') });

// Postgres server parameters read for these checks.
const PG_SETTINGS = ['shared_preload_libraries', 'pgaudit.log', 'require_secure_transport', 'pg_qs.query_capture_mode', 'pgms_wait_sampling.query_capture_mode'];
const pgValue = (p, name) => (failed(p.config[name]) ? null : String(p.config[name].properties?.value ?? ''));

// DTU databases (Basic, Standard, Premium) report DTU use; vCore databases report CPU.
// Asking a database for a metric it does not have fails the whole call, so pick per database.
const isDtu = (db) => /^(basic|standard|premium)$/i.test(db.sku?.tier || '');
const sqlMetrics = (db) => [isDtu(db) ? 'dtu_consumption_percent' : 'cpu_percent', 'storage_percent'];
const STORAGE_METRICS = ['Transactions'];
const PG_METRICS = ['cpu_percent', 'storage_percent'];

// Diagnostic settings that send at least one log category somewhere.
function diagText(diag) {
  const sending = (diag.value || []).filter((s) => (s.properties?.logs || []).some((l) => l.enabled));
  const to = [...new Set(sending.flatMap((s) => {
    const p = s.properties || {};
    return [p.workspaceId && 'Log Analytics', p.storageAccountId && 'storage account', p.eventHubAuthorizationRuleId && 'Event Hub'].filter(Boolean);
  }))];
  return { count: sending.length, text: sending.length ? `${n(sending.length, 'diagnostic setting')} sending logs to ${to.join(', ')}` : 'no diagnostic setting sends logs' };
}

const sqlName = (r) => `${String(r.id).split('/').slice(-3)[0]}/${r.name}`; // server/database

// Fail / review / pass from items marked with level: 0 = nothing, 1 = half, 2 = all good.
function byLevel(items, words) {
  const ok = items.filter((i) => !i.error);
  if (!ok.length) return res('error', 'Could not read the settings.', items);
  const none = ok.filter((i) => i.level === 0).length, half = ok.filter((i) => i.level === 1).length;
  if (none) return res('fail', `${none} of ${items.length} ${words.none}.`, items);
  if (half) return res('review', `${half} of ${items.length} ${words.half}.`, items);
  return res('pass', words.pass(items.length), items);
}

const DB = { parameter: 'Security', category: 'Databases', resource: 'Postgres / SQL' };
const OPT_SQL = { parameter: 'Optimizations', category: 'Databases', resource: 'SQL' };
const PROTECT = { parameter: 'Security', category: 'Data protection', resource: 'Deletion protection (Prod)' };

const DB_CHECKS = [
  {
    id: 'db-audit', ...DB,
    question: 'Auditing / Diagnostic Settings Enabled ?',
    // SQL: server auditing covers every database on the server, so a database counts as audited
    // when the server or the database itself has auditing on AND sends it somewhere.
    // Azure delivers server audit logs to Log Analytics / Event Hub through a hidden diagnostic
    // setting on the "master" database, so the database's own diagnostic settings are not needed
    // for auditing. They are shown as a fact (they carry other logs: query stats, errors).
    //   pass   - audited
    //   review - not audited, but the database's own diagnostic settings send logs
    //   fail   - neither
    // Postgres: pgaudit writes into the server log, which only leaves the server through a
    // diagnostic setting. So both are needed for a pass.
    run(c) {
      if (!c.sqlDbs.length && !c.pgs.length) return res('na', 'No SQL databases or Postgres servers.');
      const sendsTo = (a) => {
        const p = a.properties || {};
        return p.state !== 'Enabled' ? [] : [p.isAzureMonitorTargetEnabled && 'Azure Monitor (Log Analytics / Event Hub)', p.storageEndpoint && 'storage account'].filter(Boolean);
      };
      const items = [
        ...c.sqlDbs.map((d) => {
          const bad = [d.serverAudit, d.dbAudit, d.diag].find(failed);
          if (bad) return errItem({ ...d.r, name: sqlName(d.r) }, bad);
          const server = sendsTo(d.serverAudit), own = sendsTo(d.dbAudit), g = diagText(d.diag);
          const audit = server.length ? `server auditing on, sending to ${server.join(', ')}`
            : own.length ? `database auditing on, sending to ${own.join(', ')}`
            : 'auditing off (or on with no destination)';
          const audited = server.length > 0 || own.length > 0;
          return { name: sqlName(d.r), id: d.r.id, level: audited ? 2 : g.count ? 1 : 0, bad: !audited && !g.count,
            detail: `SQL database: ${audit}; database's own settings: ${g.text}` };
        }),
        ...c.pgs.map((p) => {
          const libs = pgValue(p, 'shared_preload_libraries'), log = pgValue(p, 'pgaudit.log');
          if (libs == null || failed(p.diag)) return errItem(p.r, failed(p.diag) ? p.diag : p.config.shared_preload_libraries);
          const loaded = /(^|,)\s*pgaudit\s*(,|$)/i.test(libs), audited = loaded && !!log && lower(log) !== 'none';
          const g = diagText(p.diag);
          return { name: p.r.name, id: p.r.id, level: audited + (g.count > 0), bad: !audited && !g.count,
            detail: `Postgres: ${!loaded ? 'pgaudit not loaded' : audited ? `pgaudit on (logs ${log})` : 'pgaudit loaded, logs nothing'}; ${g.text}` };
        }),
      ];
      return byLevel(items, {
        none: 'have neither auditing nor a diagnostic setting',
        half: 'have only one of auditing and a diagnostic setting',
        pass: (k) => `Auditing and diagnostic settings on for all ${k}.`,
      });
    },
  },
  {
    id: 'db-encryption', ...DB,
    question: 'Encryption Enabled ?',
    run(c) {
      if (!c.sqlDbs.length && !c.pgs.length) return res('na', 'No SQL databases or Postgres servers.');
      const items = [
        ...c.sqlDbs.map((d) => {
          if (failed(d.tde)) return errItem({ ...d.r, name: sqlName(d.r) }, d.tde);
          const on = d.tde.properties?.state === 'Enabled';
          return { name: sqlName(d.r), id: d.r.id, bad: !on, detail: `SQL database: encryption at rest (TDE) ${on ? 'on' : 'off'}` };
        }),
        ...c.pgs.map((p) => {
          const tls = pgValue(p, 'require_secure_transport');
          if (tls == null) return errItem(p.r, p.config.require_secure_transport);
          // Azure always encrypts Postgres flexible server storage. Only the key owner varies.
          const key = p.r.properties?.dataEncryption?.type === 'AzureKeyVault' ? 'customer-managed key' : 'Microsoft-managed key';
          const tlsOn = lower(tls) === 'on';
          return { name: p.r.name, id: p.r.id, bad: !tlsOn,
            detail: `Postgres: encrypted at rest (${key}); ${tlsOn ? 'TLS required' : 'TLS not required, plain connections allowed'}` };
        }),
      ];
      const ok = items.filter((i) => !i.error), bad = ok.filter((i) => i.bad).length;
      if (!ok.length) return res('error', 'Could not read the settings.', items);
      return bad ? res('fail', `${bad} of ${items.length} not encrypted (at rest or in transit).`, items)
                 : res('pass', `All ${items.length} encrypted at rest and in transit.`, items);
    },
  },
  {
    id: 'storage-unused', parameter: 'Security', category: 'Storage Accounts', resource: 'Blob Storage',
    question: 'No Unncessary storage Account exists ?',
    // Same rule as the Suspected tab (usage.js): 0 transactions = idle, under 1000 = low.
    // Here every storage account is checked, not only the costly ones.
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      const items = c.storages.map((s) => {
        if (failed(s.metrics)) return errItem(s.r, s.metrics);
        const u = judge('microsoft.storage/storageaccounts', s.metrics);
        return { name: s.r.name, id: s.r.id, state: u.state, bad: u.state === 'idle', detail: `${u.state}: ${u.detail} in 30 days` };
      });
      const ok = items.filter((i) => !i.error);
      if (!ok.length) return res('error', 'Could not read the metrics.', items);
      const idle = ok.filter((i) => i.state === 'idle').length, low = ok.filter((i) => i.state !== 'active' && i.state !== 'idle').length;
      if (idle) return res('fail', `${idle} of ${items.length} storage accounts had no transactions in 30 days.` + (low ? ` ${low} more barely used.` : ''), items);
      if (low) return res('review', `${low} of ${items.length} storage accounts barely used in 30 days. Ask the owner.`, items);
      return res('pass', `All ${items.length} storage accounts in use.`, items);
    },
  },
  // Sizing: no pass/fail. Whether a size is right needs a human, so the status is "review".
  {
    id: 'sql-reduce', ...OPT_SQL,
    question: 'Check SQL DB resource for each DB. How much can we reduce ?',
    run(c) {
      if (!c.sqlDbs.length) return res('na', 'No SQL databases.');
      let quiet = 0;
      const items = c.sqlDbs.map((d) => {
        if (failed(d.metrics)) return errItem({ ...d.r, name: sqlName(d.r) }, d.metrics);
        const sku = d.r.sku || {}, unit = isDtu(d.r) ? 'DTU' : 'vCores', m = d.metrics[sqlMetrics(d.r)[0]];
        if (m && m.max < 20) quiet++;
        return { name: sqlName(d.r), id: d.r.id, bad: false,
          detail: `${sku.tier || '?'}${sku.name && sku.name !== sku.tier ? ' ' + sku.name : ''} (${sku.capacity ?? '?'} ${unit}); ${unit === 'DTU' ? 'DTU' : 'CPU'} use peak ${pct(m && m.max)}, average ${pct(m && m.avg)}` };
      });
      return res('review', `${n(items.length, 'database')}, ${quiet} never above 20% use in 30 days. Judge the sizes.`, items);
    },
  },
  {
    id: 'sql-specs', ...OPT_SQL,
    question: 'Check Resource allocation? Optimized Specs?',
    run(c) {
      if (!c.sqlDbs.length) return res('na', 'No SQL databases.');
      const items = c.sqlDbs.map((d) => {
        const p = d.r.properties || {}, sku = d.r.sku || {};
        const st = failed(d.metrics) ? null : d.metrics.storage_percent;
        const extra = [p.zoneRedundant && 'zone redundant', p.autoPauseDelay > 0 && `auto-pause after ${p.autoPauseDelay} min`].filter(Boolean);
        return { name: sqlName(d.r), id: d.r.id, bad: false,
          detail: `${sku.tier || '?'} ${sku.capacity ?? '?'} ${isDtu(d.r) ? 'DTU' : 'vCores'}, max size ${Math.round((p.maxSizeBytes || 0) / 2 ** 30)} GB, ` +
            `storage used peak ${st ? pct(st.max) : 'unknown'}` + (extra.length ? '; ' + extra.join(', ') : '') };
      });
      return res('review', `${n(items.length, 'database')} with size and storage use. Judge the sizes.`, items);
    },
  },
  {
    id: 'pg-reduce', parameter: 'Optimizations', category: 'Databases', resource: 'Postgres',
    question: 'Check Postgres DB resource for each DB. How much can we reduce ?',
    run(c) {
      if (!c.pgs.length) return res('na', 'No Postgres servers.');
      let quiet = 0;
      const items = c.pgs.map((p) => {
        if (failed(p.metrics)) return errItem(p.r, p.metrics);
        const sku = p.r.sku || {}, cpu = p.metrics.cpu_percent, st = p.metrics.storage_percent;
        if (cpu && cpu.max < 20) quiet++;
        return { name: p.r.name, id: p.r.id, bad: false,
          detail: `${sku.tier || '?'} ${sku.name || '?'}, ${p.r.properties?.storage?.storageSizeGB ?? '?'} GB storage; CPU peak ${pct(cpu && cpu.max)}, average ${pct(cpu && cpu.avg)}; storage used peak ${pct(st && st.max)}` };
      });
      return res('review', `${n(items.length, 'Postgres server')}, ${quiet} never above 20% CPU in 30 days. Judge the sizes.`, items);
    },
  },
  {
    id: 'pg-query-insights', parameter: 'Optimizations', category: 'Databases', resource: 'Postgres',
    question: 'Query performance insights enabled?',
    // Query performance insight needs Query Store (pg_qs) on; wait sampling adds wait statistics.
    run(c) {
      if (!c.pgs.length) return res('na', 'No Postgres servers.');
      const items = c.pgs.map((p) => {
        const qs = pgValue(p, 'pg_qs.query_capture_mode'), wait = pgValue(p, 'pgms_wait_sampling.query_capture_mode');
        if (qs == null) return errItem(p.r, p.config['pg_qs.query_capture_mode']);
        const on = lower(qs) !== 'none' && qs !== '';
        return { name: p.r.name, id: p.r.id, bad: !on, detail: `Query Store capture ${qs || 'not set'}, wait sampling ${wait ?? 'unknown'}` };
      });
      const ok = items.filter((i) => !i.error), bad = ok.filter((i) => i.bad).length;
      if (!ok.length) return res('error', 'Could not read the settings.', items);
      return bad ? res('fail', `Query Store off on ${bad} of ${items.length} Postgres servers.`, items)
                 : res('pass', `Query Store on for all ${items.length} Postgres servers.`, items);
    },
  },

  // ---------- Deletion protection. Needed for prod only, so never a fail: the user decides per environment. ----------
  {
    id: 'rg-lock', ...PROTECT,
    question: 'Resource group locked against deletion? (Prod)',
    // A lock on the group covers everything in it. Locks on single resources are listed, but do not count.
    run(c) {
      if (failed(c.locks)) return res('error', 'Could not read locks: ' + ((c.locks && c.locks.error) || 'no answer'));
      const onGroup = (l) => lower(l.id).startsWith(c.rgId + '/providers/microsoft.authorization/locks/');
      const locks = c.locks.value || [];
      const group = locks.filter(onGroup), others = locks.filter((l) => !onGroup(l));
      const items = [
        { name: c.rg, id: c.rgId, bad: !group.length,
          detail: group.length ? group.map((l) => `${l.properties?.level} lock "${l.name}"`).join(', ') : 'no lock on the resource group' },
        ...others.map((l) => ({ name: lower(l.id).split('/providers/microsoft.authorization/locks/')[0].split('/').pop(), id: l.id.split(/\/providers\/Microsoft\.Authorization\/locks\//i)[0], bad: false,
          detail: `${l.properties?.level} lock "${l.name}" on this resource only` })),
      ];
      return group.length ? res('pass', `Resource group locked (${group.map((l) => l.properties?.level).join(', ')}).`, items)
                          : res('review', `No lock on the resource group${others.length ? `, ${n(others.length, 'lock')} on single resources` : ''}. Required for prod only.`, items);
    },
  },
  {
    id: 'storage-soft-delete', ...PROTECT,
    question: 'Blob and container soft delete enabled? (Prod)',
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      const items = c.storages.map((s) => {
        if (/^filestorage$/i.test(s.r.kind || '')) return { name: s.r.name, id: s.r.id, bad: false, detail: 'file storage account, no blobs' };
        if (failed(s.blob)) return errItem(s.r, s.blob);
        const p = s.blob.properties || {}, b = p.deleteRetentionPolicy || {}, k = p.containerDeleteRetentionPolicy || {};
        const days = (x) => (x.enabled ? `on, ${x.days} days` : 'off');
        return { name: s.r.name, id: s.r.id, bad: !b.enabled || !k.enabled, detail: `blob soft delete ${days(b)}, container soft delete ${days(k)}` };
      });
      const ok = items.filter((i) => !i.error), bad = ok.filter((i) => i.bad).length;
      if (!ok.length) return res('error', 'Could not read the blob settings.', items);
      return bad ? res('review', `${bad} of ${items.length} storage accounts lack blob or container soft delete. Required for prod only.`, items)
                 : res('pass', 'Blob and container soft delete on for every storage account.', items);
    },
  },
];

const meta = ({ run, ...m }) => ({ ...m, severity: severityOf(m.id) });

// facts: whole selection. envs: [{ key, rg }].
function runDbChecks(facts, envs) {
  const ctx = {};
  for (const env of envs) {
    const here = (list) => list.filter((f) => lower(f.r.resourceGroup) === lower(env.rg));
    ctx[env.key] = { sqlDbs: here(facts.sqlDbs), pgs: here(facts.pgs), storages: here(facts.storages),
      rg: env.rg, rgId: lower(`/subscriptions/${facts.sub}/resourcegroups/${env.rg}`), locks: (facts.locks || {})[lower(env.rg)] };
  }
  return DB_CHECKS.map((check) => {
    const results = {};
    for (const env of envs) {
      try { results[env.key] = check.run(ctx[env.key]); }
      catch (e) { results[env.key] = res('error', 'Check crashed: ' + e.message); }
    }
    return { ...meta(check), results };
  });
}

// Placeholder rows for the audit result: the page shows them as "loading" until /api/dbsettings answers.
const pendingRows = (envs) => DB_CHECKS.map((check) => ({ ...meta(check), pending: true,
  results: Object.fromEntries(envs.map((e) => [e.key, res('loading', 'loading database settings…')])) }));

// Put each row next to the sheet rows of its block (same parameter and category),
// else before the first row of the same parameter, else at the end.
function placeRows(checks, rows) {
  const out = [...checks];
  for (const row of rows) {
    const sameCat = out.map((c, i) => (c.parameter === row.parameter && c.category === row.category ? i : -1)).filter((i) => i >= 0).pop();
    const firstPar = out.findIndex((c) => c.parameter === row.parameter);
    out.splice(sameCat != null ? sameCat + 1 : firstPar >= 0 ? firstPar : out.length, 0, row);
  }
  return out;
}

module.exports = { PG_SETTINGS, STORAGE_METRICS, PG_METRICS, sqlMetrics, runDbChecks, pendingRows, placeRows };
