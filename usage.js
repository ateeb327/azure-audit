// Usage rules: is a resource that costs money actually being used?
//
// Input per resource: Azure Monitor metrics of the last 30 days, summarised by the server as
//   { metricName: { total, max, avg } }     (total = sum of daily totals, max = highest daily maximum,
//                                            avg = mean of daily averages)
// Output: { state, detail }
//   idle    - the signal is zero for the whole period
//   low     - some activity, under a threshold. The thresholds are a judgment call: change them here.
//   active  - clearly in use
//   unknown - Azure returned no data for the metric (resource stopped, or metric not emitted)
//
// The number is always put in `detail`, so a human can overrule the label.
// "idle" is evidence, not a verdict: confirm with the owner before deleting anything.
//
// Rules only read the numbers handed to them. No Azure calls happen here.

const MB = 1024 * 1024;
const n = (v) => Math.round(v).toLocaleString('en-US');
const pct = (v) => v.toFixed(1) + '%';
const mb = (v) => n(v / MB) + ' MB';

const USAGE_RULES = {
  // Verified on a real database: an unused one reports 0 connections and 0 CPU every day.
  'microsoft.sql/servers/databases': {
    metrics: ['connection_successful', 'cpu_percent'],
    judge: (m) => {
      const conns = m.connection_successful.total, cpu = m.cpu_percent.max;
      return { state: conns === 0 && cpu === 0 ? 'idle' : conns < 100 ? 'low' : 'active',
        detail: `${n(conns)} successful connections, CPU peak ${pct(cpu)}` };
    },
  },
  // A Postgres server never shows zero connections: Azure's own monitoring connects to it.
  // So "idle" needs no connections at all, and "low" is judged on CPU instead.
  'microsoft.dbforpostgresql/flexibleservers': {
    metrics: ['active_connections', 'cpu_percent'],
    judge: (m) => {
      const conns = m.active_connections, cpu = m.cpu_percent;
      return { state: conns.max === 0 ? 'idle' : cpu.avg < 1 ? 'low' : 'active',
        detail: `${conns.avg.toFixed(1)} connections on average (peak ${n(conns.max)}), CPU average ${pct(cpu.avg)}` };
    },
  },
  // Storage accounts get a few background transactions a day even when nobody uses them.
  'microsoft.storage/storageaccounts': {
    metrics: ['Transactions'],
    judge: (m) => {
      const tx = m.Transactions.total;
      return { state: tx === 0 ? 'idle' : tx < 1000 ? 'low' : 'active', detail: `${n(tx)} transactions` };
    },
  },
  // Measured on 32 real apps:
  //   - "Requests" counts HTTP ingress only. Every app with TCP ingress reports 0, busy or not.
  //   - Traffic is no signal: an always-on app receives ~0.5-1.8 GB a month from Azure's own probes.
  //   - CPU is no signal: idle and busy apps both average a few millicores.
  // So: HTTP apps are judged on requests. TCP apps and apps without ingress get "unknown":
  // the app says it cannot tell, instead of guessing.
  'microsoft.app/containerapps': {
    metrics: ['Requests', 'RxBytes'],
    judge: (m, app) => {
      const req = m.Requests.total, traffic = `${mb(m.RxBytes.total)} received (includes Azure's own probes)`;
      const ingress = app?.properties?.configuration?.ingress;
      if (!app) return { state: 'unknown', detail: `ingress type not known. ${traffic}` };
      if (!ingress) return { state: 'unknown', detail: `no ingress, so requests are not counted. ${traffic}` };
      if (String(ingress.transport).toLowerCase() === 'tcp') return { state: 'unknown', detail: `TCP ingress, requests are not counted. ${traffic}` };
      return { state: req === 0 ? 'idle' : req < 100 ? 'low' : 'active', detail: `${n(req)} HTTP requests, ${traffic}` };
    },
  },
  'microsoft.compute/virtualmachines': {
    metrics: ['Percentage CPU'],
    judge: (m) => {
      const cpu = m['Percentage CPU'];
      return { state: cpu.max === 0 ? 'idle' : cpu.avg < 2 && cpu.max < 10 ? 'low' : 'active',
        detail: `CPU average ${pct(cpu.avg)}, peak ${pct(cpu.max)}` };
    },
  },
  // A plan with apps is never "idle" by this signal; low CPU means it may be oversized.
  'microsoft.web/serverfarms': {
    metrics: ['CpuPercentage'],
    judge: (m) => {
      const cpu = m.CpuPercentage;
      return { state: cpu.max === 0 ? 'idle' : cpu.avg < 2 ? 'low' : 'active',
        detail: `CPU average ${pct(cpu.avg)}, peak ${pct(cpu.max)}` };
    },
  },
  'microsoft.network/natgateways': {
    metrics: ['ByteCount'],
    judge: (m) => {
      const bytes = m.ByteCount.total;
      return { state: bytes === 0 ? 'idle' : bytes < MB ? 'low' : 'active', detail: `${mb(bytes)} passed through` };
    },
  },
};

// metrics: what the server got back. A missing metric means Azure had no data for it.
// resource: the resource's Resource Graph row, when the server has it (rules may need its configuration).
function judge(type, metrics, resource) {
  const rule = USAGE_RULES[type];
  const missing = rule.metrics.filter((name) => !metrics[name]);
  if (missing.length) return { state: 'unknown', detail: `no data for ${missing.join(', ')} (resource stopped, or metric not emitted)` };
  return rule.judge(metrics, resource);
}

// "/subscriptions/s/resourcegroups/rg/providers/ns/type/name/type2/name2" -> { type, name, resourceGroup }
function idInfo(id) {
  const p = String(id).split('/providers/').pop().split('/');
  return {
    type: [p[0], ...p.filter((_, i) => i % 2 === 1)].join('/').toLowerCase(),
    name: p.filter((_, i) => i >= 2 && i % 2 === 0).join('/'),
    resourceGroup: (/\/resourcegroups\/([^/]+)/i.exec(id) || [])[1] || '',
  };
}

module.exports = { USAGE_RULES, judge, idInfo };
