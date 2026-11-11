// Suspected resources: things that look orphaned, across the whole subscription.
//
// "Suspected" means structurally unused: nothing is attached to it, or it is switched off.
// It does NOT mean idle. A resource that is attached but never used is not caught here,
// because that needs usage metrics (Azure Monitor), which Resource Graph does not have.
//
// Each rule returns hits: { r, bills, detail }
//   bills: 'yes'   - costs money while it sits there
//          'no'    - free, just clutter
//          'maybe' - depends on plan or SKU, check the detail
//
// Rules only read the rows handed to them. No Azure calls happen here.

// Extra resource types the server fetches for these rules (on top of TYPES in checks.js).
const SUSPECT_TYPES = [
  'microsoft.compute/disks',
  'microsoft.compute/snapshots',
  'microsoft.web/serverfarms',
];

const SNAPSHOT_DAYS = 90; // snapshots older than this are listed

const lower = (s) => String(s || '').toLowerCase();
const day = (iso) => String(iso || '').slice(0, 10) || 'unknown date';
const powerState = (vm) => lower(vm.properties?.extended?.instanceView?.powerState?.code);

const RULES = [
  {
    id: 'disk-unattached', title: 'Unattached disks',
    find: (c) => c.of('microsoft.compute/disks')
      .filter((d) => !d.managedBy && lower(d.properties?.diskState) === 'unattached')
      .map((d) => ({ r: d, bills: 'yes',
        detail: `${d.properties?.diskSizeGB ?? '?'} GB ${d.sku?.name || ''}, detached since ${day(d.properties?.LastOwnershipUpdateTime)}` })),
  },
  {
    id: 'snapshot-old', title: `Snapshots older than ${SNAPSHOT_DAYS} days`,
    find: (c) => c.of('microsoft.compute/snapshots')
      .filter((s) => c.now - Date.parse(s.properties?.timeCreated) > SNAPSHOT_DAYS * 86400000)
      .map((s) => ({ r: s, bills: 'yes',
        detail: `${s.properties?.diskSizeGB ?? '?'} GB${s.properties?.incremental ? ' incremental' : ''}, created ${day(s.properties?.timeCreated)}` })),
  },
  {
    // Stopped from inside the OS: Azure still reserves the hardware and bills compute.
    id: 'vm-stopped', title: 'VMs stopped but not deallocated',
    find: (c) => c.of('microsoft.compute/virtualmachines')
      .filter((v) => powerState(v) === 'powerstate/stopped')
      .map((v) => ({ r: v, bills: 'yes', detail: `${v.properties?.hardwareProfile?.vmSize || '?'}: compute is still billed` })),
  },
  {
    id: 'vm-deallocated', title: 'Deallocated VMs',
    find: (c) => c.of('microsoft.compute/virtualmachines')
      .filter((v) => powerState(v) === 'powerstate/deallocated')
      .map((v) => ({ r: v, bills: 'maybe', detail: `${v.properties?.hardwareProfile?.vmSize || '?'}: no compute cost, disks and static IPs still billed` })),
  },
  {
    id: 'plan-empty', title: 'App Service plans with no apps',
    find: (c) => c.of('microsoft.web/serverfarms')
      .filter((p) => p.properties?.numberOfSites === 0)
      .map((p) => {
        const free = /^(dynamic|free)$/i.test(p.sku?.tier || '');
        return { r: p, bills: free ? 'no' : 'yes', detail: `${p.sku?.name || '?'} (${p.sku?.tier || '?'}), 0 apps` };
      }),
  },
  {
    id: 'nat-unused', title: 'NAT gateways with no subnet',
    find: (c) => c.of('microsoft.network/natgateways')
      .filter((g) => !(g.properties?.subnets || []).length)
      .map((g) => ({ r: g, bills: 'yes', detail: 'no subnet attached, hourly charge continues' })),
  },
  {
    id: 'pip-unused', title: 'Public IPs attached to nothing',
    find: (c) => c.of('microsoft.network/publicipaddresses')
      .filter((ip) => !ip.properties?.ipConfiguration && !ip.properties?.natGateway)
      .map((ip) => {
        const paid = lower(ip.sku?.name) === 'standard' || lower(ip.properties?.publicIPAllocationMethod) === 'static';
        return { r: ip, bills: paid ? 'yes' : 'no', detail: `${ip.sku?.name || '?'} ${ip.properties?.publicIPAllocationMethod || '?'}` };
      }),
  },
  {
    // Jobs (microsoft.app/jobs) are not fetched, so an environment that only runs jobs shows up here too.
    id: 'appenv-empty', title: 'Container App environments with no apps',
    find: (c) => {
      const used = new Set(c.of('microsoft.app/containerapps').map((a) => lower(a.properties?.managedEnvironmentId || a.properties?.environmentId)));
      return c.of('microsoft.app/managedenvironments')
        .filter((e) => !used.has(lower(e.id)))
        .map((e) => ({ r: e, bills: 'maybe', detail: 'no container app uses it (jobs not checked); billed only with dedicated workload profiles' }));
    },
  },
  {
    id: 'nic-orphan', title: 'Network interfaces attached to nothing',
    find: (c) => c.of('microsoft.network/networkinterfaces')
      .filter((n) => !n.properties?.virtualMachine && !n.properties?.privateEndpoint && !n.properties?.privateLinkService)
      .map((n) => ({ r: n, bills: 'no', detail: 'no VM, private endpoint or private link service' })),
  },
  {
    id: 'nsg-unattached', title: 'NSGs attached to nothing',
    find: (c) => c.of('microsoft.network/networksecuritygroups')
      .filter((g) => !(g.properties?.subnets || []).length && !(g.properties?.networkInterfaces || []).length)
      .map((g) => ({ r: g, bills: 'no', detail: 'no subnet or NIC' })),
  },
];

const BILL_ORDER = { yes: 0, maybe: 1, no: 2 };

// rows: every fetched resource of the subscription (check types + SUSPECT_TYPES).
// Returns a flat list, costly ones first.
function findSuspects(rows) {
  const byType = new Map();
  for (const r of rows) {
    const t = lower(r.type);
    if (!byType.has(t)) byType.set(t, []);
    byType.get(t).push(r);
  }
  const ctx = { of: (t) => byType.get(t) || [], now: Date.now() };
  const out = [];
  for (const rule of RULES) {
    let hits;
    try { hits = rule.find(ctx); }
    catch (e) { out.push({ rule: rule.id, title: rule.title, bills: 'maybe', id: '', name: 'rule crashed', type: '', resourceGroup: '', detail: e.message }); continue; }
    for (const h of hits) out.push({ rule: rule.id, title: rule.title, bills: h.bills, id: h.r.id, name: h.r.name,
      type: lower(h.r.type), resourceGroup: h.r.resourceGroup, detail: h.detail });
  }
  return out.sort((a, b) => BILL_ORDER[a.bills] - BILL_ORDER[b.bills]);
}

module.exports = { SUSPECT_TYPES, findSuspects };
