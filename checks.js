// Check catalog. One entry per question in the audit sheet.
// Blocks covered: Networks / Connectivity, Databases, Storage Accounts, Compute, AuthN and AuthZ, Key Vault,
// Container Registry, AKS, AI (Foundry / Cognitive Services), App Service (web and function apps).
// Also: role assignments (who holds which role where) and container app sizing.
// Questions that need APIs other than Resource Graph (auditing, encryption, diagnostic settings,
// database sizing, unused storage) live in dbsettings.js.
//
// Each check gets a context for ONE environment (= one resource group) and returns:
//   { status, answer, items:[{ name, id, detail, bad }] }
// status:
//   pass   - rule holds
//   fail   - rule broken, items marked bad are the offenders
//   review - facts listed, a human must judge (e.g. "is this peering required?")
//   info   - nothing to judge
//   na     - no such resource in this environment
//
// Checks only read the rows handed to them. No Azure calls happen here.

// Resource types the server fetches (with full properties) for the checks.
const TYPES = [
  'microsoft.network/virtualnetworks',
  'microsoft.network/networksecuritygroups',
  'microsoft.network/privateendpoints',
  'microsoft.network/natgateways',
  'microsoft.network/publicipaddresses',
  'microsoft.network/networkwatchers/flowlogs',
  'microsoft.network/networkinterfaces',
  'microsoft.sql/servers',
  'microsoft.dbforpostgresql/flexibleservers',
  'microsoft.storage/storageaccounts',
  'microsoft.app/containerapps',
  'microsoft.app/managedenvironments',
  'microsoft.compute/virtualmachines',
  'microsoft.keyvault/vaults',
  'microsoft.containerregistry/registries',
  'microsoft.cognitiveservices/accounts',
  'microsoft.containerservice/managedclusters',
  'microsoft.web/sites',
  'microsoft.cdn/profiles',
  'microsoft.network/frontdoorwebapplicationfirewallpolicies',
];

const lower = (s) => String(s || '').toLowerCase();
const last = (id) => String(id || '').split('/').pop();
const subOf = (id) => (/\/subscriptions\/([^/]+)/i.exec(id || '') || [])[1] || '';
const subnetPath = (id) => {
  const m = /\/virtualnetworks\/([^/]+)\/subnets\/([^/]+)/i.exec(id || '');
  return m ? `${m[1]}/${m[2]}` : last(id);
};
const res = (status, answer, items = []) => ({ status, answer, items });
const n = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
const badCount = (items) => items.filter((i) => i.bad).length;

// What a subnet is used for, read from what is attached to it.
function subnetUse(p) {
  const use = [];
  for (const d of p.delegations || []) use.push('delegated to ' + (d.properties?.serviceName || d.name));
  if ((p.privateEndpoints || []).length) use.push(n(p.privateEndpoints.length, 'private endpoint'));
  if ((p.ipConfigurations || []).length) use.push(n(p.ipConfigurations.length, 'NIC ip config'));
  for (const l of p.serviceAssociationLinks || []) use.push('linked to ' + (l.properties?.linkedResourceType || l.name));
  if ((p.applicationGatewayIPConfigurations || []).length) use.push('application gateway');
  return use;
}

const OPEN_SOURCES = new Set(['*', 'internet', '0.0.0.0/0', 'any']);
function openInboundRules(nsg) {
  return (nsg.properties?.securityRules || []).filter((r) => {
    const p = r.properties || {};
    const sources = [p.sourceAddressPrefix, ...(p.sourceAddressPrefixes || [])].filter(Boolean).map(lower);
    return p.direction === 'Inbound' && p.access === 'Allow' && sources.some((s) => OPEN_SOURCES.has(s));
  });
}
const ports = (p) => p.destinationPortRange || (p.destinationPortRanges || []).join(',') || '?';

// Same custom rules = same signature. Rule names and priorities are ignored.
function ruleSignature(nsg) {
  return JSON.stringify(
    (nsg.properties?.securityRules || [])
      .map((r) => {
        const p = r.properties || {};
        return [p.direction, p.access, p.protocol,
          p.sourceAddressPrefix || (p.sourceAddressPrefixes || []).join(','), p.sourcePortRange || (p.sourcePortRanges || []).join(','),
          p.destinationAddressPrefix || (p.destinationAddressPrefixes || []).join(','), ports(p)].join('|');
      })
      .sort()
  );
}

const sources = (p) => p.sourceAddressPrefix || (p.sourceAddressPrefixes || []).join(',') || '?';

// Private endpoint connections on the parent resource that are approved.
const approvedPe = (p) =>
  (p.privateEndpointConnections || []).filter((c) => c.properties?.privateLinkServiceConnectionState?.status === 'Approved').length;

// Public access is closed when it is switched off, or the firewall denies by default.
const networkClosed = (p) => p.publicNetworkAccess === 'Disabled' || p.networkAcls?.defaultAction === 'Deny';

// Container app role, by name. Rule agreed with the user: "api" or "backend" = backend.
const appRole = (name) => (/api|backend/i.test(name) ? 'backend' : /front/i.test(name) ? 'frontend' : 'unclassified');

// Env var NAMES that suggest a secret. Values are never read or shown.
const SECRET_NAME = /(secret|password|passwd|pwd|token|credential|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|conn(ection)?[_-]?str|_key$)/i;

const NO_NSG_OK = new Set(['gatewaysubnet', 'azurebastionsubnet', 'azurefirewallsubnet', 'azurefirewallmanagementsubnet']);

// ---- role assignments ----
// Roles that let the holder change almost anything, or hand out access.
const BROAD = /^(owner|contributor|user access administrator|role based access control administrator)$/i;
// A role given above the subscription (management group, root) reaches everything below it.
const inheritedScope = (s) => s === '/' || s.startsWith('/providers/microsoft.management');
const scopeLevel = (s) =>
  inheritedScope(s) ? 'management group'
    : /^\/subscriptions\/[^/]+$/.test(s) ? 'subscription'
    : /^\/subscriptions\/[^/]+\/resourcegroups\/[^/]+$/.test(s) ? 'resource group'
    : 'resource';
const scopeText = (s) => {
  const level = scopeLevel(s);
  return level === 'resource' ? `resource ${last(s)}` : level === 'resource group' ? `resource group ${last(s)}` : `whole ${level}`;
};
const roleError = (c) => (c.all.rolesError ? res('error', 'Could not read role assignments: ' + c.all.rolesError) : null);

const NET = { parameter: 'Security', category: 'Networks / Connectivity' };
const DB = { parameter: 'Security', category: 'Databases', resource: 'Postgres / SQL' };
const ST = { parameter: 'Security', category: 'Storage Accounts', resource: 'Blob Storage' };
const VM = { parameter: 'Security', category: 'Compute', resource: 'Jump Servers' };
const AUTH = { parameter: 'Security', category: 'AuthN and AuthZ', resource: 'Container Apps' };
const OPT = { parameter: 'Optimizations', category: 'Compute', resource: 'Container Apps' };

// Secret NAMES that look database-related. Values are never read.
const DB_NAME = /(db|database|sql|postgres|pg[-_]|conn(ection)?[-_]?str)/i;

// Sizing facts for one group of container apps (frontend or backend). No pass/fail:
// whether a size is "optimized" needs a human, so the status is always "review".
const sizeCheck = (id, question, roles) => ({
  id, ...OPT, question,
  run(c) {
    const apps = c.apps.filter((a) => roles.includes(appRole(a.name)));
    if (!apps.length) return res('na', 'No such container apps.');
    let alwaysOn = 0;
    const items = apps.map((a) => {
      const t = a.properties?.template || {}, scale = t.scale || {};
      const boxes = t.containers || [];
      const cpu = boxes.reduce((s, k) => s + (Number(k.resources?.cpu) || 0), 0);
      const mem = boxes.map((k) => k.resources?.memory).filter(Boolean).join(' + ') || '?';
      if (scale.minReplicas > 0) alwaysOn++;
      return { name: a.name, id: a.id, bad: false,
        detail: `${cpu} CPU, ${mem} memory, replicas ${scale.minReplicas ?? '0 (default)'} to ${scale.maxReplicas ?? '10 (default)'}` +
          (appRole(a.name) === 'unclassified' ? ', unclassified by name' : '') };
    });
    return res('review', `${n(items.length, 'app')}, ${alwaysOn} always on (minimum replicas above 0). Judge the sizes.`, items);
  },
});

const CHECKS = [
  {
    id: 'vnet-peering', ...NET, resource: 'VNet',
    question: 'VNet peering required and correctly configured?',
    run(c) {
      const items = [];
      for (const v of c.vnets) for (const peer of v.properties?.virtualNetworkPeerings || []) {
        const p = peer.properties || {};
        const ok = p.peeringState === 'Connected' && (!p.peeringSyncLevel || p.peeringSyncLevel === 'FullyInSync');
        items.push({ name: `${v.name} -> ${last(p.remoteVirtualNetwork?.id)}`, id: v.id, bad: !ok,
          detail: `${p.peeringState}, sync ${p.peeringSyncLevel || 'n/a'}, forwarded traffic ${p.allowForwardedTraffic ? 'on' : 'off'}, gateway transit ${p.allowGatewayTransit ? 'on' : 'off'}` });
      }
      if (!items.length) return res('info', 'No peerings.');
      const bad = badCount(items);
      return bad ? res('fail', `${n(items.length, 'peering')}, ${bad} not connected or out of sync.`, items)
                 : res('review', `${n(items.length, 'peering')}, all connected. Confirm each is required.`, items);
    },
  },
  {
    id: 'vnet-peering-unintended', ...NET, resource: 'VNet',
    question: 'No unintended VNet peerings exist?',
    run(c) {
      const items = [];
      for (const v of c.vnets) for (const peer of v.properties?.virtualNetworkPeerings || []) {
        const remote = peer.properties?.remoteVirtualNetwork?.id;
        const cross = lower(subOf(remote)) !== lower(subOf(v.id));
        items.push({ name: `${v.name} -> ${last(remote)}`, id: v.id, bad: cross,
          detail: cross ? `other subscription ${subOf(remote)}` : 'same subscription' });
      }
      if (!items.length) return res('pass', 'No peerings.');
      return res('review', `${n(items.length, 'peering')}, ${badCount(items)} to another subscription. Confirm each is intended.`, items);
    },
  },
  {
    id: 'vnet-naming', ...NET, resource: 'VNet',
    question: 'VNet Naming convention is correct?',
    run(c) {
      if (!c.vnets.length) return res('na', 'No VNets.');
      return res('review', `${n(c.vnets.length, 'VNet')}. Judge the names.`,
        c.vnets.map((v) => ({ name: v.name, id: v.id, bad: false, detail: (v.properties?.addressSpace?.addressPrefixes || []).join(', ') || 'no address space' })));
    },
  },
  {
    id: 'subnet-count', ...NET, resource: 'Subnets',
    question: 'How many Subnets? Use of each Subnet?',
    run(c) {
      if (!c.subnets.length) return res('na', 'No subnets.');
      const items = c.subnets.map((s) => ({ name: s.name, id: s.id, bad: false,
        detail: `${s.p.addressPrefix || (s.p.addressPrefixes || []).join(',')} - ${subnetUse(s.p).join('; ') || 'empty'}` }));
      return res('info', `${n(items.length, 'subnet')} in ${n(c.vnets.length, 'VNet')}.`, items);
    },
  },
  {
    id: 'subnet-unused', ...NET, resource: 'Subnets',
    question: 'No extra or unused subnets?',
    run(c) {
      if (!c.subnets.length) return res('na', 'No subnets.');
      const items = c.subnets.filter((s) => !subnetUse(s.p).length)
        .map((s) => ({ name: s.name, id: s.id, bad: true, detail: 'nothing attached, no delegation' }));
      return items.length ? res('fail', `${n(items.length, 'subnet')} with nothing attached.`, items)
                          : res('pass', 'Every subnet has something attached or delegated.');
    },
  },
  {
    id: 'subnet-private', ...NET, resource: 'Subnets',
    question: 'Private subnets enabled for subnets not requiring Outbound access?',
    run(c) {
      if (!c.subnets.length) return res('na', 'No subnets.');
      const items = c.subnets.map((s) => {
        const priv = s.p.defaultOutboundAccess === false;
        return { name: s.name, id: s.id, bad: !priv,
          detail: priv ? 'private (default outbound off)' : `default outbound on${s.p.natGateway ? ', NAT gateway attached' : ''}` };
      });
      const open = badCount(items);
      return open ? res('review', `${open} of ${items.length} subnets still have default outbound access. Decide which need it.`, items)
                  : res('pass', 'All subnets are private.', items);
    },
  },
  {
    id: 'subnet-naming', ...NET, resource: 'Subnets',
    question: 'Naming Convention of Subnets?',
    run(c) {
      if (!c.subnets.length) return res('na', 'No subnets.');
      return res('review', `${n(c.subnets.length, 'subnet')}. Judge the names.`,
        c.subnets.map((s) => ({ name: s.name, id: s.id, bad: false, detail: subnetUse(s.p).join('; ') || 'empty' })));
    },
  },
  {
    id: 'pe-subnet', ...NET, resource: 'Private Endpoints',
    question: 'All Private endpoints exist in the subnet made for private endpoints?',
    run(c) {
      if (!c.pes.length) return res('na', 'No private endpoints.');
      const items = c.pes.map((pe) => ({ name: pe.name, id: pe.id, bad: false, detail: 'subnet ' + subnetPath(pe.properties?.subnet?.id) }));
      const subnets = new Set(items.map((i) => i.detail));
      return res('review', `${n(items.length, 'private endpoint')} across ${n(subnets.size, 'subnet')}. Confirm placement.`, items);
    },
  },
  {
    id: 'pe-count', ...NET, resource: 'Private Endpoints',
    question: 'How many Private Endpoints? What are their parent resources ?',
    run(c) {
      if (!c.pes.length) return res('na', 'No private endpoints.');
      const items = c.pes.map((pe) => {
        const conns = [...(pe.properties?.privateLinkServiceConnections || []), ...(pe.properties?.manualPrivateLinkServiceConnections || [])];
        const p = conns[0]?.properties || {};
        const state = p.privateLinkServiceConnectionState?.status || 'unknown';
        return { name: pe.name, id: pe.id, bad: state !== 'Approved',
          detail: `parent ${last(p.privateLinkServiceId) || 'none'} (${(p.groupIds || []).join(',') || '-'}), connection ${state}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${n(items.length, 'private endpoint')}, ${bad} not approved.`, items)
                 : res('info', `${n(items.length, 'private endpoint')}, all approved.`, items);
    },
  },
  {
    id: 'service-endpoints', ...NET, resource: 'Private Endpoints',
    question: 'Are Service Endpoints correctly enabled for necessary subnets only?',
    run(c) {
      if (!c.subnets.length) return res('na', 'No subnets.');
      const items = c.subnets.filter((s) => (s.p.serviceEndpoints || []).length)
        .map((s) => ({ name: s.name, id: s.id, bad: false, detail: s.p.serviceEndpoints.map((e) => e.service).join(', ') }));
      return items.length ? res('review', `Service endpoints on ${items.length} of ${c.subnets.length} subnets. Confirm each is needed.`, items)
                          : res('info', 'No service endpoints on any subnet.');
    },
  },
  {
    id: 'pe-network-policies', ...NET, resource: 'Private Endpoints',
    question: 'Private Endpoints Network Policies ?',
    run(c) {
      const withPe = c.subnets.filter((s) => (s.p.privateEndpoints || []).length);
      if (!withPe.length) return res('na', 'No subnet holds a private endpoint.');
      const items = withPe.map((s) => ({ name: s.name, id: s.id, bad: (s.p.privateEndpointNetworkPolicies || 'Disabled') === 'Disabled',
        detail: 'policies ' + (s.p.privateEndpointNetworkPolicies || 'Disabled') }));
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} private-endpoint subnets have network policies disabled.`, items)
                 : res('pass', 'Network policies enabled on every private-endpoint subnet.', items);
    },
  },
  {
    id: 'nsg-count', ...NET, resource: 'NSGs',
    question: 'How many NSGs? Use of each NSG?',
    run(c) {
      if (!c.nsgs.length) return res('na', 'No NSGs.');
      const items = c.nsgs.map((g) => {
        const subnets = (g.properties?.subnets || []).map((s) => subnetPath(s.id));
        const nics = (g.properties?.networkInterfaces || []).length;
        return { name: g.name, id: g.id, bad: false,
          detail: `subnets: ${subnets.join(', ') || 'none'}; NICs: ${nics}; custom rules: ${(g.properties?.securityRules || []).length}` };
      });
      return res('info', n(items.length, 'NSG') + '.', items);
    },
  },
  {
    id: 'nsg-rules', ...NET, resource: 'NSGs',
    question: 'Inbound/Outbound Rules Reviewed ?',
    run(c) {
      if (!c.nsgs.length) return res('na', 'No NSGs.');
      const items = [];
      for (const g of c.nsgs) for (const r of openInboundRules(g)) {
        const p = r.properties;
        items.push({ name: `${g.name} / ${r.name}`, id: g.id, bad: true,
          detail: `inbound allow ${p.protocol} port ${ports(p)} from ${p.sourceAddressPrefix || (p.sourceAddressPrefixes || []).join(',')} (priority ${p.priority})` });
      }
      const total = c.nsgs.reduce((a, g) => a + (g.properties?.securityRules || []).length, 0);
      return items.length ? res('fail', `${n(items.length, 'inbound rule')} open to any source.`, items)
                          : res('pass', `No inbound rule open to any source. ${n(total, 'custom rule')} in total.`);
    },
  },
  {
    id: 'nsg-scope', ...NET, resource: 'NSGs',
    question: 'NSGs applied at Correct Scope?',
    run(c) {
      if (!c.nsgs.length && !c.subnets.length) return res('na', 'No NSGs or subnets.');
      const items = [];
      for (const g of c.nsgs) {
        if (!(g.properties?.subnets || []).length && !(g.properties?.networkInterfaces || []).length)
          items.push({ name: g.name, id: g.id, bad: true, detail: 'NSG attached to nothing' });
      }
      for (const s of c.subnets) {
        if (!s.p.networkSecurityGroup && !NO_NSG_OK.has(lower(s.short)))
          items.push({ name: s.name, id: s.id, bad: true, detail: 'subnet has no NSG' });
      }
      return items.length ? res('fail', `${n(items.length, 'scope problem')}: unattached NSGs or subnets without an NSG.`, items)
                          : res('pass', 'Every NSG is attached and every subnet has an NSG.');
    },
  },
  {
    id: 'nsg-duplicate', ...NET, resource: 'NSGs',
    question: 'No Duplicate NSG?',
    run(c) {
      if (!c.nsgs.length) return res('na', 'No NSGs.');
      const groups = new Map();
      for (const g of c.nsgs) {
        if (!(g.properties?.securityRules || []).length) continue; // empty NSGs are not compared
        const sig = ruleSignature(g);
        groups.set(sig, [...(groups.get(sig) || []), g]);
      }
      const items = [];
      for (const dup of groups.values()) if (dup.length > 1)
        for (const g of dup) items.push({ name: g.name, id: g.id, bad: true, detail: 'same rules as ' + dup.filter((o) => o !== g).map((o) => o.name).join(', ') });
      return items.length ? res('fail', `${n(items.length, 'NSG')} share an identical rule set.`, items)
                          : res('pass', 'No two NSGs have the same rules.');
    },
  },
  {
    id: 'nsg-flow-logs', ...NET, resource: 'NSGs',
    question: 'NSG Flow Logs enabled ?',
    run(c) {
      if (!c.nsgs.length) return res('na', 'No NSGs.');
      const items = c.nsgs.map((g) => {
        const vnetIds = (g.properties?.subnets || []).map((s) => lower(s.id.split(/\/subnets\//i)[0]));
        const on = c.flowTargets.has(lower(g.id)) || vnetIds.some((v) => c.flowTargets.has(v));
        return { name: g.name, id: g.id, bad: !on, detail: on ? 'flow log enabled (NSG or its VNet)' : 'no enabled flow log' };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} NSGs have no flow log.`, items)
                 : res('pass', 'Flow logs enabled for every NSG.', items);
    },
  },
  {
    id: 'nat-unused', ...NET, resource: 'NAT Gateway',
    question: 'Are there any Unused NAT Gateways?',
    run(c) {
      if (!c.nats.length) return res('na', 'No NAT gateways.');
      const items = c.nats.map((g) => {
        const used = (g.properties?.subnets || []).length;
        return { name: g.name, id: g.id, bad: !used, detail: used ? n(used, 'subnet') + ' attached' : 'no subnet attached' };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} NAT gateways unused.`, items) : res('pass', 'All NAT gateways in use.', items);
    },
  },
  {
    id: 'pip-unused', ...NET, resource: 'Public IP',
    question: 'Are there any Unused Static IP?',
    run(c) {
      if (!c.pips.length) return res('na', 'No public IPs.');
      const items = c.pips.map((ip) => {
        const p = ip.properties || {};
        const used = !!(p.ipConfiguration || p.natGateway);
        return { name: ip.name, id: ip.id, bad: !used,
          detail: `${p.publicIPAllocationMethod || '?'} ${ip.sku?.name || ''} ${p.ipAddress || ''} - ${used ? 'attached to ' + last((p.ipConfiguration || p.natGateway).id.split('/ipConfigurations/')[0]) : 'attached to nothing'}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} public IPs attached to nothing.`, items) : res('pass', 'All public IPs in use.', items);
    },
  },

  // ---------- Databases ----------
  {
    id: 'db-private', ...DB,
    question: 'All DBs are on Private Endpoints ?',
    run(c) {
      if (!c.sqls.length && !c.pgs.length) return res('na', 'No SQL or Postgres servers.');
      const items = [
        ...c.sqls.map((s) => {
          const pe = approvedPe(s.properties || {});
          return { name: s.name, id: s.id, bad: !pe, detail: `SQL server: ${n(pe, 'approved private endpoint')}` };
        }),
        ...c.pgs.map((s) => {
          const pe = approvedPe(s.properties || {}), subnet = s.properties?.network?.delegatedSubnetResourceId;
          return { name: s.name, id: s.id, bad: !pe && !subnet,
            detail: 'Postgres: ' + (subnet ? `VNet-integrated in ${subnetPath(subnet)}` : n(pe, 'approved private endpoint')) };
        }),
      ];
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} database servers have no private path.`, items)
                 : res('pass', `All ${items.length} database servers reachable privately.`, items);
    },
  },
  {
    id: 'db-public', ...DB,
    question: 'Public network access on databases disabled?',
    run(c) {
      if (!c.sqls.length && !c.pgs.length) return res('na', 'No SQL or Postgres servers.');
      const row = (s, access, kind) => ({ name: s.name, id: s.id, bad: access !== 'Disabled', detail: `${kind}: public network access ${access || 'not set'}` });
      const items = [
        ...c.sqls.map((s) => row(s, s.properties?.publicNetworkAccess, 'SQL server')),
        ...c.pgs.map((s) => row(s, s.properties?.network?.publicNetworkAccess, 'Postgres')),
      ];
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} database servers allow public network access.`, items)
                 : res('pass', 'Public network access disabled on every database server.', items);
    },
  },
  {
    id: 'db-entra', ...DB,
    question: 'Azure Entra based Auth on Databases ?',
    run(c) {
      if (!c.sqls.length && !c.pgs.length) return res('na', 'No SQL or Postgres servers.');
      let mixed = 0;
      const items = [
        ...c.sqls.map((s) => {
          const a = s.properties?.administrators;
          if (a && !a.azureADOnlyAuthentication) mixed++;
          return { name: s.name, id: s.id, bad: !a,
            detail: 'SQL server: ' + (!a ? 'no Entra admin, SQL login only' : a.azureADOnlyAuthentication ? 'Entra only' : 'Entra admin set, SQL login still allowed') };
        }),
        ...c.pgs.map((s) => {
          const a = s.properties?.authConfig || {}, entra = a.activeDirectoryAuth === 'Enabled', pw = a.passwordAuth !== 'Disabled';
          if (entra && pw) mixed++;
          return { name: s.name, id: s.id, bad: !entra,
            detail: 'Postgres: ' + (!entra ? 'Entra auth off, password only' : pw ? 'Entra auth on, password still allowed' : 'Entra only') };
        }),
      ];
      const bad = badCount(items);
      if (bad) return res('fail', `${bad} of ${items.length} database servers have no Entra auth.`, items);
      return mixed ? res('review', `Entra auth on everywhere, but ${mixed} still allow password login.`, items)
                   : res('pass', 'Entra-only auth on every database server.', items);
    },
  },
  {
    id: 'sql-tls', parameter: 'Security', category: 'Data Protection & Encryption', resource: 'SQL',
    question: 'Minimum TLS 1.2 on SQL servers?',
    run(c) {
      if (!c.sqls.length) return res('na', 'No SQL servers.');
      const items = c.sqls.map((s) => {
        const v = s.properties?.minimalTlsVersion; // '1.0' | '1.1' | '1.2' | '1.3' | 'None' (= any version)
        return { name: s.name, id: s.id, bad: !(Number(v) >= 1.2), detail: `minimum TLS ${v || 'not set (any version)'}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} SQL servers accept TLS below 1.2.`, items)
                 : res('pass', 'Every SQL server requires TLS 1.2 or higher.', items);
    },
  },
  {
    id: 'pg-ha', parameter: 'Security', category: 'Databases', resource: 'Postgres',
    question: 'Zone-redundant HA + backups (Prod)',
    // Needed for prod only, so never a fail: the user decides per environment.
    run(c) {
      if (!c.pgs.length) return res('na', 'No Postgres servers.');
      const items = c.pgs.map((s) => {
        const p = s.properties || {}, ha = p.highAvailability?.mode || 'Disabled', geo = p.backup?.geoRedundantBackup === 'Enabled';
        return { name: s.name, id: s.id, bad: ha === 'Disabled' || !geo,
          detail: `high availability ${ha}, backups ${geo ? 'geo-redundant' : 'in one region only'}, kept ${p.backup?.backupRetentionDays ?? '?'} days` };
      });
      const bad = badCount(items);
      return bad ? res('review', `${bad} of ${items.length} Postgres servers lack high availability or geo-redundant backups. Required for prod only.`, items)
                 : res('pass', 'Every Postgres server has high availability and geo-redundant backups.', items);
    },
  },

  // ---------- Storage ----------
  {
    id: 'storage-identity', ...ST,
    question: 'Storaged accounts accessed via managed identities?',
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      const items = c.storages.map((s) => {
        const keys = s.properties?.allowSharedKeyAccess !== false; // unset means allowed
        return { name: s.name, id: s.id, bad: keys, detail: keys ? 'shared key access allowed (keys bypass identity)' : 'shared key access off, identity only' };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} storage accounts still allow shared key access.`, items)
                 : res('pass', 'Shared key access off on every storage account.', items);
    },
  },
  {
    id: 'storage-pe', ...ST,
    question: 'Private Endpoint Enabled?',
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      const items = c.storages.map((s) => {
        const pe = approvedPe(s.properties || {});
        return { name: s.name, id: s.id, bad: !pe, detail: n(pe, 'approved private endpoint') };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} storage accounts have no private endpoint.`, items)
                 : res('pass', 'Every storage account has a private endpoint.', items);
    },
  },
  {
    id: 'storage-network', ...ST,
    question: 'Storage accounts restrict network access?',
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      const items = c.storages.map((s) => {
        const p = s.properties || {}, acl = p.networkAcls || {};
        return { name: s.name, id: s.id, bad: !networkClosed(p),
          detail: `public access ${p.publicNetworkAccess || 'not set'}, firewall default ${acl.defaultAction || 'not set'}, ${n((acl.ipRules || []).length, 'IP rule')}, ${n((acl.virtualNetworkRules || []).length, 'VNet rule')}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} storage accounts open to all networks.`, items)
                 : res('pass', 'Every storage account denies by default or has public access off.', items);
    },
  },
  {
    id: 'storage-blob-public', parameter: 'Security', category: 'Network Exposure & Segmentation', resource: 'Storage account',
    question: 'Storage account public access should be disallowed',
    // Anonymous (no login) read access to blobs. "Not set" is allowed on older accounts: review, not fail.
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      let unset = 0;
      const items = c.storages.map((s) => {
        const v = s.properties?.allowBlobPublicAccess;
        if (v == null) unset++;
        return { name: s.name, id: s.id, bad: v === true,
          detail: v === true ? 'anonymous blob access allowed' : v === false ? 'anonymous blob access off' : 'not set (older accounts treat this as allowed)' };
      });
      const bad = badCount(items);
      if (bad) return res('fail', `${bad} of ${items.length} storage accounts allow anonymous blob access.`, items);
      return unset ? res('review', `${unset} of ${items.length} storage accounts have the setting unset. Set it to off.`, items)
                   : res('pass', 'Anonymous blob access off on every storage account.', items);
    },
  },
  {
    id: 'storage-tls', parameter: 'Security', category: 'Data Protection & Encryption', resource: 'Storage account',
    question: 'Minimum TLS 1.2 on storage accounts?',
    run(c) {
      if (!c.storages.length) return res('na', 'No storage accounts.');
      const items = c.storages.map((s) => {
        const p = s.properties || {}, tls = p.minimumTlsVersion || 'TLS1_0'; // unset = TLS 1.0
        const okTls = ['TLS1_2', 'TLS1_3'].includes(tls), https = p.supportsHttpsTrafficOnly !== false;
        return { name: s.name, id: s.id, bad: !okTls || !https,
          detail: `minimum ${tls.replace('TLS', 'TLS ').replace('_', '.')}, ${https ? 'HTTPS only' : 'plain HTTP allowed'}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} storage accounts accept TLS below 1.2 or plain HTTP.`, items)
                 : res('pass', 'Every storage account requires TLS 1.2 or higher over HTTPS.', items);
    },
  },

  // ---------- Compute: container apps ----------
  {
    id: 'ca-backend-private', parameter: 'Security', category: 'Compute', resource: 'Container Apps',
    question: 'Backend Apps Private?',
    run(c) {
      if (!c.apps.length) return res('na', 'No container apps.');
      let unclear = 0;
      const items = c.apps.map((a) => {
        const p = a.properties || {}, ing = p.configuration?.ingress;
        const env = c.all.appEnvs.get(lower(p.managedEnvironmentId || p.environmentId));
        // "external" ingress on an internal environment is still VNet-only.
        const internalEnv = env?.properties?.vnetConfiguration?.internal === true;
        const isPublic = !!ing?.external && !internalEnv;
        const role = appRole(a.name);
        if (isPublic && role === 'unclassified') unclear++;
        const exposure = !ing ? 'no ingress' : isPublic ? 'public internet' : ing.external ? 'VNet only (internal environment)' : 'environment only';
        return { name: a.name, id: a.id, bad: isPublic && role === 'backend', detail: `${role}: ${exposure}` };
      });
      const bad = badCount(items);
      if (bad) return res('fail', `${n(bad, 'backend app')} reachable from the public internet.`, items);
      return unclear ? res('review', `No backend app is public. ${n(unclear, 'public app')} could not be classified by name.`, items)
                     : res('pass', 'No backend app is reachable from the public internet.', items);
    },
  },

  {
    id: 'ca-tls', parameter: 'Security', category: 'Compute', resource: 'Container Apps',
    question: 'All inter-container traffic uses TLS ?',
    run(c) {
      if (!c.apps.length) return res('na', 'No container apps.');
      let peerOff = 0;
      const items = c.apps.map((a) => {
        const p = a.properties || {}, ing = p.configuration?.ingress;
        const env = c.all.appEnvs.get(lower(p.managedEnvironmentId || p.environmentId));
        // App-to-app encryption inside the environment (off unless switched on).
        const peer = env?.properties?.peerTrafficConfiguration?.encryption?.enabled === true;
        if (!peer) peerOff++;
        const insecure = ing?.allowInsecure === true;
        const tcp = lower(ing?.transport) === 'tcp';
        return { name: a.name, id: a.id, bad: insecure,
          detail: (!ing ? 'no ingress' : tcp ? 'TCP ingress (TLS is up to the app)' : `HTTP ingress, plain HTTP ${insecure ? 'accepted' : 'redirected to HTTPS'}`) +
            `; app-to-app encryption in the environment ${peer ? 'on' : 'off'}` };
      });
      const bad = badCount(items);
      if (bad) return res('fail', `${bad} of ${items.length} container apps accept plain HTTP.`, items);
      return peerOff ? res('review', `No app accepts plain HTTP. App-to-app encryption is off in the environment for ${n(peerOff, 'app')}.`, items)
                     : res('pass', 'No app accepts plain HTTP and app-to-app encryption is on.', items);
    },
  },

  {
    id: 'ca-identity-roles', parameter: 'Security', category: 'Compute', resource: 'Container Apps',
    question: 'Managed identities using correct permissions?',
    run(c) {
      const err = roleError(c);
      if (err) return err;
      if (!c.apps.length) return res('na', 'No container apps.');
      const items = c.apps.map((a) => {
        const principals = new Set([a.identity?.principalId, ...Object.values(a.identity?.userAssignedIdentities || {}).map((u) => u?.principalId)].filter(Boolean));
        const roles = c.all.roles.filter((r) => principals.has(r.principalId));
        // Too wide: a role that can change anything, or any role that reaches the whole subscription.
        const wide = roles.filter((r) => BROAD.test(r.role) || scopeLevel(r.scope) !== 'resource' && scopeLevel(r.scope) !== 'resource group');
        return { name: a.name, id: a.id, bad: wide.length > 0,
          detail: !principals.size ? 'no managed identity' : !roles.length ? 'identity holds no role'
            : roles.map((r) => `${r.role} on ${scopeText(r.scope)}`).join('; ') };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} container apps hold a broad role or a subscription-wide role.`, items)
                 : res('review', 'No app identity holds a broad or subscription-wide role. Confirm each role is needed.', items);
    },
  },

  {
    id: 'ca-zone', parameter: 'Security', category: 'Compute', resource: 'Container Apps',
    question: 'Zone-redundant Container Apps env + replicas (Prod)',
    // Needed for prod only, so never a fail: the user decides per environment.
    run(c) {
      if (!c.appEnvs.length && !c.apps.length) return res('na', 'No container app environments.');
      const items = [
        ...c.appEnvs.map((e) => ({ name: e.name, id: e.id, bad: e.properties?.zoneRedundant !== true,
          detail: `environment: ${e.properties?.zoneRedundant ? 'zone redundant' : 'one zone'}` })),
        ...c.apps.map((a) => {
          const min = a.properties?.template?.scale?.minReplicas ?? 0;
          return { name: a.name, id: a.id, bad: min < 2, detail: `app: minimum ${n(min, 'replica')}` };
        }),
      ];
      const bad = badCount(items);
      return bad ? res('review', `${bad} of ${items.length} environments or apps are not zone redundant or run fewer than 2 replicas. Required for prod only.`, items)
                 : res('pass', 'Environments zone redundant, every app runs at least 2 replicas.', items);
    },
  },

  // ---------- Compute: jump servers ----------
  {
    id: 'vm-list', ...VM,
    question: "Are there Jump Servers? If Yes, What's the Use ?",
    run(c) {
      if (!c.vms.length) return res('na', 'No VMs.');
      const items = c.vms.map((v) => {
        const p = v.properties || {};
        return { name: v.name, id: v.id, bad: false,
          detail: `${p.hardwareProfile?.vmSize || '?'}, ${p.extended?.instanceView?.powerState?.displayStatus || 'state unknown'}, password login ${p.osProfile?.linuxConfiguration?.disablePasswordAuthentication ? 'off' : 'on or unknown'}` };
      });
      return res('review', `${n(items.length, 'VM')}. Confirm each is still needed.`, items);
    },
  },
  {
    id: 'vm-ports', ...VM,
    question: 'Which ports are Open?',
    run(c) {
      if (!c.vms.length) return res('na', 'No VMs.');
      const items = c.vms.map((vm) => {
        const nics = (vm.properties?.networkProfile?.networkInterfaces || []).map((x) => c.all.nics.get(lower(x.id))).filter(Boolean);
        const nsgIds = new Set();
        let publicIp = false;
        for (const nic of nics) {
          if (nic.properties?.networkSecurityGroup?.id) nsgIds.add(lower(nic.properties.networkSecurityGroup.id));
          for (const ic of nic.properties?.ipConfigurations || []) {
            if (ic.properties?.publicIPAddress) publicIp = true;
            const subnet = c.all.subnets.get(lower(ic.properties?.subnet?.id));
            if (subnet?.properties?.networkSecurityGroup?.id) nsgIds.add(lower(subnet.properties.networkSecurityGroup.id));
          }
        }
        const nsgs = [...nsgIds].map((id) => c.all.nsgs.get(id)).filter(Boolean);
        const allow = nsgs.flatMap((g) => (g.properties?.securityRules || [])
          .filter((r) => r.properties?.direction === 'Inbound' && r.properties?.access === 'Allow')
          .map((r) => `${ports(r.properties)} from ${sources(r.properties)}`));
        const open = nsgs.flatMap(openInboundRules).length;
        return { name: vm.name, id: vm.id, bad: !nsgs.length || open > 0,
          detail: `public IP: ${publicIp ? 'yes' : 'no'}; ` +
            (!nsgs.length ? 'no NSG on NIC or subnet' : `inbound allow: ${allow.join('; ') || 'none'}`) + (open ? ` (${open} open to any source)` : '') };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} VMs have ports open to any source or no NSG.`, items)
                 : res('pass', 'No VM port is open to any source.', items);
    },
  },

  {
    id: 'vm-access', ...VM,
    question: 'Who has access to jump server ?',
    run(c) {
      const err = roleError(c);
      if (err) return err;
      if (!c.vms.length) return res('na', 'No VMs.');
      // Everyone with a role that reaches the VM: on the VM itself, its resource group, or above.
      // This is Azure access (manage, start, reset). Who can log in over the network is in "Which ports are Open?".
      const items = c.vms.flatMap((vm) => c.all.covering(vm.id).map((r) => ({
        name: `${vm.name}: ${c.all.who(r)}`, id: vm.id, bad: BROAD.test(r.role),
        detail: `${r.role}, given on the ${scopeText(r.scope)}` })));
      const count = (type) => new Set(items.length ? c.vms.flatMap((vm) => c.all.covering(vm.id)).filter((r) => r.principalType === type).map((r) => r.principalId) : []).size;
      return res('review', `${n(items.length, 'role assignment')} reach ${n(c.vms.length, 'VM')}: ${n(count('User'), 'user')}, ${n(count('Group'), 'group')}, ${n(count('ServicePrincipal'), 'service')}. Names are not available, only ids.`, items);
    },
  },

  // ---------- IAM / roles ----------
  {
    id: 'iam-unused', parameter: 'Security', category: 'Compute', resource: 'IAM/Roles',
    question: 'Unused role assignments Cleanup?',
    run(c) {
      const err = roleError(c);
      if (err) return err;
      // Only one kind of "unused" can be read from Azure: a role on a resource that no longer exists.
      // Whether a role that still points somewhere is ever used cannot be read.
      const onResources = c.all.roles.filter((r) => r.scope.startsWith(c.rgId + '/providers/'));
      const items = onResources
        .filter((r) => !c.all.exists.has(r.scope.split('/').slice(0, 9).join('/'))) // the top-level resource of the scope
        .map((r) => ({ name: c.all.who(r), id: r.scope, bad: true, detail: `${r.role} on ${scopeText(r.scope)}, which no longer exists` }));
      return items.length ? res('fail', `${n(items.length, 'role assignment')} point at a resource that no longer exists.`, items)
                          : res('info', `No role points at a deleted resource (${onResources.length} checked). Whether a role is still used cannot be read from Azure.`);
    },
  },
  {
    id: 'iam-least-privilege', parameter: 'Security', category: 'Permissions / Roles', resource: 'IAM/Roles',
    question: 'Principle of Least privilege ?',
    run(c) {
      const err = roleError(c);
      if (err) return err;
      // Broad roles that reach this resource group, given here or inherited from above.
      // Rule (a judgment call): broad roles belong to groups, not to single users.
      const items = c.all.covering(c.rgId).filter((r) => BROAD.test(r.role)).map((r) => ({
        name: c.all.who(r), id: r.scope, bad: r.principalType === 'User',
        detail: `${r.role}, ${scopeLevel(r.scope) === 'resource group' ? 'given on this resource group' : 'inherited from the ' + scopeText(r.scope)}` }));
      const bad = badCount(items);
      if (bad) return res('fail', `${n(bad, 'user')} hold Owner, Contributor or access-admin directly, not through a group. ${n(items.length, 'broad role')} reach this group in total.`, items);
      return items.length ? res('review', `${n(items.length, 'broad role')} reach this group, none given to a single user. Confirm each is needed.`, items)
                          : res('pass', 'No broad role reaches this resource group.');
    },
  },

  // ---------- AuthN and AuthZ ----------
  {
    id: 'ca-identity', ...AUTH,
    question: 'All container apps using passwordless authN using managed identities?',
    run(c) {
      if (!c.apps.length) return res('na', 'No container apps.');
      const items = c.apps.map((a) => {
        const type = a.identity?.type || 'None';
        const pwRegs = (a.properties?.configuration?.registries || []).filter((r) => r.passwordSecretRef).map((r) => r.server);
        const noId = /^none$/i.test(type);
        return { name: a.name, id: a.id, bad: noId || pwRegs.length > 0,
          detail: `identity ${type}` + (pwRegs.length ? `; registry pulled with password: ${pwRegs.join(', ')}` : '; registry via identity or none') };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} container apps lack a managed identity or pull images with a password.`, items)
                 : res('pass', 'Every container app has a managed identity and no password-based registry.', items);
    },
  },
  {
    id: 'ca-env-secrets', ...AUTH,
    question: "No Secrets are there in container apps' env variables?",
    run(c) {
      if (!c.apps.length) return res('na', 'No container apps.');
      // Heuristic on env var NAMES only. A secret under an innocent name is not caught.
      const items = c.apps.map((a) => {
        const env = (a.properties?.template?.containers || []).flatMap((k) => k.env || []);
        const plain = env.filter((e) => !e.secretRef);
        const risky = plain.filter((e) => SECRET_NAME.test(e.name)).map((e) => e.name);
        const secrets = a.properties?.configuration?.secrets || [];
        const fromKv = secrets.filter((s) => s.keyVaultUrl).length;
        return { name: a.name, id: a.id, bad: risky.length > 0,
          detail: (risky.length ? `plain env vars with secret-like names: ${risky.join(', ')}; ` : '') +
            `${plain.length} plain, ${env.length - plain.length} secret refs; ${n(secrets.length, 'app secret')}, ${fromKv} from Key Vault` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} container apps have secret-like names in plain env vars.`, items)
                 : res('pass', 'No secret-like name found in plain env vars (name check only).', items);
    },
  },

  {
    id: 'db-creds', parameter: 'Security', category: 'AuthN and AuthZ', resource: 'Databases',
    question: "Where are Database's Creds Stored?",
    run(c) {
      if (!c.apps.length) return res('na', 'No container apps.');
      // Looks at secret NAMES only. A secret is either a Key Vault reference or stored inside the app.
      let total = 0, stored = 0, dbStored = 0;
      const items = c.apps.map((a) => {
        const secrets = a.properties?.configuration?.secrets || [];
        const inApp = secrets.filter((s) => !s.keyVaultUrl);
        const dbInApp = inApp.filter((s) => DB_NAME.test(s.name)).map((s) => s.name);
        const dbInKv = secrets.filter((s) => s.keyVaultUrl && DB_NAME.test(s.name)).length;
        total += secrets.length; stored += inApp.length; dbStored += dbInApp.length;
        return { name: a.name, id: a.id, bad: inApp.length > 0,
          // Key Vault count is shown only when there is one: "0 from Key Vault" misleads,
          // because credentials the code reads from Key Vault at runtime are not visible here.
          detail: `${n(inApp.length, 'secret')} stored in the app` +
            (secrets.length > inApp.length ? `, ${secrets.length - inApp.length} from Key Vault` : '') +
            (dbInKv ? `; ${dbInKv} database-like from Key Vault` : '') +
            (dbInApp.length ? `; database-like stored in the app: ${dbInApp.join(', ')}` : '') };
      });
      const bad = badCount(items);
      if (!total) return res('info', 'No container app has secrets.', items);
      return bad ? res('review', `${stored} of ${total} app secrets are stored inside the app (${bad} of ${items.length} apps). ${dbStored} have a database-like name (name check only).`, items)
                 : res('pass', `All ${total} app secrets are Key Vault references.`, items);
    },
  },

  // ---------- Key Vault ----------
  {
    id: 'kv-firewall', parameter: 'Security', category: 'Network Exposure & Segmentation', resource: 'Key Vault',
    question: 'Firewall should be enabled on Key Vault',
    run(c) {
      if (!c.kvs.length) return res('na', 'No key vaults.');
      const items = c.kvs.map((k) => {
        const p = k.properties || {};
        return { name: k.name, id: k.id, bad: !networkClosed(p),
          detail: `public access ${p.publicNetworkAccess || 'not set'}, firewall default ${p.networkAcls?.defaultAction || 'not set'}, ${n(approvedPe(p), 'approved private endpoint')}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} key vaults open to all networks.`, items)
                 : res('pass', 'Every key vault denies by default or has public access off.', items);
    },
  },
  {
    id: 'kv-rbac', parameter: 'Security', category: 'Identity & Authentication', resource: 'Key Vault',
    question: 'Role-Based Access Control should be used on Azure Keyvault Services (AKV)',
    run(c) {
      if (!c.kvs.length) return res('na', 'No key vaults.');
      const items = c.kvs.map((k) => {
        const p = k.properties || {};
        return { name: k.name, id: k.id, bad: p.enableRbacAuthorization !== true,
          detail: p.enableRbacAuthorization === true ? 'RBAC' : `access policies (${(p.accessPolicies || []).length})` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} key vaults use access policies, not RBAC.`, items)
                 : res('pass', 'Every key vault uses RBAC.', items);
    },
  },

  // ---------- Container registry ----------
  {
    id: 'acr-network', parameter: 'Security', category: 'Network Exposure & Segmentation', resource: 'Container Registry',
    question: 'Container registries should not allow unrestricted network access',
    run(c) {
      if (!c.acrs.length) return res('na', 'No container registries.');
      const items = c.acrs.map((r) => {
        const p = r.properties || {}, open = p.publicNetworkAccess !== 'Disabled' && p.networkRuleSet?.defaultAction !== 'Deny';
        return { name: r.name, id: r.id, bad: open,
          detail: `${r.sku?.name || '?'} SKU, public access ${p.publicNetworkAccess || 'not set'}, firewall default ${p.networkRuleSet?.defaultAction || 'none'}, ${n(approvedPe(p), 'approved private endpoint')}` };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} container registries open to all networks.`, items)
                 : res('pass', 'Every container registry denies by default or has public access off.', items);
    },
  },
  {
    id: 'acr-admin', parameter: 'Security', category: 'Network Exposure & Segmentation', resource: 'Container Registry',
    question: 'Admin account disabled on container registry?',
    run(c) {
      if (!c.acrs.length) return res('na', 'No container registries.');
      const items = c.acrs.map((r) => ({ name: r.name, id: r.id, bad: r.properties?.adminUserEnabled === true,
        detail: r.properties?.adminUserEnabled ? 'admin user on (shared username and password)' : 'admin user off' }));
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} container registries have the admin user on.`, items)
                 : res('pass', 'Admin user off on every container registry.', items);
    },
  },

  // ---------- AKS ----------
  {
    id: 'aks-api', parameter: 'Security', category: 'Network Exposure & Segmentation', resource: 'AKS',
    question: 'Kubernetes API server should be configured with restricted access',
    run(c) {
      if (!c.aks.length) return res('na', 'No AKS clusters.');
      const items = c.aks.map((k) => {
        const a = k.properties?.apiServerAccessProfile || {}, ranges = a.authorizedIPRanges || [];
        return { name: k.name, id: k.id, bad: !a.enablePrivateCluster && !ranges.length,
          detail: a.enablePrivateCluster ? 'private cluster' : ranges.length ? `public, limited to ${n(ranges.length, 'IP range')}` : 'public, open to any IP' };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} AKS API servers reachable from any IP.`, items)
                 : res('pass', 'Every AKS API server is private or limited to known IP ranges.', items);
    },
  },

  // ---------- AI (Foundry, OpenAI, other Cognitive Services) ----------
  {
    id: 'ai-local-auth', parameter: 'Security', category: 'Identity & Authentication', resource: 'AI / Foundry (Cognitive)',
    question: 'Microsoft Foundry resources should have key access disabled (disable local authentication)',
    run(c) {
      if (!c.ais.length) return res('na', 'No AI or Cognitive Services accounts.');
      const items = c.ais.map((a) => ({ name: a.name, id: a.id, bad: a.properties?.disableLocalAuth !== true,
        detail: `${a.kind || '?'}: ${a.properties?.disableLocalAuth ? 'keys off, Entra ID only' : 'API keys accepted'}, public access ${a.properties?.publicNetworkAccess || 'not set'}` }));
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} AI accounts still accept API keys.`, items)
                 : res('pass', 'Key access off on every AI account.', items);
    },
  },

  // ---------- App Service (web apps, function apps) ----------
  {
    id: 'web-https', parameter: 'Security', category: 'Data Protection & Encryption', resource: 'Function App / Web App',
    question: 'Function App should only be accessible over HTTPS',
    run(c) {
      if (!c.sites.length) return res('na', 'No function or web apps.');
      const items = c.sites.map((s) => ({ name: s.name, id: s.id, bad: s.properties?.httpsOnly !== true,
        detail: `${s.kind || 'app'}: ${s.properties?.httpsOnly ? 'HTTPS only' : 'plain HTTP accepted'}` }));
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} apps accept plain HTTP.`, items)
                 : res('pass', 'Every function and web app is HTTPS only.', items);
    },
  },

  // ---------- Edge: Front Door, DDoS ----------
  {
    id: 'fd-waf', parameter: 'Security', category: 'Edge / Front Door', resource: 'WAF',
    question: 'Managed WAF enabled on prod frontend endpoints',
    // A Front Door is protected when a WAF policy linked to it is switched on, blocks (Prevention mode),
    // and uses at least one Microsoft-managed rule set. Detection mode only logs attacks.
    // Not checked on a real Front Door yet (none in the subscriptions tried): built from Azure's documented fields.
    run(c) {
      if (!c.frontDoors.length) return res('na', 'No Front Door.');
      const items = c.frontDoors.map((fd) => {
        const prefix = lower(fd.id) + '/securitypolicies/';
        const linked = c.all.wafs.filter((w) => (w.properties?.securityPolicyLinks || []).some((l) => lower(l.id).startsWith(prefix)));
        const good = linked.filter((w) => {
          const s = w.properties?.policySettings || {};
          return s.enabledState === 'Enabled' && s.mode === 'Prevention' && (w.properties?.managedRules?.managedRuleSets || []).length > 0;
        });
        return { name: fd.name, id: fd.id, bad: !good.length,
          detail: !linked.length ? 'no WAF policy linked' : linked.map((w) => {
            const s = w.properties?.policySettings || {};
            return `WAF ${w.name}: ${s.enabledState || '?'}, ${s.mode || '?'} mode, ${n((w.properties?.managedRules?.managedRuleSets || []).length, 'managed rule set')}`;
          }).join('; ') };
      });
      const bad = badCount(items);
      return bad ? res('fail', `${bad} of ${items.length} Front Doors have no enabled, blocking, managed WAF.`, items)
                 : res('pass', 'Every Front Door has a managed WAF in Prevention mode.', items);
    },
  },
  {
    id: 'vnet-ddos', parameter: 'Security', category: 'Edge / Front Door', resource: 'DDoS protection',
    question: 'DDoS protection for frontend endpoints',
    // DDoS Network Protection is a paid plan (about USD 2,900 a month), so missing it is never a fail.
    // Front Door absorbs network-level attacks at the edge for traffic that goes through it.
    run(c) {
      if (!c.vnets.length && !c.frontDoors.length) return res('na', 'No VNets or Front Doors.');
      const items = [
        ...c.vnets.map((v) => ({ name: v.name, id: v.id, bad: v.properties?.enableDdosProtection !== true,
          detail: v.properties?.enableDdosProtection ? 'DDoS Network Protection plan on' : 'basic platform protection only' })),
        ...c.frontDoors.map((fd) => ({ name: fd.name, id: fd.id, bad: false, detail: 'Front Door: network-level DDoS absorbed at the edge' })),
      ];
      const bad = badCount(items);
      return bad ? res('review', `${bad} of ${c.vnets.length} VNets have no DDoS plan${c.frontDoors.length ? `; ${n(c.frontDoors.length, 'Front Door')} in front` : ''}. Decide if public endpoints need one.`, items)
                 : res('pass', 'Every VNet has a DDoS Network Protection plan.', items);
    },
  },
  {
    id: 'kv-purge', parameter: 'Security', category: 'Data protection', resource: 'Deletion protection (Prod)',
    question: 'Key Vault purge protection enabled? (Prod)',
    // Needed for prod only, so never a fail. Without it, a deleted vault can be wiped before the retention ends.
    run(c) {
      if (!c.kvs.length) return res('na', 'No key vaults.');
      const items = c.kvs.map((k) => {
        const p = k.properties || {};
        return { name: k.name, id: k.id, bad: p.enablePurgeProtection !== true,
          detail: `soft delete ${p.enableSoftDelete === false ? 'off' : `on, ${p.softDeleteRetentionInDays ?? 90} days`}, purge protection ${p.enablePurgeProtection ? 'on' : 'off'}` };
      });
      const bad = badCount(items);
      return bad ? res('review', `${bad} of ${items.length} key vaults have no purge protection. Required for prod only.`, items)
                 : res('pass', 'Purge protection on for every key vault.', items);
    },
  },

  // ---------- Optimizations ----------
  sizeCheck('ca-size-frontend', 'All Frontend Apps using the Optimized resources?', ['frontend']),
  sizeCheck('ca-size-backend', 'All Backend Apps using Optimized resource ?', ['backend', 'unclassified']),
];

// How bad a failed check is. Used by the Overview tab to rank and colour findings.
// This is a judgment call, not an Azure fact: change it here if your audit standard says otherwise.
//   High   - data or a machine is reachable or readable by someone who should not get there
//   Medium - a safety net is missing (identity, logging, policy), not directly exploitable
//   Low    - clutter or hygiene
// Checks not listed only report facts and get 'None'.
const CHECK_SEVERITY = {
  High: ['nsg-rules', 'db-public', 'db-private', 'db-entra', 'storage-network', 'vm-ports', 'ca-backend-private', 'ca-env-secrets', 'kv-firewall', 'ca-tls',
    'ca-identity-roles', 'iam-least-privilege', 'db-encryption',
    'acr-network', 'acr-admin', 'storage-blob-public', 'ai-local-auth', 'aks-api', 'web-https', 'fd-waf'],
  Medium: ['storage-identity', 'storage-pe', 'ca-identity', 'kv-rbac', 'nsg-scope', 'nsg-flow-logs', 'pe-network-policies',
    'vnet-peering', 'vnet-peering-unintended', 'pe-count', 'subnet-private', 'service-endpoints', 'db-audit',
    'storage-tls', 'sql-tls', 'ca-zone', 'pg-ha', 'kv-purge', 'rg-lock', 'storage-soft-delete'],
  Low: ['subnet-unused', 'nsg-duplicate', 'nat-unused', 'pip-unused', 'subnet-naming', 'pe-subnet', 'iam-unused',
    'storage-unused', 'pg-query-insights', 'vnet-naming', 'vnet-ddos'],
};
const severityOf = (id) => Object.keys(CHECK_SEVERITY).find((s) => CHECK_SEVERITY[s].includes(id)) || 'None';

// rows: network resources of the whole subscription. envs: [{ key, rg }].
// extra: { sub, roles, allIds } - role assignments (or { error }), and the ids of every resource in the subscription.
function runChecks(rows, envs, extra = {}) {
  const ofType = (t) => rows.filter((r) => lower(r.type) === t);
  const flowTargets = new Set(
    ofType('microsoft.network/networkwatchers/flowlogs').filter((f) => f.properties?.enabled).map((f) => lower(f.properties.targetResourceId))
  );
  // Lookups across the whole subscription: a VM's NIC, NSG or subnet may sit in another resource group.
  const byId = (t) => new Map(ofType(t).map((r) => [lower(r.id), r]));
  const all = {
    nics: byId('microsoft.network/networkinterfaces'),
    nsgs: byId('microsoft.network/networksecuritygroups'),
    appEnvs: byId('microsoft.app/managedenvironments'),
    // WAF policies of the whole subscription: a policy may sit in another resource group than its Front Door.
    wafs: ofType('microsoft.network/frontdoorwebapplicationfirewallpolicies'),
    subnets: new Map(ofType('microsoft.network/virtualnetworks').flatMap((v) => (v.properties?.subnets || []).map((s) => [lower(s.id), s]))),
  };
  // Role assignments. Scopes are lowercased once, so they can be compared with lowercased ids.
  const roles = Array.isArray(extra.roles) ? extra.roles.map((r) => ({ ...r, scope: lower(r.scope) })) : [];
  const identityOf = new Map(); // principal id -> name of the resource whose managed identity it is
  for (const r of rows) {
    if (r.identity?.principalId) identityOf.set(r.identity.principalId, r.name);
    for (const [id, u] of Object.entries(r.identity?.userAssignedIdentities || {})) if (u?.principalId) identityOf.set(u.principalId, last(id));
  }
  Object.assign(all, {
    roles,
    rolesError: extra.roles?.error || '',
    exists: new Set(extra.allIds || []),
    // Assignments that reach a resource: given on it, on something above it, or inherited from a management group.
    covering: (id) => { const k = lower(id); return roles.filter((r) => inheritedScope(r.scope) || k === r.scope || k.startsWith(r.scope + '/')); },
    // Azure gives an id and a type, not a name. A managed identity is shown by the resource it belongs to.
    who: (r) => (identityOf.has(r.principalId) ? `identity of ${identityOf.get(r.principalId)}` : `${r.principalType} ${String(r.principalId).slice(0, 8)}…`),
  });
  const ctx = {};
  for (const env of envs) {
    const here = (t) => ofType(t).filter((r) => lower(r.resourceGroup) === lower(env.rg));
    const vnets = here('microsoft.network/virtualnetworks');
    ctx[env.key] = {
      vnets,
      subnets: vnets.flatMap((v) => (v.properties?.subnets || []).map((s) => ({ name: `${v.name}/${s.name}`, short: s.name, id: s.id, p: s.properties || {} }))),
      nsgs: here('microsoft.network/networksecuritygroups'),
      pes: here('microsoft.network/privateendpoints'),
      nats: here('microsoft.network/natgateways'),
      pips: here('microsoft.network/publicipaddresses'),
      sqls: here('microsoft.sql/servers'),
      pgs: here('microsoft.dbforpostgresql/flexibleservers'),
      storages: here('microsoft.storage/storageaccounts'),
      apps: here('microsoft.app/containerapps'),
      vms: here('microsoft.compute/virtualmachines'),
      kvs: here('microsoft.keyvault/vaults'),
      acrs: here('microsoft.containerregistry/registries'),
      ais: here('microsoft.cognitiveservices/accounts'),
      aks: here('microsoft.containerservice/managedclusters'),
      sites: here('microsoft.web/sites'),
      appEnvs: here('microsoft.app/managedenvironments'),
      // Front Door (Standard / Premium) lives under the CDN provider; plain CDN profiles are left out.
      frontDoors: here('microsoft.cdn/profiles').filter((p) => /azurefrontdoor/i.test(p.sku?.name || '')),
      rgId: lower(`/subscriptions/${extra.sub || ''}/resourcegroups/${env.rg}`),
      all,
      flowTargets,
    };
  }
  return CHECKS.map(({ run, ...meta }) => {
    const results = {};
    for (const env of envs) {
      try { results[env.key] = run(ctx[env.key]); }
      catch (e) { results[env.key] = res('error', 'Check crashed: ' + e.message); }
    }
    return { ...meta, severity: severityOf(meta.id), results };
  });
}

// ---------- Defender for Cloud findings (sheet block "Internal Scan - Open Points") ----------
// findings: one row per Defender assessment of one resource, whole subscription:
//   { resourceGroup, key, title, severity, status, since, resourceId, resourceName }
// Output: one audit row per recommendation that is unhealthy in at least one selected environment.
//   fail - at least one unhealthy resource in that environment
//   pass - resources assessed, all healthy
//   na   - Defender assessed nothing there (no such resource, or not applicable)
// Subscription-level findings have no resource group, so they do not appear here.
const SEVERITY = ['High', 'Medium', 'Low'];

// Defender recommendations that report the same problem as one of the sheet checks above.
// Key = Defender's assessment id (stable across tenants), value = id of the sheet check.
// Both rows stay in the Audit tab: the Defender row keeps Defender's exact wording so it can be
// matched against the portal. The Overview uses this table to count such a pair once.
const DEFENDER_SAME_AS = {
  '55ed2823-a834-42bd-96ec-d3d5c97d9c6b': 'kv-rbac',          // Role-Based Access Control should be used on Azure Keyvault Services
  '52f7826a-ace7-3107-dd0d-4875853c1576': 'kv-firewall',      // Firewall should be enabled on Key Vault
  'f0553104-cfdb-65e6-759c-002812e38500': 'db-entra',         // SQL servers should have an Azure Active Directory administrator provisioned
  'c076bfee-3834-4685-8ab5-17f5207c827e': 'db-entra',         // Azure SQL Database should have Azure Active Directory Only Authentication enabled
  '5d19e32c-489d-407c-9549-15d9ea36a8e0': 'db-entra',         // PostgreSQL flexible server should have Microsoft Entra authentication only enabled
  '22e93e92-4a31-b4cd-d640-3ef908430aa6': 'db-public',        // Public network access on Azure SQL Database should be disabled
  '3b363842-30f5-4056-980d-3a40fa5de8b3': 'storage-identity', // Storage accounts should prevent shared key access
};

function defenderRows(findings, envs) {
  const meta = { parameter: 'Security', category: 'Internal scan' };
  if (findings.error) {
    return [{ id: 'defender', ...meta, resource: 'Defender', question: 'Defender for Cloud findings',
      results: Object.fromEntries(envs.map((e) => [e.key, res('error', 'Could not read Defender findings: ' + findings.error)])) }];
  }
  const envOfRg = new Map(envs.map((e) => [lower(e.rg), e.key]));
  const recs = new Map(); // key -> { title, severity, by: { env: { bad: [], healthy: 0 } } }
  for (const f of findings) {
    const env = envOfRg.get(lower(f.resourceGroup));
    if (!env) continue;
    if (!recs.has(f.key)) recs.set(f.key, { title: f.title, severity: f.severity, by: {} });
    const cell = (recs.get(f.key).by[env] ||= { bad: [], healthy: 0 });
    if (f.status === 'Unhealthy') cell.bad.push(f);
    else if (f.status === 'Healthy') cell.healthy++;
  }
  const rank = (s) => (SEVERITY.indexOf(s) + 1 || SEVERITY.length + 1);
  return [...recs.entries()]
    .filter(([, r]) => Object.values(r.by).some((c) => c.bad.length))
    .sort((a, b) => rank(a[1].severity) - rank(b[1].severity) || a[1].title.localeCompare(b[1].title))
    .map(([key, r]) => {
      const results = {};
      for (const e of envs) {
        const c = r.by[e.key];
        results[e.key] = !c || (!c.bad.length && !c.healthy) ? res('na', 'Nothing assessed.')
          : !c.bad.length ? res('pass', `${n(c.healthy, 'resource')} healthy.`)
          : res('fail', `${n(c.bad.length, 'resource')} unhealthy${c.healthy ? `, ${c.healthy} healthy` : ''}.`,
              c.bad.map((f) => ({ name: f.resourceName || last(f.resourceId), id: f.resourceId, bad: true,
                detail: `unhealthy since ${String(f.since || '').slice(0, 10) || 'unknown date'}` })));
      }
      return { id: 'defender-' + key, ...meta, resource: `Defender · ${r.severity || 'Unknown'} severity`, question: r.title,
        severity: SEVERITY.includes(r.severity) ? r.severity : 'Unknown', // Defender's own rating
        sameAs: DEFENDER_SAME_AS[key] || null, results };
    });
}

// Keeps every block together: a stable sort by first appearance of parameter, then category, then resource.
// The Excel export merges only consecutive rows, so a category split in two would show up twice.
// Order inside a block stays as written in CHECKS. Tested in test/checks.test.js.
function orderByBlock(rows) {
  const rank = new Map(), key = (...parts) => parts.join('\u0000');
  for (const r of rows) for (const k of [key(r.parameter), key(r.parameter, r.category), key(r.parameter, r.category, r.resource)]) if (!rank.has(k)) rank.set(k, rank.size);
  const at = (r, n) => rank.get(key(...[r.parameter, r.category, r.resource].slice(0, n)));
  return rows.map((r, i) => ({ r, i })).sort((a, b) => at(a.r, 1) - at(b.r, 1) || at(a.r, 2) - at(b.r, 2) || at(a.r, 3) - at(b.r, 3) || a.i - b.i).map((x) => x.r);
}

// Exposure rules shared with the network map (topology.js), so the map and the audit never disagree.
const helpers = { lower, last, ports, sources, openInboundRules, networkClosed, approvedPe, appRole, subnetPath, NO_NSG_OK };

module.exports = { TYPES, runChecks, defenderRows, severityOf, orderByBlock, helpers };
