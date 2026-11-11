// Check catalog. One entry per question in the audit sheet ("Networks / Connectivity" block).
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

const NET_TYPES = [
  'microsoft.network/virtualnetworks',
  'microsoft.network/networksecuritygroups',
  'microsoft.network/privateendpoints',
  'microsoft.network/natgateways',
  'microsoft.network/publicipaddresses',
  'microsoft.network/networkwatchers/flowlogs',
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

const NO_NSG_OK = new Set(['gatewaysubnet', 'azurebastionsubnet', 'azurefirewallsubnet', 'azurefirewallmanagementsubnet']);

const NET = { parameter: 'Security', category: 'Networks / Connectivity' };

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
];

// rows: network resources of the whole subscription. envs: [{ key, rg }].
function runChecks(rows, envs) {
  const ofType = (t) => rows.filter((r) => lower(r.type) === t);
  const flowTargets = new Set(
    ofType('microsoft.network/networkwatchers/flowlogs').filter((f) => f.properties?.enabled).map((f) => lower(f.properties.targetResourceId))
  );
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
      flowTargets,
    };
  }
  return CHECKS.map(({ run, ...meta }) => {
    const results = {};
    for (const env of envs) {
      try { results[env.key] = run(ctx[env.key]); }
      catch (e) { results[env.key] = res('error', 'Check crashed: ' + e.message); }
    }
    return { ...meta, results };
  });
}

module.exports = { NET_TYPES, runChecks };
