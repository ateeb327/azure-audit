// Network map data, per resource group. Pure: reads Resource Graph rows, no Azure calls.
// The page (Network tab) only draws what this returns. Tests: test/topology.test.js.
//
// Per resource group:
//   vnets:    [{ id, name, prefixes, peerings: [{ id, name, state, external }], subnets: [subnet] }]
//   subnet:   { id, name, prefix, nsg: { id, name, open: [text] } | null, noNsg, delegation, items: [item] }
//   item:     { id, name, kind, label, exposure, why, target?, apps? }   kind: vm | vmss | nic | pe | pg | appenv | appgw | nat
//   internet: [{ id, name, ip, kind: 'pip', target, exposure, why }]   target = id of the item it reaches
//   paas:     [{ id, name, kind, exposure, why }]   kind: storage | sql | pg | kv | acr | ai | appenv
//
// exposure: red   - a path from the internet exists (same rules as the audit checks named in "why")
//           amber - public, but limited (firewall, NSG sources) or meant to be public (gateway, frontend app)
//           grey  - private, or outbound only
// Rules shared with checks.js through its helpers, so a red box here is a fail there.

const { helpers } = require('./checks');
const { lower, last, ports, sources, openInboundRules, approvedPe, appRole, NO_NSG_OK } = helpers;

const ruleText = (nsg, r) => `NSG ${nsg.name} rule ${r.name} allows port ${ports(r.properties)} from ${sources(r.properties)}`;
const parentOf = (id, part) => lower(id).split('/' + part + '/')[0];
const kindOfId = (id) => (/\/providers\/microsoft\.[a-z]+\/([a-z]+)\//i.exec(id || '') || [])[1]?.toLowerCase() || '';

function buildTopology(rows, envs) {
  const ofType = (t) => rows.filter((r) => lower(r.type) === t);
  const byId = (t) => new Map(ofType(t).map((r) => [lower(r.id), r]));
  const nics = byId('microsoft.network/networkinterfaces');
  const nsgs = byId('microsoft.network/networksecuritygroups');
  const vms = byId('microsoft.compute/virtualmachines');
  const pes = byId('microsoft.network/privateendpoints');
  const pips = byId('microsoft.network/publicipaddresses');
  const appEnvs = ofType('microsoft.app/managedenvironments');
  const apps = ofType('microsoft.app/containerapps');
  const pgsAll = ofType('microsoft.dbforpostgresql/flexibleservers');
  const subnetOf = new Map(ofType('microsoft.network/virtualnetworks')
    .flatMap((v) => (v.properties?.subnets || []).map((s) => [lower(s.id), s])));

  // ---- VM: is it reachable from the internet? Same evidence as the vm-ports check. ----
  function vmExposure(vm) {
    const vmNics = (vm.properties?.networkProfile?.networkInterfaces || []).map((x) => nics.get(lower(x.id))).filter(Boolean);
    const nsgIds = new Set(), pipIds = [];
    for (const nic of vmNics) {
      if (nic.properties?.networkSecurityGroup?.id) nsgIds.add(lower(nic.properties.networkSecurityGroup.id));
      for (const ic of nic.properties?.ipConfigurations || []) {
        if (ic.properties?.publicIPAddress?.id) pipIds.push(lower(ic.properties.publicIPAddress.id));
        const s = subnetOf.get(lower(ic.properties?.subnet?.id));
        if (s?.properties?.networkSecurityGroup?.id) nsgIds.add(lower(s.properties.networkSecurityGroup.id));
      }
    }
    const groups = [...nsgIds].map((id) => nsgs.get(id)).filter(Boolean);
    const open = groups.flatMap((g) => openInboundRules(g).map((r) => ruleText(g, r)));
    if (pipIds.length && !groups.length) return { exposure: 'red', why: 'public IP and no NSG on its NIC or subnet (vm-ports)' };
    if (pipIds.length && open.length) return { exposure: 'red', why: `public IP; ${open.join('; ')} (vm-ports)` };
    if (pipIds.length) return { exposure: 'amber', why: 'public IP; NSG rules limit the sources' };
    if (open.length) return { exposure: 'amber', why: `no public IP, but ${open.join('; ')}` };
    return { exposure: 'grey', why: 'no public IP' };
  }

  // ---- Container Apps environment: its apps and whether any is public. Same rule as ca-backend-private. ----
  function envNode(env) {
    const internal = env.properties?.vnetConfiguration?.internal === true;
    const list = apps.filter((a) => lower(a.properties?.managedEnvironmentId || a.properties?.environmentId) === lower(env.id)).map((a) => {
      const ing = a.properties?.configuration?.ingress;
      return { id: a.id, name: a.name, role: appRole(a.name), public: !!ing?.external && !internal };
    });
    const backend = list.filter((a) => a.public && a.role === 'backend'), pub = list.filter((a) => a.public);
    const ex = backend.length ? { exposure: 'red', why: `backend app reachable from the internet: ${backend.map((a) => a.name).join(', ')} (ca-backend-private)` }
      : pub.length ? { exposure: 'amber', why: `public apps: ${pub.map((a) => a.name).join(', ')}` }
      : { exposure: 'grey', why: internal ? 'internal environment, VNet only' : 'no app with external ingress' };
    return { id: env.id, name: env.name, kind: 'appenv', label: `${env.name} (${list.length} app${list.length === 1 ? '' : 's'})`, apps: list, ...ex };
  }

  // ---- PaaS outside the VNet: public endpoint state. Same rules as db-public, storage-network, kv-firewall, acr-network. ----
  function paasNode(r, kind) {
    const p = r.properties || {};
    const node = (exposure, why) => ({ id: r.id, name: r.name, kind, exposure, why });
    const pe = approvedPe(p), peText = pe ? `, ${pe} private endpoint${pe === 1 ? '' : 's'}` : '';
    if (kind === 'sql') return p.publicNetworkAccess === 'Disabled' ? node('grey', 'public access off' + peText)
      : node('red', 'public network access on; server firewall rules are not read (db-public)' + peText);
    if (kind === 'pg') return p.network?.publicNetworkAccess === 'Disabled' ? node('grey', 'public access off' + peText)
      : node('red', `public network access ${p.network?.publicNetworkAccess || 'not set'} (db-public)` + peText);
    const acl = kind === 'acr' ? p.networkRuleSet : p.networkAcls;
    const check = { storage: 'storage-network', kv: 'kv-firewall', acr: 'acr-network', ai: 'no audit check' }[kind];
    if (p.publicNetworkAccess === 'Disabled') return node('grey', 'public access off' + peText);
    if (acl?.defaultAction === 'Deny') return node('amber', `public, firewall denies by default (${(acl.ipRules || []).length} IP rules)` + peText);
    return node('red', `open to all networks (${check})` + peText);
  }

  function forGroup(rg) {
    const mine = (r) => lower(r.resourceGroup) === lower(rg);
    const vnetRows = ofType('microsoft.network/virtualnetworks').filter(mine);
    const inGroup = new Set(vnetRows.map((v) => lower(v.id)));
    const placed = new Set(); // ids drawn inside a subnet

    const subnet = (s) => {
      const p = s.properties || {}, items = [], seen = new Set();
      const push = (item) => { if (!seen.has(lower(item.id))) { seen.add(lower(item.id)); placed.add(lower(item.id)); items.push(item); } };
      for (const ic of p.ipConfigurations || []) {
        const id = lower(ic.id);
        if (id.includes('/virtualmachinescalesets/')) {
          const ss = parentOf(id, 'virtualmachines');
          push({ id: ss, name: last(ss), kind: 'vmss', label: last(ss) + ' (scale set)', exposure: 'grey', why: 'scale set: exposure depends on its load balancer' });
          continue;
        }
        const nic = nics.get(parentOf(id, 'ipconfigurations'));
        if (!nic || nic.properties?.privateEndpoint) continue; // private endpoint NICs: drawn as the endpoint below
        const vm = nic.properties?.virtualMachine?.id && vms.get(lower(nic.properties.virtualMachine.id));
        if (vm) push({ id: vm.id, name: vm.name, kind: 'vm', label: vm.name, ...vmExposure(vm) });
        else push({ id: nic.id, name: nic.name, kind: 'nic', label: nic.name, exposure: 'grey', why: 'network interface, no VM' });
      }
      for (const x of p.privateEndpoints || []) {
        const pe = pes.get(lower(x.id));
        if (!pe) continue;
        const conn = [...(pe.properties?.privateLinkServiceConnections || []), ...(pe.properties?.manualPrivateLinkServiceConnections || [])][0]?.properties || {};
        push({ id: pe.id, name: pe.name, kind: 'pe', label: '→ ' + (last(conn.privateLinkServiceId) || pe.name), target: lower(conn.privateLinkServiceId),
          exposure: 'grey', why: `private endpoint to ${last(conn.privateLinkServiceId) || '?'} (${(conn.groupIds || []).join(',') || '-'})` });
      }
      for (const pg of pgsAll.filter((x) => lower(x.properties?.network?.delegatedSubnetResourceId) === lower(s.id)))
        push({ id: pg.id, name: pg.name, kind: 'pg', label: pg.name, exposure: 'grey', why: 'Postgres inside this subnet (VNet-integrated)' });
      for (const env of appEnvs.filter((e) => lower(e.properties?.vnetConfiguration?.infrastructureSubnetId) === lower(s.id))) push(envNode(env));
      for (const g of p.applicationGatewayIPConfigurations || []) {
        const id = parentOf(g.id, 'gatewayipconfigurations');
        push({ id, name: last(id), kind: 'appgw', label: last(id) + ' (app gateway)', exposure: 'amber', why: 'application gateway: public entry point by design' });
      }
      if (p.natGateway?.id) push({ id: lower(p.natGateway.id), name: last(p.natGateway.id), kind: 'nat', label: last(p.natGateway.id) + ' (NAT)', exposure: 'grey', why: 'NAT gateway: outbound only' });
      const nsg = p.networkSecurityGroup?.id && nsgs.get(lower(p.networkSecurityGroup.id));
      return { id: s.id, name: s.name, prefix: p.addressPrefix || (p.addressPrefixes || []).join(', '),
        nsg: nsg ? { id: nsg.id, name: nsg.name, open: openInboundRules(nsg).map((r) => ruleText(nsg, r)) } : null,
        noNsg: !p.networkSecurityGroup && !NO_NSG_OK.has(lower(s.name)),
        delegation: (p.delegations || []).map((d) => d.properties?.serviceName).filter(Boolean).join(', '), items };
    };

    const vnets = vnetRows.map((v) => ({
      id: v.id, name: v.name, prefixes: (v.properties?.addressSpace?.addressPrefixes || []).join(', '),
      peerings: (v.properties?.virtualNetworkPeerings || []).map((pr) => {
        const remote = pr.properties?.remoteVirtualNetwork?.id;
        return { id: remote, name: last(remote), state: pr.properties?.peeringState || '?', external: !inGroup.has(lower(remote)) };
      }),
      subnets: (v.properties?.subnets || []).map(subnet),
    }));

    // Public IPs: what each one reaches.
    const itemById = new Map(vnets.flatMap((v) => v.subnets.flatMap((s) => s.items)).map((i) => [lower(i.id), i]));
    const internet = [...pips.values()].filter(mine).map((ip) => {
      const p = ip.properties || {}, cfg = lower(p.ipConfiguration?.id || p.natGateway?.id || '');
      const base = { id: ip.id, name: ip.name, ip: p.ipAddress || '', kind: 'pip' };
      if (!cfg) return { ...base, target: null, exposure: 'grey', why: 'attached to nothing' };
      const kind = kindOfId(cfg);
      if (kind === 'networkinterfaces') {
        const nic = nics.get(parentOf(cfg, 'ipconfigurations')), vm = nic?.properties?.virtualMachine?.id && vms.get(lower(nic.properties.virtualMachine.id));
        if (vm) { const t = itemById.get(lower(vm.id)) || vmExposure(vm); return { ...base, target: lower(vm.id), exposure: t.exposure, why: `VM ${vm.name}: ${t.why}` }; }
        return { ...base, target: nic ? lower(nic.id) : null, exposure: 'amber', why: 'network interface without a VM' };
      }
      if (kind === 'natgateways') return { ...base, target: cfg.split('/').slice(0, 9).join('/'), exposure: 'grey', why: 'NAT gateway: outbound only' };
      if (kind === 'applicationgateways') return { ...base, target: parentOf(cfg, 'frontendipconfigurations'), exposure: 'amber', why: 'application gateway: check its WAF' };
      const owner = cfg.split('/').slice(0, 9).join('/');
      return { ...base, target: owner, exposure: 'amber', why: `${kind.replace(/s$/, '')} ${last(owner)}: public by design, check its rules` };
    });

    // PaaS endpoints in this group that are not inside a subnet.
    const paasTypes = [['microsoft.storage/storageaccounts', 'storage'], ['microsoft.sql/servers', 'sql'], ['microsoft.dbforpostgresql/flexibleservers', 'pg'],
      ['microsoft.keyvault/vaults', 'kv'], ['microsoft.containerregistry/registries', 'acr'], ['microsoft.cognitiveservices/accounts', 'ai']];
    const paas = [
      ...paasTypes.flatMap(([t, kind]) => ofType(t).filter(mine).filter((r) => !placed.has(lower(r.id))).map((r) => paasNode(r, kind))),
      ...appEnvs.filter(mine).filter((e) => !placed.has(lower(e.id))).map(envNode),
    ];
    return { vnets, internet, paas };
  }

  return Object.fromEntries(envs.map((e) => [e.key, forGroup(e.rg)]));
}

module.exports = { buildTopology };
