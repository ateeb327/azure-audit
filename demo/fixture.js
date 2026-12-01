// Demo data: a fake Azure subscription for screen recordings. Used only when the server runs with DEMO=1.
// Nothing here talks to Azure. Every name, id and number is invented (ids use the 0000... GUID range,
// public IPs use 203.0.113.0/24, a documentation-only range).
//
// The data is built to show every feature: fail / review / pass / n/a answers, red / amber / grey boxes
// on the network map, suspected and idle resources, cost bars, Defender rows, role findings.
// advance() moves the data one step (called on "Fetch fresh"), so "Since last audit" has something to show:
//   step 0 -> 1: prod's jump-server NSG rule open to the internet is narrowed (fixed),
//                a stray public IP appears in stg (new), and stg's flow logs are switched on (fixed).

const { TYPES } = require('../checks');
const { SUSPECT_TYPES } = require('../suspects');

const SUB = '00000000-0000-0000-0000-000000000001';
const SUB2 = '00000000-0000-0000-0000-000000000002';
const SUBS = [{ subscriptionId: SUB, name: 'Contoso Retail (demo)' }, { subscriptionId: SUB2, name: 'Contoso Sandbox (demo)' }];
const OLD = '2025-03-01T10:00:00Z';
const ENVS = ['dev', 'stg', 'prod'];
const lower = (s) => String(s || '').toLowerCase();

let gen = 0;
const advance = () => { gen++; };

// ---------- builders ----------
const rgPath = (rg, sub = SUB) => `/subscriptions/${sub}/resourceGroups/${rg}`;
const idOf = (rg, type, name, sub = SUB) => `${rgPath(rg, sub)}/providers/${type}/${name}`;
function res(rg, type, name, properties = {}, extra = {}) {
  const env = rg.split('-').pop();
  return { id: idOf(rg, type, name, extra.sub), name, type: lower(type), resourceGroup: rg, location: 'westeurope',
    kind: extra.kind || '', sku: extra.sku || null, identity: extra.identity || null, managedBy: extra.managedBy || null,
    tags: extra.tags || { app: 'retail', env }, properties, createdTime: extra.createdTime || OLD, sub: extra.sub || SUB };
}
const T = {
  vnet: 'Microsoft.Network/virtualNetworks', nsg: 'Microsoft.Network/networkSecurityGroups', pe: 'Microsoft.Network/privateEndpoints',
  nat: 'Microsoft.Network/natGateways', pip: 'Microsoft.Network/publicIPAddresses', nic: 'Microsoft.Network/networkInterfaces',
  nw: 'Microsoft.Network/networkWatchers', sql: 'Microsoft.Sql/servers', pg: 'Microsoft.DBforPostgreSQL/flexibleServers',
  st: 'Microsoft.Storage/storageAccounts', ca: 'Microsoft.App/containerApps', cae: 'Microsoft.App/managedEnvironments',
  vm: 'Microsoft.Compute/virtualMachines', kv: 'Microsoft.KeyVault/vaults', acr: 'Microsoft.ContainerRegistry/registries',
  ai: 'Microsoft.CognitiveServices/accounts', site: 'Microsoft.Web/sites', plan: 'Microsoft.Web/serverfarms',
  disk: 'Microsoft.Compute/disks', snap: 'Microsoft.Compute/snapshots',
};
const rule = (name, port, source, priority = 100, access = 'Allow') => ({ name, properties: {
  direction: 'Inbound', access, protocol: 'Tcp', sourceAddressPrefix: source, sourcePortRange: '*',
  destinationAddressPrefix: '*', destinationPortRange: port, priority } });
const approved = (peId) => ({ privateEndpointConnections: [{ properties: { privateEndpoint: { id: peId }, privateLinkServiceConnectionState: { status: 'Approved' } } }] });

// ---------- the subscription ----------
function world() {
  const out = [];
  const add = (r) => { out.push(r); return r; };

  // Shared groups: hub network, Terraform state, Azure's own default groups.
  const hub = add(res('rg-shared-network', T.vnet, 'vnet-hub', { addressSpace: { addressPrefixes: ['10.100.0.0/16'] },
    subnets: [{ id: `${idOf('rg-shared-network', T.vnet, 'vnet-hub')}/subnets/GatewaySubnet`, name: 'GatewaySubnet', properties: { addressPrefix: '10.100.0.0/27' } }] }));
  add(res('rg-shared-tfstate', T.st, 'sttfstatedemo01', { allowSharedKeyAccess: true, publicNetworkAccess: 'Enabled',
    networkAcls: { defaultAction: 'Deny', ipRules: [{ value: '203.0.113.10' }] }, allowBlobPublicAccess: false, minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true }, { kind: 'StorageV2', sku: { name: 'Standard_LRS' } }));
  const nw = add(res('NetworkWatcherRG', T.nw, 'NetworkWatcher_westeurope', {}, { tags: {} }));

  ENVS.forEach((e, i) => {
    const rg = `rg-retail-${e}`, net = `10.${i + 1}`;
    const vnetId = idOf(rg, T.vnet, `vnet-retail-${e}`);
    const sn = (name) => `${vnetId}/subnets/${name}`;
    const nsgId = (name) => idOf(rg, T.nsg, `${name}-${e}`);
    const peId = (name) => idOf(rg, T.pe, `pe-${name}-${e}`);
    const nicId = idOf(rg, T.nic, `nic-jump-${e}`);
    const isProd = e === 'prod', isDev = e === 'dev', isStg = e === 'stg';

    // NSGs. stg's jump server allows RDP from the internet; prod allowed SSH from anywhere until step 1.
    const jumpRules = isDev ? [rule('allow-ssh-office', '22', '203.0.113.0/24')]
      : isStg ? [rule('allow-rdp', '3389', 'Internet')]
      : [rule('allow-ssh', '22', gen >= 1 ? '203.0.113.0/24' : '*')];
    const nsgs = {
      app: [rule('allow-https-vnet', '443', '10.0.0.0/8')],
      jump: jumpRules,
      pe: [],
      db: [rule('allow-postgres-vnet', '5432', 'VirtualNetwork')],
    };
    const subnetsOf = { app: 'snet-app', jump: 'snet-jump', pe: 'snet-pe', db: 'snet-db' };
    for (const [k, rules] of Object.entries(nsgs)) {
      add(res(rg, T.nsg, `nsg-${k}-${e}`, { securityRules: rules, subnets: [{ id: sn(subnetsOf[k]) }], networkInterfaces: [] }));
    }
    if (isStg) add(res(rg, T.nsg, 'nsg-app-old-stg', { securityRules: nsgs.app, subnets: [], networkInterfaces: [] })); // duplicate, attached to nothing

    // Flow logs: prod always; stg from step 1; dev never.
    if (isProd || (isStg && gen >= 1)) for (const k of Object.keys(nsgs)) add({ ...res('NetworkWatcherRG', 'Microsoft.Network/networkWatchers/flowLogs', `fl-${k}-${e}`,
      { enabled: true, targetResourceId: nsgId(`nsg-${k}`) }, { tags: {} }), id: `${nw.id}/flowLogs/fl-${k}-${e}` });

    // VNet and subnets.
    const subnets = [
      { id: sn('snet-app'), name: 'snet-app', properties: { addressPrefix: `${net}.0.0/23`, networkSecurityGroup: { id: nsgId('nsg-app') },
        delegations: [{ name: 'cae', properties: { serviceName: 'Microsoft.App/environments' } }], defaultOutboundAccess: isProd ? false : undefined,
        ...(isProd ? { natGateway: { id: idOf(rg, T.nat, 'nat-retail-prod') } } : {}), privateEndpointNetworkPolicies: 'Disabled' } },
      { id: sn('snet-pe'), name: 'snet-pe', properties: { addressPrefix: `${net}.4.0/24`, networkSecurityGroup: { id: nsgId('nsg-pe') },
        privateEndpoints: ['sql', 'st', 'kv'].map((x) => ({ id: peId(x) })), defaultOutboundAccess: false,
        privateEndpointNetworkPolicies: isProd ? 'Enabled' : 'Disabled' } },
      { id: sn('snet-db'), name: 'snet-db', properties: { addressPrefix: `${net}.6.0/24`, networkSecurityGroup: { id: nsgId('nsg-db') },
        delegations: [{ name: 'pg', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }], defaultOutboundAccess: false,
        serviceEndpoints: isStg ? [{ service: 'Microsoft.Storage' }] : [] } },
      { id: sn('snet-jump'), name: 'snet-jump', properties: { addressPrefix: `${net}.8.0/27`, networkSecurityGroup: { id: nsgId('nsg-jump') },
        ipConfigurations: [{ id: `${nicId}/ipConfigurations/ipconfig1` }], defaultOutboundAccess: isProd ? false : undefined } },
      ...(isDev ? [{ id: sn('snet-spare'), name: 'snet-spare', properties: { addressPrefix: `${net}.9.0/24` } }] : []),
    ];
    const peerings = isProd ? [{ name: 'to-hub', properties: { peeringState: 'Connected', peeringSyncLevel: 'FullyInSync', remoteVirtualNetwork: { id: hub.id }, allowForwardedTraffic: true } }]
      : isDev ? [{ name: 'to-sandbox', properties: { peeringState: 'Disconnected', remoteVirtualNetwork: { id: idOf('rg-sandbox', T.vnet, 'vnet-sandbox', SUB2) } } }] : [];
    add(res(rg, T.vnet, `vnet-retail-${e}`, { addressSpace: { addressPrefixes: [`${net}.0.0/16`] }, subnets, virtualNetworkPeerings: peerings }));
    if (isProd) add(res(rg, T.nat, 'nat-retail-prod', { subnets: [{ id: sn('snet-app') }] }, { sku: { name: 'Standard' } }));
    if (isStg) add(res(rg, T.nat, 'nat-retail-stg-unused', { subnets: [] }, { sku: { name: 'Standard' } }));

    // Jump server with a public IP. dev's is deallocated.
    const pipId = idOf(rg, T.pip, `pip-jump-${e}`);
    add(res(rg, T.pip, `pip-jump-${e}`, { publicIPAllocationMethod: 'Static', ipAddress: `203.0.113.${11 + i}`, ipConfiguration: { id: `${nicId}/ipConfigurations/ipconfig1` } }, { sku: { name: 'Standard' } }));
    add(res(rg, T.nic, `nic-jump-${e}`, { virtualMachine: { id: idOf(rg, T.vm, `vm-jump-${e}`) },
      ipConfigurations: [{ id: `${nicId}/ipConfigurations/ipconfig1`, properties: { subnet: { id: sn('snet-jump') }, publicIPAddress: { id: pipId } } }] }));
    add(res(rg, T.vm, `vm-jump-${e}`, { hardwareProfile: { vmSize: isProd ? 'Standard_B2s' : 'Standard_B1ms' },
      extended: { instanceView: { powerState: isDev ? { code: 'PowerState/deallocated', displayStatus: 'VM deallocated' } : { code: 'PowerState/running', displayStatus: 'VM running' } } },
      osProfile: { linuxConfiguration: { disablePasswordAuthentication: !isStg } }, networkProfile: { networkInterfaces: [{ id: nicId }] } }));
    if (isDev) {
      add(res(rg, T.pip, 'pip-old-dev', { publicIPAllocationMethod: 'Static', ipAddress: '203.0.113.40' }, { sku: { name: 'Standard' } }));
      add(res(rg, T.nic, 'nic-orphan-dev', { ipConfigurations: [] }));
      add(res(rg, T.disk, 'disk-olddata-dev', { diskState: 'Unattached', diskSizeGB: 256, LastOwnershipUpdateTime: '2025-11-02T09:00:00Z' }, { sku: { name: 'Premium_LRS' } }));
    }
    if (isStg && gen >= 1) add(res(rg, T.pip, 'pip-temp-stg', { publicIPAllocationMethod: 'Static', ipAddress: '203.0.113.50' }, { sku: { name: 'Standard' }, createdTime: new Date().toISOString() }));
    if (isProd) add(res(rg, T.snap, 'snap-vm-jump-prod-2025', { diskSizeGB: 64, incremental: true, timeCreated: '2025-06-10T08:00:00Z' }));

    // Private endpoints (dev's Key Vault endpoint is still pending approval).
    const targets = { sql: idOf(rg, T.sql, `sql-retail-${e}`), st: idOf(rg, T.st, `stretail${e}01`), kv: idOf(rg, T.kv, `kv-retail-${e}`) };
    const groups = { sql: 'sqlServer', st: 'blob', kv: 'vault' };
    for (const [k, target] of Object.entries(targets)) {
      const status = isDev && k === 'kv' ? 'Pending' : 'Approved';
      add(res(rg, T.pe, `pe-${k}-${e}`, { subnet: { id: sn('snet-pe') },
        privateLinkServiceConnections: [{ properties: { privateLinkServiceId: target, groupIds: [groups[k]], privateLinkServiceConnectionState: { status } } }] }));
    }

    // Databases.
    add(res(rg, T.sql, `sql-retail-${e}`, { publicNetworkAccess: isDev ? 'Enabled' : 'Disabled', minimalTlsVersion: isDev ? '1.0' : '1.2',
      ...(isDev ? {} : { administrators: { azureADOnlyAuthentication: isProd } }), ...approved(peId('sql')) }));
    add(res(rg, T.pg, `pg-retail-${e}`, { network: { delegatedSubnetResourceId: sn('snet-db'), publicNetworkAccess: 'Disabled' },
      authConfig: { activeDirectoryAuth: 'Enabled', passwordAuth: isProd ? 'Disabled' : 'Enabled' },
      highAvailability: { mode: isProd ? 'ZoneRedundant' : 'Disabled' }, backup: { geoRedundantBackup: isProd ? 'Enabled' : 'Disabled', backupRetentionDays: isProd ? 35 : 7 },
      storage: { storageSizeGB: isProd ? 128 : 32 } }, { sku: isDev ? { name: 'Standard_B1ms', tier: 'Burstable' } : { name: 'Standard_D2ds_v4', tier: 'GeneralPurpose' } }));

    // Storage.
    add(res(rg, T.st, `stretail${e}01`, { allowSharedKeyAccess: !isProd, ...approved(peId('st')),
      publicNetworkAccess: isProd ? 'Disabled' : 'Enabled', networkAcls: { defaultAction: isDev ? 'Allow' : 'Deny', ipRules: [], virtualNetworkRules: [] },
      ...(isDev ? {} : { allowBlobPublicAccess: false }), minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true }, { kind: 'StorageV2', sku: { name: isProd ? 'Standard_ZRS' : 'Standard_LRS' } }));
    if (isStg) add(res(rg, T.st, 'stretailstglogs', { allowSharedKeyAccess: true, publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Allow' },
      allowBlobPublicAccess: false, minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true }, { kind: 'StorageV2', sku: { name: 'Standard_LRS' } }));

    // Key Vault, registry, AI.
    add(res(rg, T.kv, `kv-retail-${e}`, { enableRbacAuthorization: !isDev, accessPolicies: isDev ? [{}, {}] : [], enableSoftDelete: true, softDeleteRetentionInDays: 90,
      ...(isProd ? { enablePurgeProtection: true } : {}), publicNetworkAccess: isProd ? 'Disabled' : 'Enabled', networkAcls: { defaultAction: 'Deny', ipRules: [] }, ...approved(peId('kv')) }));
    add(res(rg, T.acr, `acrretail${e}`, { adminUserEnabled: isDev, publicNetworkAccess: isProd ? 'Disabled' : 'Enabled' }, { sku: { name: isProd ? 'Premium' : 'Basic' } }));
    add(res(rg, T.ai, `ai-retail-${e}`, { disableLocalAuth: isProd, publicNetworkAccess: isProd ? 'Disabled' : 'Enabled' }, { kind: 'OpenAI', sku: { name: 'S0' } }));

    // Container Apps. stg's orders API is reachable from the internet; dev keeps a DB password in a plain env var.
    const caeId = idOf(rg, T.cae, `cae-retail-${e}`);
    add(res(rg, T.cae, `cae-retail-${e}`, { vnetConfiguration: { internal: isProd, infrastructureSubnetId: sn('snet-app') },
      peerTrafficConfiguration: { encryption: { enabled: isProd } }, zoneRedundant: isProd }));
    const apps = [
      ['web-front', { ingress: { external: true, allowInsecure: false } }, 1],
      ['orders-api', { ingress: { external: isStg, allowInsecure: false } }, 1],
      ['payments-api', { ingress: { external: false, allowInsecure: false } }, 1],
      ['worker', {}, 0],
    ];
    for (const [name, cfg, min] of apps) {
      const env = name === 'orders-api' && isDev ? [{ name: 'DB_PASSWORD', value: 'demo' }, { name: 'LOG_LEVEL', value: 'info' }]
        : [{ name: 'DB_CONNECTION', secretRef: 'db-conn' }, { name: 'LOG_LEVEL', value: 'info' }];
      const secrets = isStg ? [{ name: 'db-conn' }] : [{ name: 'db-conn', keyVaultUrl: `https://kv-retail-${e}.vault.azure.net/secrets/db-conn` }];
      add(res(rg, T.ca, `${name}-${e}`, {
        managedEnvironmentId: caeId,
        configuration: { ...cfg, secrets, registries: [isDev ? { server: `acrretail${e}.azurecr.io`, passwordSecretRef: 'acr-pw' } : { server: `acrretail${e}.azurecr.io`, identity: 'system' }] },
        template: { containers: [{ name, resources: { cpu: name === 'worker' ? 0.25 : 0.5, memory: name === 'worker' ? '0.5Gi' : '1Gi' }, env }],
          scale: { minReplicas: isProd && min ? 2 : min, maxReplicas: 10 } },
      }, { identity: { type: 'SystemAssigned', principalId: `00000000-0000-0000-00${i}0-0000000000${String(apps.findIndex((a) => a[0] === name) + 10)}` } }));
    }

    // App Service: one function app per environment; stg also has an old empty plan.
    add(res(rg, T.plan, `plan-retail-${e}`, { numberOfSites: 1 }, { sku: { name: 'Y1', tier: 'Dynamic' } }));
    add(res(rg, T.site, `func-retail-${e}`, { httpsOnly: !isDev }, { kind: 'functionapp,linux' }));
    if (isStg) add(res(rg, T.plan, 'plan-legacy-stg', { numberOfSites: 0 }, { sku: { name: 'S1', tier: 'Standard' } }));
  });

  add(res('rg-sandbox', T.st, 'stsandboxdemo01', { allowSharedKeyAccess: true, publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Allow' } }, { kind: 'StorageV2', sub: SUB2 }));
  return out;
}

// SQL databases are child resources: Resource Graph returns them from their own query.
function sqlDbs() {
  return ENVS.map((e) => {
    const rg = `rg-retail-${e}`, server = idOf(rg, T.sql, `sql-retail-${e}`);
    return { id: `${server}/databases/sqldb-retail-${e}`, name: `sqldb-retail-${e}`, type: 'microsoft.sql/servers/databases', resourceGroup: rg,
      sku: { name: 'GP_S_Gen5', tier: 'GeneralPurpose', capacity: e === 'prod' ? 4 : 2 },
      properties: { maxSizeBytes: (e === 'prod' ? 250 : 32) * 2 ** 30, zoneRedundant: e === 'prod', autoPauseDelay: e === 'prod' ? -1 : 60 } };
  });
}

// Role assignments and the role names they point to.
const ROLES = { owner: ['8e3af657-a8ff-443c-a75e-2fe8c4bcb635', 'Owner'], contributor: ['b24988ac-6180-42a0-ab88-20f7382dd24c', 'Contributor'],
  reader: ['acdd72a7-3385-48ef-bd42-f606fba81ae7', 'Reader'], blobReader: ['2a2b9908-6ea1-4ae2-8e65-a410df84e7d1', 'Storage Blob Data Reader'],
  vmContributor: ['9980e02c-c2be-4d73-94e8-173b1dc7cf3c', 'Virtual Machine Contributor'] };
const roleDef = (k) => `/subscriptions/${SUB}/providers/Microsoft.Authorization/roleDefinitions/${ROLES[k][0]}`;
function roles() {
  const a = (scope, principalId, principalType, k) => ({ scope, principalId, principalType, roleDefinitionId: roleDef(k), createdOn: OLD });
  const app = (i, n) => `00000000-0000-0000-00${i}0-0000000000${n}`; // app identities, see Container Apps above
  return [
    a(`/subscriptions/${SUB}`, '00000000-0000-0000-0000-00000000a001', 'Group', 'owner'),            // platform admins, via a group
    a(`/subscriptions/${SUB}`, '00000000-0000-0000-0000-00000000a002', 'Group', 'reader'),
    a(rgPath('rg-retail-dev'), '00000000-0000-0000-0000-00000000b001', 'User', 'contributor'),       // a single user with Contributor
    a(rgPath('rg-retail-prod'), '00000000-0000-0000-0000-00000000a003', 'Group', 'contributor'),
    a(idOf('rg-retail-dev', T.vm, 'vm-jump-dev'), '00000000-0000-0000-0000-00000000b002', 'User', 'vmContributor'),
    a(rgPath('rg-retail-dev'), app(0, 11), 'ServicePrincipal', 'contributor'),                       // dev orders-api identity: too broad
    a(idOf('rg-retail-prod', T.st, 'stretailprod01'), app(2, 11), 'ServicePrincipal', 'blobReader'),
    a(idOf('rg-retail-stg', T.st, 'stretailstgold'), '00000000-0000-0000-0000-00000000b003', 'User', 'blobReader'), // storage account no longer exists
  ];
}
const roleDefs = () => Object.values(ROLES).map(([g, roleName]) => ({ id: `/providers/Microsoft.Authorization/roleDefinitions/${g}`, roleName }));

// Defender for Cloud: a few unhealthy recommendations, one repeating a sheet check (SQL Entra admin).
function defender() {
  const f = (rg, key, title, severity, status, type, name) => ({ resourceGroup: rg, key, title, severity, status, since: '2026-10-14T00:00:00Z',
    resourceId: idOf(rg, type, name), resourceName: name });
  return [
    f('rg-retail-dev', 'f0553104-cfdb-65e6-759c-002812e38500', 'SQL servers should have an Azure Active Directory administrator provisioned', 'High', 'Unhealthy', T.sql, 'sql-retail-dev'),
    f('rg-retail-stg', 'f0553104-cfdb-65e6-759c-002812e38500', 'SQL servers should have an Azure Active Directory administrator provisioned', 'High', 'Healthy', T.sql, 'sql-retail-stg'),
    ...ENVS.map((e) => f(`rg-retail-${e}`, '00000000-0000-0000-0000-0000000d0001', 'Machines should have a vulnerability assessment solution', 'Medium', e === 'prod' ? 'Healthy' : 'Unhealthy', T.vm, `vm-jump-${e}`)),
    f('rg-retail-stg', '00000000-0000-0000-0000-0000000d0002', 'System updates should be installed on your machines', 'Medium', 'Unhealthy', T.vm, 'vm-jump-stg'),
    f('rg-retail-dev', '00000000-0000-0000-0000-0000000d0003', 'Container registries should not allow unrestricted network access', 'Medium', 'Unhealthy', T.acr, 'acrretaildev'),
    f('rg-retail-stg', '00000000-0000-0000-0000-0000000d0004', 'Diagnostic logs in Key Vault should be enabled', 'Low', 'Unhealthy', T.kv, 'kv-retail-stg'),
  ];
}

// ---------- the API the server calls in demo mode ----------
const inSub = (rows, subs) => (subs ? rows.filter((r) => subs.map(lower).includes(lower(r.sub))) : rows);
const light = (r) => ({ id: r.id, name: r.name, type: r.type, resourceGroup: r.resourceGroup, location: r.location, kind: r.kind, sku: r.sku, tags: r.tags });
const full = (r) => ({ id: r.id, name: r.name, type: r.type, resourceGroup: r.resourceGroup, location: r.location, kind: r.kind, sku: r.sku, identity: r.identity, managedBy: r.managedBy, properties: r.properties });

// key: the name of the Resource Graph query in server.js (Q.subs, Q.net, ...).
function query(key, subs) {
  const rows = inSub(world(), subs);
  const rgsOf = () => [...new Set(rows.map((r) => r.resourceGroup))];
  switch (key) {
    case 'subs': return SUBS;
    case 'rgs': return [...rgsOf(), ...(subs && subs.includes(SUB) ? ['DefaultResourceGroup-WEU'] : [])].map((name) => ({ name }));
    case 'rgCounts': return rgsOf().map((g) => ({ resourceGroup: g, n: rows.filter((r) => r.resourceGroup === g).length }));
    case 'net': return rows.filter((r) => TYPES.includes(r.type)).map(full);
    case 'extra': return rows.filter((r) => SUSPECT_TYPES.includes(r.type)).map(full);
    case 'all': return rows.map(light);
    case 'sqlDbs': return subs && !subs.includes(SUB) ? [] : sqlDbs();
    case 'defender': return subs && !subs.includes(SUB) ? [] : defender();
    case 'roles': return subs && !subs.includes(SUB) ? [] : roles();
    case 'roleDefs': return roleDefs();
    default: return [];
  }
}

// Monthly cost per resource (EUR), roughly what such a setup costs.
const COSTS = { 'virtualmachines': [62, 70, 88], 'databases': [74, 92, 186], 'flexibleservers': [24, 61, 142], 'storageaccounts': [6, 9, 21],
  'containerapps': [11, 18, 34], 'registries': [5, 5, 41], 'accounts': [8, 12, 26], 'natgateways': [0, 34, 36], 'vaults': [1, 1, 2],
  'publicipaddresses': [3.6, 3.6, 3.6], 'disks': [38, 0, 0], 'snapshots': [0, 0, 7], 'serverfarms': [0, 69, 0], 'sites': [2, 3, 9] };
function cost(sub, dimension) {
  if (lower(sub) !== SUB) return [];
  const items = [...world(), ...sqlDbs()].filter((r) => r.sub !== SUB2).map((r) => {
    const t = r.type.split('/').pop(), env = ENVS.indexOf(r.resourceGroup.split('-').pop());
    const c = COSTS[t] ? COSTS[t][Math.max(0, env)] : 0;
    return { id: lower(r.id), rg: lower(r.resourceGroup), cost: c };
  }).filter((x) => x.cost > 0);
  items.push({ id: lower(idOf('rg-shared-tfstate', T.st, 'sttfstatedemo01')), rg: 'rg-shared-tfstate', cost: 0.4 });
  if (dimension === 'ResourceGroup') {
    const byRg = {};
    for (const x of items) byRg[x.rg] = (byRg[x.rg] || 0) + x.cost;
    return Object.entries(byRg).map(([key, c]) => ({ key, cost: c, currency: 'EUR' }));
  }
  return items.map((x) => ({ key: x.id, cost: x.cost, currency: 'EUR' }));
}

// Azure Monitor metrics over 30 days: { name: { total, max, avg } }. Missing metric = no data.
const m = (total, max, avg) => ({ total, max, avg });
function metrics(id) {
  const i = lower(id), env = (/rg-retail-(dev|stg|prod)/.exec(i) || [])[1];
  if (i.includes('/databases/')) return env === 'dev' ? { cpu_percent: m(0, 0, 0), storage_percent: m(0, 8, 8), connection_successful: m(0, 0, 0) }
    : { cpu_percent: m(0, env === 'prod' ? 71 : 14, env === 'prod' ? 18 : 3), storage_percent: m(0, env === 'prod' ? 62 : 21, 40), connection_successful: m(env === 'prod' ? 412000 : 3100, 0, 0) };
  if (i.includes('/flexibleservers/')) return { cpu_percent: m(0, env === 'prod' ? 64 : 9, env === 'prod' ? 22 : 0.6), storage_percent: m(0, 37, 30), active_connections: m(0, env === 'prod' ? 48 : 3, env === 'prod' ? 20 : 1.2) };
  if (i.includes('/storageaccounts/')) return { Transactions: m(i.includes('logs') ? 0 : env === 'dev' ? 420 : 186000, 0, 0) };
  if (i.includes('/containerapps/')) return { Requests: m(i.includes('payments-api-dev') ? 0 : i.includes('web-front') ? 980000 : 54000, 0, 0), RxBytes: m(1.1e9, 0, 0) };
  if (i.includes('/virtualmachines/')) return env === 'dev' ? {} : { 'Percentage CPU': m(0, env === 'prod' ? 41 : 3, env === 'prod' ? 6 : 0.7) };
  if (i.includes('/serverfarms/')) return { CpuPercentage: m(0, 0, 0) };
  if (i.includes('/natgateways/')) return { ByteCount: m(i.includes('unused') ? 0 : 8.4e10, 0, 0) };
  return {};
}

// ARM GETs for settings Resource Graph does not carry. path = resource id + fixed suffix.
function get(path) {
  const p = lower(path.split('?')[0]), env = (/rg-retail-(dev|stg|prod)/.exec(p) || [])[1];
  if (p.endsWith('/auditingsettings/default')) {
    const isDb = p.includes('/databases/');
    const on = isDb ? env === 'stg' : env === 'prod';
    return { properties: { state: on ? 'Enabled' : 'Disabled', isAzureMonitorTargetEnabled: on } };
  }
  if (p.endsWith('/transparentdataencryption/current')) return { properties: { state: 'Enabled' } };
  if (p.endsWith('/providers/microsoft.insights/diagnosticsettings')) {
    const on = env === 'prod' || (env === 'stg' && p.includes('/flexibleservers/'));
    return { value: on ? [{ properties: { workspaceId: '/subscriptions/x/resourceGroups/rg-shared-monitor/providers/Microsoft.OperationalInsights/workspaces/law-demo', logs: [{ enabled: true }] } }] : [] };
  }
  const cfg = /\/configurations\/([^/]+)$/.exec(p);
  if (cfg) {
    const v = { shared_preload_libraries: env === 'prod' ? 'pg_cron,pgaudit' : 'pg_cron', 'pgaudit.log': env === 'prod' ? 'ddl,write' : 'none',
      require_secure_transport: env === 'dev' ? 'off' : 'on', 'pg_qs.query_capture_mode': env === 'dev' ? 'none' : 'all', 'pgms_wait_sampling.query_capture_mode': 'all' }[cfg[1]];
    return v === undefined ? { error: 'HTTP 404' } : { properties: { value: v } };
  }
  if (p.endsWith('/providers/microsoft.authorization/locks')) {
    const rg = (/\/resourcegroups\/([^/]+)/.exec(p) || [])[1];
    return { value: rg === 'rg-retail-prod' ? [{ id: `${rgPath('rg-retail-prod')}/providers/Microsoft.Authorization/locks/do-not-delete`, name: 'do-not-delete', properties: { level: 'CanNotDelete' } }] : [] };
  }
  if (p.endsWith('/blobservices/default')) {
    const r = (on, days) => ({ enabled: on, days });
    return { properties: { deleteRetentionPolicy: r(env === 'prod' || env === 'stg', 14), containerDeleteRetentionPolicy: r(env === 'prod', 14) } };
  }
  return { error: 'HTTP 404' };
}

// Paged resource list with creation times, for one resource group.
function list(path) {
  const rg = lower((/\/resourcegroups\/([^/]+)/i.exec(path) || [])[1]);
  return world().filter((r) => lower(r.resourceGroup) === rg).map((r) => ({ id: r.id, createdTime: r.createdTime }));
}

module.exports = { SUB, advance, query, cost, metrics, get, list };
