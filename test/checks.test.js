// Tests for the audit rules, on small hand-made (fake) Azure data.
// No Azure calls, no token, no real tenant data: safe to share.
// Run: node --test
//
// Each High-severity check gets at least one failing and one passing case.
// The last test fails if a new High check is added without a test here.

const test = require('node:test');
const assert = require('node:assert/strict');
const { runChecks, orderByBlock } = require('../checks');
const { runDbChecks, placeRows, pendingRows } = require('../dbsettings');

const SUB = '00000000-0000-0000-0000-000000000000';
const RG = 'rg-test';
const envs = [{ key: 'dev', rg: RG }];
const rgScope = `/subscriptions/${SUB}/resourceGroups/${RG}`;
const idOf = (type, name) => `${rgScope}/providers/${type}/${name}`;
const row = (type, name, properties = {}, extra = {}) =>
  ({ id: idOf(type, name), name, type: type.toLowerCase(), resourceGroup: RG, properties, ...extra });

// What fetchDbSettings (server.js) hands to runDbChecks when the resource group is empty and has no locks.
const emptyFacts = () => ({ sqlDbs: [], pgs: [], storages: [], locks: { [RG]: { value: [] } }, sub: SUB });

const tested = new Set();
// Result of one check for the 'dev' environment.
function run(id, rows, extra = {}) {
  tested.add(id);
  const check = runChecks(rows, envs, { sub: SUB, ...extra }).find((c) => c.id === id);
  assert.ok(check, `no check with id ${id}`);
  return check.results.dev;
}
function runDb(id, facts) {
  tested.add(id);
  const check = runDbChecks({ ...emptyFacts(), ...facts }, envs).find((c) => c.id === id);
  assert.ok(check, `no db check with id ${id}`);
  return check.results.dev;
}

// ---------- Networks ----------
const NSG = 'Microsoft.Network/networkSecurityGroups';
const rule = (name, source, extra = {}) => ({ name, properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp',
  sourceAddressPrefix: source, destinationPortRange: '22', priority: 100, ...extra } });

test('nsg-rules: inbound allow from any source fails', () => {
  for (const src of ['*', 'Internet', '0.0.0.0/0']) {
    const r = run('nsg-rules', [row(NSG, 'nsg1', { securityRules: [rule('ssh', src)] })]);
    assert.equal(r.status, 'fail', `source ${src}`);
    assert.equal(r.items.filter((i) => i.bad).length, 1);
  }
});
test('nsg-rules: inbound from a private range, or a deny rule, passes', () => {
  const r = run('nsg-rules', [row(NSG, 'nsg1', { securityRules: [rule('ssh', '10.0.0.0/8'), rule('deny', '*', { access: 'Deny' })] })]);
  assert.equal(r.status, 'pass');
});
test('nsg-rules: no NSGs is na', () => {
  assert.equal(run('nsg-rules', []).status, 'na');
});

// ---------- Databases ----------
const SQL = 'Microsoft.Sql/servers';
const PG = 'Microsoft.DBforPostgreSQL/flexibleServers';
const approved = { privateEndpointConnections: [{ properties: { privateLinkServiceConnectionState: { status: 'Approved' } } }] };

test('db-private: SQL server without approved private endpoint fails', () => {
  const pending = { privateEndpointConnections: [{ properties: { privateLinkServiceConnectionState: { status: 'Pending' } } }] };
  assert.equal(run('db-private', [row(SQL, 'sql1', pending)]).status, 'fail');
});
test('db-private: approved endpoint or VNet-integrated Postgres passes', () => {
  const r = run('db-private', [row(SQL, 'sql1', approved),
    row(PG, 'pg1', { network: { delegatedSubnetResourceId: `${rgScope}/providers/Microsoft.Network/virtualNetworks/v/subnets/db` } })]);
  assert.equal(r.status, 'pass');
});

test('db-public: public access enabled or unset fails', () => {
  assert.equal(run('db-public', [row(SQL, 'sql1', { publicNetworkAccess: 'Enabled' })]).status, 'fail');
  assert.equal(run('db-public', [row(PG, 'pg1', { network: {} })]).status, 'fail');
});
test('db-public: disabled everywhere passes', () => {
  const r = run('db-public', [row(SQL, 'sql1', { publicNetworkAccess: 'Disabled' }), row(PG, 'pg1', { network: { publicNetworkAccess: 'Disabled' } })]);
  assert.equal(r.status, 'pass');
});

test('db-entra: SQL without Entra admin fails', () => {
  assert.equal(run('db-entra', [row(SQL, 'sql1', {})]).status, 'fail');
});
test('db-entra: Entra admin but SQL login still allowed is review', () => {
  assert.equal(run('db-entra', [row(SQL, 'sql1', { administrators: { azureADOnlyAuthentication: false } })]).status, 'review');
});
test('db-entra: Entra only on SQL and Postgres passes', () => {
  const r = run('db-entra', [row(SQL, 'sql1', { administrators: { azureADOnlyAuthentication: true } }),
    row(PG, 'pg1', { authConfig: { activeDirectoryAuth: 'Enabled', passwordAuth: 'Disabled' } })]);
  assert.equal(r.status, 'pass');
});

// ---------- Storage ----------
const ST = 'Microsoft.Storage/storageAccounts';
test('storage-network: public and firewall allow fails', () => {
  assert.equal(run('storage-network', [row(ST, 'st1', { publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Allow' } })]).status, 'fail');
});
test('storage-network: firewall deny by default passes', () => {
  assert.equal(run('storage-network', [row(ST, 'st1', { publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Deny' } })]).status, 'pass');
});

// ---------- Key Vault ----------
const KV = 'Microsoft.KeyVault/vaults';
test('kv-firewall: open vault fails, public access disabled passes', () => {
  assert.equal(run('kv-firewall', [row(KV, 'kv1', { networkAcls: { defaultAction: 'Allow' } })]).status, 'fail');
  assert.equal(run('kv-firewall', [row(KV, 'kv1', { publicNetworkAccess: 'Disabled' })]).status, 'pass');
});

// ---------- VMs ----------
function vmRows(sourcePrefix, { withNsg = true } = {}) {
  const nsg = row(NSG, 'vm-nsg', { securityRules: [rule('ssh', sourcePrefix)] });
  const nic = row('Microsoft.Network/networkInterfaces', 'vm-nic', { ipConfigurations: [], ...(withNsg ? { networkSecurityGroup: { id: nsg.id } } : {}) });
  const vm = row('Microsoft.Compute/virtualMachines', 'jump1', { networkProfile: { networkInterfaces: [{ id: nic.id }] } });
  return [nsg, nic, vm];
}
test('vm-ports: port open to any source fails', () => {
  assert.equal(run('vm-ports', vmRows('*')).status, 'fail');
});
test('vm-ports: VM with no NSG at all fails', () => {
  assert.equal(run('vm-ports', vmRows('10.0.0.0/8', { withNsg: false })).status, 'fail');
});
test('vm-ports: port open only to a private range passes', () => {
  assert.equal(run('vm-ports', vmRows('10.0.0.0/8')).status, 'pass');
});

// ---------- Container apps ----------
const APP = 'Microsoft.App/containerApps';
const ENV = 'Microsoft.App/managedEnvironments';
const appEnv = (props = {}) => row(ENV, 'cae1', props);
const app = (name, props = {}, extra = {}) => row(APP, name, { managedEnvironmentId: idOf(ENV, 'cae1'), ...props }, extra);

test('ca-backend-private: backend with external ingress on a public environment fails', () => {
  const r = run('ca-backend-private', [appEnv(), app('orders-api', { configuration: { ingress: { external: true } } })]);
  assert.equal(r.status, 'fail');
});
test('ca-backend-private: external ingress on an internal environment passes', () => {
  const r = run('ca-backend-private', [appEnv({ vnetConfiguration: { internal: true } }), app('orders-api', { configuration: { ingress: { external: true } } })]);
  assert.equal(r.status, 'pass');
});
test('ca-backend-private: public app with an unclear name is review', () => {
  const r = run('ca-backend-private', [appEnv(), app('worker', { configuration: { ingress: { external: true } } })]);
  assert.equal(r.status, 'review');
});

test('ca-tls: app accepting plain HTTP fails', () => {
  assert.equal(run('ca-tls', [appEnv(), app('web-front', { configuration: { ingress: { allowInsecure: true } } })]).status, 'fail');
});
test('ca-tls: HTTPS only but app-to-app encryption off is review', () => {
  assert.equal(run('ca-tls', [appEnv(), app('web-front', { configuration: { ingress: { allowInsecure: false } } })]).status, 'review');
});
test('ca-tls: HTTPS only and app-to-app encryption on passes', () => {
  const env = appEnv({ peerTrafficConfiguration: { encryption: { enabled: true } } });
  assert.equal(run('ca-tls', [env, app('web-front', { configuration: { ingress: { allowInsecure: false } } })]).status, 'pass');
});

test('ca-env-secrets: plain env var with a secret-like name fails', () => {
  const r = run('ca-env-secrets', [app('orders-api', { template: { containers: [{ env: [{ name: 'DB_PASSWORD', value: 'x' }] }] } })]);
  assert.equal(r.status, 'fail');
});
test('ca-env-secrets: secret-like name taken from a secret ref passes', () => {
  const r = run('ca-env-secrets', [app('orders-api', { template: { containers: [{ env: [{ name: 'DB_PASSWORD', secretRef: 'db-pw' }, { name: 'LOG_LEVEL', value: 'info' }] }] } })]);
  assert.equal(r.status, 'pass');
});

// ---------- Roles ----------
const role = (principalId, roleName, scope, principalType = 'ServicePrincipal') => ({ principalId, role: roleName, scope, principalType });

test('ca-identity-roles: app identity with Contributor fails', () => {
  const r = run('ca-identity-roles', [app('orders-api', {}, { identity: { principalId: 'p1' } })],
    { roles: [role('p1', 'Contributor', rgScope)] });
  assert.equal(r.status, 'fail');
});
test('ca-identity-roles: narrow role on one resource is review, never pass', () => {
  const r = run('ca-identity-roles', [app('orders-api', {}, { identity: { principalId: 'p1' } })],
    { roles: [role('p1', 'Storage Blob Data Reader', idOf(ST, 'st1'))] });
  assert.equal(r.status, 'review');
});
test('ca-identity-roles: unreadable role assignments give error, not pass', () => {
  const r = run('ca-identity-roles', [app('orders-api')], { roles: { error: '403 Forbidden' } });
  assert.equal(r.status, 'error');
});

test('iam-least-privilege: user holding Owner inherited from the subscription fails', () => {
  const r = run('iam-least-privilege', [], { roles: [role('u1', 'Owner', `/subscriptions/${SUB}`, 'User')] });
  assert.equal(r.status, 'fail');
});
test('iam-least-privilege: Owner through a group is review', () => {
  assert.equal(run('iam-least-privilege', [], { roles: [role('g1', 'Owner', rgScope, 'Group')] }).status, 'review');
});
test('iam-least-privilege: broad role on another resource group does not count', () => {
  const r = run('iam-least-privilege', [], { roles: [role('u1', 'Owner', `/subscriptions/${SUB}/resourceGroups/${RG}-other`, 'User')] });
  assert.equal(r.status, 'pass');
});

// ---------- Container registry, AKS, AI, App Service, TLS, prod resilience ----------
const ACR = 'Microsoft.ContainerRegistry/registries';
test('acr-network: public with no firewall fails, firewall deny passes', () => {
  assert.equal(run('acr-network', [row(ACR, 'acr1', { publicNetworkAccess: 'Enabled' })]).status, 'fail');
  assert.equal(run('acr-network', [row(ACR, 'acr1', { publicNetworkAccess: 'Enabled', networkRuleSet: { defaultAction: 'Deny' } })]).status, 'pass');
});
test('acr-admin: admin user on fails, off passes', () => {
  assert.equal(run('acr-admin', [row(ACR, 'acr1', { adminUserEnabled: true })]).status, 'fail');
  assert.equal(run('acr-admin', [row(ACR, 'acr1', { adminUserEnabled: false })]).status, 'pass');
});

test('storage-blob-public: allowed fails, unset is review, off passes', () => {
  assert.equal(run('storage-blob-public', [row(ST, 'st1', { allowBlobPublicAccess: true })]).status, 'fail');
  assert.equal(run('storage-blob-public', [row(ST, 'st1', {})]).status, 'review');
  assert.equal(run('storage-blob-public', [row(ST, 'st1', { allowBlobPublicAccess: false })]).status, 'pass');
});
test('storage-tls: TLS 1.0, unset, or plain HTTP fails; TLS 1.2 over HTTPS passes', () => {
  assert.equal(run('storage-tls', [row(ST, 'st1', { minimumTlsVersion: 'TLS1_0' })]).status, 'fail');
  assert.equal(run('storage-tls', [row(ST, 'st1', {})]).status, 'fail');
  assert.equal(run('storage-tls', [row(ST, 'st1', { minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: false })]).status, 'fail');
  assert.equal(run('storage-tls', [row(ST, 'st1', { minimumTlsVersion: 'TLS1_2', supportsHttpsTrafficOnly: true })]).status, 'pass');
});
test('sql-tls: 1.0, None or unset fails; 1.2 passes', () => {
  for (const v of ['1.0', 'None', undefined]) assert.equal(run('sql-tls', [row(SQL, 'sql1', { minimalTlsVersion: v })]).status, 'fail', String(v));
  assert.equal(run('sql-tls', [row(SQL, 'sql1', { minimalTlsVersion: '1.2' })]).status, 'pass');
});

const AKS = 'Microsoft.ContainerService/managedClusters';
test('aks-api: public API with no IP ranges fails; private or ranged passes', () => {
  assert.equal(run('aks-api', [row(AKS, 'aks1', {})]).status, 'fail');
  assert.equal(run('aks-api', [row(AKS, 'aks1', { apiServerAccessProfile: { authorizedIPRanges: ['203.0.113.0/24'] } })]).status, 'pass');
  assert.equal(run('aks-api', [row(AKS, 'aks1', { apiServerAccessProfile: { enablePrivateCluster: true } })]).status, 'pass');
});

const AI = 'Microsoft.CognitiveServices/accounts';
test('ai-local-auth: keys accepted (false or unset) fails, disabled passes', () => {
  assert.equal(run('ai-local-auth', [row(AI, 'oai1', { disableLocalAuth: false }, { kind: 'OpenAI' })]).status, 'fail');
  assert.equal(run('ai-local-auth', [row(AI, 'ais1', {}, { kind: 'AIServices' })]).status, 'fail');
  assert.equal(run('ai-local-auth', [row(AI, 'oai1', { disableLocalAuth: true }, { kind: 'OpenAI' })]).status, 'pass');
});

const SITE = 'Microsoft.Web/sites';
test('web-https: function or web app accepting HTTP fails, HTTPS only passes', () => {
  assert.equal(run('web-https', [row(SITE, 'fn1', { httpsOnly: false }, { kind: 'functionapp,linux' })]).status, 'fail');
  assert.equal(run('web-https', [row(SITE, 'web1', {}, { kind: 'app' })]).status, 'fail');
  assert.equal(run('web-https', [row(SITE, 'fn1', { httpsOnly: true }, { kind: 'functionapp,linux' })]).status, 'pass');
});

test('ca-zone and pg-ha: missing resilience is review (prod-only need), never fail', () => {
  assert.equal(run('ca-zone', [appEnv({ zoneRedundant: false }), app('web-front', { template: { scale: { minReplicas: 1 } } })]).status, 'review');
  assert.equal(run('ca-zone', [appEnv({ zoneRedundant: true }), app('web-front', { template: { scale: { minReplicas: 2 } } })]).status, 'pass');
  assert.equal(run('pg-ha', [row(PG, 'pg1', { highAvailability: { mode: 'Disabled' }, backup: { geoRedundantBackup: 'Disabled' } })]).status, 'review');
  assert.equal(run('pg-ha', [row(PG, 'pg1', { highAvailability: { mode: 'ZoneRedundant' }, backup: { geoRedundantBackup: 'Enabled' } })]).status, 'pass');
});

// ---------- Front Door WAF, DDoS, Key Vault purge protection ----------
const FD = 'Microsoft.Cdn/profiles';
const WAF = 'Microsoft.Network/frontDoorWebApplicationFirewallPolicies';
const frontDoor = () => row(FD, 'fd1', {}, { sku: { name: 'Premium_AzureFrontDoor' } });
const waf = (settings, ruleSets = 1) => row(WAF, 'waf1', {
  policySettings: { enabledState: 'Enabled', mode: 'Prevention', ...settings },
  managedRules: { managedRuleSets: Array(ruleSets).fill({ ruleSetType: 'Microsoft_DefaultRuleSet' }) },
  securityPolicyLinks: [{ id: idOf(FD, 'fd1') + '/securityPolicies/sp1' }] });

test('fd-waf: Front Door with no WAF, detection mode, or no managed rules fails', () => {
  assert.equal(run('fd-waf', [frontDoor()]).status, 'fail');
  assert.equal(run('fd-waf', [frontDoor(), waf({ mode: 'Detection' })]).status, 'fail');
  assert.equal(run('fd-waf', [frontDoor(), waf({}, 0)]).status, 'fail');
  assert.equal(run('fd-waf', [frontDoor(), waf({ enabledState: 'Disabled' })]).status, 'fail');
});
test('fd-waf: enabled managed WAF in prevention mode passes; plain CDN profile is not a Front Door', () => {
  assert.equal(run('fd-waf', [frontDoor(), waf({})]).status, 'pass');
  assert.equal(run('fd-waf', [row(FD, 'cdn1', {}, { sku: { name: 'Standard_Microsoft' } })]).status, 'na');
});

const VNET = 'Microsoft.Network/virtualNetworks';
test('vnet-ddos: no plan is review, never fail; plan on passes', () => {
  assert.equal(run('vnet-ddos', [row(VNET, 'v1', { enableDdosProtection: false })]).status, 'review');
  assert.equal(run('vnet-ddos', [row(VNET, 'v1', { enableDdosProtection: true })]).status, 'pass');
});
test('kv-purge: no purge protection is review; on passes', () => {
  assert.equal(run('kv-purge', [row(KV, 'kv1', { enableSoftDelete: true })]).status, 'review');
  assert.equal(run('kv-purge', [row(KV, 'kv1', { enablePurgeProtection: true })]).status, 'pass');
});

// ---------- Deletion protection and Postgres sizing (dbsettings.js) ----------
const lock = (scope, level = 'CanNotDelete') => ({ id: `${scope}/providers/Microsoft.Authorization/locks/lock1`, name: 'lock1', properties: { level } });

test('rg-lock: lock on the group passes; only resource-level locks or none is review', () => {
  assert.equal(runDb('rg-lock', { locks: { [RG]: { value: [lock(rgScope)] } } }).status, 'pass');
  assert.equal(runDb('rg-lock', { locks: { [RG]: { value: [lock(idOf(ST, 'st1'))] } } }).status, 'review');
  assert.equal(runDb('rg-lock', {}).status, 'review');
});
test('rg-lock: unreadable locks give error, not review or pass', () => {
  assert.equal(runDb('rg-lock', { locks: { [RG]: { error: 'HTTP 403' } } }).status, 'error');
});

const stFacts = (blob, kind = 'StorageV2') => ({ r: row(ST, 'st1', {}, { kind }), metrics: {}, blob });
const retention = (on) => ({ enabled: on, days: 7 });
test('storage-soft-delete: both on passes, one off is review, unreadable is error', () => {
  const both = { properties: { deleteRetentionPolicy: retention(true), containerDeleteRetentionPolicy: retention(true) } };
  const blobOnly = { properties: { deleteRetentionPolicy: retention(true) } };
  assert.equal(runDb('storage-soft-delete', { storages: [stFacts(both)] }).status, 'pass');
  assert.equal(runDb('storage-soft-delete', { storages: [stFacts(blobOnly)] }).status, 'review');
  assert.equal(runDb('storage-soft-delete', { storages: [stFacts({ error: 'HTTP 403' })] }).status, 'error');
  assert.equal(runDb('storage-soft-delete', { storages: [stFacts({ error: 'HTTP 404' }, 'FileStorage')] }).status, 'pass');
});

test('pg-reduce: always review with CPU figures, error item when metrics fail', () => {
  const pg = (metrics) => ({ r: row(PG, 'pg1', { storage: { storageSizeGB: 32 } }, { sku: { tier: 'Burstable', name: 'Standard_B1ms' } }), metrics });
  const r = runDb('pg-reduce', { pgs: [pg({ cpu_percent: { max: 12, avg: 3 }, storage_percent: { max: 40, avg: 30 } })] });
  assert.equal(r.status, 'review');
  assert.match(r.answer, /1 never above 20% CPU/);
  assert.equal(runDb('pg-reduce', { pgs: [pg({ error: 'HTTP 403' })] }).items[0].error, true);
});

// ---------- Database settings (dbsettings.js) ----------
const sqlDb = (extra) => ({ r: { id: `${idOf(SQL, 'srv1')}/databases/db1`, name: 'db1', resourceGroup: RG, sku: { tier: 'GeneralPurpose' } }, ...extra });
const pgFacts = (config, extra = {}) => ({ r: row(PG, 'pg1'), diag: { value: [] },
  config: Object.fromEntries(Object.entries(config).map(([k, v]) => [k, { properties: { value: v } }])), ...extra });

test('db-encryption: SQL with TDE off fails', () => {
  assert.equal(runDb('db-encryption', { sqlDbs: [sqlDb({ tde: { properties: { state: 'Disabled' } } })] }).status, 'fail');
});
test('db-encryption: Postgres not requiring TLS fails', () => {
  assert.equal(runDb('db-encryption', { pgs: [pgFacts({ require_secure_transport: 'off' })] }).status, 'fail');
});
test('db-encryption: TDE on and TLS required passes', () => {
  const r = runDb('db-encryption', { sqlDbs: [sqlDb({ tde: { properties: { state: 'Enabled' } } })], pgs: [pgFacts({ require_secure_transport: 'ON' })] });
  assert.equal(r.status, 'pass');
});
test('db-encryption: unreadable TDE gives error, not pass', () => {
  assert.equal(runDb('db-encryption', { sqlDbs: [sqlDb({ tde: { error: '403' } })] }).status, 'error');
});

// db-audit is Medium, but its rule was corrected once already: lock it in.
const audit = (state, toMonitor) => ({ properties: { state, isAzureMonitorTargetEnabled: toMonitor } });
const diagOn = { value: [{ properties: { workspaceId: 'ws', logs: [{ enabled: true }] } }] };

test('db-audit: server auditing to Azure Monitor covers the database (no own diag needed)', () => {
  const r = runDb('db-audit', { sqlDbs: [sqlDb({ serverAudit: audit('Enabled', true), dbAudit: audit('Disabled'), diag: { value: [] } })] });
  assert.equal(r.status, 'pass');
});
test('db-audit: auditing on with no destination does not count', () => {
  const r = runDb('db-audit', { sqlDbs: [sqlDb({ serverAudit: audit('Enabled', false), dbAudit: audit('Disabled'), diag: { value: [] } })] });
  assert.equal(r.status, 'fail');
});
test('db-audit: only a diagnostic setting is review', () => {
  const r = runDb('db-audit', { sqlDbs: [sqlDb({ serverAudit: audit('Disabled'), dbAudit: audit('Disabled'), diag: diagOn })] });
  assert.equal(r.status, 'review');
});
test('db-audit: Postgres needs pgaudit logging and a diagnostic setting', () => {
  const both = runDb('db-audit', { pgs: [pgFacts({ shared_preload_libraries: 'pg_cron,pgaudit', 'pgaudit.log': 'ddl' }, { diag: diagOn })] });
  assert.equal(both.status, 'pass');
  const logsNothing = runDb('db-audit', { pgs: [pgFacts({ shared_preload_libraries: 'pgaudit', 'pgaudit.log': 'none' }, { diag: diagOn })] });
  assert.equal(logsNothing.status, 'review');
});

// ---------- Guards ----------
test('every check answers an empty environment without crashing', () => {
  const all = [...runChecks([], envs, { sub: SUB, roles: [] }), ...runDbChecks(emptyFacts(), envs)];
  for (const c of all) assert.notEqual(c.results.dev.status, 'error', `${c.id}: ${c.results.dev.answer}`);
});

// The Excel export merges consecutive rows of one category; a category split in two shows up twice.
test('every category forms one block in the audit order (as server.js builds it)', () => {
  const rows = orderByBlock(placeRows(runChecks([], envs, { sub: SUB }), pendingRows(envs)));
  const runs = [];
  for (const c of rows) { const k = c.parameter + ' / ' + c.category; if (runs[runs.length - 1] !== k) runs.push(k); }
  assert.deepEqual(runs.filter((k, i) => runs.indexOf(k) !== i), []);
  assert.equal(rows.length, runChecks([], envs, { sub: SUB }).length + pendingRows(envs).length); // nothing lost
});

// Comments in the page are filed under the check id, so two checks sharing an id would share a comment.
test('every check id is unique', () => {
  const ids = [...runChecks([], envs, { sub: SUB }), ...runDbChecks(emptyFacts(), envs)].map((c) => c.id);
  assert.deepEqual(ids.filter((id, i) => ids.indexOf(id) !== i), []);
});

test('every High-severity check has a test in this file', () => {
  const high = [...runChecks([], envs, { sub: SUB }), ...runDbChecks(emptyFacts(), envs)]
    .filter((c) => c.severity === 'High').map((c) => c.id);
  assert.deepEqual(high.filter((id) => !tested.has(id)), []);
});
