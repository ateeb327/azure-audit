// Tests for the network map data (topology.js), on fake data. Run: node --test

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildTopology } = require('../topology');

const SUB = '00000000-0000-0000-0000-000000000000', RG = 'rg-test';
const base = `/subscriptions/${SUB}/resourceGroups/${RG}/providers`;
const idOf = (type, name) => `${base}/${type}/${name}`;
const row = (type, name, properties = {}, extra = {}) => ({ id: idOf(type, name), name, type: type.toLowerCase(), resourceGroup: RG, properties, ...extra });

const VNET = 'Microsoft.Network/virtualNetworks', NSG = 'Microsoft.Network/networkSecurityGroups', NIC = 'Microsoft.Network/networkInterfaces';
const PIP = 'Microsoft.Network/publicIPAddresses', VM = 'Microsoft.Compute/virtualMachines', PE = 'Microsoft.Network/privateEndpoints';
const ST = 'Microsoft.Storage/storageAccounts', KV = 'Microsoft.KeyVault/vaults', ENV = 'Microsoft.App/managedEnvironments', APP = 'Microsoft.App/containerApps';
const subnetId = (s) => idOf(VNET, 'v1') + '/subnets/' + s;
const rule = (src) => ({ name: 'ssh', properties: { direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: src, destinationPortRange: '22' } });

// One group: a VM with a public IP behind an NSG, a private endpoint to a storage account, a Container Apps environment.
function world({ source = '*', withNsg = true, backendPublic = true } = {}) {
  const nsg = row(NSG, 'nsg-vm', { securityRules: [rule(source)] });
  const nicId = idOf(NIC, 'nic-vm');
  const vnet = row(VNET, 'v1', { addressSpace: { addressPrefixes: ['10.0.0.0/16'] }, subnets: [
    { id: subnetId('vm'), name: 'vm', properties: { addressPrefix: '10.0.1.0/24', ...(withNsg ? { networkSecurityGroup: { id: nsg.id } } : {}),
      ipConfigurations: [{ id: nicId + '/ipConfigurations/ip1' }] } },
    { id: subnetId('pe'), name: 'pe', properties: { addressPrefix: '10.0.2.0/24', networkSecurityGroup: { id: nsg.id }, privateEndpoints: [{ id: idOf(PE, 'pe-st') }] } },
    { id: subnetId('apps'), name: 'apps', properties: { addressPrefix: '10.0.4.0/23', networkSecurityGroup: { id: nsg.id } } },
    { id: subnetId('bare'), name: 'bare', properties: { addressPrefix: '10.0.9.0/24' } },
  ] });
  const nic = row(NIC, 'nic-vm', { virtualMachine: { id: idOf(VM, 'jump1') }, ipConfigurations: [{ properties: { subnet: { id: subnetId('vm') }, publicIPAddress: { id: idOf(PIP, 'pip-vm') } } }] });
  const vm = row(VM, 'jump1', { networkProfile: { networkInterfaces: [{ id: nicId }] } });
  const pip = row(PIP, 'pip-vm', { ipAddress: '203.0.113.5', ipConfiguration: { id: nicId + '/ipConfigurations/ip1' } });
  const pe = row(PE, 'pe-st', { privateLinkServiceConnections: [{ properties: { privateLinkServiceId: idOf(ST, 'st1'), groupIds: ['blob'] } }] });
  const st = row(ST, 'st1', { publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Allow' } });
  const kv = row(KV, 'kv1', { publicNetworkAccess: 'Enabled', networkAcls: { defaultAction: 'Deny', ipRules: [{}] } });
  const env = row(ENV, 'cae1', { vnetConfiguration: { infrastructureSubnetId: subnetId('apps'), internal: false } });
  const app = row(APP, 'orders-api', { managedEnvironmentId: env.id, configuration: { ingress: { external: backendPublic } } });
  return buildTopology([nsg, vnet, nic, vm, pip, pe, st, kv, env, app], [{ key: 'dev', rg: RG }]).dev;
}
const item = (t, kind) => t.vnets[0].subnets.flatMap((s) => s.items).find((i) => i.kind === kind);

test('VM with a public IP and an NSG rule open to any source is red, and so is its public IP', () => {
  const t = world();
  assert.equal(item(t, 'vm').exposure, 'red');
  assert.match(item(t, 'vm').why, /rule ssh allows port 22 from \*/);
  assert.equal(t.internet[0].exposure, 'red');
  assert.equal(t.internet[0].target, idOf(VM, 'jump1').toLowerCase());
});

test('VM with a public IP but NSG limited to a private range is amber', () => {
  assert.equal(item(world({ source: '10.0.0.0/8' }), 'vm').exposure, 'amber');
});

test('VM with a public IP and no NSG anywhere is red', () => {
  assert.deepEqual(buildTopology([], []), {});
  const noNsg = world({ withNsg: false });
  assert.equal(item(noNsg, 'vm').exposure, 'red');
  assert.match(item(noNsg, 'vm').why, /no NSG/);
});

test('private endpoint sits in its subnet and points at its target; the target stays in the PaaS column', () => {
  const t = world();
  const pe = item(t, 'pe');
  assert.equal(pe.target, idOf(ST, 'st1').toLowerCase());
  assert.equal(pe.label, '→ st1');
  assert.ok(t.paas.some((p) => p.name === 'st1'));
});

test('PaaS: open storage is red, firewalled key vault is amber', () => {
  const t = world();
  assert.equal(t.paas.find((p) => p.name === 'st1').exposure, 'red');
  assert.equal(t.paas.find((p) => p.name === 'kv1').exposure, 'amber');
});

test('Container Apps environment sits in its subnet; a public backend app makes it red, else grey', () => {
  assert.equal(item(world(), 'appenv').exposure, 'red');
  assert.equal(item(world({ backendPublic: false }), 'appenv').exposure, 'grey');
  assert.ok(!world().paas.some((p) => p.kind === 'appenv'));
});

test('subnet without NSG is marked, NSG open rules are listed', () => {
  const s = world().vnets[0].subnets;
  assert.equal(s.find((x) => x.name === 'bare').noNsg, true);
  assert.equal(s.find((x) => x.name === 'vm').nsg.open.length, 1);
});
