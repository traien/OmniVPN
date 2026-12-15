const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { ensureRealityInbound, realityPublicKey } = require('../protocols');

test('REALITY inbound is added once with a valid X25519 key pair and short id', () => {
  const conf = { inbounds: [{ port: 8388, protocol: 'shadowsocks', settings: { clients: [] } }] };
  const inbound = ensureRealityInbound(conf);
  assert.equal(conf.inbounds.length, 2);
  assert.equal(conf.inbounds[0].protocol, 'shadowsocks', 'Shadowsocks stays the first inbound');
  assert.equal(inbound.protocol, 'vless');
  assert.equal(inbound.port, 8443);
  assert.equal(inbound.settings.decryption, 'none');
  const reality = inbound.streamSettings.realitySettings;
  assert.equal(inbound.streamSettings.security, 'reality');
  assert.equal(reality.target, 'www.samsung.com:443');
  assert.deepEqual(reality.serverNames, ['www.samsung.com']);
  assert.equal(reality.minClientVer, '1.8.0', 'sing-box based apps are admitted');
  assert.match(reality.privateKey, /^[A-Za-z0-9_-]{43}$/);
  assert.match(reality.shortIds[0], /^[0-9a-f]{16}$/);

  const again = ensureRealityInbound(conf);
  assert.equal(conf.inbounds.length, 2);
  assert.equal(again.streamSettings.realitySettings.privateKey, reality.privateKey, 'server keys are kept across syncs');
});

test('REALITY public key is derived from the stored private key', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const d = privateKey.export({ format: 'jwk' }).d;
  assert.equal(realityPublicKey(d), publicKey.export({ format: 'jwk' }).x);
  assert.throws(() => realityPublicKey('short'));
});

test('every client gets a VLESS id and a complete REALITY link', () => {
  const protocols = fs.readFileSync(path.join(__dirname, '..', 'protocols.js'), 'utf8');
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  const compose = fs.readFileSync(path.join(__dirname, '..', '..', 'docker-compose.yml'), 'utf8');
  assert.match(protocols, /u\.vlessId = crypto\.randomUUID\(\)/);
  assert.match(protocols, /vlessClients\.push\(\{ id: u\.vlessId, flow: REALITY_FLOW, email: name \}\)/);
  assert.match(server, /vless:\/\/\$\{user\.vlessId\}@\$\{SERVER_IP\}:\$\{REALITY_PUBLIC_PORT\}/);
  for (const key of ['encryption', 'flow', 'security', 'sni', 'fp', 'pbk', 'sid', 'type']) {
    assert.match(server, new RegExp(`\\b${key}: `));
  }
  assert.match(compose, /"\$\{REALITY_PORT:-8443\}:8443\/tcp"/);
});
