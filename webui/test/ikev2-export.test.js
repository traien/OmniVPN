const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { CLIENT_P12_EXPORT_SCRIPT, createExportPassword } = require('../ikev2-export');

const hasOpenssl = spawnSync('openssl', ['version']).status === 0;

function openssl(args, cwd) {
  const result = spawnSync('openssl', args, { cwd, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
}

// Builds an /etc/ipsec.d stand-in holding a client .p12 the way the IPsec image does:
// passwordless when VPN_PROTECT_CONFIG is off, IKEV2_CONFIG_PASSWORD-protected when on.
function fixture(configPassword) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'omnivpn-export-test-'));
  const ipsecDir = path.join(dir, 'ipsec.d');
  fs.mkdirSync(ipsecDir);
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-subj', '/CN=IKEv2 VPN CA', '-days', '2'], dir);
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'c.key', '-out', 'c.csr', '-subj', '/CN=alice'], dir);
  openssl(['x509', '-req', '-in', 'c.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'c.crt', '-days', '2'], dir);
  openssl(['pkcs12', '-export', '-inkey', 'c.key', '-in', 'c.crt', '-certfile', 'ca.crt', '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES',
    '-passout', `pass:${configPassword}`, '-out', path.join(ipsecDir, 'alice.p12')], dir);
  if (configPassword) fs.writeFileSync(path.join(ipsecDir, '.vpnconfig'), `IKEV2_CONFIG_PASSWORD='${configPassword}'\n`);
  const script = CLIENT_P12_EXPORT_SCRIPT.replaceAll('/etc/ipsec.d', ipsecDir);
  return { dir, run: (name, password) => spawnSync('sh', ['-c', script, 'omnivpn-p12-export', name, password], { encoding: 'utf8' }) };
}

for (const [mode, configPassword] of [['unprotected', ''], ['protected', 'Shared-Config-Pass1']]) {
  test(`client certificate re-exports with the embedded password (${mode} config)`, { skip: !hasOpenssl }, () => {
    const { dir, run } = fixture(configPassword);
    try {
      const password = createExportPassword();
      const result = run('alice', password);
      assert.equal(result.status, 0, result.stderr);
      fs.writeFileSync(path.join(dir, 'out.p12'), Buffer.from(result.stdout, 'base64'));
      const info = spawnSync('openssl', ['pkcs12', '-in', 'out.p12', '-passin', `pass:${password}`, '-info', '-noout'], { cwd: dir, encoding: 'utf8' });
      assert.equal(info.status, 0, info.stderr);
      assert.match(info.stderr + info.stdout, /pbeWithSHA1And3-KeyTripleDES-CBC/);
      const certs = spawnSync('openssl', ['pkcs12', '-in', 'out.p12', '-passin', `pass:${password}`, '-nokeys'], { cwd: dir, encoding: 'utf8' });
      assert.equal((certs.stdout.match(/BEGIN CERTIFICATE/g) || []).length, 2, 'client and CA certificates are both included');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('manual certificate exports without a password', { skip: !hasOpenssl }, () => {
  const { dir, run } = fixture('Shared-Config-Pass1');
  try {
    const result = run('alice', '');
    assert.equal(result.status, 0, result.stderr);
    fs.writeFileSync(path.join(dir, 'out.p12'), Buffer.from(result.stdout, 'base64'));
    const info = spawnSync('openssl', ['pkcs12', '-in', 'out.p12', '-passin', 'pass:', '-info', '-noout'], { cwd: dir, encoding: 'utf8' });
    assert.equal(info.status, 0, info.stderr);
    assert.match(info.stderr + info.stdout, /pbeWithSHA1And3-KeyTripleDES-CBC/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('certificate export fails clearly for unknown clients', { skip: !hasOpenssl }, () => {
  const { dir, run } = fixture('');
  try {
    const result = run('nobody', createExportPassword());
    assert.equal(result.status, 3);
    assert.match(result.stderr, /Client certificate not found/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('export passwords are safe to embed in PowerShell, batch and XML', () => {
  for (let i = 0; i < 50; i++) assert.match(createExportPassword(), /^[A-Za-z0-9_-]{24}$/);
});
