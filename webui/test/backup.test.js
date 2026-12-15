const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createEncryptedArchive, decryptArchive, validateAndExtract } = require('../backup');

test('backup encryption round-trips and rejects tampering', async (t) => {
  process.env.BACKUP_PASSPHRASE = 'test-only-passphrase-with-32-characters';
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'omnivpn-backup-test-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const source = path.join(root, 'source');
  const extract = path.join(root, 'extract');
  const encrypted = path.join(root, 'backup.ovpnbackup');
  const archive = path.join(root, 'backup.tar.gz');
  fs.mkdirSync(path.join(source, 'data'), { recursive: true });
  fs.writeFileSync(path.join(source, 'manifest.json'), JSON.stringify({ version: 2, exportedAt: new Date().toISOString() }));
  fs.writeFileSync(path.join(source, 'data', 'users.json'), '{"users":{}}');

  await createEncryptedArchive(source, encrypted);
  await decryptArchive(encrypted, archive);
  await validateAndExtract(archive, extract);
  assert.equal(fs.readFileSync(path.join(extract, 'data', 'users.json'), 'utf8'), '{"users":{}}');

  const buffer = fs.readFileSync(encrypted);
  buffer[Math.floor(buffer.length / 2)] ^= 0xff;
  fs.writeFileSync(encrypted, buffer);
  await assert.rejects(() => decryptArchive(encrypted, path.join(root, 'tampered.tar.gz')), /authentication failed/i);
});

test('backups drop links and special files that restore would reject', () => {
  const { pruneUnsupportedEntries } = require('../backup');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'omnivpn-prune-'));
  try {
    fs.mkdirSync(path.join(dir, 'wireguard', 'wg_confs'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'wireguard', 'wg_confs', 'wg0.conf'), 'conf');
    fs.symlinkSync('/nonexistent/target', path.join(dir, 'wireguard', 'link'));
    assert.deepEqual(pruneUnsupportedEntries(dir), [path.join('wireguard', 'link')]);
    assert.ok(fs.existsSync(path.join(dir, 'wireguard', 'wg_confs', 'wg0.conf')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('backup copies file contents without copyfile, which needs CAP_FOWNER', () => {
  const { copyTree } = require('../backup');
  const src = fs.mkdtempSync(path.join(os.tmpdir(), 'omnivpn-tree-src-'));
  const dest = fs.mkdtempSync(path.join(os.tmpdir(), 'omnivpn-tree-dest-'));
  try {
    fs.mkdirSync(path.join(src, 'wg_confs'));
    fs.writeFileSync(path.join(src, '.donoteditthisfile'), 'marker');
    fs.writeFileSync(path.join(src, 'wg_confs', 'wg0.conf'), '[Interface]');
    fs.symlinkSync('/nonexistent/target', path.join(src, 'link'));
    copyTree(src, path.join(dest, 'wireguard'));
    assert.equal(fs.readFileSync(path.join(dest, 'wireguard', '.donoteditthisfile'), 'utf8'), 'marker');
    assert.equal(fs.readFileSync(path.join(dest, 'wireguard', 'wg_confs', 'wg0.conf'), 'utf8'), '[Interface]');
    assert.equal(fs.existsSync(path.join(dest, 'wireguard', 'link')), false);
  } finally {
    fs.rmSync(src, { recursive: true, force: true });
    fs.rmSync(dest, { recursive: true, force: true });
  }
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  assert.doesNotMatch(server, /fs\.cpSync|fs\.copyFileSync/);
});
