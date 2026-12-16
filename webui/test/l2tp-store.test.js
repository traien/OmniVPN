const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const store = require('../l2tp-store');

// What the IPsec container's run.sh writes on every start: only VPN_USER.
const CONTAINER_LINE = '"vpnadmin" l2tpd "ContainerPass1" *';

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'omnivpn-l2tp-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('stores, lists and forgets L2TP passwords with private file permissions', (t) => {
  const dir = tempDir(t);
  assert.deepEqual(store.load(dir), {});
  store.setPassword(dir, 'sara_phone', 'Abc-123_xyz');
  store.setPassword(dir, 'omar', 'Pass$with!symbols');
  assert.deepEqual(store.load(dir), { sara_phone: 'Abc-123_xyz', omar: 'Pass$with!symbols' });
  assert.equal(fs.statSync(path.join(dir, 'l2tp.json')).mode & 0o777, 0o600);
  store.removePassword(dir, 'omar');
  assert.deepEqual(store.load(dir), { sara_phone: 'Abc-123_xyz' });
  assert.throws(() => store.setPassword(dir, 'bad name', 'x'));
  assert.throws(() => store.setPassword(dir, 'ok', 'has"quote'));
});

test('reads only client lines from chap-secrets and finds what a restart dropped', () => {
  const chap = `${CONTAINER_LINE}\n"sara" * "OldPass1" *\n# comment\n`;
  assert.deepEqual(store.parseChapSecrets(chap), { sara: 'OldPass1' });
  const entries = { sara: 'NewPass1', omar: 'OmarPass1' };
  assert.deepEqual(store.missingEntries(entries, chap), [['sara', 'NewPass1'], ['omar', 'OmarPass1']]);
  assert.deepEqual(store.missingEntries({ sara: 'OldPass1' }, chap), []);
});

test('imports existing chap-secrets logins without overriding stored ones', (t) => {
  const dir = tempDir(t);
  store.setPassword(dir, 'sara', 'StoredPass1');
  const added = store.mergeFromChapSecrets(dir, `${CONTAINER_LINE}\n"sara" * "OtherPass1" *\n"omar" * "OmarPass1" *\n`);
  assert.deepEqual(added, ['omar']);
  assert.deepEqual(store.load(dir), { sara: 'StoredPass1', omar: 'OmarPass1' });
});

test('the sync script restores dropped clients and keeps the container line', (t) => {
  const dir = tempDir(t);
  const chapFile = path.join(dir, 'chap-secrets');
  fs.writeFileSync(chapFile, `${CONTAINER_LINE}\n"sara" * "OldPass1" *\n"keep" * "KeepPass1" *\n`);
  const script = store.CHAP_SYNC_SCRIPT.replace('file=/etc/ppp/chap-secrets', `file='${chapFile}'`);
  execFileSync('sh', ['-c', script, 'omnivpn-l2tp-sync', 'sara', 'NewPass1', 'omar', 'Om$ar\'Pass']);
  const lines = fs.readFileSync(chapFile, 'utf8').trim().split('\n');
  assert.deepEqual(lines, [
    CONTAINER_LINE,
    '"keep" * "KeepPass1" *',
    '"sara" * "NewPass1" *',
    '"omar" * "Om$ar\'Pass" *'
  ]);
  assert.equal(fs.statSync(chapFile).mode & 0o777, 0o600);
});

test('server keeps L2TP logins across restarts, backs them up and reloads after import', () => {
  const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  assert.match(server, /l2tpStore\.setPassword\(DATA_DIR, username, vpnPass\)/);
  assert.match(server, /l2tpStore\.removePassword\(DATA_DIR, username\);\n\s+const removePpp/);
  assert.match(server, /setInterval\(tick, L2TP_RECONCILE_INTERVAL_MS\)/);
  assert.match(server, /copyFileContents\(l2tpDb, path\.join\(tmpDir, 'data', 'l2tp\.json'\)\)/);
  assert.match(server, /l2tpStore\.mergeFromChapSecrets\(DATA_DIR, fs\.readFileSync\(backupChap, 'utf8'\)\)/);
  assert.match(server, /res\.on\('finish'[\s\S]{0,200}process\.exit\(0\)/);
});
