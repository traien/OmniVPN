const fs = require('fs');
const path = require('path');

// The IPsec container rewrites /etc/ppp/chap-secrets from its environment on every
// start, keeping only VPN_USER. Per-client L2TP passwords are therefore kept here,
// in the dashboard's data directory (part of every backup), and written back into
// chap-secrets whenever they are missing.

const NAME_PATTERN = /^[a-zA-Z0-9_-]{1,64}$/;
// Same rule as client creation: no line breaks, NUL, double quotes or backslashes.
const PASSWORD_PATTERN = /^[^\r\n\0"\\]{1,128}$/;

// Lines the dashboard writes: "name" * "password" *
// The container's own VPN_USER line uses "l2tpd" as the server and is left alone.
const CLIENT_LINE = /^"([^"]+)"\s+\*\s+"([^"]*)"\s+\*\s*$/;

// Replaces the lines of the given clients and appends their current passwords.
// Arguments: name password [name password ...]. Values are passed as positional
// arguments, never interpolated into the script.
const CHAP_SYNC_SCRIPT = [
  'set -eu',
  'file=/etc/ppp/chap-secrets',
  'tmp="$(mktemp)"',
  'cat "$file" 2>/dev/null > "$tmp" || true',
  'for_append="$(mktemp)"',
  'while [ "$#" -ge 2 ]; do',
  '  next="$(mktemp)"',
  '  awk -v user="$1" \'$1 != "\\"" user "\\"" { print }\' "$tmp" > "$next"',
  '  mv "$next" "$tmp"',
  '  printf \'"%s" * "%s" *\\n\' "$1" "$2" >> "$for_append"',
  '  shift 2',
  'done',
  'cat "$for_append" >> "$tmp"',
  'cat "$tmp" > "$file"',
  'chmod 600 "$file"',
  'rm -f "$tmp" "$for_append"'
].join('\n');

function storePath(dataDir) {
  return path.join(dataDir, 'l2tp.json');
}

function isValidEntry(name, password) {
  return NAME_PATTERN.test(name) && typeof password === 'string' && PASSWORD_PATTERN.test(password);
}

function load(dataDir) {
  const file = storePath(dataDir);
  if (!fs.existsSync(file)) return {};
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  const entries = {};
  for (const [name, password] of Object.entries(parsed.passwords || {})) {
    if (isValidEntry(name, password)) entries[name] = password;
  }
  return entries;
}

function save(dataDir, entries) {
  fs.mkdirSync(dataDir, { recursive: true });
  const file = storePath(dataDir);
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ version: 1, passwords: entries }, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function setPassword(dataDir, name, password) {
  if (!isValidEntry(name, password)) throw new Error('Invalid L2TP client name or password.');
  const entries = load(dataDir);
  entries[name] = password;
  save(dataDir, entries);
}

function removePassword(dataDir, name) {
  const entries = load(dataDir);
  if (!(name in entries)) return;
  delete entries[name];
  save(dataDir, entries);
}

function parseChapSecrets(text) {
  const entries = {};
  for (const line of String(text || '').split('\n')) {
    const match = line.trim().match(CLIENT_LINE);
    if (match && isValidEntry(match[1], match[2])) entries[match[1]] = match[2];
  }
  return entries;
}

// Adds clients found in a chap-secrets file that the store does not know yet.
// Used once at startup (installs from before the store existed) and on import of
// older backups, whose L2TP passwords exist only in chap-secrets.
function mergeFromChapSecrets(dataDir, text) {
  const entries = load(dataDir);
  const added = [];
  for (const [name, password] of Object.entries(parseChapSecrets(text))) {
    if (!(name in entries)) {
      entries[name] = password;
      added.push(name);
    }
  }
  if (added.length) save(dataDir, entries);
  return added;
}

// Clients whose line is missing from chap-secrets or carries another password.
function missingEntries(entries, chapText) {
  const present = parseChapSecrets(chapText);
  return Object.entries(entries).filter(([name, password]) => present[name] !== password);
}

module.exports = {
  CHAP_SYNC_SCRIPT,
  load,
  mergeFromChapSecrets,
  missingEntries,
  parseChapSecrets,
  removePassword,
  setPassword
};
