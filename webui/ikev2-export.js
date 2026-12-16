const crypto = require('crypto');
const { runDockerExec } = require('./command');

// -----------------------------------------------------------------------------
// IKEv2 client certificate export
// -----------------------------------------------------------------------------
// The IPsec image writes /etc/ipsec.d/<client>.p12 without a password when
// VPN_PROTECT_CONFIG is off, and with IKEV2_CONFIG_PASSWORD (stored in
// .vpnconfig) when it is on. Every downloadable profile re-exports that identity
// with a password we choose and embed, so no device ever asks for one and the
// download works in both modes. PBE-SHA1-3DES with a SHA1 MAC is the format
// Windows, macOS, iOS and Android all import.
const CLIENT_P12_EXPORT_SCRIPT = [
  'set -eu',
  'umask 077',
  'if [ -r /etc/ipsec.d/.vpnconfig ]; then . /etc/ipsec.d/.vpnconfig; fi',
  'src="/etc/ipsec.d/$1.p12"',
  'if [ ! -r "$src" ]; then echo "Client certificate not found." >&2; exit 3; fi',
  'dir="$(mktemp -d /tmp/omnivpn-p12-XXXXXX)"',
  'trap \'rm -rf "$dir"\' EXIT',
  'OMNIVPN_P12_IN="${IKEV2_CONFIG_PASSWORD:-}"',
  'OMNIVPN_P12_OUT="$2"',
  'export OMNIVPN_P12_IN OMNIVPN_P12_OUT',
  'openssl pkcs12 -in "$src" -passin env:OMNIVPN_P12_IN -nodes -out "$dir/bundle.pem" >/dev/null 2>&1 ||',
  '  openssl pkcs12 -legacy -in "$src" -passin env:OMNIVPN_P12_IN -nodes -out "$dir/bundle.pem" >/dev/null',
  'openssl pkcs12 -export -in "$dir/bundle.pem" -name "$1" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -passout env:OMNIVPN_P12_OUT -out "$dir/client.p12" >/dev/null',
  'base64 < "$dir/client.p12" | tr -d "\\n"'
].join('\n');

function createExportPassword() {
  return crypto.randomBytes(18).toString('base64url');
}

async function exportClientP12(username, password) {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(username)) throw new Error('Invalid client name.');
  // An empty password is allowed: the manual .p12 download is passwordless, so the
  // Windows import wizard and Linux clients accept it with the field left empty.
  if (typeof password !== 'string' || (password !== '' && !/^[A-Za-z0-9_-]{6,128}$/.test(password))) {
    throw new Error('Unsupported certificate export password.');
  }
  const result = await runDockerExec(
    ['sh', '-c', CLIENT_P12_EXPORT_SCRIPT, 'omnivpn-p12-export', username, password],
    { timeout: 30_000, maxBuffer: 8 * 1024 * 1024 }
  );
  if (!result.success || !/^[A-Za-z0-9+/=]+$/.test(result.output)) {
    throw new Error(result.error || 'Client certificate export failed.');
  }
  return result.output;
}

module.exports = { CLIENT_P12_EXPORT_SCRIPT, createExportPassword, exportClientP12 };
