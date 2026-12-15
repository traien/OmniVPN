const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

test('dashboard retains the original control-panel design and required hooks', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.match(html, /VPN Control Panel/);
  assert.match(html, /cdn\.tailwindcss\.com/);
  assert.match(html, /id="modal-guide"/);
  assert.match(html, /id="guide-btn-win-zip"/);
  assert.match(html, /id="guide-btn-apple"/);
  assert.match(html, /id="guide-btn-android"/);
  assert.match(html, /id="guide-btn-p12"/);
  assert.match(html, /play\.google\.com\/store\/apps\/details\?id=org\.strongswan\.android/);
  assert.match(html, /play\.google\.com\/store\/apps\/details\?id=com\.wireguard\.android/);
  assert.match(html, /play\.google\.com\/store\/apps\/details\?id=com\.github\.shadowsocks/);
  assert.match(app, /function downloadClientArtifact/);
  assert.doesNotMatch(app, /function buildWireGuardConfig/);
  assert.doesNotMatch(app, /function buildShadowsocksUri/);
  assert.match(app, /api\/users\/\$\{encodeURIComponent\(username\)\}\/configs/);
  assert.match(app, /width: 512,[\s\S]*height: 512/);
  assert.match(app, /correctLevel: QRCode\.CorrectLevel\.L/);
  assert.match(app, /value\.replace\(\/\\r\\n\/g, '\\n'\)\.trim\(\)/);
  assert.match(html, /id="guide-btn-wireguard"/);
  assert.match(html, /id="guide-android-password"/);
  assert.match(app, /androidCertificatePassword/);
  assert.doesNotMatch(app, /api\/secrets\/ikev2-config-password/);
  assert.doesNotMatch(html, /id="new-password"/);
  assert.doesNotMatch(app, /window\.prompt\('Copy the generated L2TP password/);
  assert.match(html, /id="guide-l2tp-password"/);
  assert.match(app, /body: JSON\.stringify\(\{ username \}\)/);
  assert.doesNotMatch(html, /id="tab-logs"|id="tab-logs-m"/);
});

test('dashboard fills the server address and fetches the PSK only on demand', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.doesNotMatch(html, /37\.27\.11\.96/);
  assert.doesNotMatch(app, /37\.27\.11\.96/);
  assert.match(html, /id="footer-ip"/);
  assert.match(app, /getElementById\('footer-ip'\)\.textContent = data\.serverIp/);
  assert.match(app, /fetch\('\/api\/secrets\/ipsec-psk'\)/);
  assert.doesNotMatch(app, /statusData\.psk/);
});

test('toasts are dismissible and copying works without the async clipboard API', () => {
  const app = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.match(app, /toast-close/);
  assert.match(app, /type === 'error' \? 9000 : 4500/);
  assert.match(app, /document\.execCommand\('copy'\)/);
  assert.doesNotMatch(app, /innerHTML = `<span>\$\{icon\}/);
});

test('dialogs close with Esc, the help and icon are wired, and import accepts Export files', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  assert.match(app, /event\.key !== 'Escape'/);
  assert.match(html, /id="modal-help"/);
  assert.match(html, /onclick="openModal\('modal-help'\)"/);
  assert.match(html, /rel="icon" type="image\/svg\+xml" href="icon\.svg"/);
  assert.match(html, /rel="apple-touch-icon" href="apple-touch-icon\.png"/);
  for (const file of ['icon.svg', 'favicon-32.png', 'apple-touch-icon.png']) {
    assert.ok(fs.existsSync(path.join(__dirname, '..', 'public', file)), file);
  }
  assert.match(html, /accept="\.ovpnbackup"/);
  assert.match(html, /id="guide-btn-ios"/);
  assert.match(app, /\['guide-btn-ios', 'mobileconfig'\]/);
  assert.match(html, /apps\.apple\.com\/app\/wireguard\/id1451685025/);
  assert.match(html, /play\.google\.com\/store\/apps\/details\?id=app\.hiddify\.com/);
});
