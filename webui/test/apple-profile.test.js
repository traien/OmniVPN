const assert = require('node:assert/strict');
const test = require('node:test');
const { prepareAppleProfile } = require('../apple-profile');

const certificate = '<key>PayloadType</key><string>com.apple.security.pkcs12</string><key>PayloadContent</key><data>UNCHANGED</data>';
const wrap = (body) => `<plist><dict><key>PayloadContent</key><array><dict>${body}</dict><dict><key>PayloadType</key><string>com.apple.vpn.managed</string></dict></array></dict></plist>`;

test('Apple certificate gets its import password without altering certificate or VPN payload', () => {
  const xml = wrap(certificate);
  const result = prepareAppleProfile(xml, 'a<&"\'$1');
  assert.ok(result.includes('<string>a&lt;&amp;&quot;&apos;$1</string>'));
  assert.equal(result.replace(/<key>Password<\/key>\n<string>.*?<\/string>\n/, ''), xml);
});

test('Apple certificate replaces stale passwords and supports unprotected certificates', () => {
  const result = prepareAppleProfile(wrap(`${certificate}<key>Password</key><string>old</string>`), 'new');
  assert.ok(result.includes('<key>Password</key>\n<string>new</string>'));
  assert.ok(!result.includes('<string>old</string>'));
  assert.ok(prepareAppleProfile(wrap(certificate), '').includes('<string></string>'));
});

test('Apple certificate retains its bundled password when no shared password is configured', () => {
  const xml = wrap(`${certificate}<key>Password</key><string>bundled</string>`);
  assert.equal(prepareAppleProfile(xml, ''), xml);
});

test('unsupported Apple profiles fail instead of downloading a misleading certificate password', () => {
  assert.throws(() => prepareAppleProfile('<plist><dict></dict></plist>', 'secret'));
  assert.throws(() => prepareAppleProfile(wrap(`${certificate}<key>Password</key><data>bad</data>`), 'secret'));
});
