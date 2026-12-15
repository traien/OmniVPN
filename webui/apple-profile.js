// Prepares the IPsec-generated .mobileconfig for download. When p12Base64 is
// given, the client identity is replaced with a freshly exported PKCS12 whose
// password is embedded below, so macOS and iOS install it without prompting.
function prepareAppleProfile(xml, password, p12Base64) {
  const escapeXml = (value) => value.replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'
  })[char]);
  if (p12Base64 !== undefined && (!/^[A-Za-z0-9+/=]+$/.test(p12Base64) || !password)) {
    throw new Error('A replacement Apple certificate needs base64 data and its password');
  }
  let certificates = 0;
  const result = xml.replace(/<dict>(?:(?!<\/?dict>)[\s\S])*<\/dict>/g, (original) => {
    if (!/<key>PayloadType<\/key>\s*<string>com\.apple\.security\.pkcs12<\/string>/.test(original)) return original;
    certificates++;
    let payload = original;
    if (p12Base64 !== undefined) {
      const contentPattern = /<key>PayloadContent<\/key>\s*<data>[\s\S]*?<\/data>/;
      if (!contentPattern.test(payload)) throw new Error('Unsupported Apple certificate content field');
      const wrapped = p12Base64.match(/.{1,52}/g).join('\n');
      payload = payload.replace(contentPattern, () => `<key>PayloadContent</key>\n<data>\n${wrapped}\n</data>`);
    }
    const passwordEntry = `<key>Password</key>\n<string>${escapeXml(password)}</string>`;
    if (/<key>Password<\/key>/.test(payload)) {
      if (!/<key>Password<\/key>\s*<string>[\s\S]*?<\/string>/.test(payload)) {
        throw new Error('Unsupported Apple certificate password field');
      }
      if (!password) return payload;
      return payload.replace(/<key>Password<\/key>\s*<string>[\s\S]*?<\/string>/, () => passwordEntry);
    }
    return payload.replace('</dict>', `${passwordEntry}\n</dict>`);
  });
  if (certificates !== 1) throw new Error('Expected exactly one Apple PKCS12 certificate payload');
  return result;
}

module.exports = { prepareAppleProfile };
