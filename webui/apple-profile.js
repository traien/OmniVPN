function prepareAppleProfile(xml, password) {
  const escapeXml = (value) => value.replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'
  })[char]);
  let certificates = 0;
  const result = xml.replace(/<dict>(?:(?!<\/?dict>)[\s\S])*<\/dict>/g, (payload) => {
    if (!/<key>PayloadType<\/key>\s*<string>com\.apple\.security\.pkcs12<\/string>/.test(payload)) return payload;
    certificates++;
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
