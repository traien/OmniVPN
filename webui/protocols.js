const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { restartContainer, runFileSync } = require('./command');

const USERS_DB = '/app/data/users.json';
const WG_CONF = '/etc/wireguard/wg_confs/wg0.conf';
const XRAY_CONF = '/etc/xray/config.json';
const SERVER_IP = process.env.VPN_PUBLIC_IP || '127.0.0.1';
const WG_POST_UP = 'PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth+ -j MASQUERADE';
// VLESS + REALITY: TLS-camouflaged TCP that looks like HTTPS to REALITY_SNI.
// Xray runs with all capabilities dropped, so it listens on an unprivileged
// container port; Compose publishes it as REALITY_PORT.
const REALITY_CONTAINER_PORT = 8443;
const REALITY_TAG = 'vless-reality';
const REALITY_FLOW = 'xtls-rprx-vision';
// www.microsoft.com is avoided: Xray flags it and its handshake fails as a target.
const REALITY_SNI = /^[a-z0-9.-]{1,253}$/i.test(process.env.REALITY_SNI || '') ? process.env.REALITY_SNI.toLowerCase() : 'www.samsung.com';
// Xray 26 refuses clients older than its own recent releases, which locks out
// sing-box based apps (Hiddify, Karing, NekoBox). 1.8.0 admits them; set
// REALITY_MIN_CLIENT_VER= (empty) to keep Xray's stricter default.
const REALITY_MIN_CLIENT_VER = process.env.REALITY_MIN_CLIENT_VER === undefined
  ? '1.8.0'
  : (/^\d+\.\d+\.\d+$/.test(process.env.REALITY_MIN_CLIENT_VER) ? process.env.REALITY_MIN_CLIENT_VER : '');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const WG_POST_DOWN = 'PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth+ -j MASQUERADE';

function initProtocols() {
  if (!fs.existsSync('/app/data')) fs.mkdirSync('/app/data', { recursive: true });
  if (!fs.existsSync(path.dirname(WG_CONF))) fs.mkdirSync(path.dirname(WG_CONF), { recursive: true });
  if (!fs.existsSync('/etc/xray')) fs.mkdirSync('/etc/xray', { recursive: true });

  // Init WG
  if (!fs.existsSync(WG_CONF) || !fs.readFileSync(WG_CONF, 'utf8').includes('PrivateKey')) {
    try {
      const priv = runFileSync('wg', ['genkey']).trim();
      const conf = `[Interface]\nAddress = 10.8.0.1\nListenPort = 51820\nPrivateKey = ${priv}\n${WG_POST_UP}\n${WG_POST_DOWN}\n`;
      writeSecretFile(WG_CONF, conf);
    } catch(e) { console.error("WG genkey failed", e); }
  } else {
    const current = fs.readFileSync(WG_CONF, 'utf8');
    if (!current.includes('PostUp =')) {
      const migrated = current.replace(/(PrivateKey\s*=\s*[^\n]+\n)/, `$1${WG_POST_UP}\n${WG_POST_DOWN}\n`);
      writeSecretFile(WG_CONF, migrated);
    }
  }

  // Init Xray
  let needsXrayConf = false;
  if (!fs.existsSync(XRAY_CONF)) {
    needsXrayConf = true;
  } else {
    try {
      const xconf = JSON.parse(fs.readFileSync(XRAY_CONF, 'utf8'));
      if (!xconf.inbounds || !xconf.inbounds[0] || xconf.inbounds[0].protocol !== 'shadowsocks') {
        needsXrayConf = true;
      }
    } catch(e) {
      needsXrayConf = true; // Invalid JSON
    }
  }

  if (needsXrayConf) {
    const conf = {
      inbounds: [{
        port: 8388,
        protocol: "shadowsocks",
        settings: {
          method: "aes-128-gcm",
          password: crypto.randomBytes(16).toString('hex'),
          network: "tcp,udp",
          clients: []
        }
      }],
      outbounds: [{ protocol: "freedom" }]
    };
    writeSecretFile(XRAY_CONF, JSON.stringify(conf, null, 2));
  }

  // Give every existing client a VLESS id so REALITY works for clients created earlier.
  const stored = getDb();
  let migrated = false;
  for (const user of Object.values(stored.users)) {
    if (!user.vlessId) {
      user.vlessId = crypto.randomUUID();
      migrated = true;
    }
  }
  if (migrated) writeSecretFile(USERS_DB, JSON.stringify(stored, null, 2));

  // Rebuild runtime configs on startup so existing clients receive format migrations too.
  syncWg(stored);
  syncXray(stored);
}

function getDb() {
  if (fs.existsSync(USERS_DB)) {
    return JSON.parse(fs.readFileSync(USERS_DB, 'utf8'));
  }
  return { users: {}, lastWgIp: 1 };
}

function saveDb(db) {
  writeSecretFile(USERS_DB, JSON.stringify(db, null, 2));
  syncWg(db);
  syncXray(db);
}

function writeSecretFile(filePath, content) {
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, content, { mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
  fs.chmodSync(filePath, 0o600);
}

function generateWgKeys() {
  const priv = runFileSync('wg', ['genkey']).trim();
  const pub = runFileSync('wg', ['pubkey'], { input: `${priv}\n` }).trim();
  const psk = runFileSync('wg', ['genpsk']).trim();
  return { priv, pub, psk };
}

function syncWg(db) {
  if (!fs.existsSync(WG_CONF)) return;
  let currentConf = fs.readFileSync(WG_CONF, 'utf8');
  let interfaceBlock = currentConf.split('[Peer]')[0].trim();
  
  let newConf = interfaceBlock + '\n\n';
  for (const [name, u] of Object.entries(db.users)) {
    if (u.wgPub && u.wgIp) {
      newConf += `# USER: ${name}\n`;
      newConf += `[Peer]\nPublicKey = ${u.wgPub}\n`;
      if (u.wgPsk) newConf += `PresharedKey = ${u.wgPsk}\n`;
      newConf += `AllowedIPs = 10.8.0.${u.wgIp}/32\n\n`;
    }
  }
  writeSecretFile(WG_CONF, newConf);
  restartContainer('wireguard').then((result) => {
    if (!result.success) console.error('Failed to restart wireguard:', result.error);
  });
}

function createRealityKeys() {
  const { privateKey } = crypto.generateKeyPairSync('x25519');
  return { privateKey: privateKey.export({ format: 'jwk' }).d, shortId: crypto.randomBytes(8).toString('hex') };
}

function realityPublicKey(privateKey) {
  const raw = Buffer.from(privateKey, 'base64url');
  if (raw.length !== 32) throw new Error('Invalid REALITY private key.');
  const key = crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, raw]), format: 'der', type: 'pkcs8' });
  return crypto.createPublicKey(key).export({ format: 'jwk' }).x;
}

// Returns the REALITY inbound, adding it (with new server keys) when missing and
// keeping its camouflage target in step with REALITY_SNI.
function ensureRealityInbound(conf) {
  conf.inbounds = Array.isArray(conf.inbounds) ? conf.inbounds : [];
  let inbound = conf.inbounds.find((item) => item && item.tag === REALITY_TAG);
  if (!inbound) {
    const keys = createRealityKeys();
    inbound = {
      tag: REALITY_TAG,
      port: REALITY_CONTAINER_PORT,
      protocol: 'vless',
      settings: { clients: [], decryption: 'none' },
      streamSettings: {
        network: 'tcp',
        security: 'reality',
        realitySettings: {
          show: false,
          target: `${REALITY_SNI}:443`,
          xver: 0,
          serverNames: [REALITY_SNI],
          privateKey: keys.privateKey,
          shortIds: [keys.shortId]
        }
      },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] }
    };
    conf.inbounds.push(inbound);
  }
  const reality = inbound.streamSettings.realitySettings;
  reality.target = `${REALITY_SNI}:443`;
  reality.serverNames = [REALITY_SNI];
  if (REALITY_MIN_CLIENT_VER) reality.minClientVer = REALITY_MIN_CLIENT_VER;
  else delete reality.minClientVer;
  return inbound;
}

function syncXray(db) {
  if (!fs.existsSync(XRAY_CONF)) return;
  const conf = JSON.parse(fs.readFileSync(XRAY_CONF, 'utf8'));
  const ssClients = [];
  const vlessClients = [];
  for (const [name, u] of Object.entries(db.users)) {
    if (u.xrayPass) {
      ssClients.push({ method: 'aes-128-gcm', password: u.xrayPass, email: name });
    }
    if (u.vlessId) {
      vlessClients.push({ id: u.vlessId, flow: REALITY_FLOW, email: name });
    }
  }
  const shadowsocks = (conf.inbounds || []).find((item) => item && item.protocol === 'shadowsocks');
  if (shadowsocks && shadowsocks.settings) {
    shadowsocks.settings.clients = ssClients;
  }
  ensureRealityInbound(conf).settings.clients = vlessClients;
  writeSecretFile(XRAY_CONF, JSON.stringify(conf, null, 2));
  restartContainer('xray').then((result) => {
    if (!result.success) console.error('Failed to restart xray:', result.error);
  });
}

// Client-side parameters for the VLESS + REALITY link, or null before Xray is set up.
function getRealityClientSettings() {
  if (!fs.existsSync(XRAY_CONF)) return null;
  const conf = JSON.parse(fs.readFileSync(XRAY_CONF, 'utf8'));
  const inbound = (conf.inbounds || []).find((item) => item && item.tag === REALITY_TAG);
  if (!inbound) return null;
  const reality = inbound.streamSettings.realitySettings;
  return {
    publicKey: realityPublicKey(reality.privateKey),
    shortId: reality.shortIds.find(Boolean) || '',
    serverName: reality.serverNames[0],
    flow: REALITY_FLOW
  };
}

function addUserProtocols(name) {
  const db = getDb();
  if (!db.users[name]) db.users[name] = {};
  const u = db.users[name];
  
  if (!u.wgPub) {
    const keys = generateWgKeys();
    u.wgPriv = keys.priv;
    u.wgPub = keys.pub;
    u.wgPsk = keys.psk;
    const used = new Set(Object.values(db.users).map((user) => Number(user.wgIp)).filter(Boolean));
    const nextIp = Array.from({ length: 253 }, (_, index) => index + 2).find((candidate) => !used.has(candidate));
    if (!nextIp) throw new Error('WireGuard address pool is exhausted.');
    u.wgIp = nextIp;
    db.lastWgIp = nextIp;
  }
  if (!u.xrayPass) {
    u.xrayPass = crypto.randomBytes(16).toString('hex');
  }
  if (!u.vlessId) {
    u.vlessId = crypto.randomUUID();
  }
  
  saveDb(db);
  return u;
}

function removeUserProtocols(name) {
  const db = getDb();
  if (db.users[name]) {
    delete db.users[name];
    saveDb(db);
  }
}

function getServerWgPub() {
  if (!fs.existsSync(WG_CONF)) return '';
  const conf = fs.readFileSync(WG_CONF, 'utf8');
  const m = conf.match(/PrivateKey\s*=\s*(.*)/);
  if (m && m[1]) {
    return runFileSync('wg', ['pubkey'], { input: `${m[1].trim()}\n` }).trim();
  }
  return '';
}

function getAllProtocols() {
  return getDb().users;
}

module.exports = {
  initProtocols,
  addUserProtocols,
  removeUserProtocols,
  getServerWgPub,
  getAllProtocols,
  getRealityClientSettings,
  ensureRealityInbound,
  realityPublicKey
};
