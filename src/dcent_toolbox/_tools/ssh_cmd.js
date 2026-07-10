// SSH command executor for miners without sshpass
// Usage: node ssh_cmd.js <host> <user> <password> <command>
const { Client } = require('ssh2');
const fs = require('fs');
const os = require('os');
const path = require('path');

const host = process.argv[2];
const user = process.argv[3];
// Prefer the password from env (DCENT_SSH_PASSWORD) so it is NOT exposed in
// argv (visible via ps / /proc / Task Manager). Falls back to argv[4] for
// standalone/deploy-script callers. When the env var supplies the password the
// password token is absent from argv, so the command starts one slot earlier.
const pass = process.env.DCENT_SSH_PASSWORD || process.argv[4];
const cmd = (process.env.DCENT_SSH_PASSWORD ? process.argv.slice(4) : process.argv.slice(5)).join(' ');

if (!host || !user || !pass || !cmd) {
  console.error('Usage: node ssh_cmd.js <host> <user> <password> <command>');
  process.exit(1);
}

function defaultKnownHostsPath() {
  if (process.env.DCENT_SSH_KNOWN_HOSTS_JSON) {
    return process.env.DCENT_SSH_KNOWN_HOSTS_JSON;
  }
  if (process.env.DCENT_HOME) {
    return path.join(process.env.DCENT_HOME, '.dcent', 'known_hosts.node.json');
  }
  return path.join(os.homedir(), '.dcent', 'known_hosts.node.json');
}

const knownHostsPath = defaultKnownHostsPath();

function loadKnownHosts() {
  try {
    if (!fs.existsSync(knownHostsPath)) return {};
    return JSON.parse(fs.readFileSync(knownHostsPath, 'utf8'));
  } catch (e) {
    console.error(`DCENT SSH known-hosts file is unreadable/corrupt: ${knownHostsPath}: ${e.message}`);
    return null;
  }
}

function saveKnownHosts(data) {
  fs.mkdirSync(path.dirname(knownHostsPath), { recursive: true });
  fs.writeFileSync(knownHostsPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
}

function verifyHostKey(hashedKey) {
  const keyHash = String(hashedKey);
  const id = `${host}:22`;
  const known = loadKnownHosts();
  if (known === null) return false;
  const existing = known[id] || known[host];
  const expected = typeof existing === 'string' ? existing : existing && existing.sha256;
  if (!expected) {
    known[id] = {
      sha256: keyHash,
      first_seen_utc: new Date().toISOString()
    };
    saveKnownHosts(known);
    console.error(`DCENT SSH TOFU: pinned first-seen host key for ${id} in ${knownHostsPath} (SHA256:${keyHash})`);
    return true;
  }
  if (expected === keyHash) return true;
  console.error(
    `DCENT SSH HOST KEY CHANGED for ${id}. Refusing connection. ` +
    `Expected SHA256:${expected}, got SHA256:${keyHash}. ` +
    `If this miner was deliberately reimaged, remove the matching entry from ${knownHostsPath} after verifying the LAN target out of band.`
  );
  return false;
}

const conn = new Client();
conn.on('ready', () => {
  conn.exec(cmd, (err, stream) => {
    if (err) { console.error(err); conn.end(); return; }
    let out = '';
    stream.on('data', (d) => { out += d; process.stdout.write(d); });
    stream.stderr.on('data', (d) => { process.stderr.write(d); });
    stream.on('close', () => { conn.end(); });
  });
}).on('error', (err) => {
  console.error('SSH error:', err.message);
  process.exit(1);
}).connect({
  host: host,
  port: 22,
  username: user,
  password: pass,
  hostHash: 'sha256',
  hostVerifier: verifyHostKey,
  algorithms: {
    kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1', 'diffie-hellman-group1-sha1', 'ecdh-sha2-nistp256'],
    serverHostKey: ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ssh-rsa', 'ssh-dss'],
    cipher: ['aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com', 'aes128-cbc', '3des-cbc'],
    hmac: ['hmac-sha2-256', 'hmac-sha1']
  },
  readyTimeout: 30000
});
