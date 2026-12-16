// SSH file upload helper (legacy-crypto capable, large-file safe).
// Usage: node sftp_put.js <host> <user> <password> <local_path> <remote_path>
//
// SAFETY-CRITICAL (firmware NAND flash path): a SHORT / TRUNCATED upload
// MUST exit NON-ZERO so the Python caller treats it as a failed upload
// and fails CLOSED. A truncated upload must NEVER be reported as success.
//
// Transfer strategy (priority order):
//   (a) SFTP subsystem  — conn.sftp() + sftp.fastPut(). ssh2 performs a
//       windowed, acknowledged, in-order transfer that only resolves once
//       every byte is written + the handle is closed. Followed by a
//       remote `wc -c` size confirmation over an exec channel.
//   (b) chunked exec  — for dropbear builds with NO sftp-server (e.g. the
//       XIL lab unit `dropbear_2020.81`). `cat > file` over an exec channel,
//       writing the local file to stdin with CORRECT backpressure (await
//       a real 'drain', never fire-and-forget), calling stdin.end() ONLY
//       after the final chunk's write callback has fired, then waiting for
//       the remote command exit AND a remote `wc -c` size confirmation.
//
// Why the old code truncated ~26 MB on legacy dropbear: it piped the file
// into `cat >` over an exec channel and called `stream.stdin.end()` as
// soon as ssh2 *accepted* the last chunk into its internal buffer — not
// when the remote `cat` had consumed it. With a large payload, outbound
// data sat window-blocked in ssh2's buffer while EOF/close was sent, so
// some dropbear builds tore the stdin down before the queued tail
// flushed → `cat` saw EOF early → consistent ~19% truncation. And success
// was judged by `cat` exit 0 (always 0 on early EOF) with NO remote size
// check, so the truncation was silently reported as success.
'use strict';

const { Client } = require('ssh2');
const fs = require('fs');
const os = require('os');
const path = require('path');

const host = process.argv[2];
const user = process.argv[3];
// Prefer the password from env (DCENT_SSH_PASSWORD) so it is NOT exposed in
// argv. Falls back to argv[4] for standalone/deploy-script callers. When the
// env var supplies the password the password token is absent from argv, so the
// path operands start one slot earlier.
const pass = process.env.DCENT_SSH_PASSWORD || process.argv[4];
const localPath = process.env.DCENT_SSH_PASSWORD ? process.argv[4] : process.argv[5];
const remotePath = process.env.DCENT_SSH_PASSWORD ? process.argv[5] : process.argv[6];

if (!host || !user || !pass || !localPath || !remotePath) {
  console.error('Usage: node sftp_put.js <host> <user> <password> <local_path> <remote_path>');
  process.exit(1);
}

if (!fs.existsSync(localPath)) {
  console.error('Local file not found:', localPath);
  process.exit(1);
}

const localSize = fs.statSync(localPath).size;
const sshPort = parseInt(process.env.DCENT_SFTP_PUT_PORT || '22', 10) || 22;
console.log(
  `Uploading ${localPath} (${(localSize / 1024 / 1024).toFixed(1)} MB) to ${host}:${remotePath}`
);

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
  const id = `${host}:${sshPort}`;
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

// Single-quote a path for safe embedding inside a remote /bin/sh command.
function shq(p) {
  return "'" + String(p).replace(/'/g, "'\\''") + "'";
}

// Cancellation is distinct from a successful transfer. A reserved exit code
// and caller nonce acknowledge only closed authenticated exec channels with
// explicit exit statuses. An attempted SFTP write cannot use this proof.
let abortRequested = false;
let abortFinalization = null;
let chunkedStarted = false;
let sftpWriteAttempted = false;
let activeChunked = null;
const execReceipts = [];

function trackedExec(conn, command, callback) {
  if (abortRequested) {
    callback(new Error('upload cancellation already requested'));
    return;
  }
  let settle;
  const receipt = { closed: false, status: null, signal: null, failed: false, settled: false };
  receipt.done = new Promise((resolve) => { settle = resolve; });
  receipt.finish = (failed) => {
    if (receipt.settled) return;
    receipt.failed = receipt.failed || failed;
    receipt.settled = true;
    settle();
  };
  execReceipts.push(receipt);
  conn.exec(command, (error, stream) => {
    if (error) {
      receipt.finish(true);
      callback(error);
      return;
    }
    stream.on('exit', (code, signal) => {
      receipt.status = Number.isInteger(code) ? code : null;
      receipt.signal = signal || null;
    });
    stream.on('close', () => {
      receipt.closed = true;
      receipt.finish(false);
    });
    stream.on('error', () => { receipt.finish(true); });
    callback(null, stream);
  });
}

function finishUnconfirmedChannels() {
  for (const receipt of execReceipts) receipt.finish(true);
}

function beginAbort() {
  abortRequested = true;
  if (abortFinalization) return abortFinalization;
  abortFinalization = (async () => {
    if (activeChunked) activeChunked.endInput();
    let deadline;
    const timeout = new Promise((resolve) => {
      deadline = setTimeout(() => resolve(false), 3000);
    });
    // No new exec channel can be created after abortRequested. Records for
    // already-started opens exist before their asynchronous callback arrives.
    const settled = Promise.all(execReceipts.map((row) => row.done)).then(() => true);
    const finished = await Promise.race([settled, timeout]);
    clearTimeout(deadline);
    const nonce = process.env.DCENT_NODE_ABORT_NONCE || '';
    const confirmed = finished && chunkedStarted && !sftpWriteAttempted &&
      execReceipts.length > 0 && /^[a-f0-9]{32}$/.test(nonce) &&
      execReceipts.every((row) => row.closed && !row.failed &&
        Number.isInteger(row.status) && row.signal === null);
    if (confirmed) {
      // Every upload exec is already closed. Ending the connection here
      // cannot turn an unresolved channel into an acknowledged cancellation.
      conn.end();
      process.stdout.write(`\nDCENT_NODE_UPLOAD_ABORT_ACK_V1 ${nonce}\n`, () => process.exit(75));
    } else {
      try { conn.destroy(); } catch (_error) { /* local retirement still follows */ }
      process.exit(143);
    }
  })();
  return abortFinalization;
}

// Run a remote command over an exec channel; resolve {code, out, err}.
function remoteExec(conn, cmd) {
  return new Promise((resolve, reject) => {
    trackedExec(conn, cmd, (err, stream) => {
      if (err) return reject(err);
      let out = '';
      let errOut = '';
      stream.on('data', (d) => { out += d.toString(); });
      stream.stderr.on('data', (d) => { errOut += d.toString(); });
      stream.on('close', (code) => {
        resolve({ code: typeof code === 'number' ? code : 0, out, err: errOut });
      });
      stream.on('error', reject);
    });
  });
}

// Read the remote file's byte size via `wc -c`. Returns an integer, or
// -1 if it could not be determined (treated as a hard failure upstream).
async function remoteSize(conn, path) {
  try {
    const r = await remoteExec(conn, `wc -c < ${shq(path)} 2>/dev/null || echo -1`);
    const n = parseInt(String(r.out).trim().split(/\s+/)[0], 10);
    return Number.isFinite(n) ? n : -1;
  } catch (_e) {
    return -1;
  }
}

// (a) SFTP-subsystem transfer. Resolves true on a fully written file,
//     false if the SFTP subsystem is unavailable / fails (caller then
//     tries the chunked-exec fallback). fastPut only invokes its callback
//     with no error once the whole file has been written and the remote
//     handle closed.
function trySftpFastPut(conn) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    conn.sftp((err, sftp) => {
      if (abortRequested) {
        if (sftp) { try { sftp.end(); } catch (_error) { /* no new writes */ } }
        return done(false);
      }
      if (err) {
        console.error('SFTP subsystem unavailable, will try chunked exec:', err.message);
        return done(false);
      }
      sftpWriteAttempted = true;
      sftp.fastPut(localPath, remotePath, { chunkSize: 32 * 1024 }, (perr) => {
        try { sftp.end(); } catch (_e) { /* ignore */ }
        if (perr) {
          console.error('SFTP fastPut failed, will try chunked exec:', perr.message);
          return done(false);
        }
        done(true);
      });
    });
  });
}

// (b) chunked-exec transfer for dropbear builds without an SFTP
//     subsystem. CORRECT backpressure + EOF ordering + remote size
//     confirmation. Resolves true ONLY if the remote command exits 0
//     AND the remote byte count equals the local size.
function tryChunkedExec(conn) {
  return new Promise((resolve, reject) => {
    // `cat > file` (no chmod/ls here — chmod is a separate step so its
    // stdout can't be mistaken for transferred data, and so the
    // exit code reflects ONLY the write).
    chunkedStarted = true;
    trackedExec(conn, `cat > ${shq(remotePath)}`, (err, stream) => {
      if (err) return reject(err);

      let cmdErr = '';
      let exitCode = null;
      // CRITICAL: the exec channel's readable side (the remote `cat`'s
      // stdout — normally empty) MUST be consumed, or ssh2 keeps the
      // channel paused and NEVER emits 'close', so the size-verify
      // never runs and the upload hangs. (This is why the original
      // code's `stream.on('data', ...)` was load-bearing, not cosmetic.)
      stream.on('data', () => { /* drain remote stdout so 'close' fires */ });
      stream.stderr.on('data', (d) => { cmdErr += d.toString(); });
      stream.on('exit', (code) => { exitCode = code; });
      stream.on('error', reject);

      const fd = fs.openSync(localPath, 'r');
      const CHUNK = 64 * 1024;
      const buf = Buffer.allocUnsafe(CHUNK);
      let offset = 0;
      let closed = false;
      let inputEnded = false;
      const endInput = () => {
        if (inputEnded || closed) return;
        inputEnded = true;
        // Cancellation intentionally leaves a partial file. Stop producing
        // chunks and request EOF; acknowledgement still requires real remote
        // exit-status AND channel close, never the local finish callback.
        stdin.end();
      };
      activeChunked = { endInput };

      stream.on('close', async (code) => {
        if (closed) return;
        closed = true;
        try { fs.closeSync(fd); } catch (_e) { /* ignore */ }
        activeChunked = null;
        if (abortRequested) return resolve(false);
        const rc = (exitCode != null ? exitCode : (typeof code === 'number' ? code : 0));
        if (rc !== 0) {
          if (cmdErr) process.stderr.write(cmdErr);
          return reject(new Error(`remote 'cat' exited ${rc}; byte-count verification did not pass`));
        }
        // Remote size confirmation — the ONLY thing that proves the
        // chunked stdin pipe transferred every byte. An early EOF /
        // window race shows up here as remote < local.
        const rsize = await remoteSize(conn, remotePath);
        if (rsize !== localSize) {
          return reject(new Error(
            `remote size mismatch after chunked exec: remote=${rsize} expected=${localSize}`
          ));
        }
        resolve(true);
      });

      // Write the file to stdin honouring backpressure with a REAL
      // awaited drain (never fire-and-forget), and call stdin.end()
      // only AFTER the final chunk's write callback has fired so ssh2
      // does not send EOF/close while the tail is still window-blocked.
      const stdin = stream.stdin;

      function writeChunk(chunk) {
        return new Promise((res, rej) => {
          const ok = stdin.write(chunk, (werr) => {
            if (werr) return rej(werr);
            if (ok) res();
          });
          if (!ok) {
            stdin.once('drain', res);
          }
        });
      }

      (async () => {
        try {
          while (true) {
            if (abortRequested || closed) break;
            const bytesRead = fs.readSync(fd, buf, 0, CHUNK, offset);
            if (bytesRead <= 0) break;
            offset += bytesRead;
            const pct = ((offset / localSize) * 100).toFixed(0);
            process.stdout.write(
              `\r  ${pct}% (${(offset / 1024 / 1024).toFixed(1)}/` +
              `${(localSize / 1024 / 1024).toFixed(1)} MB)`
            );
            // bytesRead may be < CHUNK on the final read — slice so we
            // never write stale buffer tail bytes.
            await writeChunk(bytesRead === CHUNK ? buf : buf.subarray(0, bytesRead));
          }
          console.log('');
          // End stdin and wait for the local write side to fully flush
          // its EOF before the remote 'close' handler runs the size
          // check. 'finish' fires after end()'s data is flushed locally.
          if (!inputEnded && !closed) {
            inputEnded = true;
            await new Promise((res) => { stdin.end(res); });
          }
        } catch (e) {
          try { fs.closeSync(fd); } catch (_e) { /* ignore */ }
          if (!abortRequested) {
            try { stream.close(); } catch (_e) { /* ignore */ }
          }
          reject(e);
        }
      })();
    });
  });
}

const conn = new Client();
process.on('SIGTERM', () => { beginAbort().catch(() => process.exit(143)); });
conn.on('close', finishUnconfirmedChannels);
conn.on('ready', async () => {
  try {
    // (a) SFTP subsystem first (robust, acked, ordered).
    let ok = await trySftpFastPut(conn);
    if (abortRequested) return await beginAbort();

    // (b) Fall back to a CORRECT chunked-exec transfer for dropbear
    //     builds without an SFTP subsystem.
    if (!ok) {
      await tryChunkedExec(conn);
      if (abortRequested) return await beginAbort();
      ok = true;
    } else {
      // Defence in depth: confirm the SFTP-written size too. A short
      // SFTP write (rare, but never trust it on a flash path) must
      // also fail closed.
      const rsize = await remoteSize(conn, remotePath);
      if (abortRequested) return await beginAbort();
      if (rsize !== localSize) {
        throw new Error(
          `remote size mismatch after SFTP: remote=${rsize} expected=${localSize}`
        );
      }
    }

    // Require executable-mode confirmation for uploaded scripts/binaries.
    // Emit confirmation only after chmod succeeds, retaining its failure status.
    const ch = await remoteExec(conn, `chmod +x ${shq(remotePath)} && echo __DCENT_PUT_OK__`);
    if (abortRequested) return await beginAbort();
    conn.end();
    if (ch.code !== 0 || String(ch.out).indexOf('__DCENT_PUT_OK__') === -1) {
      console.error('Upload transferred but post-chmod confirmation failed');
      process.exit(1);
    }
    console.log(`Upload complete: ${localSize} bytes verified on ${host}:${remotePath}`);
    process.exit(0);
  } catch (e) {
    if (abortRequested) return await beginAbort();
    try { conn.end(); } catch (_e) { /* ignore */ }
    console.error('Upload failed:', e && e.message ? e.message : e);
    // Non-zero exit → Python `_node_sftp_put` returns False → install
    // fails closed. A truncated/short upload is NEVER success.
    process.exit(1);
  }
}).on('error', (err) => {
  if (abortRequested) {
    finishUnconfirmedChannels();
    beginAbort().catch(() => process.exit(143));
    return;
  }
  console.error('SSH error:', err.message);
  process.exit(1);
}).connect({
  host: host,
  // Port is 22 in production. DCENT_SFTP_PUT_PORT is a test-only
  // override so the transfer logic can be exercised against a local
  // in-process SSH server harness (no behaviour change when unset).
  port: sshPort,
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
  readyTimeout: 10000
});
