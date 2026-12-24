'use strict';

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(__dirname, '..', 'bin', 'qweave-wg.mjs');
const MON_BIN = path.join(__dirname, '..', 'bin', 'qweave-monitor.mjs');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function runCli(args) {
  return execFileSync(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  });
}

function runCliExpectFail(args) {
  try {
    runCli(args);
    assert.fail(`Expected CLI failure for args: ${args.join(' ')}`);
  } catch (err) {
    assert.equal(err.status, 1);
    return `${err.stdout || ''}${err.stderr || ''}`;
  }
}

async function waitForStatus(sockPath, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(sockPath)) {
      const data = await new Promise((resolve) => {
        const req = http.request({ socketPath: sockPath, path: '/qweave/v1/status', method: 'GET' }, (res) => {
          const ch = [];
          res.on('data', (c) => ch.push(c));
          res.on('end', () => {
            try { resolve(JSON.parse(Buffer.concat(ch).toString('utf8'))); } catch { resolve(null); }
          });
        });
        req.on('error', () => resolve(null));
        req.end();
      });
      if (data?.ok) return data;
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${sockPath}`);
}

async function stopDaemon(child) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolve) => {
    const t = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      resolve();
    }, 5000);
    child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
    child.kill('SIGTERM');
  });
}

test('qweave-wg setup CLI: init -> pair -> install-systemd -> doctor -> live mTLS + monitor', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qweave-setup-'));
  fs.chmodSync(tmpDir, 0o700);
  const dirA = path.join(tmpDir, 'peer-a');
  const dirB = path.join(tmpDir, 'peer-b');
  const monDirA = path.join(tmpDir, 'mon-a');
  const unitsDirA = path.join(tmpDir, 'units-a');
  const rootSecretFile = path.join(tmpDir, 'shared.root');
  let procA = null;
  let procB = null;

  try {
    const portA = await getFreePort();
    const portB = await getFreePort();
    const sockA = path.join(tmpDir, 'a-admin.sock');
    const statusSockA = path.join(tmpDir, 'a-status.sock');
    const sockB = path.join(tmpDir, 'b-admin.sock');
    const statusSockB = path.join(tmpDir, 'b-status.sock');

    // 1. setup init on Peer A (with monitor cert) and Peer B
    const initA = JSON.parse(runCli([
      'setup', 'init',
      '--dir', dirA,
      '--signer', 'node:setup-a',
      '--role', 'initiator',
      '--listen-host', '127.0.0.1',
      '--listen-port', String(portA),
      '--with-monitor',
      '--monitor-dir', monDirA
    ]));
    assert.equal(initA.ok, true);
    assert.ok(initA.monitor_fingerprint256);
    assert.equal(fs.statSync(path.join(dirA, 'node.secret.json')).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(dirA, 'tls.key')).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(monDirA, 'monitor.key')).mode & 0o777, 0o600);

    // Public invite must contain ZERO secrets
    const invAText = fs.readFileSync(path.join(dirA, 'invite.pub.json'), 'utf8');
    assert.ok(!invAText.includes('secret_key_b64'));
    assert.ok(!invAText.includes('PRIVATE KEY'));

    // Refuses overwrite without --force
    runCliExpectFail([
      'setup', 'init', '--dir', dirA, '--signer', 'node:setup-a', '--role', 'initiator', '--listen-host', '127.0.0.1'
    ]);

    const initB = JSON.parse(runCli([
      'setup', 'init',
      '--dir', dirB,
      '--signer', 'node:setup-b',
      '--role', 'responder',
      '--listen-host', '127.0.0.1',
      '--listen-port', String(portB)
    ]));
    assert.equal(initB.ok, true);

    // 2. setup pair security rejections
    // Reject raw --root-secret CLI arg
    runCliExpectFail([
      'setup', 'pair', '--dir', dirA, '--peer-invite', path.join(dirB, 'invite.pub.json'),
      '--session-id', 'sess-setup', '--root-secret', 'should-be-rejected', '--dry-run'
    ]);

    // Reject self-peering
    runCliExpectFail([
      'setup', 'pair', '--dir', dirA, '--peer-invite', path.join(dirA, 'invite.pub.json'),
      '--session-id', 'sess-setup', '--generate-root-secret', path.join(tmpDir, 'self.root'), '--dry-run'
    ]);

    // Reject tampered TLS fingerprint in peer invite
    const badInvPath = path.join(tmpDir, 'bad-invite.json');
    const badInv = JSON.parse(fs.readFileSync(path.join(dirB, 'invite.pub.json'), 'utf8'));
    badInv.tls_fingerprint256 = '00:'.repeat(31) + '00';
    fs.writeFileSync(badInvPath, JSON.stringify(badInv));
    runCliExpectFail([
      'setup', 'pair', '--dir', dirA, '--peer-invite', badInvPath,
      '--session-id', 'sess-setup', '--generate-root-secret', path.join(tmpDir, 'bad.root'), '--dry-run'
    ]);

    // Valid pair on A (generating shared 0600 root secret) and B (reusing root secret file)
    const pairA = JSON.parse(runCli([
      'setup', 'pair',
      '--dir', dirA,
      '--peer-invite', path.join(dirB, 'invite.pub.json'),
      '--session-id', 'sess-setup-live',
      '--generate-root-secret', rootSecretFile,
      '--admin-socket', sockA,
      '--status-socket', statusSockA,
      '--monitor-dir', monDirA,
      '--response-floor-ms', '0',
      '--mean-event-sec', '120',
      '--dry-run'
    ]));
    assert.equal(pairA.ok, true);
    assert.equal(pairA.monitor_ca_copied, true);
    assert.equal(fs.statSync(rootSecretFile).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(dirA, 'daemon.json')).mode & 0o777, 0o600);

    // Reject open-mode root secret file (0644)
    const openRoot = path.join(tmpDir, 'open.root');
    fs.copyFileSync(rootSecretFile, openRoot);
    fs.chmodSync(openRoot, 0o644);
    runCliExpectFail([
      'setup', 'pair', '--dir', dirB, '--peer-invite', path.join(dirA, 'invite.pub.json'),
      '--session-id', 'sess-setup-live', '--root-secret-file', openRoot, '--dry-run'
    ]);

    const pairB = JSON.parse(runCli([
      'setup', 'pair',
      '--dir', dirB,
      '--peer-invite', path.join(dirA, 'invite.pub.json'),
      '--session-id', 'sess-setup-live',
      '--root-secret-file', rootSecretFile,
      '--admin-socket', sockB,
      '--status-socket', statusSockB,
      '--response-floor-ms', '0',
      '--dry-run'
    ]));
    assert.equal(pairB.ok, true);
    assert.equal(pairB.peer_monitor_pinned, true);

    // 3. setup install-systemd --out-dir renders all 4 hardened files cleanly
    const rendered = JSON.parse(runCli([
      'setup', 'install-systemd',
      '--dir', dirA,
      '--monitor-dir', monDirA,
      '--peer-tunnel-host', '127.0.0.1',
      '--out-dir', unitsDirA
    ]));
    assert.deepEqual(rendered.files.sort(), [
      'qweave-logrotate',
      'qweave-monitor.service',
      'qweave-monitor.timer',
      'qweave-vpn.service'
    ]);
    const vpnText = fs.readFileSync(path.join(unitsDirA, 'qweave-vpn.service'), 'utf8');
    assert.ok(vpnText.includes('User=qweave'));
    assert.ok(vpnText.includes('CAP_NET_ADMIN'));
    assert.ok(vpnText.includes('AF_NETLINK'));
    assert.ok(!vpnText.includes('MemoryDenyWriteExecute'));
    const monText = fs.readFileSync(path.join(unitsDirA, 'qweave-monitor.service'), 'utf8');
    assert.ok(monText.includes(`--local-socket ${statusSockA}`));
    assert.ok(monText.includes('TimeoutStartSec=45'));
    assert.ok(!monText.includes('<peer-'));
    const lrText = fs.readFileSync(path.join(unitsDirA, 'qweave-logrotate'), 'utf8');
    assert.ok(lrText.includes('su qweave-mon qweave'));

    // 4. setup doctor offline (pass, then fail on open tls.key, then pass again)
    const docOff = JSON.parse(runCli(['setup', 'doctor', '--dir', dirA]));
    assert.equal(docOff.ok, true);
    fs.chmodSync(path.join(dirA, 'tls.key'), 0o644);
    runCliExpectFail(['setup', 'doctor', '--dir', dirA]);
    fs.chmodSync(path.join(dirA, 'tls.key'), 0o600);

    // 5. Boot real daemons directly from setup-generated configs and verify doctor --live + monitor CLI
    procB = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'run', '--config', path.join(dirB, 'daemon.json')], { stdio: 'ignore' });
    await waitForStatus(statusSockB);
    procA = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', BIN, 'run', '--config', path.join(dirA, 'daemon.json')], { stdio: 'ignore' });
    const deadline = Date.now() + 8000;
    let stA = null;
    while (Date.now() < deadline) {
      stA = await waitForStatus(statusSockA, 2000);
      if (stA.tick >= 1) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(stA.tick >= 1, 'Setup-generated daemons must complete initial PQ handshake');

    const docLive = JSON.parse(runCli(['setup', 'doctor', '--dir', dirA, '--live']));
    assert.equal(docLive.ok, true);
    assert.ok(docLive.checks.find((c) => c.name === 'live_socket')?.ok);

    const monOut = execFileSync(process.execPath, [
      '--no-warnings=ExperimentalWarning', MON_BIN,
      '--local-socket', statusSockA,
      '--peer', `https://127.0.0.1:${portB}/qweave/v1/status`,
      '--tls-cert', path.join(monDirA, 'monitor.crt'),
      '--tls-key', path.join(monDirA, 'monitor.key'),
      '--tls-ca', path.join(monDirA, 'peer-tls.crt'),
      '--tls-peer-fp', initB.tls_fingerprint256,
      '--exit-on-alert'
    ], { encoding: 'utf8' });
    assert.equal(JSON.parse(monOut).ok, true);
  } finally {
    await stopDaemon(procA);
    await stopDaemon(procB);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
