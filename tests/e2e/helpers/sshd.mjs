// A real OpenSSH server and client for the specs that need a login as
// `ssh` really makes it: an unprivileged `sshd` on 127.0.0.1 with a host
// key of its own, and `ssh` reading nothing of whoever runs the tests
// (no configuration file, no identity file, a known_hosts of its own).
//
// A server that does not run as root can only log in the user it runs
// as, which is all these specs need.

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";

const SSHD = ["/usr/sbin/sshd", "/usr/bin/sshd"].find((path) => existsSync(path));

function reachable(port) {
  return new Promise((ok) => {
    const socket = net.connect(port, "127.0.0.1");
    socket.once("connect", () => (socket.destroy(), ok(true)));
    socket.once("error", () => ok(false));
  });
}

/**
 * Start `sshd` on 127.0.0.1:`port`, accepting the key `authorizedKey`
 * (a public key line) for the current user. Returns what `sshLogin`
 * needs and a `stop()`.
 */
export async function startSshd(port, authorizedKey) {
  if (!SSHD) throw new Error("no sshd on this machine (package openssh-server)");
  const dir = mkdtempSync(join(tmpdir(), "clavix-e2e-sshd-"));
  const hostKey = join(dir, "host_key");
  const made = spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", hostKey]);
  if (made.status !== 0) throw new Error(`ssh-keygen failed: ${made.stderr}`);

  const authorizedKeys = join(dir, "authorized_keys");
  writeFileSync(authorizedKeys, `${authorizedKey.trim()}\n`, { mode: 0o600 });
  const knownHosts = join(dir, "known_hosts");
  writeFileSync(knownHosts, `[127.0.0.1]:${port} ${readFileSync(`${hostKey}.pub`, "utf8")}`);

  const config = join(dir, "sshd_config");
  writeFileSync(
    config,
    [
      `Port ${port}`,
      "ListenAddress 127.0.0.1",
      `HostKey ${hostKey}`,
      `PidFile ${join(dir, "sshd.pid")}`,
      `AuthorizedKeysFile ${authorizedKeys}`,
      "StrictModes no",
      "UsePAM no",
      "PasswordAuthentication no",
      "KbdInteractiveAuthentication no",
      "LogLevel VERBOSE",
      "",
    ].join("\n"),
  );

  let log = "";
  let exited = null;
  const child = spawn(SSHD, ["-D", "-e", "-f", config], { stdio: ["ignore", "ignore", "pipe"] });
  child.stderr.on("data", (chunk) => (log += chunk));
  child.on("exit", (code) => (exited = code));

  const end = Date.now() + 15_000;
  while (!(await reachable(port))) {
    if (exited !== null) throw new Error(`sshd exited with status ${exited}: ${log}`);
    if (Date.now() > end) throw new Error(`sshd never listened on port ${port}: ${log}`);
    await new Promise((r) => setTimeout(r, 200));
  }
  return { port, knownHosts, log: () => log, stop: () => child.kill() };
}

/**
 * Log in to `sshd` with the agent listening on `agentSocket` and run a
 * command there. `unbound` makes `ssh` ask for a plain `publickey`
 * signature, as it does with a server older than OpenSSH 8.9.
 * `identity` is the path of a public key file: `ssh` then offers that
 * key of the agent and no other. `accept` narrows the signature
 * algorithms `ssh` may ask the agent for (PubkeyAcceptedAlgorithms).
 * Resolves with the exit status, both outputs and how long it took.
 */
export function sshLogin(sshd, agentSocket, { unbound = false, identity = null, accept = null } = {}) {
  const args = [
    "-F", "none",
    "-p", String(sshd.port),
    "-o", `IdentityAgent=${agentSocket}`,
    ...(identity
      ? ["-o", "IdentitiesOnly=yes", "-o", `IdentityFile=${identity}`]
      : ["-o", "IdentityFile=none"]),
    "-o", "BatchMode=yes",
    "-o", "PreferredAuthentications=publickey",
    "-o", `UserKnownHostsFile=${sshd.knownHosts}`,
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "ConnectTimeout=10",
    ...(unbound ? ["-o", "PubkeyAuthentication=unbound"] : []),
    ...(accept ? ["-o", `PubkeyAcceptedAlgorithms=${accept}`] : []),
    `${userInfo().username}@127.0.0.1`,
    "echo clavix-e2e-ok",
  ];
  return new Promise((ok, ko) => {
    const started = Date.now();
    const child = spawn("ssh", args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", ko);
    child.on("close", (status) => ok({ status, stdout, stderr, ms: Date.now() - started }));
  });
}
