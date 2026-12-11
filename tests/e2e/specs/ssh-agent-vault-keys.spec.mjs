// The vault's SSH keys, as `ssh` really uses them: every key type the
// agent loads logs in to a real `sshd` (helpers/sshd.mjs) through the
// agent of the running app.
//
// The unit tests pin the signatures to known answers (RFC 8032, RFC 6979,
// OpenSSL for RSA). This is the other half: an OpenSSH server, which
// shares no code with Clavix, accepts what the agent signs, for each
// algorithm, after the key went through the vault and back. It is the
// check to look at when a cryptography dependency moves.
//
// The keys are made by `ssh-keygen` at each run and stored as vault items
// the way the editor does it. `ssh` is told which key to offer, so a
// login proves that key signed, and the server's log names it.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loginAsSeededUser } from "../helpers/auth.mjs";
import { sshLogin, startSshd } from "../helpers/sshd.mjs";

const SSHD_PORT = 18723;

// `accept` lists the signature algorithms to log in with, one login each.
// An RSA key signs with SHA-256 or SHA-512, whichever `ssh` asks for.
const KEYS = [
  { name: "E2E agent ed25519", args: ["-t", "ed25519"], accept: ["ssh-ed25519"] },
  {
    name: "E2E agent rsa-2048",
    args: ["-t", "rsa", "-b", "2048"],
    accept: ["rsa-sha2-256", "rsa-sha2-512"],
  },
  {
    name: "E2E agent rsa-4096",
    args: ["-t", "rsa", "-b", "4096"],
    accept: ["rsa-sha2-256", "rsa-sha2-512"],
  },
  {
    name: "E2E agent ecdsa-p256",
    args: ["-t", "ecdsa", "-b", "256"],
    accept: ["ecdsa-sha2-nistp256"],
  },
  {
    name: "E2E agent ecdsa-p384",
    args: ["-t", "ecdsa", "-b", "384"],
    accept: ["ecdsa-sha2-nistp384"],
  },
  {
    name: "E2E agent ecdsa-p521",
    args: ["-t", "ecdsa", "-b", "521"],
    accept: ["ecdsa-sha2-nistp521"],
  },
];

function invoke(command, args) {
  return browser.execute(
    async (command, args) => {
      // @ts-expect-error — tauri injects this global
      return await window.__TAURI__.core.invoke(command, args);
    },
    command,
    args,
  );
}

describe("The vault's SSH keys and a real OpenSSH server", () => {
  let workdir;
  let sshd;
  let socket;

  before(() => {
    workdir = mkdtempSync(join(tmpdir(), "clavix-e2e-agent-"));
    KEYS.forEach((key, index) => {
      key.file = join(workdir, `key-${index}`);
      const made = spawnSync(
        "ssh-keygen",
        ["-q", ...key.args, "-N", "", "-C", key.name.replaceAll(" ", "-"), "-f", key.file],
        { encoding: "utf8" },
      );
      if (made.status !== 0) throw new Error(`ssh-keygen ${key.args.join(" ")} failed: ${made.stderr}`);
      key.privateKey = readFileSync(key.file, "utf8");
      key.publicKey = readFileSync(`${key.file}.pub`, "utf8").trim();
      // Only the public half stays on disk: `ssh` has nothing to sign
      // with but the agent.
      rmSync(key.file);
    });
  });

  after(() => {
    sshd?.stop();
    if (workdir) rmSync(workdir, { recursive: true, force: true });
  });

  it("stores the keys in the vault and loads every one into the agent", async () => {
    await loginAsSeededUser();

    for (const key of KEYS) {
      // What the editor does on save: read the key, then store it with
      // the public half and the fingerprint the app derived from it.
      const read = await invoke("decrypt_ssh_private_key", { privateKey: key.privateKey });
      expect(read.publicKey.split(" ").slice(0, 2)).toEqual(key.publicKey.split(" ").slice(0, 2));
      key.fingerprint = read.keyFingerprint;
      await invoke("create_cipher", {
        input: {
          cipherType: 5,
          name: key.name,
          sshKey: {
            privateKey: read.privateKey,
            publicKey: read.publicKey,
            keyFingerprint: read.keyFingerprint,
          },
        },
      });
    }

    // "never": sign without asking. The confirmation dialog has specs of
    // its own, and what is looked at here is the signature.
    const status = await invoke("start_ssh_agent", { policy: "never" });
    expect(status.running).toBe(true);
    socket = status.socketPath;

    const loaded = status.keys.map((key) => key.fingerprint);
    for (const key of KEYS) {
      expect(key.fingerprint).toMatch(/^SHA256:/);
      if (!loaded.includes(key.fingerprint)) {
        throw new Error(
          `${key.name} is not in the agent. Loaded: ${JSON.stringify(status.keys)}, skipped: ${JSON.stringify(status.skipped)}`,
        );
      }
    }
    expect(status.skipped).toEqual([]);

    sshd = await startSshd(SSHD_PORT, KEYS.map((key) => key.publicKey).join("\n"));
  });

  for (const key of KEYS) {
    for (const algorithm of key.accept) {
      it(`logs in with ${key.name} (${algorithm})`, async () => {
        const before = sshd.log().length;
        const login = await sshLogin(sshd, socket, {
          identity: `${key.file}.pub`,
          accept: algorithm,
        });
        if (login.status !== 0) {
          throw new Error(`ssh failed: ${login.stderr}\nsshd said: ${sshd.log().slice(before)}`);
        }
        expect(login.stdout).toContain("clavix-e2e-ok");

        // The server names the key it accepted: this one, not another
        // key of the agent.
        await browser.waitUntil(
          () => sshd.log().slice(before).includes(`Accepted publickey`),
          { timeout: 5_000, timeoutMsg: `sshd logged no accepted key: ${sshd.log().slice(before)}` },
        );
        expect(sshd.log().slice(before)).toContain(key.fingerprint);
      });
    }
  }

  it("refuses a login when the agent is stopped", async () => {
    // The logins above went through the agent and nothing else: with the
    // agent gone, the same command has no key to offer.
    await invoke("stop_ssh_agent");
    const login = await sshLogin(sshd, socket, {
      identity: `${KEYS[0].file}.pub`,
      accept: KEYS[0].accept[0],
    });
    expect(login.status).not.toBe(0);
    expect(login.stdout).not.toContain("clavix-e2e-ok");
  });
});
