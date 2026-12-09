// A login the phone would refuse is refused by Clavix itself, with the
// reason on screen (clavix-approve#53).
//
// The phone signs host-bound logins only, which `ssh` makes when both
// ends run OpenSSH 8.9 or later. With an older server `ssh` falls back
// to a plain `publickey` request; `PubkeyAuthentication=unbound` makes a
// current `ssh` do the same against a current server, so the case needs
// no old server here.
//
// The real `ssh` and a real `sshd` (helpers/sshd.mjs), the reference
// relay and the stand-in phone of clavix-approve (helpers/approve.mjs),
// Clavix in phone-only mode.
//
// What must hold:
//   - the plain login fails at once, with no phone there to refuse it:
//     nothing waited on the relay;
//   - the screen says why once the user comes back to it;
//   - an ordinary login still goes to the phone and succeeds, and the
//     reason then leaves the screen.

import { fakePhone, startRelay } from "../helpers/approve.mjs";
import { advertisedSocket, exists, pairPhoneOnly, shown, text } from "../helpers/phone-only.mjs";
import { sshLogin, startSshd } from "../helpers/sshd.mjs";

const RELAY_PORT = 18766;
const SSHD_PORT = 18722;
const REFUSAL = ".phone-sign-agent-refusal";

/** The user comes back from the terminal: the block reads its status again. */
const backToTheWindow = () => browser.execute(() => window.dispatchEvent(new Event("focus")));

describe("Phone key and a server without host-bound authentication", () => {
  let relay;
  let sshd;
  let socket;
  const phone = fakePhone();

  before(async () => {
    relay = await startRelay(RELAY_PORT);
  });
  after(() => {
    sshd?.stop();
    relay?.stop();
  });

  it("pairs a phone whose key the server accepts", async () => {
    const publicKey = await pairPhoneOnly(relay.url, phone);
    socket = await advertisedSocket();
    sshd = await startSshd(SSHD_PORT, publicKey);
    expect(await exists(REFUSAL)).toBe(false);
  });

  it("refuses a plain publickey login itself and says why", async () => {
    // No phone is listening: a request sent to the relay would wait for
    // its answer, far longer than this.
    const login = await sshLogin(sshd, socket, { unbound: true });
    expect(login.status).not.toBe(0);
    expect(login.stdout).not.toContain("clavix-e2e-ok");
    expect(login.stderr).toContain("agent refused operation");
    expect(login.ms).toBeLessThan(10_000);

    await backToTheWindow();
    await shown(REFUSAL, "the reason of the refusal");
    expect(await text(REFUSAL)).toContain("8.9");
  });

  it("still signs a host-bound login, and the reason leaves the screen", async () => {
    const stop = phone.approveNext();
    let login;
    try {
      // The stand-in phone polls the relay; give it a moment to be there.
      await browser.pause(800);
      login = await sshLogin(sshd, socket);
    } finally {
      stop();
    }
    if (login.status !== 0) throw new Error(`ssh failed: ${login.stderr}\nsshd said: ${sshd.log()}`);
    expect(login.stdout).toContain("clavix-e2e-ok");

    await backToTheWindow();
    await browser.waitUntil(async () => !(await exists(REFUSAL)), {
      timeout: 10_000,
      timeoutMsg: "the refusal stayed on screen after a login the phone signed",
    });
  });
});
