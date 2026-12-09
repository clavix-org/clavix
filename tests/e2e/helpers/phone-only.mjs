// The phone-only screen, as the specs drive it: choose the mode at first
// launch, pair the stand-in phone of helpers/approve.mjs, find the socket
// the screen tells the user to point `ssh` at.

export const exists = (selector) => browser.execute((s) => !!document.querySelector(s), selector);
export const text = (selector) =>
  browser.execute((s) => document.querySelector(s)?.textContent ?? "", selector);
export const click = (selector) => browser.execute((s) => document.querySelector(s)?.click(), selector);

export async function shown(selector, what, timeout = 20_000) {
  await browser.waitUntil(() => exists(selector), { timeout, timeoutMsg: `${what} never appeared` });
}

/** The socket the screen tells the user to point ssh at. */
export async function advertisedSocket() {
  await shown(".phone-only-export", "the SSH_AUTH_SOCK line");
  const line = await text(".phone-only-export");
  const socket = line.match(/^export SSH_AUTH_SOCK="(.+)"$/)?.[1];
  if (!socket) throw new Error(`unexpected SSH_AUTH_SOCK line: ${line}`);
  return socket;
}

/**
 * From a fresh profile: choose "phone only" and pair `phone` through the
 * relay at `relayUrl`. Returns the phone's public key line.
 */
export async function pairPhoneOnly(relayUrl, phone) {
  await shown(".onboarding .choice-phone", "the first-launch choice");
  await click(".onboarding .choice-phone");
  await shown(".phone-only .phone-sign-form", "the pairing form");

  // The relay defaults to the hosted one; the tests have their own.
  await browser.execute((url) => {
    const input = document.querySelector("details.phone-sign-relay input[type=url]");
    input.value = url;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, relayUrl);
  await click(".phone-sign-form button[type=submit]");

  await shown(".phone-approval-qr svg", "the pairing QR code");
  const code = (await text(".phone-approval-code")).trim();
  expect(code).toMatch(/^cva2-/);
  const paired = phone.pair(relayUrl, code);

  // Both sides show the same digits; the user says so here.
  await shown(".phone-approval-digits", "the digits to compare");
  await browser.execute(() => {
    const actions = document.querySelectorAll(".phone-approval-pairing .phone-approval-actions button");
    actions[actions.length - 1].click();
  });
  await paired;

  await shown(".phone-sign-pubkey", "the phone's public key");
  const publicKey = (await text(".phone-sign-pubkey")).trim();
  expect(publicKey).toMatch(/^(ecdsa-sha2-nistp256|ssh-ed25519) /);
  return publicKey;
}
