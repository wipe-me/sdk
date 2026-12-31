import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
  deriveCustomCryptoParameters,
  envelopeCryptoParameters,
  formatApplicationPrivateLink,
  formatCustomPrivateLink,
  formatPrivateLink,
  normalizeBase58,
  parseApplicationPrivateLink,
  parsePrivateLink,
} from "../src/index.js";

const fixtures = JSON.parse(await readFile(new URL("../../fixtures/v1/application-links.json", import.meta.url)));
const linkCases = JSON.parse(await readFile(new URL("../../fixtures/v1/link-cases.json", import.meta.url)));

test("matches the shared private-link cases", () => {
  assert.ok(linkCases.valid.length > 0 && linkCases.invalid.length > 0);
  for (const { link, message_id: messageId, secret } of linkCases.valid) {
    assert.deepEqual(parsePrivateLink(link), { messageId, secret }, link);
  }
  for (const { value, length, reason } of linkCases.invalid) {
    assert.throws(() => normalizeBase58(value, length), undefined, reason);
  }
});

test("normalizes presentation separators", () => {
  assert.equal(normalizeBase58("1K7m-Q2xR 8VpC", 12), "1K7mQ2xR8VpC");
});

test("parses and expands compact automatic application links", () => {
  const vector = fixtures.compactAutomatic;
  const parsed = parseApplicationPrivateLink(vector.url);
  assert.deepEqual(parsed, { messageId: vector.publicMessageId, secret: vector.publicSecret, customPassphrase: false, legacy: false });
  assert.deepEqual(envelopeCryptoParameters(parsed), { messageId: vector.envelopeMessageId, secret: vector.envelopeSecret });
  assert.equal(formatApplicationPrivateLink("https://wipe.me", vector.publicMessageId, vector.publicSecret), vector.url);
});

test("derives NFC-normalized manual passphrase capabilities", async () => {
  const vector = fixtures.manualPassphrase;
  assert.deepEqual(parseApplicationPrivateLink(vector.url), { messageId: vector.publicMessageId, secret: "", customPassphrase: true, legacy: false });
  assert.deepEqual(await deriveCustomCryptoParameters(vector.passphrase, vector.publicMessageId), { messageId: vector.envelopeMessageId, secret: vector.envelopeSecret });
  assert.equal(formatCustomPrivateLink("https://wipe.me", vector.publicMessageId), vector.url);
});

test("keeps legacy automatic links readable and rejects malformed groups", () => {
  const vector = fixtures.legacyAutomatic;
  assert.deepEqual(envelopeCryptoParameters(parseApplicationPrivateLink(vector.url)), { messageId: vector.messageId, secret: vector.secret });
  for (const bad of ["https://wipe.me/aB1-cD2#123-456-789-oab", "https://wipe.me/aB1-cD2-eF3#123-456-789-0ab", "https://wipe.me/aBc1-dEf2#secret"]) {
    assert.throws(() => parseApplicationPrivateLink(bad));
  }
});

test("rejects ambiguous Base58 characters", () => {
  assert.throws(() => normalizeBase58("0K7mQ2xR8VpC", 12));
});

test("formats and parses private links without sending the fragment", () => {
  const link = formatPrivateLink("https://wipe.me", "1K7mQ2xR8VpC", "7YWHMfk9JCB7P4eG");
  assert.equal(link, "https://wipe.me/1K7m-Q2xR-8VpC#7YWH-Mfk9-JCB7-P4eG");
  assert.deepEqual(parsePrivateLink(link), { messageId: "1K7mQ2xR8VpC", secret: "7YWHMfk9JCB7P4eG" });
});
