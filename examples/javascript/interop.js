// Usage: node interop.js seal|open <exchange-directory>
import assert from "node:assert/strict";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  createV1Envelope,
  deriveCustomCryptoParameters,
  envelopeCryptoParameters,
  formatApplicationPrivateLink,
  formatCustomPrivateLink,
  generateApplicationCapabilities,
  generateCustomMessageId,
  parseApplicationPrivateLink,
  readV1Envelope,
} from "@wipe-me/sdk";

const SITE = "https://wipe.me";
const attachmentBytes = Uint8Array.from({ length: 600_000 }, (_, index) => index % 251);
const messageFrom = (language) => `Hello from ${language} · привет 👋`;

async function seal(directory, kind, link, parameters, passphrase) {
  const sealed = await createV1Envelope({
    ...parameters,
    message: messageFrom("javascript"),
    attachments: [{ name: "data.bin", type: "application/octet-stream", kind: "file", data: attachmentBytes }],
  });
  await writeFile(join(directory, `javascript-${kind}.json`), JSON.stringify({
    from: "javascript",
    link,
    passphrase,
    envelope: Buffer.from(sealed.envelope).toString("base64"),
    deletion_key: sealed.deletionKeyHeader,
  }));
}

async function sealAll(directory) {
  // The link carries the secret in its fragment.
  const capabilities = generateApplicationCapabilities();
  await seal(directory, "automatic",
    formatApplicationPrivateLink(SITE, capabilities.messageId, capabilities.secret),
    envelopeCryptoParameters(capabilities));

  // The passphrase is shared separately and never appears in the link.
  const passphrase = "café horse battery staple";
  const messageId = generateCustomMessageId();
  await seal(directory, "passphrase",
    formatCustomPrivateLink(SITE, messageId),
    await deriveCustomCryptoParameters(passphrase, messageId), passphrase);
}

async function openAll(directory) {
  const names = (await readdir(directory)).filter((name) => name.endsWith(".json") && !name.startsWith(".")).sort();
  assert.ok(names.length > 0, "nothing to open; run seal first");
  for (const name of names) {
    const bundle = JSON.parse(await readFile(join(directory, name), "utf8"));
    const link = parseApplicationPrivateLink(bundle.link);
    const formatted = link.customPassphrase
      ? formatCustomPrivateLink(SITE, link.messageId)
      : formatApplicationPrivateLink(SITE, link.messageId, link.secret);
    assert.equal(formatted, bundle.link);

    const parameters = link.customPassphrase
      ? await deriveCustomCryptoParameters(bundle.passphrase, link.messageId)
      : envelopeCryptoParameters(link);
    const opened = await readV1Envelope({ ...parameters, envelope: Buffer.from(bundle.envelope, "base64") });
    assert.equal(opened.manifest.message, messageFrom(bundle.from));
    assert.equal(opened.deletionKeyHeader, bundle.deletion_key);
    assert.equal(opened.attachments.length, 1);
    assert.deepEqual(opened.attachments[0].data, attachmentBytes);
    console.log(`javascript opened ${name}: ${opened.manifest.message}`);
  }
}

const [command, directory] = process.argv.slice(2);
if (!directory || !["seal", "open"].includes(command)) {
  throw new Error("usage: node interop.js seal|open <exchange-directory>");
}
await (command === "seal" ? sealAll : openAll)(directory);
