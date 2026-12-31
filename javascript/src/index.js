export { APIError, WipeClient, createXHRTransport } from "./api.js";
export {
  BASE58BTC_ALPHABET,
  AUTOMATIC_MESSAGE_ID_LENGTH,
  AUTOMATIC_SECRET_LENGTH,
  CUSTOM_MESSAGE_ID_LENGTH,
  CHUNK_SIZE,
  MAX_FREE_EXPIRY_MS,
  MAX_FREE_MESSAGE_BYTES,
  MESSAGE_ID_LENGTH,
  PROTOCOL_VERSION,
  SECRET_LENGTH,
} from "./constants.js";

import {
  BASE58BTC_ALPHABET,
  AUTOMATIC_MESSAGE_ID_LENGTH,
  AUTOMATIC_SECRET_LENGTH,
  CUSTOM_MESSAGE_ID_LENGTH,
  MESSAGE_ID_LENGTH,
  SECRET_LENGTH,
} from "./constants.js";


export function normalizeBase58(value, expectedLength) {
  if (typeof value !== "string") throw new TypeError("Base58 value must be a string");
  const canonical = value.replaceAll("-", "").replaceAll(" ", "");
  if (canonical.length !== expectedLength) {
    throw new Error(`Expected ${expectedLength} Base58 characters, got ${canonical.length}`);
  }
  for (const character of canonical) {
    if (!BASE58BTC_ALPHABET.includes(character)) throw new Error(`Invalid Base58 character ${JSON.stringify(character)}`);
  }
  return canonical;
}

export function groupBase58(value, size = 4) {
  if (!Number.isInteger(size) || size < 1) throw new RangeError("Group size must be positive");
  return Array.from({ length: Math.ceil(value.length / size) }, (_, index) => value.slice(index * size, (index + 1) * size)).join("-");
}

export function parsePrivateLink(value) {
  const url = new URL(value);
  const segment = url.pathname.split("/").filter(Boolean).at(-1) ?? "";
  return {
    // URL percent-encodes the spaces that protocol v1 allows as separators.
    messageId: normalizeBase58(decodeURIComponent(segment), MESSAGE_ID_LENGTH),
    secret: normalizeBase58(decodeURIComponent(url.hash.slice(1)), SECRET_LENGTH),
  };
}

export function formatPrivateLink(site, messageId, secret) {
  const url = new URL(site);
  url.pathname = `${url.pathname.replace(/\/$/, "")}/${groupBase58(normalizeBase58(messageId, MESSAGE_ID_LENGTH))}`;
  url.hash = groupBase58(normalizeBase58(secret, SECRET_LENGTH));
  return url.toString();
}

export function parseApplicationPrivateLink(value) {
  const url = new URL(value);
  if (!/^https?:$/.test(url.protocol) || !url.host || url.username || url.password || url.search) throw new Error("Invalid private link");
  const segment = url.pathname.split("/").filter(Boolean).at(-1) ?? "";
  const raw = segment.replaceAll("-", "").replaceAll(" ", "");
  if (raw.length === CUSTOM_MESSAGE_ID_LENGTH) {
    if (!validGroups(segment, 4, 2) || url.hash) throw new Error("Invalid private link");
    return { messageId: normalizeBase58(raw, CUSTOM_MESSAGE_ID_LENGTH), secret: "", customPassphrase: true, legacy: false };
  }
  if (raw.length === AUTOMATIC_MESSAGE_ID_LENGTH) {
    if (!validGroups(segment, 3, 3) || !validGroups(url.hash.slice(1), 3, 4)) throw new Error("Invalid private link");
    return { messageId: normalizeBase58(raw, AUTOMATIC_MESSAGE_ID_LENGTH), secret: normalizeBase58(url.hash.slice(1), AUTOMATIC_SECRET_LENGTH), customPassphrase: false, legacy: false };
  }
  if (!validGroups(segment, 4, 3) || !validGroups(url.hash.slice(1), 4, 4)) throw new Error("Invalid private link");
  const legacy = parsePrivateLink(value);
  return { ...legacy, customPassphrase: false, legacy: true };
}

export function envelopeCryptoParameters(link) {
  if (link?.customPassphrase) throw new Error("Custom passphrase is required");
  if (link?.legacy) return { messageId: normalizeBase58(link.messageId, MESSAGE_ID_LENGTH), secret: normalizeBase58(link.secret, SECRET_LENGTH) };
  return {
    messageId: `111${normalizeBase58(link?.messageId, AUTOMATIC_MESSAGE_ID_LENGTH)}`,
    secret: `1111${normalizeBase58(link?.secret, AUTOMATIC_SECRET_LENGTH)}`,
  };
}

export function generateApplicationCapabilities(random = globalThis.crypto) {
  return { messageId: randomBase58FromCrypto(AUTOMATIC_MESSAGE_ID_LENGTH, random), secret: randomBase58FromCrypto(AUTOMATIC_SECRET_LENGTH, random) };
}

export function formatApplicationPrivateLink(site, messageId, secret) {
  const url = new URL(site);
  if (!/^https?:$/.test(url.protocol) || !url.host) throw new Error("Invalid site URL");
  url.pathname = `${url.pathname.replace(/\/$/, "")}/${groupBase58(normalizeBase58(messageId, AUTOMATIC_MESSAGE_ID_LENGTH), 3)}`;
  url.search = "";
  url.hash = groupBase58(normalizeBase58(secret, AUTOMATIC_SECRET_LENGTH), 3);
  return url.toString();
}

export function formatCustomPrivateLink(site, messageId) {
  const url = new URL(site);
  if (!/^https?:$/.test(url.protocol) || !url.host) throw new Error("Invalid site URL");
  url.pathname = `${url.pathname.replace(/\/$/, "")}/${groupBase58(normalizeBase58(messageId, CUSTOM_MESSAGE_ID_LENGTH), 4)}`;
  url.search = "";
  url.hash = "";
  return url.toString();
}

export async function deriveCustomCryptoParameters(passphrase, publicMessageId) {
  const id = normalizeBase58(publicMessageId, CUSTOM_MESSAGE_ID_LENGTH);
  if (typeof passphrase !== "string") throw new TypeError("passphrase must be a string");
  const normalized = passphrase.normalize("NFC");
  const length = Array.from(normalized).length;
  if (length < 8 || length > 256) throw new Error("passphrase must contain 8 through 256 characters");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`wipe.me/custom-passphrase/v1\0${id}\0${normalized}`)));
  const encoded = encodeBase58(digest).padStart(SECRET_LENGTH, "1");
  return { messageId: `1111${id}`, secret: encoded.slice(-SECRET_LENGTH) };
}

function validGroups(value, size, count) {
  const parts = value.split("-");
  return parts.length === count && parts.every((part) => part.length === size);
}

function randomBase58FromCrypto(length, random) {
  if (!random?.getRandomValues) throw new Error("Secure randomness is unavailable");
  const output = []; const sample = new Uint8Array(32);
  while (output.length < length) {
    random.getRandomValues(sample);
    for (const byte of sample) {
      if (byte >= 232) continue;
      output.push(BASE58BTC_ALPHABET[byte % 58]);
      if (output.length === length) break;
    }
  }
  return output.join("");
}

function encodeBase58(input) {
  if (!input.length) return "";
  const digits = [0];
  for (const byte of input) {
    let carry = byte;
    for (let index = 0; index < digits.length; index += 1) {
      carry += digits[index] << 8;
      digits[index] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
  }
  for (const byte of input) { if (byte !== 0) break; digits.push(0); }
  return digits.reverse().map((digit) => BASE58BTC_ALPHABET[digit]).join("");
}

export {
  CIPHER_VERSION,
  DEFAULT_KDF,
  MAX_ENVELOPE_BYTES,
  ProtocolError,
  bytesToBase64Url,
  createV1Envelope,
  deriveV1DeletionKey,
  estimateV1EnvelopeBytes,
  validateCryptoChunkBytes,
  generateCustomMessageId,
  generateMessageId,
  generateSecret,
  randomBase58,
  readV1Envelope,
} from "./crypto.js";
export { DEFAULT_CRYPTO_CHUNK_BYTES, DEFAULT_PROGRESS_CHUNK_BYTES, MAX_CRYPTO_CHUNK_BYTES, MIN_CRYPTO_CHUNK_BYTES } from "./constants.js";
