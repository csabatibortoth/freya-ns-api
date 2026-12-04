const { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomInt, timingSafeEqual } = require('crypto');

// Ported from Samverk (samverk-api src/security/totp.js, reviewed there: SMV-18/49) for AES-19, same author.
// A second factor for people: time-based one-time codes (TOTP, RFC 6238 on HOTP, RFC 4226) with SHA-1, six digits and 30 seconds: what every authenticator app
// does. No dependency: HMAC and the base32 of RFC 4648 are a few lines. Everything here is a pure function (the time is a parameter), so it is tested with the
// vectors of the RFC. The secret is kept ENCRYPTED in the database (AES-256-GCM, bound to the user id), and the recovery codes only as hashes.

const STEP_SECONDS = 30;
const DIGITS = 6;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0; let value = 0; let out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (!/^[A-Z2-7]*$/.test(clean)) throw new Error('not base32');
  let bits = 0; let value = 0; const out = [];
  for (const c of clean) {
    value = (value << 5) | ALPHABET.indexOf(c); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

/** HOTP (RFC 4226): the code for one counter value. */
function hotp(secret, counter, digits = DIGITS) {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac('sha1', secret).update(msg).digest();
  const offset = mac[mac.length - 1] & 15;
  const bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

/** The time step of a moment (30-second steps since 1970). */
const stepOf = (ms, stepSeconds = STEP_SECONDS) => Math.floor(ms / 1000 / stepSeconds);

/** TOTP (RFC 6238): the code for a moment. */
const totp = (secret, ms, digits = DIGITS, stepSeconds = STEP_SECONDS) => hotp(secret, stepOf(ms, stepSeconds), digits);

const sameText = (a, b) => { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };

/**
 * Checks a code typed by a person. Accepts the current step and one before and after (clocks differ a little), and refuses a step that was already used
 * (`lastStep`): a code can be used once. Every candidate is compared (no early exit), in constant time.
 * @returns {number|null} the step that matched (to be saved as the new lastStep), or null
 */
function verifyTotp(secret, code, ms, { lastStep = -1, window = 1 } = {}) {
  const typed = String(code ?? '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(typed)) return null;
  const now = stepOf(ms);
  let found = null;
  for (let step = now - window; step <= now + window; step++) {
    const ok = sameText(hotp(secret, step), typed);
    if (ok && step > lastStep && (found === null || step > found)) found = step;
  }
  return found;
}

/** A new secret: 20 random bytes (160 bits, the size of the SHA-1 key), as a Buffer. */
const newSecret = () => randomBytes(20);

/** The setup key as people type it into an app: groups of four. */
const groupKey = (secret) => base32Encode(secret).replace(/(.{4})/g, '$1 ').trim();

/** The address that authenticator apps read (a QR code carries it): otpauth://totp/Issuer:account?secret=...&issuer=... */
function otpauthUri({ secret, issuer, account }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${base32Encode(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${STEP_SECONDS}`;
}

// ---------------- the secret at rest ----------------
// "v1.<iv>.<tag>.<ciphertext>" (base64url): AES-256-GCM with a random 96-bit IV; the user name is authenticated data, so a ciphertext copied to another
// account does not decrypt. The key (32 bytes) is in the settings of the API, not in the database: a copy of the database alone holds no usable secret.
function parseKey(text) {
  const key = Buffer.from(String(text ?? ''), 'base64');
  if (key.length !== 32) throw new Error('the secret key must be 32 bytes in base64 (for example: openssl rand -base64 32)');
  return key;
}
function encryptSecret(key, user, secret) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv); cipher.setAAD(Buffer.from(`freya:totp:${user}`));
  const ct = Buffer.concat([cipher.update(secret), cipher.final()]);
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), ct.toString('base64url')].join('.');
}
function decryptSecret(key, user, stored) {
  const [version, iv, tag, ct] = String(stored ?? '').split('.');
  if (version !== 'v1' || !iv || !tag || !ct) throw new Error('unknown format of the stored secret');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url')); decipher.setAAD(Buffer.from(`freya:totp:${user}`)); decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(ct, 'base64url')), decipher.final()]);
}

// ---------------- recovery codes ----------------
const RECOVERY_COUNT = 10;
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0 O 1 I
/** A recovery code is 12 characters (about 60 bits) in three groups: XXXX-XXXX-XXXX. */
function newRecoveryCodes(count = RECOVERY_COUNT) {
  return Array.from({ length: count }, () => Array.from({ length: 3 }, () => Array.from({ length: 4 }, () => RECOVERY_ALPHABET[randomInt(RECOVERY_ALPHABET.length)]).join('')).join('-'));
}
/** What is typed (any case, with or without dashes and spaces) becomes the form that is hashed, or null when it can not be a recovery code. */
function normalizeRecovery(text) {
  const t = String(text ?? '').toUpperCase().replace(/[\s-]/g, '');
  return /^[A-HJ-NP-Z2-9]{12}$/.test(t) ? t : null;
}
const hashRecovery = (code) => createHash('sha256').update(`freya:recovery:${code}`).digest('hex');
/** The index of the unused recovery code that matches, or -1. All of them are compared (no early exit). */
function findRecovery(list, typed) {
  const code = normalizeRecovery(typed);
  if (!code) return -1;
  const h = hashRecovery(code); let at = -1;
  (list ?? []).forEach((r, i) => { if (!r.used && sameText(r.h, h) && at === -1) at = i; });
  return at;
}

// A check value of the key, kept in the database: tells "a different key" from "damaged data" at start, and names the
// key that encrypted a secret (keyId), so that a rotation can be repeated.
const keyCheck = (key) => createHmac('sha256', key).update('freya:totp:key-check').digest('hex');
const keyId = (key) => keyCheck(key).slice(0, 12);

module.exports = {
    STEP_SECONDS, DIGITS, RECOVERY_COUNT, base32Encode, base32Decode, hotp, stepOf, totp, verifyTotp, newSecret, groupKey, otpauthUri,
    parseKey, encryptSecret, decryptSecret, newRecoveryCodes, normalizeRecovery, hashRecovery, findRecovery, keyCheck, keyId,
};
