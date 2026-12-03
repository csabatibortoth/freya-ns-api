// Two-factor sign-in with TOTP (AES-19): enrolment, the check at sign-in, switching off, the reset by an admin or on
// the server, and the key. Design r6 (Gordon's review): an account with two-factor sign-in is NEVER signed in with
// the password alone; without the key, or when its secret can not be decrypted, only a recovery code lets it in.
const crypto = require('crypto');
const mongoose = require('mongoose');

const config = require('../../config/config');
const User = require('../../model/mongoDB/userModel');
const AuthChallenge = require('../../model/mongoDB/authChallengeModel');
const HttpError = require('../httpError');
const logService = require('../logService/logService');
const totp = require('./totp');

const CHALLENGE_SECONDS = 5 * 60;
const MAX_CODE_ATTEMPTS = 5;
const ENROL_MINUTES = 15; // a setup that was started and not confirmed is forgotten after this
const KEY_DOC = 'totpKey';

const sha = (value) => crypto.createHash('sha256').update(String(value)).digest('hex');
const notAvailable = () => new HttpError(403, 'Two-factor sign-in is not available on this server: use a recovery code, or ask an admin');

let parsedKey;
// The key, or null when FREYA_TOTP_KEY is not set (or not 32 bytes: then prepare() fails at start)
function key() {
    if (parsedKey === undefined) {
        try {
            parsedKey = config.totpKey ? totp.parseKey(config.totpKey) : null;
        } catch {
            parsedKey = null;
        }
    }
    return parsedKey;
}

const available = () => Boolean(key());
const required = () => config.totpRequiredForAdmins;

/**
 * At start, before the first sign-in: the key is checked, and its check value is kept, so that a different key is
 * told apart from damaged data. "Required for admins" without a key stops the start: admins could not sign in.
 */
async function prepare() {
    if (config.totpKey && !key()) throw new Error('FREYA_TOTP_KEY must be 32 bytes in base64 (for example: openssl rand -base64 32)');
    if (required() && !key()) throw new Error('FREYA_TOTP_REQUIRED_FOR_ADMINS needs FREYA_TOTP_KEY');
    const guards = mongoose.connection.collection('authguards');
    const enrolled = await User.countDocuments({ twoFactor: true });
    if (!key()) {
        if (enrolled) logService.addSecurityLogWarnEntry(`Two-factor sign-in: ${enrolled} account(s) have it, but FREYA_TOTP_KEY is not set: they can sign in only with a recovery code`);
        return;
    }
    const check = totp.keyCheck(key());
    const stored = await guards.findOne({ _id: KEY_DOC });
    if (!stored) {
        await guards.updateOne({ _id: KEY_DOC }, { $setOnInsert: { check, at: new Date() } }, { upsert: true });
    } else if (stored.check !== check && enrolled) {
        logService.addErrorLogErrorEntry('Two-factor sign-in: FREYA_TOTP_KEY is not the key the secrets were made with: enrolled accounts can sign in only with a recovery code (or rotate the key with scripts/rotate-totp-key.js)');
    } else if (stored.check !== check) {
        await guards.updateOne({ _id: KEY_DOC }, { $set: { check, at: new Date() } });
    }
}

const userWithSecrets = (id) => User.findById(id).select('+passwordHash +totp +recovery');

async function assertPassword(user, password) {
    const { verifyPassword } = require('../authService/authService');
    if (typeof password !== 'string' || !(await verifyPassword(password, user.passwordHash))) throw new HttpError(400, 'password is incorrect');
}

/** Starts the setup (password again): the secret is kept pending until a code proves it. */
async function startEnrol(userId, { password } = {}) {
    if (!available()) throw new HttpError(409, 'Two-factor sign-in is not available on this server (FREYA_TOTP_KEY is not set)');
    const user = await userWithSecrets(userId);
    if (!user) throw new HttpError(404, 'User not found');
    await assertPassword(user, password);
    if (user.twoFactor) throw new HttpError(409, 'Two-factor sign-in is on already');
    const secret = totp.newSecret();
    user.totp = { ...(user.totp?.toObject?.() ?? {}), pendingEnc: totp.encryptSecret(key(), String(user._id), secret), pendingKeyId: totp.keyId(key()), pendingAt: new Date() };
    await user.save();
    return { uri: totp.otpauthUri({ secret, issuer: config.serverName || 'freya', account: user.username }), key: totp.groupKey(secret) };
}

/** Confirms the setup with a code of the app: two-factor sign-in is on, and the recovery codes are shown once. */
async function confirmEnrol(userId, { code } = {}) {
    if (!available()) throw new HttpError(409, 'Two-factor sign-in is not available on this server');
    const user = await userWithSecrets(userId);
    if (!user) throw new HttpError(404, 'User not found');
    const pending = user.totp?.pendingEnc;
    if (!pending || !user.totp.pendingAt || Date.now() - user.totp.pendingAt.getTime() > ENROL_MINUTES * 60_000) throw new HttpError(409, 'Start the setup again');
    let secret;
    try {
        secret = totp.decryptSecret(key(), String(user._id), pending);
    } catch {
        throw new HttpError(409, 'Start the setup again');
    }
    const step = totp.verifyTotp(secret, code, Date.now());
    if (step === null) throw Object.assign(new HttpError(400, 'The code is not right: check the time of the device'), { details: { code: 'not right' } });
    const codes = totp.newRecoveryCodes();
    const done = await User.updateOne(
        { _id: user._id, twoFactor: { $ne: true }, 'totp.pendingEnc': pending },
        {
            $set: {
                twoFactor: true,
                totp: { secretEnc: pending, keyId: user.totp.pendingKeyId, lastStep: step, enabledAt: new Date(), pendingEnc: null, pendingKeyId: null, pendingAt: null },
                recovery: codes.map((text) => ({ h: totp.hashRecovery(totp.normalizeRecovery(text)), used: false })),
            },
            $inc: { tokenVersion: 1 }, // every session ends; the current one is issued again by the route
        }
    );
    if (!done.modifiedCount) throw new HttpError(409, 'Start the setup again');
    logService.addSecurityLogInfoEntry('Two-factor sign-in switched on: ', user.username);
    return { recoveryCodes: codes };
}

/**
 * The second factor of a user: a TOTP code (step compare-and-set: a code works once) or a recovery code
 * (compare-and-set from unused to used). Throws 403 when the code can not be checked (no key, a secret that can not be
 * decrypted); returns false for a wrong code.
 */
async function verifyFactor(userId, { code, recoveryCode } = {}) {
    const user = await User.findById(userId).select('+totp +recovery').lean();
    if (!user?.twoFactor) return false;
    if (recoveryCode !== undefined && recoveryCode !== null && recoveryCode !== '') {
        const normal = totp.normalizeRecovery(recoveryCode);
        if (!normal) return false;
        const hash = totp.hashRecovery(normal);
        const done = await User.updateOne({ _id: userId, recovery: { $elemMatch: { h: hash, used: false } } }, { $set: { 'recovery.$.used': true } });
        return { ok: done.modifiedCount === 1, kind: 'recovery code', left: (user.recovery ?? []).filter((item) => !item.used).length - (done.modifiedCount ? 1 : 0) };
    }
    if (!available()) throw notAvailable();
    let secret;
    try {
        secret = totp.decryptSecret(key(), String(user._id), user.totp?.secretEnc);
    } catch {
        logService.addErrorLogErrorEntry('Two-factor sign-in: the secret of ', user.username, ' can not be decrypted (another FREYA_TOTP_KEY, or damaged data)');
        throw notAvailable();
    }
    const step = totp.verifyTotp(secret, code, Date.now(), { lastStep: user.totp?.lastStep ?? -1 });
    if (step === null) return { ok: false, kind: 'code' };
    // two requests with the same code: one wins
    const done = await User.updateOne({ _id: userId, 'totp.lastStep': { $lt: step } }, { $set: { 'totp.lastStep': step } });
    return { ok: done.modifiedCount === 1, kind: 'code' };
}

/** Switching it off by the user: the password and a current code (or a recovery code). */
async function disable(userId, { password, code, recoveryCode } = {}) {
    const user = await userWithSecrets(userId);
    if (!user) throw new HttpError(404, 'User not found');
    await assertPassword(user, password);
    if (!user.twoFactor) throw new HttpError(409, 'Two-factor sign-in is off');
    const factor = await verifyFactor(userId, { code, recoveryCode });
    if (!factor.ok) throw Object.assign(new HttpError(400, 'The code is not right'), { details: { [recoveryCode ? 'recoveryCode' : 'code']: 'not right' } });
    await clear(userId);
    logService.addSecurityLogInfoEntry('Two-factor sign-in switched off: ', user.username);
}

// Off, and every session of the user ends (their API tokens stay: the decided boundary, AES-20)
async function clear(userId) {
    const done = await User.updateOne({ _id: userId }, { $set: { twoFactor: false }, $unset: { totp: 1, recovery: 1 }, $inc: { tokenVersion: 1 } });
    if (!done.matchedCount) throw new HttpError(404, 'User not found');
}

/** The reset by an admin (not of their own account) or on the server (scripts/reset-2fa.js). */
async function reset(userId, actor) {
    if (!mongoose.isValidObjectId(String(userId))) throw new HttpError(404, 'User not found');
    if (actor?.id && String(actor.id) === String(userId)) throw new HttpError(403, 'You can not reset your own two-factor sign-in: switch it off under Account');
    const user = await User.findById(userId).select('username twoFactor').lean();
    if (!user) throw new HttpError(404, 'User not found');
    await clear(userId);
    logService.addSecurityLogWarnEntry('Two-factor sign-in reset: ', user.username, ' by ', actor?.username ?? 'the server');
    return { id: String(userId), name: user.username, wasOn: Boolean(user.twoFactor) };
}

// ---- the challenge between the password and the second factor

async function createChallenge(user) {
    const id = crypto.randomBytes(32).toString('base64url');
    await AuthChallenge.create({ _id: sha(id), user: user._id, tokenVersion: user.tokenVersion ?? 0, expiresAt: new Date(Date.now() + CHALLENGE_SECONDS * 1000) });
    return id;
}

async function getChallenge(id) {
    if (typeof id !== 'string' || id.length < 20 || id.length > 100) return null;
    const doc = await AuthChallenge.findById(sha(id)).lean();
    if (!doc || doc.expiresAt.getTime() <= Date.now()) return null;
    return doc;
}

/** A wrong code: counted; the 5th ends the challenge. */
async function failChallenge(id) {
    const doc = await AuthChallenge.findOneAndUpdate({ _id: sha(id) }, { $inc: { attempts: 1 } }, { new: true }).lean();
    if (!doc || doc.attempts >= MAX_CODE_ATTEMPTS) await AuthChallenge.deleteOne({ _id: sha(id) });
}

/** Takes the challenge for good: true for exactly one caller. */
async function claimChallenge(id) {
    return (await AuthChallenge.deleteOne({ _id: sha(id) })).deletedCount === 1;
}

module.exports = {
    CHALLENGE_SECONDS, MAX_CODE_ATTEMPTS, available, required, prepare, startEnrol, confirmEnrol, verifyFactor, disable, reset,
    createChallenge, getChallenge, failChallenge, claimChallenge,
    // for the rotation script and the tests
    key, resetKeyCache: () => { parsedKey = undefined; },
};
