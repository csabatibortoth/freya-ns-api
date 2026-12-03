// Sign-in protection (AES-18). Failed sign-ins are counted in three ways, within a window of 15 minutes:
// - one account from one address: after 5 failures a wait that doubles with each further failure, from 1 minute
//   up to 15 (guessing from one place gets slow fast);
// - one account from anywhere: after 30 failures a wait of 5 minutes (guessing from many places is slowed, and the
//   wait is short and bounded: somebody who knows a user name can not lock its owner out for long);
// - one address for any account: after 100 failures a wait of 15 minutes (trying one password on many accounts).
// During a wait the password does not count. A wait of an ADDRESS is answered with 429 and Retry-After: it is the
// same whatever name is typed. A wait of an ACCOUNT is answered like a wrong password (401, see authService), so a
// locked account looks like any other name: otherwise the user name and the e-mail address of one account, both
// waiting while an unknown name is not, would show that they belong together (Gordon's review).
// A successful sign-in clears the counts of its account.
// The counts are kept in MongoDB, so several server processes on one database count together. `login` is the key of
// the account (authService: its id when the account exists, else the name typed), so all names of one account count once.
const crypto = require('crypto');

const LoginAttempt = require('../../model/mongoDB/loginAttemptModel');
const HttpError = require('../httpError');

const MINUTE = 60 * 1000;
const WINDOW = 15 * MINUTE;
const RULES = {
    pair: { free: 5, wait: (over) => Math.min(MINUTE * 2 ** (over - 1), 15 * MINUTE) },
    account: { free: 30, wait: () => 5 * MINUTE },
    address: { free: 100, wait: () => 15 * MINUTE },
};

const digest = (...parts) => crypto.createHash('sha256').update(parts.join('\0')).digest('hex');
const keysOf = (login, ip) => ({
    pair: digest('pair', login, ip),
    account: digest('account', login),
    address: digest('address', ip),
});

function lockedError(until, now) {
    const minutes = Math.max(1, Math.ceil((until - now) / MINUTE));
    const err = new HttpError(429, `Too many failed sign-ins. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`);
    err.retryAfter = Math.ceil((until - now) / 1000);
    return err;
}

/** The seconds left of the waits that run: { account, address } (0 when none). `account` covers both account counts. */
async function waits(login, ip, now = Date.now()) {
    const keys = keysOf(login, ip);
    const locked = await LoginAttempt.find({ key: { $in: Object.values(keys) }, lockedUntil: { $gt: new Date(now) } }).select('key lockedUntil -_id').lean();
    const left = (entries) => (entries.length ? Math.ceil((Math.max(...entries.map((entry) => entry.lockedUntil.getTime())) - now) / 1000) : 0);
    return {
        account: left(locked.filter((entry) => entry.key !== keys.address)),
        address: left(locked.filter((entry) => entry.key === keys.address)),
    };
}

/** Throws a 429 when the address waits; returns true when the account waits (the caller answers that like a wrong password). */
async function check(login, ip, now = Date.now()) {
    const { account, address } = await waits(login, ip, now);
    if (address) throw lockedError(now + address * 1000, now);
    return account > 0;
}

/** Counts a failed sign-in; the count and the start of its window move in one atomic step per key. */
async function failed(login, ip, now = Date.now()) {
    const at = new Date(now);
    const old = new Date(now - WINDOW);
    await Promise.all(Object.entries(keysOf(login, ip)).map(async ([kind, key]) => {
        const fresh = { $lt: [{ $ifNull: ['$windowStart', new Date(0)] }, old] };
        const entry = await LoginAttempt.findOneAndUpdate({ key }, [{
            $set: {
                failures: { $cond: [fresh, 1, { $add: [{ $ifNull: ['$failures', 0] }, 1] }] },
                windowStart: { $cond: [fresh, at, '$windowStart'] },
                lockedUntil: { $ifNull: ['$lockedUntil', null] },
                expiresAt: new Date(now + WINDOW),
            },
        }], { upsert: true, returnDocument: 'after', lean: true, updatePipeline: true });
        const over = entry.failures - RULES[kind].free;
        if (over <= 0) return;
        const until = new Date(now + RULES[kind].wait(over));
        await LoginAttempt.updateOne({ key }, { $max: { lockedUntil: until, expiresAt: new Date(until.getTime() + WINDOW) } });
    }));
}

/**
 * A sign-in refused during a wait of the account: nothing is counted, but the same three writes as a counted failure
 * are made (each keeps its entry at least until the end of the window), so this answer takes as long as a wrong password.
 */
async function seen(login, ip, now = Date.now()) {
    await Promise.all(Object.values(keysOf(login, ip)).map((key) => LoginAttempt.findOneAndUpdate(
        { key }, [{ $set: { expiresAt: { $max: [{ $ifNull: ['$expiresAt', new Date(0)] }, new Date(now + WINDOW)] }, windowStart: { $ifNull: ['$windowStart', new Date(now)] }, failures: { $ifNull: ['$failures', 0] }, lockedUntil: { $ifNull: ['$lockedUntil', null] } } }],
        { upsert: true, returnDocument: 'after', lean: true, updatePipeline: true }
    )));
}

/** A successful sign-in: the counts of the account (from everywhere, and from this address) start again. */
async function succeeded(login, ip) {
    const { pair, account } = keysOf(login, ip);
    await LoginAttempt.deleteMany({ key: { $in: [pair, account] } });
}

module.exports = { check, waits, failed, seen, succeeded, RULES, WINDOW };
