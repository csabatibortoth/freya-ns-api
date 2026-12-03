// Sign-in protection (AES-18). Failed sign-ins are counted in three ways, within a window of 15 minutes:
// - one account from one address: after 5 failures a wait that doubles with each further failure, from 1 minute
//   up to 15 (guessing from one place gets slow fast);
// - one account from anywhere: after 30 failures a wait of 5 minutes (guessing from many places is slowed, and the
//   wait is short and bounded: somebody who knows a user name can not lock its owner out for long);
// - one address for any account: after 100 failures a wait of 15 minutes (trying one password on many accounts).
// While a wait runs, the sign-in is refused before the password is checked, with the same answer for every user
// name, so it tells nothing about which accounts exist. A successful sign-in clears the counts of its account.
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

/** Throws a 429 when a wait runs for this account, address, or the two together. */
async function check(login, ip, now = Date.now()) {
    const keys = Object.values(keysOf(login, ip));
    const locked = await LoginAttempt.find({ key: { $in: keys }, lockedUntil: { $gt: new Date(now) } }).select('lockedUntil -_id').lean();
    if (locked.length) throw lockedError(Math.max(...locked.map((entry) => entry.lockedUntil.getTime())), now);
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

/** A successful sign-in: the counts of the account (from everywhere, and from this address) start again. */
async function succeeded(login, ip) {
    const { pair, account } = keysOf(login, ip);
    await LoginAttempt.deleteMany({ key: { $in: [pair, account] } });
}

module.exports = { check, failed, succeeded, RULES, WINDOW };
