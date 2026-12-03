const mongoose = require('mongoose');

// Failed sign-ins, counted per key (AES-18): an account, an address, or an account from one address.
// The key is a SHA-256, so neither user names nor addresses are stored. Kept in MongoDB so that every
// server process that shares the database counts together. MongoDB removes an entry after expiresAt.
const loginAttemptSchema = new mongoose.Schema(
    {
        key: { type: String, required: true, unique: true },
        failures: { type: Number, default: 0 },
        windowStart: { type: Date, required: true },
        lockedUntil: { type: Date, default: null },
        expiresAt: { type: Date, required: true, index: { expires: 0 } },
    },
    { collection: 'loginattempts', versionKey: false }
);

module.exports = mongoose.model('LoginAttempt', loginAttemptSchema);
