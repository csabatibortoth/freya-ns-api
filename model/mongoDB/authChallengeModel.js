const mongoose = require('mongoose');

// The step between the password and the second factor (AES-19): a challenge is handed out after a right password,
// kept only as the SHA-256 of its random id, valid for 5 minutes and 5 wrong codes, used up by the first right one.
const authChallengeSchema = new mongoose.Schema(
    {
        _id: { type: String },
        user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
        tokenVersion: { type: Number, required: true },
        attempts: { type: Number, default: 0 },
        expiresAt: { type: Date, required: true, index: { expires: 0 } },
    },
    { collection: 'authchallenges', versionKey: false }
);

module.exports = mongoose.model('AuthChallenge', authChallengeSchema);
