const mongoose = require('mongoose');

// API tokens (AES-20): a named credential for scripts and secondaries, with scopes and an expiry. The secret is shown
// once and only its SHA-256 is kept. A token is valid while it is not revoked, not expired and its ownerEpoch equals
// the owner's apiTokenEpoch (bumped by "sign out everywhere", a password change, a deactivation, "revoke all tokens").
const apiTokenSchema = new mongoose.Schema(
    {
        owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
        name: { type: String, required: true, trim: true, minlength: 1, maxlength: 100 },
        hash: { type: String, required: true, select: false },
        scopes: { type: [String], default: [] },
        // empty: every zone the owner may use; else only these
        zones: { type: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Zone' }], default: [] },
        // empty: from everywhere; else only from these networks (CIDR)
        networks: { type: [String], default: [] },
        expiresAt: { type: Date, required: true },
        lastUsedAt: { type: Date, default: null },
        revokedAt: { type: Date, default: null },
        ownerEpoch: { type: Number, required: true },
    },
    { collection: 'apitokens', versionKey: false, timestamps: { createdAt: true, updatedAt: false } }
);

module.exports = mongoose.model('ApiToken', apiTokenSchema);
