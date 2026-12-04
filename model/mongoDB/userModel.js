const mongoose = require('mongoose');

// admin: everything. editor: zones, records and the blocking. reader: reads them. (AES-21; "user" of older versions
// is a reader: it is migrated at start-up, and accepted as a name for reader in the API.)
const ROLES = ['admin', 'editor', 'reader'];
const roleName = (role) => (role === 'user' ? 'reader' : role);

const userSchema = new mongoose.Schema(
    {
        username: {
            type: String,
            required: true,
            unique: true,
            trim: true,
            lowercase: true,
            minlength: 3,
            maxlength: 32,
            match: [/^[a-z0-9._-]+$/, 'username may only contain letters, digits, ".", "_" and "-"'],
        },
        email: {
            type: String,
            required: true,
            unique: true,
            trim: true,
            lowercase: true,
            maxlength: 254,
            match: [/^[^\s@]+@[^\s@]+$/, 'email is not valid'],
        },
        displayName: { type: String, trim: true, maxlength: 100, default: '' },
        role: { type: String, enum: ROLES, default: 'reader', set: roleName },
        active: { type: Boolean, default: true },
        // The zones (AES-21): allZones is what the user may do in every zone, zones the grants of single zones. Default
        // deny: a new user may see no zone until an admin grants it. An admin may do everything by the role.
        allZones: { type: String, enum: ['none', 'read', 'edit'], default: 'none' },
        zones: {
            type: [{ _id: false, zone: { type: mongoose.Schema.Types.ObjectId, ref: 'Zone', required: true }, rights: { type: String, enum: ['read', 'edit'], required: true } }],
            default: [],
        },
        passwordHash: { type: String, required: true, select: false },
        // Bumped whenever existing tokens must stop working (password change, logout everywhere).
        tokenVersion: { type: Number, default: 0 },
        // Bumped when every API token of the user must stop working (AES-20); a change of the role or of two-factor does not.
        apiTokenEpoch: { type: Number, default: 0 },
        lastLoginAt: { type: Date, default: null },
        // Two-factor sign-in (AES-19): TOTP. The secret is encrypted with FREYA_TOTP_KEY (AES-256-GCM, bound to the user
        // id), the recovery codes are SHA-256 hashes. Never exported, never sent: a server's own enrolment.
        twoFactor: { type: Boolean, default: false },
        totp: {
            type: {
                _id: false,
                secretEnc: { type: String, default: null },
                keyId: { type: String, default: null },
                lastStep: { type: Number, default: -1 },
                enabledAt: { type: Date, default: null },
                pendingEnc: { type: String, default: null },
                pendingKeyId: { type: String, default: null },
                pendingAt: { type: Date, default: null },
            },
            default: undefined,
            select: false,
        },
        recovery: { type: [{ _id: false, h: String, used: { type: Boolean, default: false } }], default: undefined, select: false },
    },
    { timestamps: true }
);

// Supports the "is this the last active admin" check and role/active list filters.
userSchema.index({ role: 1, active: 1 });

function toPublic(doc, ret) {
    ret.id = String(ret._id);
    delete ret._id;
    delete ret.__v;
    delete ret.passwordHash;
    delete ret.tokenVersion;
    delete ret.apiTokenEpoch;
    delete ret.totp;
    delete ret.recovery;
    return ret;
}

userSchema.set('toJSON', { transform: toPublic });

const User = mongoose.model('User', userSchema);

module.exports = User;
module.exports.ROLES = ROLES;
module.exports.roleName = roleName;
module.exports.toPublic = (plain) => toPublic(null, { ...plain });
