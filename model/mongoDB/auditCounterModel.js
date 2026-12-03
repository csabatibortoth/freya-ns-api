const mongoose = require('mongoose');

// Counts the sign-in events of one minute (AES-22), per address and in total, so that a flood of sign-ins can not
// flood the audit trail: over the limit, one summary event counts the rest. The key is a SHA-256; MongoDB removes a
// counter after expiresAt.
const auditCounterSchema = new mongoose.Schema(
    {
        key: { type: String, required: true, unique: true },
        count: { type: Number, default: 0 },
        expiresAt: { type: Date, required: true, index: { expires: 0 } },
    },
    { collection: 'auditcounters', versionKey: false }
);

module.exports = mongoose.model('AuditCounter', auditCounterSchema);
