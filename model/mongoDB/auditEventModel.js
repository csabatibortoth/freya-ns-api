const mongoose = require('mongoose');

// The audit trail (AES-22): who changed what, when, from where, and how it ended. Written only by the audit service:
// an event is added as "pending" BEFORE the change and gets its outcome after it, so a change is never made without
// its event. "unknown" means the server stopped in between: the change may or may not have happened.
// No value of a secret is ever stored here, and no value of a DNS record (a TXT record can hold a token).
// MongoDB removes an event after expiresAt (the retention setting); without expiresAt it is kept.
const auditEventSchema = new mongoose.Schema(
    {
        at: { type: Date, required: true },
        actor: {
            id: { type: String, default: null },
            username: { type: String, default: null },
            // how the actor signed in: token (a bearer token of a sign-in), system (the server itself), anonymous
            // (signing in is switched off), none (not signed in: a sign-in attempt)
            via: { type: String, required: true },
        },
        action: { type: String, required: true },
        target: {
            kind: { type: String, default: null },
            id: { type: String, default: null },
            name: { type: String, default: null },
        },
        outcome: { type: String, required: true, enum: ['pending', 'ok', 'denied', 'failed', 'unknown', 'suppressed'] },
        status: { type: Number, default: null },
        ip: { type: String, default: null },
        details: { type: mongoose.Schema.Types.Mixed, default: undefined },
        // One summary event per address and minute for the sign-in events over the limit
        bucket: { type: String, default: undefined },
        expiresAt: { type: Date, default: undefined },
    },
    { collection: 'auditevents', versionKey: false, minimize: true }
);

auditEventSchema.index({ at: -1 });
auditEventSchema.index({ 'target.kind': 1, 'target.id': 1, at: -1 });
auditEventSchema.index({ 'actor.id': 1, at: -1 });
auditEventSchema.index({ outcome: 1, at: 1 });
auditEventSchema.index({ bucket: 1 }, { unique: true, partialFilterExpression: { bucket: { $type: 'string' } } });
auditEventSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('AuditEvent', auditEventSchema);
