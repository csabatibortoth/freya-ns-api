const mongoose = require('mongoose');

// A health check (AES-43): one per address set (zone, name, A or AAAA). Every active record of the set is checked at its
// own address. Made, changed and deleted by an admin only; the policy (healthSettingsModel) decides what may be reached.
const KINDS = ['tcp', 'http', 'https'];

const healthCheckSchema = new mongoose.Schema(
    {
        zone: { type: mongoose.Schema.Types.ObjectId, ref: 'Zone', required: true },
        // fully qualified, lower case, without the trailing dot (as records)
        name: { type: String, required: true },
        type: { type: String, enum: ['A', 'AAAA'], required: true },
        kind: { type: String, enum: KINDS, required: true },
        port: { type: Number, required: true },
        // http and https: the path of the GET (origin form); null for tcp
        path: { type: String, default: null },
        // http and https: a 3xx answer counts as healthy (it is never followed)
        accept3xx: { type: Boolean, default: false },
        intervalSeconds: { type: Number, default: 60 },
        timeoutSeconds: { type: Number, default: 5 },
        enabled: { type: Boolean, default: true },
        // raised by every change: a probe that started before a change does not publish its result
        revision: { type: Number, default: 1 },
        // the last changes of state, newest last (at most 20): { at, address, from, to, reason }
        history: { type: [{ _id: false, at: Date, address: String, from: String, to: String, reason: String }], default: [] },
    },
    { timestamps: true }
);

healthCheckSchema.index({ zone: 1, name: 1, type: 1 }, { unique: true });

function toPublic(doc, ret) {
    ret.id = String(ret._id);
    ret.zone = String(ret.zone);
    delete ret._id;
    delete ret.__v;
    return ret;
}

healthCheckSchema.set('toJSON', { transform: toPublic });

const HealthCheck = mongoose.model('HealthCheck', healthCheckSchema);

module.exports = HealthCheck;
module.exports.KINDS = KINDS;
module.exports.toPublic = (doc) => toPublic(null, { ...doc });
