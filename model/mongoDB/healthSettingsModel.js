const mongoose = require('mongoose');

const ID = 'health-checks';

// The policy of the health checks (AES-43), one document with a fixed id. Everything is OFF and empty at first: an admin
// switches the checks on and lists what they may reach (networks, ports per kind, zones). A port or a network that is not
// listed is never connected to. The always denied addresses (loopback, link-local, metadata, ...) are in the code.
const healthSettingsSchema = new mongoose.Schema(
    {
        _id: { type: String, default: ID },
        enabled: { type: Boolean, default: false },
        // networks a check may connect to, as CIDR ("192.168.2.0/24", "2001:db8::/48")
        cidrs: { type: [String], default: [] },
        // the ports per kind; https 443 is the only default
        ports: {
            tcp: { type: [Number], default: [] },
            http: { type: [Number], default: [] },
            https: { type: [Number], default: [443] },
        },
        // the zones where checks may be made
        zones: { type: [mongoose.Schema.Types.ObjectId], default: [] },
        // a private CA (PEM) trusted for https checks, besides the public roots; null: only the public roots
        privateCa: { type: String, default: null },
        // raised by every change: a probe that started under an older policy does not publish its result
        revision: { type: Number, default: 0 },
        // zones whose serial must still be raised after a change of the answers (a failure between the change and the serial)
        pendingZones: { type: [mongoose.Schema.Types.ObjectId], default: [] },
        // which process runs the checks, until when (one runner, also when several processes share the database)
        lease: { owner: { type: String, default: null }, until: { type: Date, default: null } },
    },
    { timestamps: true }
);

function toPublic(doc, ret) {
    ret.zones = (ret.zones ?? []).map(String);
    delete ret._id;
    delete ret.__v;
    delete ret.lease;
    delete ret.pendingZones;
    delete ret.createdAt;
    return ret;
}

healthSettingsSchema.set('toJSON', { transform: toPublic });

const HealthSettings = mongoose.model('HealthSettings', healthSettingsSchema);

module.exports = HealthSettings;
module.exports.ID = ID;
