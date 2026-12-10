const mongoose = require('mongoose');

// A DNS zone. Values are validated by the zone service, against the rules of njord-ns-server.
const zoneSchema = new mongoose.Schema(
    {
        // Fully qualified, lower case, without the trailing dot.
        name: { type: String, required: true, unique: true },
        // Raised by every guarded change of the records of the zone (AES-38, storageService): its claim. Not read.
        writeGuard: { type: Number, select: false },
        // TTL of the records of the zone that do not set their own.
        ttl: { type: Number, default: 3600 },
        // An inactive zone is kept, but must not be served.
        active: { type: Boolean, default: true },
        // Named as the properties of the SOARecord of njord-ns-server: new SOARecord(soa.host, soa)
        soa: {
            host: { type: String, required: true },
            admin: { type: String, required: true },
            // Raised on every change to the zone or its records, so secondaries notice it.
            serial: { type: Number, required: true },
            refresh: { type: Number, required: true },
            retry: { type: Number, required: true },
            expire: { type: Number, required: true },
            ttl: { type: Number, required: true },
        },
        // A copy of a zone of another name server (Odin as a DNS secondary, AES-28): kept up to date by zone transfers
        // from that primary, and read-only here. null: a zone of this server.
        secondary: {
            type: new mongoose.Schema(
                {
                    // The address of the primary, as set in the settings (192.0.2.53, 192.0.2.53:5353, [2001:db8::53]:53)
                    primary: { type: String, required: true },
                    // The last transfer that brought a change, the last check of the primary, and its error, if it failed
                    transferredAt: { type: Date, default: null },
                    checkedAt: { type: Date, default: null },
                    error: { type: String, default: null },
                },
                { _id: false }
            ),
            default: null,
        },
    },
    { timestamps: true }
);

function toPublic(doc, ret) {
    ret.id = String(ret._id);
    delete ret._id;
    delete ret.__v;
    return ret;
}

zoneSchema.set('toJSON', { transform: toPublic });

const Zone = mongoose.model('Zone', zoneSchema);

module.exports = Zone;
module.exports.toPublic = (plain) => toPublic(null, { ...plain });
