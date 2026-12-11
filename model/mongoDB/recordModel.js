const mongoose = require('mongoose');

// A DNS record, of a zone or on its own. Values are validated by the record service, against the rules of njord-ns-server.
const recordSchema = new mongoose.Schema(
    {
        // null: a standalone record, which belongs to no zone.
        zone: { type: mongoose.Schema.Types.ObjectId, ref: 'Zone', default: null },
        // The owner of the record: fully qualified, lower case, without the trailing dot.
        name: { type: String, required: true },
        type: { type: String, required: true },
        // null: the TTL of the zone applies, or the default of the name server for a standalone record.
        ttl: { type: Number, default: null },
        // Named as the properties of the record classes of njord-ns-server, e.g. { target } or { exchange, priority }.
        data: { type: mongoose.Schema.Types.Mixed, required: true },
        // An inactive record is kept, but must not be served.
        active: { type: Boolean, default: true },
        // A schedule (AES-42): at activeFrom the record is switched on, at activeUntil off (recordScheduleService, every
        // minute, as a change of the zone). The time is cleared when it has been done; null: nothing planned.
        activeFrom: { type: Date, default: null },
        activeUntil: { type: Date, default: null },
        // A record the server made for itself (the challenge of Let's Encrypt): served, but hidden from the lists, the export
        // and the backup, and deleted when the server starts.
        transient: { type: Boolean, default: false },
        // The state of its health check (AES-43), for an A or AAAA record of a checked set: null when it is not checked.
        // `address` is the address the state is about: a state whose address is not the record's address (DynDNS, an
        // edit, an import changed it) counts as unknown. Only `down` takes an address out of the answers (and not when
        // every address of the set is down: then all are answered). The health check service writes it, nothing else.
        health: {
            type: new mongoose.Schema({
                state: { type: String, enum: ['unknown', 'up', 'down', 'denied'], default: 'unknown' },
                address: { type: String, default: null },
                reason: { type: String, default: null },
                since: { type: Date, default: null },
                checkedAt: { type: Date, default: null },
            }, { _id: false }),
            default: null,
        },
    },
    { timestamps: true, minimize: false }
);

// Refuses identical records, and serves the listing of a zone.
recordSchema.index({ zone: 1, name: 1, type: 1, data: 1 }, { unique: true });
// The lookup a name server does to answer a query.
recordSchema.index({ name: 1, type: 1 });
// The records with something planned, for the schedule
recordSchema.index({ activeFrom: 1 }, { partialFilterExpression: { activeFrom: { $type: 'date' } } });
// The records with a health state (AES-43), for the health check service
recordSchema.index({ 'health.state': 1 }, { partialFilterExpression: { 'health.state': { $exists: true } } });
recordSchema.index({ activeUntil: 1 }, { partialFilterExpression: { activeUntil: { $type: 'date' } } });

function toPublic(doc, ret) {
    ret.id = String(ret._id);
    ret.zone = ret.zone ? String(ret.zone) : null;
    delete ret._id;
    delete ret.__v;
    return ret;
}

recordSchema.set('toJSON', { transform: toPublic });

const Record = mongoose.model('Record', recordSchema);

module.exports = Record;
module.exports.toPublic = (plain) => toPublic(null, { ...plain });
