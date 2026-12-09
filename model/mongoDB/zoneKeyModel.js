const mongoose = require('mongoose');

// The DNSSEC keys of a zone (AES-34): ONE document per zone holds the whole key set (one key, or two during a key
// change), so that every change of the set is a single atomic write: a concurrent change, a rejected one or a failed
// restore can not leave the zone with an empty or a partial set (review of AES-34). A zone with keys is signed. The private
// keys are encrypted with FREYA_DNSSEC_KEY, kept apart from the zone, and are in no answer of the API.
const keySchema = new mongoose.Schema({ secret: { type: String, required: true } }, { timestamps: { createdAt: true, updatedAt: false } });

const zoneKeySchema = new mongoose.Schema(
    {
        zone: { type: mongoose.Schema.Types.ObjectId, ref: 'Zone', required: true, unique: true },
        keys: {
            type: [keySchema],
            validate: { validator: (keys) => keys.length >= 1 && keys.length <= 2, message: 'a zone has one or two DNSSEC keys' },
        },
    },
    { timestamps: true }
);

module.exports = mongoose.model('ZoneKey', zoneKeySchema);
