const mongoose = require('mongoose');

// A DNSSEC key of a zone (AES-34). A zone with a key is signed. The private key is encrypted with FREYA_DNSSEC_KEY,
// and kept apart from the zone: it is in no answer of the API and in no export.
const zoneKeySchema = new mongoose.Schema(
    {
        zone: { type: mongoose.Schema.Types.ObjectId, ref: 'Zone', required: true, index: true },
        secret: { type: String, required: true },
    },
    { timestamps: true }
);

module.exports = mongoose.model('ZoneKey', zoneKeySchema);
