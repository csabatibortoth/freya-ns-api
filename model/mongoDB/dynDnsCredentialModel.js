const mongoose = require('mongoose');

// A credential of the dynamic DNS endpoint (AES-38): it may set the A and/or AAAA records of ONE name of ONE zone, and
// nothing else. The key is stored hashed (SHA-256 of 32 random bytes) and shown once. Revoking deletes the document; a
// change commits only while this very document still matches (see dynDnsService.update), so a revoke and an update
// can not both win.
const schema = new mongoose.Schema(
    {
        zone: { type: mongoose.Schema.Types.ObjectId, ref: 'Zone', required: true, index: true },
        name: { type: String, required: true },
        // which records it sets: ['A'], ['AAAA'] or both (a dual-stack credential)
        types: { type: [String], required: true },
        username: { type: String, required: true, unique: true },
        keyHash: { type: String, required: true },
        label: { type: String, default: '' },
        // the addresses or networks it may be used from; empty: anywhere
        allowfrom: { type: [String], default: [] },
        // after this it is refused (null: no end)
        validUntil: { type: Date, default: null },
        createdBy: { type: String, default: null },
        // the last change it made (at most one a minute), and the last request it signed
        lastChangeAt: { type: Date, default: null },
        lastUsedAt: { type: Date, default: null },
    },
    { timestamps: true }
);

module.exports = mongoose.model('DynDnsCredential', schema);
