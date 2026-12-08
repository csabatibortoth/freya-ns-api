const mongoose = require('mongoose');

// A credential of the acme-dns compatible endpoint (AES-4): it may write the TXT values of ONE name. The key is stored hashed.
const schema = new mongoose.Schema(
    {
        username: { type: String, required: true, unique: true },
        keyHash: { type: String, required: true },
        subdomain: { type: String, required: true, unique: true },
        label: { type: String, default: '' },
        allowfrom: { type: [String], default: [] },
        // the last two values: a certificate for a name and its wildcard needs both at once
        values: { type: [String], default: [] },
        createdBy: { type: String, default: null },
        lastUsedAt: { type: Date, default: null },
    },
    { timestamps: true }
);

module.exports = mongoose.model('AcmeDnsAccount', schema);
