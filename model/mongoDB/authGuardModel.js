const mongoose = require('mongoose');

// The last-admin guard (AES-21). ONE document, { _id: 'admins', admins: [user id, ...] }: the COUNTED admins. A user
// is an admin only when their document says admin and active AND their id is here. Standalone MongoDB has no
// transactions over two documents, but one conditional update of one document is atomic: an admin is removed from
// here, first, only while at least two are left at the moment of the write (see services/userService/adminGuard.js).
const authGuardSchema = new mongoose.Schema(
    {
        _id: { type: String },
        admins: { type: [String], default: [] },
    },
    { collection: 'authguards', versionKey: false }
);

module.exports = mongoose.model('AuthGuard', authGuardSchema);
