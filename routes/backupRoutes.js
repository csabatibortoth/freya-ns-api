const express = require('express');

const config = require('../config/config');
const { requireRole } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const backupService = require('../services/backupService/backupService');

// Signing in is enforced for the whole API in app.js. An export can hold the password hashes of
// the users, and an import can create admins, so both are for admins only.
const router = express.Router();
const adminOnly = requireRole('admin');

// An export can hold the password hashes of the users: it is audited, although it changes nothing.
router.get('/export', audited('backup.export', { kind: 'backup' }), adminOnly, async (req, res) => {
    const document = await backupService.exportData(req.query, req.user);
    const day = document.exportedAt.toISOString().slice(0, 10);
    // Saved as a file by a browser, and still plain JSON for every other client.
    res.attachment(`freya-ns-api-export-${day}.json`).json(document);
});

// An export is larger than the other requests, so app.js leaves its body to be read here: after the role is checked.
router.post('/import', audited('backup.import', { kind: 'backup' }), adminOnly, express.json({ limit: `${config.importMaxSizeMb}mb` }), async (req, res) => {
    res.json(await backupService.importData(req.body, req.query, req.user));
});

module.exports = router;
