const express = require('express');

const config = require('../config/config');
const { requireRole, requireRoleOrScope } = require('../services/authService/authService');
const HttpError = require('../services/httpError');
const { audited } = require('../services/auditService/auditService');
const backupService = require('../services/backupService/backupService');

// Signing in is enforced for the whole API in app.js. An export can hold the password hashes of
// the users, and an import can create admins, so both are for admins only.
const router = express.Router();
const adminOnly = requireRole('admin');

// An export can hold the password hashes of the users: it is audited, although it changes nothing.
// An admin, or an admin's API token with backup:export (a secondary, AES-20); the users (with their password hashes)
// only with the separate scope users:export.
const exporter = requireRoleOrScope('backup:export', 'admin');

router.get('/export', audited('backup.export', { kind: 'backup' }), exporter, async (req, res) => {
    if (req.user.token && backupService.parseInclude(req.query.include).includes('users') && !req.user.token.scopes.includes('users:export')) {
        throw new HttpError(403, 'This token may not export the users: it needs the scope users:export');
    }
    // the signing keys of the zones, even encrypted, are for an admin who asks: not for a token
    if (req.user.token && backupService.parseInclude(req.query.include).includes('dnssec')) {
        throw new HttpError(403, 'An API token may not export the DNSSEC keys');
    }
    const document = await backupService.exportData(req.query, req.user);
    const day = document.exportedAt.toISOString().slice(0, 10);
    // Saved as a file by a browser, and still plain JSON for every other client.
    res.attachment(`freya-ns-api-export-${day}.json`).json(document);
});

// An export is larger than the other requests, so app.js leaves its body to be read here: after the role is checked.
// A dry run changes nothing and is audited under its own name
const asImport = audited('backup.import', { kind: 'backup' });
const asPreview = audited('backup.preview', { kind: 'backup' });
const auditImport = (req, res, next) => (req.query.dryRun === 'true' ? asPreview : asImport)(req, res, next);
auditImport.auditAction = asImport.auditAction; // the mark the route inventory test looks for

router.post('/import', auditImport, adminOnly, express.json({ limit: `${config.importMaxSizeMb}mb` }), async (req, res) => {
    res.json(await backupService.importData(req.body, req.query, req.user));
});

module.exports = router;
