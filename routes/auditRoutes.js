const express = require('express');

const config = require('../config/config');
const { requireRole } = require('../services/authService/authService');
const auditService = require('../services/auditService/auditService');

// The audit trail (AES-22), newest first. It shows who worked when and from where, so it is for these roles only
// (admins by default). There is no route that changes or deletes an event: they go when their retention ends.
// Signing in is enforced for the whole API in app.js.
const router = express.Router();

router.get('/', requireRole(...config.auditRoles), async (req, res) => {
    res.json(await auditService.listEvents(req.query));
});

module.exports = router;
