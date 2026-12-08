const express = require('express');

const { requireRole } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const certificateService = require('../services/certificateService/certificateService');

// Signing in is enforced for the whole API in app.js. The certificate decides whether the clients
// can trust the server, and replacing it takes a private key, so all of this is for admins only.
const router = express.Router();
const adminOnly = requireRole('admin');

router.get('/', adminOnly, (req, res) => {
    res.json(certificateService.status());
});

// The CAA records of the names of the certificate: what holds, and what would restrict them. Writes no record.
router.get('/caa', adminOnly, async (req, res) => {
    res.json(await certificateService.caaStatus());
});

router.put('/', audited('certificate.update', { kind: 'certificate' }), adminOnly, async (req, res) => {
    res.json(await certificateService.upload(req.body, req.user));
});

router.post('/renew', audited('certificate.renew', { kind: 'certificate' }), adminOnly, async (req, res) => {
    res.json(await certificateService.renewNow(req.user));
});

// Runs a whole order against the staging authority, installs nothing, and lists the steps. See certificateService.test.
router.post('/test', adminOnly, async (req, res) => {
    res.json(await certificateService.test(req.user));
});

module.exports = router;
