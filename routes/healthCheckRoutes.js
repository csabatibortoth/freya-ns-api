// Health checks (AES-43): ADMIN ONLY in this version (Gordon's criteria): the policy, the checks and their states. Editing
// a record never makes a check; a check connects only where the admin's policy allows.
const express = require('express');

const { requireRole } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const healthCheckService = require('../services/healthCheckService/healthCheckService');

const router = express.Router();
const adminOnly = requireRole('admin');

router.get('/settings', adminOnly, async (req, res) => {
    res.json(await healthCheckService.getSettings());
});

router.patch('/settings', audited('healthcheck.settings.update', { kind: 'health-checks' }), adminOnly, async (req, res) => {
    res.json(await healthCheckService.updateSettings(req.body));
});

router.get('/', adminOnly, async (req, res) => {
    res.json(await healthCheckService.listChecks());
});

router.post('/', audited('healthcheck.create', { kind: 'health-check' }), adminOnly, async (req, res) => {
    const check = await healthCheckService.createCheck(req.body);
    res.locals.auditTarget = { kind: 'health-check', id: check.id, name: `${check.name} (${check.type})` };
    res.status(201).location(`${req.baseUrl}/${check.id}`).json(check);
});

router.patch('/:checkId', audited('healthcheck.update', { kind: 'health-check', param: 'checkId' }), adminOnly, async (req, res) => {
    res.json(await healthCheckService.updateCheck(req.params.checkId, req.body));
});

router.delete('/:checkId', audited('healthcheck.delete', { kind: 'health-check', param: 'checkId' }), adminOnly, async (req, res) => {
    res.locals.auditTarget = await healthCheckService.deleteCheck(req.params.checkId);
    res.status(204).end();
});

module.exports = router;
