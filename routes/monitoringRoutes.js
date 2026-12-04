const express = require('express');

const config = require('../config/config');
const { requireRole, requireRoleOrScope } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const monitoringService = require('../services/monitoringService/monitoringService');

// Signing in is enforced for the whole API in app.js. The queries show what every client looks up,
// so the whole of the monitoring is for these roles only.
const router = express.Router();
// changes: people of these roles; reads also an API token with monitoring:read (AES-20) of such a person
const allowed = requireRole(...config.monitoringRoles);
const readers = requireRoleOrScope('monitoring:read', ...config.monitoringRoles);
// Reads are checked here for the whole router; a change is checked in its route, after its audit event is written,
// so that a refused change is in the audit trail too.
const readsAllowed = (req, res, next) => (['GET', 'HEAD'].includes(req.method) ? readers(req, res, next) : next());
readsAllowed.authorizes = readers.authorizes; // for the route inventory test: it checks the reads of every route below
router.use(readsAllowed);

router.get('/metrics', async (req, res) => {
    res.json(await monitoringService.getMetrics(req.query));
});

router.get('/top', async (req, res) => {
    res.json(await monitoringService.getTop(req.query));
});

router.get('/queries', async (req, res) => {
    res.json(await monitoringService.listQueries(req.query));
});

// The name server reports the queries it answered here, many at a time. A batch is larger than the
// other requests, so app.js leaves its body to be read here: after the role is checked.
router.post('/queries', allowed, express.json({ limit: '2mb' }), async (req, res) => {
    res.status(201).json(await monitoringService.recordQueries(req.body));
});

router.delete('/queries', audited('queries.delete', { kind: 'queries' }), allowed, async (req, res) => {
    res.json(await monitoringService.deleteQueries(req.query, req.user));
});

router.get('/clients', async (req, res) => {
    res.json(await monitoringService.listClients(req.query));
});

router.get('/clients/:clientId', async (req, res) => {
    res.json(await monitoringService.getClient(req.params.clientId));
});

router.patch('/clients/:clientId', audited('client.update', { kind: 'client', param: 'clientId' }), allowed, async (req, res) => {
    res.json(await monitoringService.updateClient(req.params.clientId, req.body, req.user));
});

router.delete('/clients/:clientId', audited('client.delete', { kind: 'client', param: 'clientId' }), allowed, async (req, res) => {
    res.locals.auditTarget = await monitoringService.deleteClient(req.params.clientId, req.user);
    res.status(204).end();
});

module.exports = router;
