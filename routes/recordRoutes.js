const express = require('express');

const { requireCan, rightsOn } = require('../services/authService/access');
const { audited } = require('../services/auditService/auditService');
const recordService = require('../services/dnsService/recordService');
const ptrService = require('../services/dnsService/ptrService');

// The standalone records: those that belong to no zone. The records of a zone are in zoneRoutes.js.
// Signing in is enforced for the whole API in app.js.
const router = express.Router();
const canWrite = requireCan('global.edit');
const canRead = requireCan('global.read');

router.get('/', canRead, async (req, res) => {
    res.json(await recordService.listRecords(null, req.query));
});

router.post('/', audited('record.create', { kind: 'record' }), canWrite, async (req, res) => {
    const record = await ptrService.createRecordWithPtr(null, req.body, req.user);
    res.status(201).location(`${req.baseUrl}/${record.id}`).json(record);
});

// Bulk work on selected standalone records (AES-40); a move puts them into a zone the caller may change.
router.post('/bulk', audited('record.bulk', { kind: 'record' }), canWrite, async (req, res) => {
    const result = await recordService.bulkRecords(null, req.body, req.user, { rightsOn: rightsOn(req.user) });
    if (!result.dryRun) res.locals.auditTarget = { name: `${result.action}: ${result.count} record(s)${result.zone ? ` to ${result.zone}` : ''}` };
    res.json(result);
});

router.get('/:recordId', canRead, async (req, res) => {
    res.json(await recordService.getRecord(null, req.params.recordId));
});

router.patch('/:recordId', audited('record.update', { kind: 'record', param: 'recordId' }), canWrite, async (req, res) => {
    res.json(await recordService.updateRecord(null, req.params.recordId, req.body, req.user));
});

router.delete('/:recordId', audited('record.delete', { kind: 'record', param: 'recordId' }), canWrite, async (req, res) => {
    res.locals.auditTarget = await recordService.deleteRecord(null, req.params.recordId, req.user);
    res.status(204).end();
});

module.exports = router;
