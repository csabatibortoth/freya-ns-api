const express = require('express');

const { requireCan, signedIn } = require('../services/authService/access');
const { audited } = require('../services/auditService/auditService');
const recordService = require('../services/dnsService/recordService');
const zoneService = require('../services/dnsService/zoneService');

// Signing in is enforced for the whole API in app.js.
const router = express.Router();
// Every signed-in user may read the zones and records; only these roles may change them.

router.get('/', signedIn, async (req, res) => {
    res.json(await zoneService.listZones(req.query, req.user));
});

router.post('/', audited('zone.create', { kind: 'zone' }), requireCan('zone.manage'), async (req, res) => {
    const zone = await zoneService.createZone(req.body, req.user);
    res.status(201).location(`${req.baseUrl}/${zone.id}`).json(zone);
});

router.get('/:zoneId', requireCan('zone.read'), async (req, res) => {
    res.json(await zoneService.getZone(req.params.zoneId));
});

router.patch('/:zoneId', audited('zone.update', { kind: 'zone', param: 'zoneId' }), requireCan('zone.edit'), async (req, res) => {
    res.json(await zoneService.updateZone(req.params.zoneId, req.body, req.user));
});

router.delete('/:zoneId', audited('zone.delete', { kind: 'zone', param: 'zoneId' }), requireCan('zone.manage'), async (req, res) => {
    res.locals.auditTarget = await zoneService.deleteZone(req.params.zoneId, req.user);
    res.status(204).end();
});

router.get('/:zoneId/records', requireCan('zone.read'), async (req, res) => {
    res.json(await recordService.listRecords(req.params.zoneId, req.query));
});

router.post('/:zoneId/records', audited('record.create', { kind: 'record' }), requireCan('zone.edit'), async (req, res) => {
    const record = await recordService.createRecord(req.params.zoneId, req.body, req.user);
    res.status(201).location(`${req.baseUrl}/${record.zone}/records/${record.id}`).json(record);
});

router.get('/:zoneId/records/:recordId', requireCan('zone.read'), async (req, res) => {
    res.json(await recordService.getRecord(req.params.zoneId, req.params.recordId));
});

router.patch('/:zoneId/records/:recordId', audited('record.update', { kind: 'record', param: 'recordId' }), requireCan('zone.edit'), async (req, res) => {
    res.json(await recordService.updateRecord(req.params.zoneId, req.params.recordId, req.body, req.user));
});

router.delete('/:zoneId/records/:recordId', audited('record.delete', { kind: 'record', param: 'recordId' }), requireCan('zone.edit'), async (req, res) => {
    res.locals.auditTarget = await recordService.deleteRecord(req.params.zoneId, req.params.recordId, req.user);
    res.status(204).end();
});

module.exports = router;
