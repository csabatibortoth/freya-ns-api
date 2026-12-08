const express = require('express');

const { requireCan, signedIn } = require('../services/authService/access');
const { audited } = require('../services/auditService/auditService');
const recordService = require('../services/dnsService/recordService');
const zoneService = require('../services/dnsService/zoneService');
const zoneChecks = require('../services/dnsService/zoneChecks');
const dnssecService = require('../services/dnsService/dnssecService');

// Signing in is enforced for the whole API in app.js.
const router = express.Router();
// Every signed-in user may read the zones and records; only these roles may change them.

// checks=true: every zone of the page carries the number of its problems (AES-32)
router.get('/', signedIn, async (req, res) => {
    const result = await zoneService.listZones(req.query, req.user);
    if (req.query.checks === 'true') {
        // the whole page at once: three queries, whatever the number of zones and name servers
        const problems = await zoneChecks.checkZones(result.items.map((zone) => ({ _id: zone.id, name: zone.name, soa: zone.soa })));
        for (const zone of result.items) zone.problems = problems.get(String(zone.id)).length;
    }
    res.json(result);
});

router.post('/', audited('zone.create', { kind: 'zone' }), requireCan('zone.manage'), async (req, res) => {
    const zone = await zoneService.createZone(req.body, req.user);
    res.status(201).location(`${req.baseUrl}/${zone.id}`).json(zone);
});

router.get('/:zoneId', requireCan('zone.read'), async (req, res) => {
    res.json(await zoneService.getZone(req.params.zoneId));
});

// The hygiene of the zone: no NS record, a name server without an address (AES-32)
router.get('/:zoneId/checks', requireCan('zone.read'), async (req, res) => {
    const zone = await zoneService.findZone(req.params.zoneId);
    res.json({ items: await zoneChecks.checkZone(zone) });
});

router.patch('/:zoneId', audited('zone.update', { kind: 'zone', param: 'zoneId' }), requireCan('zone.edit'), async (req, res) => {
    res.json(await zoneService.updateZone(req.params.zoneId, req.body, req.user));
});

router.delete('/:zoneId', audited('zone.delete', { kind: 'zone', param: 'zoneId' }), requireCan('zone.manage'), async (req, res) => {
    res.locals.auditTarget = await zoneService.deleteZone(req.params.zoneId, req.user);
    res.status(204).end();
});

// DNSSEC (AES-34): the state and the DS records; POST switches it on or starts a key change
router.get('/:zoneId/dnssec', requireCan('zone.read'), async (req, res) => {
    res.json(await dnssecService.status(req.params.zoneId));
});

router.post('/:zoneId/dnssec', audited('zone.dnssec.key', { kind: 'zone', param: 'zoneId' }), requireCan('zone.manage'), async (req, res) => {
    res.status(201).json(await dnssecService.addKey(req.params.zoneId, req.user));
});

router.delete('/:zoneId/dnssec/keys/:keyId', audited('zone.dnssec.keyRemoved', { kind: 'zone', param: 'zoneId' }), requireCan('zone.manage'), async (req, res) => {
    res.json(await dnssecService.removeKey(req.params.zoneId, req.params.keyId, req.user));
});

router.delete('/:zoneId/dnssec', audited('zone.dnssec.off', { kind: 'zone', param: 'zoneId' }), requireCan('zone.manage'), async (req, res) => {
    await dnssecService.disable(req.params.zoneId, req.user);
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
