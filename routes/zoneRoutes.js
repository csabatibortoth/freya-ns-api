const express = require('express');

const { can, requireCan, rightsOn, signedIn } = require('../services/authService/access');
const { audited } = require('../services/auditService/auditService');
const recordService = require('../services/dnsService/recordService');
const ptrService = require('../services/dnsService/ptrService');
const zoneService = require('../services/dnsService/zoneService');
const zoneChecks = require('../services/dnsService/zoneChecks');
const dnssecService = require('../services/dnsService/dnssecService');
const zoneFileService = require('../services/dnsService/zoneFileService');
const recordTemplates = require('../services/dnsService/recordTemplates');
const config = require('../config/config');

// Signing in is enforced for the whole API in app.js.
const router = express.Router();
// The zones the one who asks may read: the zone checks follow SPF includes only into those (AES-41)
const readable = (req) => ({ canRead: (zoneId) => can(req.user, 'zone.read', zoneId) });
// Every signed-in user may read the zones and records; only these roles may change them.

// checks=true: every zone of the page carries the number of its problems (AES-32)
router.get('/', signedIn, async (req, res) => {
    const result = await zoneService.listZones(req.query, req.user);
    if (req.query.checks === 'true') {
        // the whole page at once: three queries, whatever the number of zones and name servers
        const problems = await zoneChecks.checkZones(result.items.map((zone) => ({ _id: zone.id, name: zone.name, soa: zone.soa })), readable(req));
        for (const zone of result.items) zone.problems = problems.get(String(zone.id)).length;
    }
    res.json(result);
});

router.post('/', audited('zone.create', { kind: 'zone' }), requireCan('zone.manage'), async (req, res) => {
    const zone = await zoneService.createZone(req.body, req.user);
    res.status(201).location(`${req.baseUrl}/${zone.id}`).json(zone);
});

// A reverse zone from a network, 192.168.1.0/24 -> 1.168.192.in-addr.arpa (AES-39)
router.post('/reverse', audited('zone.create', { kind: 'zone' }), requireCan('zone.manage'), async (req, res) => {
    const zone = await zoneService.createReverseZone(req.body, req.user);
    res.status(201).location(`${req.baseUrl}/${zone.id}`).json(zone);
});

// Zone files (AES-37): the text of RFC 1035, as BIND and the providers have it. A dry run is the preview.
// The body is read here (text, larger than the other requests) after the right is checked: see READS_OWN_BODY in app.js.
const asImport = audited('zone.import', { kind: 'zone' });
const asPreview = audited('zone.importPreview', { kind: 'zone' });
const auditImport = (req, res, next) => (req.query.dryRun === 'true' ? asPreview : asImport)(req, res, next);
auditImport.auditAction = asImport.auditAction; // the mark the route inventory test looks for

router.post('/import', auditImport, requireCan('zone.manage'), express.text({ type: () => true, limit: `${config.importMaxSizeMb}mb` }), async (req, res) => {
    res.json(await zoneFileService.importZone(req.body, req.query, req.user));
});

router.get('/:zoneId/export', requireCan('zone.read'), async (req, res) => {
    const { name, text } = await zoneFileService.exportZone(req.params.zoneId);
    res.attachment(`${name}.zone`).type('text/plain; charset=utf-8').send(text);
});

router.get('/:zoneId', requireCan('zone.read'), async (req, res) => {
    res.json(await zoneService.getZone(req.params.zoneId));
});

// The hygiene of the zone: no NS record, a name server without an address (AES-32)
router.get('/:zoneId/checks', requireCan('zone.read'), async (req, res) => {
    const zone = await zoneService.findZone(req.params.zoneId);
    res.json({ items: await zoneChecks.checkZone(zone, readable(req)) });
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
    const record = await ptrService.createRecordWithPtr(req.params.zoneId, req.body, req.user); // "ptr": true adds the PTR record (AES-39)
    res.status(201).location(`${req.baseUrl}/${record.zone}/records/${record.id}`).json(record);
});

// Bulk work on selected records (AES-40): change the TTL, switch on or off, delete, or move them to another zone.
// The right on this zone is checked here; the right on the target zone of a move by the service (rightsOn).
router.post('/:zoneId/records/bulk', audited('record.bulk', { kind: 'zone', param: 'zoneId' }), requireCan('zone.edit'), async (req, res) => {
    const result = await recordService.bulkRecords(req.params.zoneId, req.body, req.user, { rightsOn: rightsOn(req.user) });
    if (!result.dryRun) res.locals.auditTarget = { name: `${result.action}: ${result.count} record(s)${result.zone ? ` to ${result.zone}` : ''}` };
    res.json(result);
});

// CSV import of records into this zone (AES-40), with the preview (dryRun=true) of the zone file import. The body is
// read here, after the right is checked (READS_OWN_BODY in app.js); 5 MB holds the 5000 rows that are allowed.
const asRecordImport = audited('record.import', { kind: 'zone', param: 'zoneId' });
const asRecordPreview = audited('record.importPreview', { kind: 'zone', param: 'zoneId' });
const auditRecordImport = (req, res, next) => (req.query.dryRun === 'true' ? asRecordPreview : asRecordImport)(req, res, next);
auditRecordImport.auditAction = asRecordImport.auditAction; // the mark the route inventory test looks for
router.post('/:zoneId/records/import', auditRecordImport, requireCan('zone.edit'), express.text({ type: () => true, limit: '5mb' }), async (req, res) => {
    res.json(await zoneFileService.importRecordsCsv(req.params.zoneId, req.body, req.query, req.user));
});

// Records from a template (AES-40): web or mail setup; dryRun=true is the preview, existing as the imports
const asTemplate = audited('record.template', { kind: 'zone', param: 'zoneId' });
const asTemplatePreview = audited('record.templatePreview', { kind: 'zone', param: 'zoneId' });
const auditTemplate = (req, res, next) => (req.query.dryRun === 'true' ? asTemplatePreview : asTemplate)(req, res, next);
auditTemplate.auditAction = asTemplate.auditAction; // the mark the route inventory test looks for
router.post('/:zoneId/records/template', auditTemplate, requireCan('zone.edit'), async (req, res) => {
    res.json(await recordTemplates.applyTemplate(req.params.zoneId, req.body, req.query, req.user));
});

// A TXT value checked before it is saved (AES-41): SPF, DMARC, DKIM. { name, value, id } (id: the record being edited).
// POST: a draft value is not put in a URL (nor in the access log); it changes nothing, so it is not audited.
router.post('/:zoneId/records/mail-check', requireCan('zone.read'), async (req, res) => {
    const zone = await zoneService.findZone(req.params.zoneId);
    res.json(await zoneChecks.checkMailValue(zone, req.body ?? {}, readable(req)));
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
