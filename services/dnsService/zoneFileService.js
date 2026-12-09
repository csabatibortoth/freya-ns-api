// Zone files (AES-37): the export of a zone as text, and the import of a text as a zone, through the import of the
// configuration (the same checks, the same report, and the dry run for the preview).
const HttpError = require('../httpError');
const Record = require('../../model/mongoDB/recordModel');
const zoneService = require('./zoneService');
const zoneFile = require('./zoneFile');

// { name, text }: the zone as a file
async function exportZone(zoneId) {
    const zone = await zoneService.findZone(zoneId);
    const records = await Record.find({ zone: zone._id, transient: { $ne: true } }).lean();
    return { name: zone.name, text: zoneFile.format(zone.toObject(), records) };
}

// query: { origin?, existing?, dryRun? }. The report of the import, with `problems` (what the file holds that could
// not be read or was left out, with its line) and `zone` (its name).
async function importZone(source, query, actor) {
    if (typeof source !== 'string' || !source.trim()) throw new HttpError(400, 'The body must be the text of a zone file');
    const parsed = zoneFile.parse(source, { origin: query.origin });
    const document = zoneFile.toDocument(parsed);
    const report = document.data.zones.length
        ? await require('../backupService/backupService').importData(document, { existing: query.existing, dryRun: query.dryRun }, actor)
        : { existing: query.existing ?? 'skip', ...(query.dryRun === 'true' ? { dryRun: true } : {}), errors: [] };
    return { ...report, zone: parsed.origin, readRecords: parsed.records.length, problems: parsed.problems };
}

module.exports = { exportZone, importZone };
