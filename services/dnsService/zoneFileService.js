// Zone files (AES-37): the export of a zone as text, and the import of a text as a zone, through the import of the
// configuration (the same checks, the same report, and the dry run for the preview).
const HttpError = require('../httpError');
const Record = require('../../model/mongoDB/recordModel');
const zoneService = require('./zoneService');
const zoneFile = require('./zoneFile');
const csv = require('./csv');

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
        ? await require('../backupService/backupService').importData(document, { existing: query.existing, dryRun: query.dryRun }, actor, { recordsOnly: true })
        : { existing: query.existing ?? 'skip', ...(query.dryRun === 'true' ? { dryRun: true } : {}), errors: [] };
    return { ...report, zone: parsed.origin, readRecords: parsed.records.length, problems: parsed.problems };
}

// The CSV import of records into a zone (AES-40). The first row names the columns: name, type and value are needed,
// ttl and active may be there, in any order. The value is written as in a zone file ("10 mail.example.com" for MX),
// with full names; a ttl may be "3600" or "1h"; active is true or false (yes/no, 1/0, on/off). A row that can not be
// read is left out and listed in `problems` with its line; the others go through the import of records: the same
// checks, existing ("skip" / "overwrite") and dry run as the zone file. At most MAX_CSV_ROWS rows.
const MAX_CSV_ROWS = 5000;
const COLUMNS = ['name', 'type', 'value', 'ttl', 'active'];
const YES = new Set(['true', 'yes', '1', 'on']);
const NO = new Set(['false', 'no', '0', 'off']);

async function importRecordsCsv(zoneId, source, query, actor) {
    if (typeof source !== 'string' || !source.trim()) throw new HttpError(400, 'The body must be the text of a CSV file');
    const zone = await zoneService.findZone(zoneId);
    zoneService.assertWritable(zone);
    let parsed;
    try {
        parsed = csv.parse(source, { maxRows: MAX_CSV_ROWS + 1 });
    } catch (err) {
        throw new HttpError(400, `The file has ${err.message}: at most ${MAX_CSV_ROWS} records at a time`);
    }
    const [head, ...rows] = parsed.rows;
    if (head?.malformed) throw new HttpError(400, `The first row (the names of the columns) can not be read: ${parsed.problems[0]?.message}`);
    const problems = [...parsed.problems];
    const columns = (head?.fields ?? []).map((field) => field.toLowerCase());
    const missing = ['name', 'type', 'value'].filter((column) => !columns.includes(column));
    if (missing.length) {
        throw new HttpError(400, `The first row must name the columns; missing: ${missing.join(', ')} (allowed: ${COLUMNS.join(', ')})`);
    }
    columns.forEach((column, index) => {
        if (!COLUMNS.includes(column)) problems.push({ line: head.line, message: `the column "${head.fields[index]}" is not known and is left out` });
    });
    const at = (row, column) => (columns.includes(column) ? row.fields[columns.indexOf(column)] ?? '' : '');

    const items = [];
    for (const row of rows) {
        if (row.malformed) continue; // its problem is listed already: a row that can not be read is never used
        const fail = (message) => problems.push({ line: row.line, message });
        const type = at(row, 'type').toUpperCase();
        const name = at(row, 'name');
        if (!name || !type) {
            fail('the name and the type are needed');
            continue;
        }
        let data;
        try {
            data = zoneFile.dataFromValue(type, at(row, 'value'), zone.name);
        } catch (err) {
            fail(`${type} ${name}: ${err.message}`);
            continue;
        }
        const item = { line: row.line, name, type, data };
        const ttl = at(row, 'ttl');
        if (ttl) {
            item.ttl = zoneFile.ttlOf(ttl);
            if (item.ttl === null) {
                fail(`${type} ${name}: the ttl must be a number of seconds (or like 1h), not ${ttl}`);
                continue;
            }
        }
        const active = at(row, 'active').toLowerCase();
        if (active) {
            if (!YES.has(active) && !NO.has(active)) {
                fail(`${type} ${name}: active must be true or false, not ${active}`);
                continue;
            }
            item.active = YES.has(active);
        }
        items.push(item);
    }
    const report = await require('../backupService/backupService').importRecords(zone, items, query, actor);
    return { ...report, zone: zone.name, readRows: rows.length, problems };
}

module.exports = { exportZone, importZone, importRecordsCsv, MAX_CSV_ROWS };
