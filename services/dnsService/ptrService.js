// The PTR record of an address (AES-39): "also create the PTR record" when an A or AAAA record is added.
// The PTR goes into the most specific ACTIVE reverse zone of this server that holds the address. What is not possible
// is told, never an error of the record that was asked for: the A / AAAA record is saved in any case.
//   result: { created: true, record }
//         | { created: false, reason: 'no-reverse-zone', zone }   no reverse zone here; zone is the one to create
//         | { created: false, reason: 'exists' }                  the same PTR is there already
//         | { created: false, reason: 'other-ptr', target }       the address has a PTR with another name: not added, not changed
//         | { created: false, reason: 'read-only', zone }         the reverse zone is a copy of another server's zone
const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const HttpError = require('../httpError');
const logService = require('../logService/logService');
const dnsData = require('./dnsData');
const recordService = require('./recordService');
const reverse = require('./reverse');

const ADDRESS_TYPES = ['A', 'AAAA'];

// the zone to suggest when there is none: the /24 of an IPv4 address, the /64 of an IPv6 address
const suggestedZone = (candidates) => candidates[candidates.length > 3 ? 15 : 0];

// record: a saved A or AAAA record (the document or its JSON). Answers the result described above.
async function createPtrFor(record, actor) {
    if (!ADDRESS_TYPES.includes(record.type)) throw dnsData.invalid({ ptr: 'a PTR record can be made for an A or AAAA record only' });
    const address = record.data.target;
    const owner = reverse.ptrName(address);
    const candidates = reverse.candidateZones(address);

    const zones = await Zone.find({ name: { $in: candidates }, active: true }).select('_id name secondary').lean();
    const zone = candidates.map((name) => zones.find((found) => found.name === name)).find(Boolean);
    if (!zone) return { created: false, reason: 'no-reverse-zone', zone: suggestedZone(candidates) };
    if (zone.secondary) return { created: false, reason: 'read-only', zone: zone.name };

    const there = await Record.find({ zone: zone._id, name: owner, type: 'PTR', transient: { $ne: true } }).select('data').lean();
    if (there.some((ptr) => ptr.data.target === record.name)) return { created: false, reason: 'exists' };
    if (there.length) return { created: false, reason: 'other-ptr', target: there[0].data.target };

    const ptr = await recordService.createRecord(zone._id, { name: owner, type: 'PTR', data: { target: record.name }, ttl: record.ttl ?? undefined }, actor);
    logService.addInfoLogBasicInfoEntry('DNS PTR record created for ', `${record.type} ${record.name}`, ' by ', actor?.username);
    return { created: true, record: ptr };
}

// The create of the routes: body = { name, type, data, ttl?, active?, ptr? }. ptr: true adds the PTR record as well.
async function createRecordWithPtr(zoneId, body, actor) {
    if (!dnsData.isObject(body) || !('ptr' in body)) return recordService.createRecord(zoneId, body, actor);
    const { ptr, ...data } = body;
    if (typeof ptr !== 'boolean') throw dnsData.invalid({ ptr: 'ptr must be true or false' });
    if (ptr && !ADDRESS_TYPES.includes(String(data.type).toUpperCase())) {
        throw dnsData.invalid({ ptr: 'a PTR record can be made for an A or AAAA record only' });
    }
    const record = await recordService.createRecord(zoneId, data, actor);
    if (!ptr) return record;
    try {
        return { ...record, ptr: await createPtrFor(record, actor) };
    } catch (err) {
        // the record itself is saved: a failure of the PTR is reported, not thrown
        if (err instanceof HttpError) return { ...record, ptr: { created: false, reason: 'failed', message: err.message } };
        throw err;
    }
}

module.exports = { createPtrFor, createRecordWithPtr };
