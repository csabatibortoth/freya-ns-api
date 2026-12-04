// The hygiene of a zone (AES-32): what a resolver or a secondary trips over, found from the records of this server.
// - no-ns: the zone has no active NS record at its name. Repair: an NS record that names the primary name server.
// - ns-cname / soa-host-cname: a name server, or the primary one, is a CNAME (RFC 2181 10.3: it must have an address).
// - ns-no-address / soa-host-no-address: a name server, or the primary one, is inside a zone this server serves but
//   has no active A or AAAA record in that zone. Its address is not known here: the repair is a form, not a record.
// Where a host is served: the most specific ACTIVE zone whose name the host ends with (as the name server answers it),
// and only the records of that zone count (not a record of its own, nor one of an inactive or a parent zone).
// Names outside every active zone are not looked up: that would be a query to the internet on every check.
//
// The serial needs no check: every change of a zone or its records through the API raises it (zoneService.bumpSerial).
// The two exceptions keep it on purpose: a zone created by restoring a backup keeps the serial it was exported with
// (it is the same zone, moved), and the transient TXT records of an ACME challenge do not raise it.
//
// checkZones answers a whole page of zones with three queries, whatever the number of zones and name servers.
const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');

const ADDRESS_TYPES = ['A', 'AAAA'];
const ACTIVE = { active: true, transient: { $ne: true } };

// The names a zone of the host could have: the host itself and every parent of it
const suffixes = (name) => name.split('.').map((_, i, parts) => parts.slice(i).join('.'));

// host -> the most specific active zone that holds it, or nothing ('outside')
function servingZones(hosts, zones) {
    const byName = new Map(zones.map((zone) => [zone.name, zone]));
    const result = new Map();
    for (const host of hosts) {
        const zone = suffixes(host).map((name) => byName.get(name)).find(Boolean); // the longest suffix comes first
        if (zone) result.set(host, zone);
    }
    return result;
}

/**
 * The problems of each zone: Map(zone id -> [{ code, severity: 'error' | 'warning', name, message, repair }]). repair
 * is { record: { name, type, data } } when a record mends it as it is, { form: { name, type } } when an address is
 * needed first, or null. zones: [{ _id, name, soa: { host } }].
 */
async function checkZones(zones) {
    const result = new Map(zones.map((zone) => [String(zone._id), []]));
    if (!zones.length) return result;

    // 1. the NS records at the apex of every zone
    const servers = new Map(zones.map((zone) => [String(zone._id), []]));
    const nsRecords = await Record.find({ zone: { $in: zones.map((zone) => zone._id) }, type: 'NS', ...ACTIVE }).select('zone name data').lean();
    const names = new Map(zones.map((zone) => [String(zone._id), zone.name]));
    for (const record of nsRecords) {
        if (record.name === names.get(String(record.zone))) servers.get(String(record.zone)).push(record.data.target);
    }

    // 2. the active zones that could hold any of the hosts, 3. the address and CNAME records of the hosts in them
    const hosts = new Set(zones.flatMap((zone) => [zone.soa.host, ...servers.get(String(zone._id))]));
    const candidates = await Zone.find({ name: { $in: [...new Set([...hosts].flatMap(suffixes))] }, active: true }).select('_id name').lean();
    const serving = servingZones(hosts, candidates);
    const types = new Map(); // host -> Set of types in its serving zone
    if (serving.size) {
        const records = await Record.find({
            name: { $in: [...serving.keys()] }, zone: { $in: [...new Set([...serving.values()].map((zone) => zone._id))] },
            type: { $in: [...ADDRESS_TYPES, 'CNAME'] }, ...ACTIVE,
        }).select('zone name type').lean();
        for (const record of records) {
            if (String(serving.get(record.name)?._id) !== String(record.zone)) continue; // a record of another zone
            if (!types.has(record.name)) types.set(record.name, new Set());
            types.get(record.name).add(record.type);
        }
    }
    const hostState = (host) => {
        if (!serving.has(host)) return 'outside';
        const found = types.get(host) || new Set();
        if (found.has('CNAME')) return 'cname';
        return ADDRESS_TYPES.some((type) => found.has(type)) ? 'address' : 'none';
    };

    for (const zone of zones) {
        const problems = result.get(String(zone._id));
        const nameServers = servers.get(String(zone._id));
        if (!nameServers.length) {
            problems.push({
                code: 'no-ns', severity: 'error', name: zone.name,
                message: `The zone has no NS record: resolvers and secondaries do not learn its name servers. Add one for ${zone.soa.host}.`,
                repair: { record: { name: zone.name, type: 'NS', data: { target: zone.soa.host } } },
            });
        }
        const seen = new Set();
        for (const [host, primary] of [[zone.soa.host, true], ...nameServers.map((server) => [server, false])]) {
            if (seen.has(host)) continue;
            seen.add(host);
            const state = hostState(host);
            const what = primary ? 'The primary name server' : 'The name server';
            if (state === 'cname') {
                problems.push({
                    code: primary ? 'soa-host-cname' : 'ns-cname', severity: 'error', name: host,
                    message: `${what} ${host} is a CNAME: a name server must have its own A or AAAA record (RFC 2181).`, repair: null,
                });
            } else if (state === 'none') {
                problems.push({
                    code: primary ? 'soa-host-no-address' : 'ns-no-address', severity: 'warning', name: host,
                    message: `${what} ${host} is in a zone of this server but has no active A or AAAA record: nobody can reach it by its name.`,
                    repair: { form: { name: host, type: 'A' } },
                });
            }
        }
    }
    return result;
}

async function checkZone(zone) {
    return (await checkZones([zone])).get(String(zone._id));
}

module.exports = { checkZone, checkZones };
