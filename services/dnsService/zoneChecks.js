// The hygiene of a zone (AES-32): what a resolver or a secondary trips over, found from the records of this server.
// - no-ns: the zone has no active NS record at its name. Repair: an NS record that names the primary name server.
// - ns-cname / soa-host-cname: a name server, or the primary one, is a CNAME (RFC 2181 10.3: it must have an address).
// - ns-no-address / soa-host-no-address: a name server, or the primary one, is inside a zone of this server but has
//   no active A or AAAA record there. Its address is not known here: the repair is a form for it, not a record.
// Names outside every zone of this server are not looked up: that would be a query to the internet on every check.
// The serial needs no check: every change through the API raises it.
const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');

const ADDRESS_TYPES = ['A', 'AAAA'];

// The zones of this server that could hold the name: the name itself and every parent of it
const suffixes = (name) => name.split('.').map((_, i, parts) => parts.slice(i).join('.'));

// What this server knows about a host: 'outside' (in no zone of it), 'cname', 'address' or 'none'
async function hostState(host) {
    const zone = await Zone.findOne({ name: { $in: suffixes(host) } }).sort({ name: -1 }).select('_id name').lean();
    if (!zone) return 'outside';
    const types = await Record.distinct('type', { name: host, active: true, transient: { $ne: true } });
    if (types.includes('CNAME')) return 'cname';
    return types.some((type) => ADDRESS_TYPES.includes(type)) ? 'address' : 'none';
}

/**
 * The problems of a zone: [{ code, severity: 'error' | 'warning', name, message, repair }]. repair is
 * { record: { name, type, data } } when a record mends it as it is, or { form: { name, type } } when an address is
 * needed first, or null.
 */
async function checkZone(zone) {
    const problems = [];
    const servers = (await Record.find({ zone: zone._id, name: zone.name, type: 'NS', active: true }).select('data').lean()).map((record) => record.data.target);
    if (!servers.length) {
        problems.push({
            code: 'no-ns', severity: 'error', name: zone.name,
            message: `The zone has no NS record: resolvers and secondaries do not learn its name servers. Add one for ${zone.soa.host}.`,
            repair: { record: { name: zone.name, type: 'NS', data: { target: zone.soa.host } } },
        });
    }
    const seen = new Set();
    for (const [host, primary] of [[zone.soa.host, true], ...servers.map((server) => [server, false])]) {
        if (seen.has(host)) continue;
        seen.add(host);
        const state = await hostState(host);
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
    return problems;
}

module.exports = { checkZone, hostState };
