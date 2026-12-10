// The hygiene of a zone (AES-32): what a resolver or a secondary trips over, found from the records of this server.
// - no-ns: the zone has no active NS record at its name. Repair: an NS record that names the primary name server.
// - ns-cname / soa-host-cname: a name server, or the primary one, is a CNAME (RFC 2181 10.3: it must have an address).
// - ns-no-address / soa-host-no-address: a name server, or the primary one, is inside a zone this server serves but
//   has no active A or AAAA record in that zone. Its address is not known here: the repair is a form, not a record.
// Where a host is served: the most specific ACTIVE zone whose name the host ends with (as the name server answers it),
// and only the records of that zone count (not a record of its own, nor one of an inactive or a parent zone).
// Names outside every active zone are not looked up: that would be a query to the internet on every check.
//
// A and PTR agree (AES-39), only where both zones are on this server (a reverse zone is never looked up elsewhere):
// - a-no-ptr / ptr-mismatch: the A or AAAA record of this zone has no PTR record at its address in a reverse zone of this
//   server, or the PTR names another host. The repair is made in the reverse zone, so the message says what to add.
// - ptr-no-address: a PTR record of this (reverse) zone names a host of a zone of this server that has no A or AAAA record
//   with that address.
// The records read for this are capped (CAP per page of zones): a very large zone is checked in part, never slowly.
//
// The TXT records of mail (AES-41, the checks themselves are in mailRecords.js):
// - spf-multiple / dmarc-multiple: two SPF records at one name, or two DMARC records: receivers fail or ignore them all.
// - spf-*, dmarc-*, dkim-*: the value of one record (syntax, +all, a weak DKIM key, a DMARC or DKIM record where nobody
//   reads it, ...).
// - spf-lookups / spf-include-none: more than 10 DNS lookups, with the ones of the domains it includes when they are
//   served here (others count 1, "at least"); an included domain served here without SPF.
//
// The serial needs no check: every change of a zone or its records through the API raises it (zoneService.bumpSerial).
// The two exceptions keep it on purpose: a zone created by restoring a backup keeps the serial it was exported with
// (it is the same zone, moved), and the transient TXT records of an ACME challenge do not raise it.
//
// checkZones answers a whole page of zones with three queries, whatever the number of zones and name servers.
const mongoose = require('mongoose');
const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const reverse = require('./reverse');
const mail = require('./mailRecords');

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
 * needed first, or null. zones: [{ _id, name, soa: { host } }]. canRead(zoneId): may the one who asks read that zone
 * (the SPF lookup count follows includes only into those); by default none.
 */
async function checkZones(zones, { canRead = () => false } = {}) {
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
    await checkAgreement(zones, result);
    await checkMail(zones, result, canRead);
    await checkLowTtl(zones, result);
    return result;
}

// A low TTL is for a change that is coming (AES-42): kept for long, resolvers ask again and again for nothing. A record
// with a TTL of its own under LOW_TTL that has not changed for LOW_TTL_DAYS is reported (at most LOW_TTL_READ per page).
const LOW_TTL = 300;
const LOW_TTL_DAYS = 7;
const LOW_TTL_READ = 1000;

async function checkLowTtl(zones, result, now = Date.now()) {
    const records = await Record.find({
        zone: { $in: zones.map((zone) => zone._id) }, ttl: { $ne: null, $lt: LOW_TTL }, ...ACTIVE,
        updatedAt: { $lte: new Date(now - LOW_TTL_DAYS * 86400000) },
    }).select('zone name type ttl updatedAt').limit(LOW_TTL_READ).lean();
    for (const record of records) {
        const days = Math.floor((now - record.updatedAt.getTime()) / 86400000);
        result.get(String(record.zone))?.push({
            code: 'ttl-low', severity: 'warning', name: record.name, repair: null,
            message: `${record.name} (${record.type}) has had a TTL of ${record.ttl} s for ${days} days: resolvers ask for it again every ${record.ttl} s. A low TTL is for a change that is coming; when it is done, raise it (e.g. to 3600 s, or the TTL of the zone).`,
        });
    }
}

const MAIL_VALUE = { $or: [{ 'data.target': mail.SPF_PREFIX }, { 'data.target': mail.DMARC_PREFIX }, { name: /(^|\.)_domainkey\./i }, { 'data.target': /^v=DKIM1\s*(;|$)/i }] };

// The SPF values one request may read for the lookup count (the zone and its records: two reads each); the answers are
// kept, so a domain included by many records costs once. What is left over counts as not looked up ("at least").
const SPF_FETCHES = 50;

/**
 * The SPF value of a domain for the lookup count: undefined when no active zone here holds it, when the one who asks
 * may not read that zone (canRead(zoneId); its records are not read, so nothing of it is told), or when the reads of
 * the request are used up; null when it has none.
 */
function spfFinder(canRead) {
    const cache = new Map();
    let fetches = 0;
    return async (domain) => {
        if (cache.has(domain)) return cache.get(domain);
        if (fetches >= SPF_FETCHES) return undefined; // not kept: a later domain may be in the cache
        fetches += 1;
        const candidates = await Zone.find({ name: { $in: suffixes(domain) }, active: true }).select('_id name').lean();
        const zone = servingZones([domain], candidates).get(domain);
        let found;
        if (zone && canRead(zone._id)) {
            const records = await Record.find({ zone: zone._id, name: domain, type: 'TXT', 'data.target': mail.SPF_PREFIX, ...ACTIVE }).select('data').limit(2).lean();
            found = records.length === 1 ? records[0].data.target : null; // two: an error of its own (spf-multiple there)
        }
        cache.set(domain, found);
        return found;
    };
}

async function checkMail(zones, result, canRead) {
    const records = await Record.find({ zone: { $in: zones.map((zone) => zone._id) }, type: 'TXT', ...ACTIVE, ...MAIL_VALUE })
        .select('zone name data').limit(CAP).lean();
    const spfOf = spfFinder(canRead); // one budget for the whole page
    const byName = new Map(); // zone id + name -> { spf: n, dmarc: n }
    for (const record of records) {
        const problems = result.get(String(record.zone));
        const value = record.data?.target ?? '';
        const checked = mail.checkValue(record.name, value);
        const found = [...checked.problems];
        if (checked.kind === 'spf') found.push(...mail.lookupProblems(await mail.countLookups(value, spfOf)));
        for (const item of found) problems.push({ ...item, name: record.name, message: `${record.name}: ${item.message}`, repair: null });
        if (checked.kind === 'spf' || checked.kind === 'dmarc') {
            const key = `${record.zone} ${record.name}`;
            const counts = byName.get(key) ?? { zone: String(record.zone), name: record.name, spf: 0, dmarc: 0 };
            counts[checked.kind] += 1;
            byName.set(key, counts);
        }
    }
    for (const { zone, name, spf, dmarc } of byName.values()) {
        if (spf > 1) {
            result.get(zone).push({
                code: 'spf-multiple', severity: 'error', name, repair: null,
                message: `${name} has ${spf} SPF records: receivers fail every mail (permerror). Merge them into one.`,
            });
        }
        if (dmarc > 1) {
            result.get(zone).push({
                code: 'dmarc-multiple', severity: 'error', name, repair: null,
                message: `${name} has ${dmarc} DMARC records: receivers ignore all of them. Keep one.`,
            });
        }
    }
}

const CAP = 5000;
const isReverse = (name) => name.endsWith('.in-addr.arpa') || name.endsWith('.ip6.arpa');
const addressTypes = { $in: ADDRESS_TYPES };

// the PTR names of addresses -> the reverse zone of this server that holds them
async function reverseZonesOf(addresses) {
    const candidates = [...new Set(addresses.flatMap((address) => reverse.candidateZones(address)))];
    const zones = candidates.length ? await Zone.find({ name: { $in: candidates }, active: true }).select('_id name').lean() : [];
    const byName = new Map(zones.map((zone) => [zone.name, zone]));
    return new Map(addresses.map((address) => [address, reverse.candidateZones(address).map((name) => byName.get(name)).find(Boolean)]));
}

async function checkAgreement(zones, result) {
    const forward = zones.filter((zone) => !isReverse(zone.name));
    const reverseZones = zones.filter((zone) => isReverse(zone.name));

    // A / AAAA of the forward zones -> their PTR records
    if (forward.length) {
        const addresses = await Record.find({ zone: { $in: forward.map((zone) => zone._id) }, type: addressTypes, ...ACTIVE }).select('zone name type data').limit(CAP).lean();
        const ips = [...new Set(addresses.map((record) => record.data.target))];
        const holders = ips.length ? await reverseZonesOf(ips) : new Map();
        const owners = new Map(ips.map((ip) => [ip, reverse.ptrName(ip)]));
        const wanted = [...new Set([...holders].filter(([, zone]) => zone).map(([ip]) => owners.get(ip)))];
        const holderIds = [...new Set([...holders.values()].filter(Boolean).map((zone) => zone._id))];
        const ptrs = wanted.length ? await Record.find({ zone: { $in: holderIds }, type: 'PTR', name: { $in: wanted }, ...ACTIVE }).select('zone name data').lean() : [];
        const targets = new Map(); // ptr name -> Set of targets (only of the zone that holds the address)
        for (const ptr of ptrs) {
            if (!targets.has(ptr.name)) targets.set(ptr.name, new Set());
            targets.get(ptr.name).add(ptr.data.target);
        }
        for (const record of addresses) {
            const holder = holders.get(record.data.target);
            if (!holder) continue;
            const owner = owners.get(record.data.target);
            const found = targets.get(owner);
            const problems = result.get(String(record.zone));
            if (!found) {
                problems.push({
                    code: 'a-no-ptr', severity: 'warning', name: record.name,
                    message: `${record.name} (${record.data.target}) has no PTR record: add ${owner} PTR ${record.name} in ${holder.name}.`, repair: null,
                });
            } else if (!found.has(record.name)) {
                problems.push({
                    code: 'ptr-mismatch', severity: 'warning', name: record.name,
                    message: `The PTR record of ${record.data.target} names ${[...found][0]}, not ${record.name}.`, repair: null,
                });
            }
        }
    }

    // PTR records of the reverse zones -> the address records of the hosts they name
    if (reverseZones.length) {
        const ptrs = await Record.find({ zone: { $in: reverseZones.map((zone) => zone._id) }, type: 'PTR', ...ACTIVE }).select('zone name data').limit(CAP).lean();
        const hosts = [...new Set(ptrs.map((ptr) => ptr.data.target))];
        const serving = servingZones(hosts, hosts.length ? await Zone.find({ name: { $in: [...new Set(hosts.flatMap(suffixes))] }, active: true }).select('_id name').lean() : []);
        const wanted = new Map(); // host -> the PTR names its address records would make
        if (serving.size) {
            const records = await Record.find({
                name: { $in: [...serving.keys()] }, zone: { $in: [...new Set([...serving.values()].map((zone) => zone._id))] }, type: addressTypes, ...ACTIVE,
            }).select('zone name data').lean();
            for (const record of records) {
                if (String(serving.get(record.name)?._id) !== String(record.zone)) continue;
                if (!wanted.has(record.name)) wanted.set(record.name, new Set());
                wanted.get(record.name).add(reverse.ptrName(record.data.target));
            }
        }
        for (const ptr of ptrs) {
            if (!serving.has(ptr.data.target)) continue; // a host outside the zones of this server is not looked up
            if (!wanted.get(ptr.data.target)?.has(ptr.name)) {
                const address = reverse.addressOfPtrName(ptr.name);
                result.get(String(ptr.zone)).push({
                    code: 'ptr-no-address', severity: 'warning', name: ptr.name,
                    message: `${ptr.name} names ${ptr.data.target}, which has no A or AAAA record${address ? ` for ${address}` : ' with this address'}.`, repair: null,
                });
            }
        }
    }
}

/**
 * One TXT value before it is saved (the record editor of AES-41): { kind: 'spf' | 'dmarc' | 'dkim' | null, problems,
 * lookups: { lookups, exact } for SPF }. name as typed (relative to the zone, @ or absolute); id: the record being
 * edited, which does not count as a second SPF or DMARC record.
 */
async function checkMailValue(zone, { name, value, id } = {}, { canRead = () => false } = {}) {
    const dnsData = require('./dnsData');
    if (typeof value !== 'string' || value.length > 65535) throw dnsData.invalid({ value: 'value must be a text of at most 65535 bytes' });
    const owner = dnsData.parseOwnerName(typeof name === 'string' && name.trim() ? name : '@', zone.name);
    const checked = mail.checkValue(owner, value);
    const problems = [...checked.problems];
    let lookups = null;
    if (checked.kind === 'spf') {
        const counted = await mail.countLookups(value, spfFinder(canRead));
        lookups = { lookups: counted.lookups, exact: counted.exact };
        problems.push(...mail.lookupProblems(counted));
    }
    if (checked.kind === 'spf' || checked.kind === 'dmarc') {
        const others = await Record.countDocuments({
            zone: zone._id, name: owner, type: 'TXT', ...ACTIVE,
            'data.target': checked.kind === 'spf' ? mail.SPF_PREFIX : mail.DMARC_PREFIX,
            ...(id && mongoose.isValidObjectId(id) ? { _id: { $ne: id } } : {}),
        });
        if (others) {
            problems.push(checked.kind === 'spf'
                ? { code: 'spf-multiple', severity: 'error', message: `${owner} has an SPF record already: two make receivers fail every mail (permerror). Merge them into one.` }
                : { code: 'dmarc-multiple', severity: 'error', message: `${owner} has a DMARC record already: with two, receivers ignore both. Keep one.` });
        }
    }
    return { kind: checked.kind, name: owner, problems, lookups };
}

async function checkZone(zone, options) {
    return (await checkZones([zone], options)).get(String(zone._id));
}

module.exports = { checkZone, checkZones, checkMailValue };
