// Record templates (AES-40): the records a new zone usually needs, made from a few answers, and added through the
// import of records (the same checks, "existing", dry run and report as the CSV import).
//
//   web:  { ipv4?, ipv6?, www? }     A and/or AAAA at the zone; www as a CNAME to the zone (www: false leaves it out)
//   mail: { host?, ipv4?, ipv6?, spf?, policy?, report?, dkimSelector?, dkimKey? }
//         MX at the zone to host (default mail.<zone>); the address of host when it is inside the zone; SPF
//         (default "v=spf1 mx -all"); DMARC at _dmarc (policy none/quarantine/reject, reports to `report`);
//         DKIM at <dkimSelector>._domainkey with the public key of the mail server (both or neither).
// A zone has one SPF and one DMARC record: when it has a different one already, the template's is left out and the
// reason is in `problems` (two SPF records make SPF fail for every mail). The check and the writes are one transaction
// of the zone (on a replica set), and the templates of one zone run one after the other in this process (on a
// standalone MongoDB, where there is no transaction: one process, as Odin runs it).
// A DKIM key is checked as the record editor checks it (an RSA public key of at least 1024 bits): anything else, a
// private key above all, is refused, and never repeated in the answer.
const net = require('net');

const Record = require('../../model/mongoDB/recordModel');
const dnsData = require('./dnsData');
const mailRecords = require('./mailRecords');
const storage = require('../storageService');
const zoneService = require('./zoneService');

const TEMPLATES = ['web', 'mail'];
const POLICIES = ['none', 'quarantine', 'reject'];
const EMAIL = /^[^\s@<>()"',;:\\]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
const LABEL = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?';
const SELECTOR = new RegExp(`^${LABEL}(\\.${LABEL})*$`, 'i');
const KEY = /^[A-Za-z0-9+/]+={0,2}$/;
const VALUES = {
    web: ['ipv4', 'ipv6', 'www'],
    mail: ['host', 'ipv4', 'ipv6', 'spf', 'policy', 'report', 'dkimSelector', 'dkimKey'],
};

const bad = (field, message) => dnsData.invalid({ [`values.${field}`]: message });
const text = (value) => (typeof value === 'string' ? value.trim() : value === undefined || value === null ? '' : null);
const inside = (name, zoneName) => name === zoneName || name.endsWith(`.${zoneName}`);

function addresses(values) {
    const ipv4 = text(values.ipv4);
    const ipv6 = text(values.ipv6);
    if (ipv4 === null || (ipv4 && !net.isIPv4(ipv4))) throw bad('ipv4', 'ipv4 must be an IPv4 address, e.g. 192.0.2.10');
    if (ipv6 === null || (ipv6 && !net.isIPv6(ipv6))) throw bad('ipv6', 'ipv6 must be an IPv6 address, e.g. 2001:db8::10');
    return { ipv4, ipv6 };
}

function web(zone, values) {
    const { ipv4, ipv6 } = addresses(values);
    if (!ipv4 && !ipv6) throw bad('ipv4', 'an IPv4 or an IPv6 address of the web server is needed');
    if (values.www !== undefined && typeof values.www !== 'boolean') throw bad('www', 'www must be true or false');
    return [
        ipv4 && { name: zone.name, type: 'A', data: { target: ipv4 } },
        ipv6 && { name: zone.name, type: 'AAAA', data: { target: ipv6 } },
        values.www !== false && { name: `www.${zone.name}`, type: 'CNAME', data: { target: zone.name } },
    ].filter(Boolean);
}

function mail(zone, values) {
    const hostText = text(values.host);
    if (hostText === null) throw bad('host', 'host must be a name');
    const host = hostText ? dnsData.parseDomainName(hostText.replace(/\.$/, ''), { field: 'values.host' }) : `mail.${zone.name}`;
    const { ipv4, ipv6 } = addresses(values);
    if ((ipv4 || ipv6) && !inside(host, zone.name)) {
        throw bad('ipv4', `the address is only set for a mail server inside ${zone.name}; ${host} is not`);
    }
    const spf = text(values.spf) || 'v=spf1 mx -all';
    if (!/^v=spf1(\s|$)/i.test(spf)) throw bad('spf', 'spf must start with v=spf1');
    const policy = text(values.policy) || 'none';
    if (!POLICIES.includes(policy)) throw bad('policy', `policy must be one of: ${POLICIES.join(', ')}`);
    const report = text(values.report);
    if (report === null || (report && !EMAIL.test(report))) throw bad('report', 'report must be an e-mail address');
    const selector = text(values.dkimSelector);
    const key = text(values.dkimKey)?.replace(/\s+/g, '');
    if (selector === null || key === null) throw bad('dkimSelector', 'dkimSelector and dkimKey must be texts');
    if (Boolean(selector) !== Boolean(key)) throw bad(selector ? 'dkimKey' : 'dkimSelector', 'DKIM needs both the selector and the public key');
    if (selector && !SELECTOR.test(selector)) throw bad('dkimSelector', 'dkimSelector must be a name label, e.g. mail2026');
    if (key && (!KEY.test(key) || key.length < 64 || mailRecords.parseDkim(`v=DKIM1; k=rsa; p=${key}`).problems.some((p) => p.severity === 'error'))) {
        throw bad('dkimKey', 'dkimKey must be the RSA public key of the mail server in base64, of at least 1024 bits (the p= part of the DKIM record)');
    }

    return [
        { name: zone.name, type: 'MX', data: { priority: 10, exchange: host } },
        ipv4 && { name: host, type: 'A', data: { target: ipv4 } },
        ipv6 && { name: host, type: 'AAAA', data: { target: ipv6 } },
        { name: zone.name, type: 'TXT', data: { target: spf }, kind: 'spf' },
        { name: `_dmarc.${zone.name}`, type: 'TXT', data: { target: `v=DMARC1; p=${policy}${report ? `; rua=mailto:${report}` : ''}` }, kind: 'dmarc' },
        selector && { name: `${selector.toLowerCase()}._domainkey.${zone.name}`, type: 'TXT', data: { target: `v=DKIM1; k=rsa; p=${key}` } },
    ].filter(Boolean);
}

// The templates of one zone, one after the other in this process
const running = new Map();
function oneAtATime(key, fn) {
    const before = running.get(key) ?? Promise.resolve();
    const mine = before.catch(() => {}).then(fn);
    const tail = mine.catch(() => {});
    running.set(key, tail);
    tail.then(() => running.get(key) === tail && running.delete(key));
    return mine;
}

// The records of the template; with the ones left out (one SPF, one DMARC) in problems
async function recordsOf(zone, template, values) {
    const records = template === 'web' ? web(zone, values) : mail(zone, values);
    const problems = [];
    const kept = [];
    for (const record of records) {
        if (record.kind) {
            const prefix = record.kind === 'spf' ? /^v=spf1(\s|$)/i : /^v=DMARC1(;|\s|$)/i;
            const there = await Record.find({ zone: zone._id, name: record.name, type: 'TXT' }).lean();
            const other = there.find((found) => prefix.test(found.data?.target ?? '') && found.data.target !== record.data.target);
            if (other) {
                problems.push({ message: `${record.name} has ${record.kind === 'spf' ? 'an SPF' : 'a DMARC'} record already (${other.data.target}): a second one would break it, so it is left out`, skipped: true });
                continue;
            }
        }
        const { kind: _kind, ...plain } = record;
        kept.push(plain);
    }
    return { records: kept, problems };
}

// data: { template, values }; query: { existing, dryRun } as the imports.
// Returns the report of the import of records, with zone, template, the list of the records and the problems.
async function applyTemplate(zoneId, data, query, actor) {
    dnsData.assertOnly(data, ['template', 'values']);
    if (!TEMPLATES.includes(data.template)) throw dnsData.invalid({ template: `template must be one of: ${TEMPLATES.join(', ')}` });
    const values = data.values ?? {};
    if (!dnsData.isObject(values)) throw dnsData.invalid({ values: 'values must be an object' });
    const unknown = Object.keys(values).filter((key) => !VALUES[data.template].includes(key));
    if (unknown.length) throw dnsData.invalid({ values: `not known for ${data.template}: ${unknown.join(', ')}` });

    const zone = await zoneService.findZone(zoneId);
    zoneService.assertWritable(zone);
    const apply = async () => {
        const made = await recordsOf(zone, data.template, values);
        return { ...made, report: await require('../backupService/backupService').importRecords(zone, made.records, query, actor) };
    };
    // a preview writes nothing: it does not claim the zone (that would hold up real changes) nor wait in the queue
    const preview = query?.dryRun === 'true';
    const { records, problems, report } = preview ? await apply() : await oneAtATime(String(zone._id), () => storage.zoneWrite([zone._id], apply));
    const list = records.map((record) => ({ name: record.name, type: record.type, data: record.data }));
    return { ...report, zone: zone.name, template: data.template, list, problems };
}

module.exports = { applyTemplate, TEMPLATES };
