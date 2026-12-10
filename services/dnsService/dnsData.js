// What a zone and a record may hold. The values are checked with the validators of
// njord-ns-server itself, so everything the API stores is something the name server can send.
const named = require('njord-ns-server');
const validators = require('njord-ns-server/lib/validators');

const HttpError = require('../httpError');

const invalid = (details) => new HttpError(400, 'Validation failed', details);
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

// Names are stored fully qualified, in lower case and without the trailing dot.
const cleanName = (value) => (typeof value === 'string' ? value.trim().toLowerCase().replace(/\.$/, '') : value);

// The mailbox of a SOA record is written as a domain name; a plain e-mail address is converted to it.
function cleanMailbox(value) {
    const name = cleanName(value);
    if (typeof name !== 'string') return name;
    const [local, domain, ...rest] = name.split('@');
    return domain && !rest.length && !local.includes('.') ? `${local}.${domain}` : name;
}

const HOST = { clean: cleanName, expects: 'a fully qualified host name' };
// a domain name where the root "." is allowed (the target of SVCB/HTTPS: the owner itself; the replacement of NAPTR)
const NAME_OR_ROOT = { clean: (value) => (typeof value === 'string' && value.trim() === '.' ? '.' : cleanName(value)), expects: 'a fully qualified domain name, or "."' };
// the parameters of SVCB/HTTPS in the order of their keys (RFC 9460), the keys of mandatory too: the same record
// written in another order is the same record (the unique index compares the data)
const SVC_ORDER = require('njord-ns-server/lib/rdata').SVC_KEYS;
const svcRank = (name) => (Object.hasOwn(SVC_ORDER, name) ? SVC_ORDER[name] : /^key\d+$/.test(name) ? Number(name.slice(3)) : 1e6);
function cleanParams(value) {
    if (!isObject(value)) return value;
    // a name that is no parameter (also "__proto__", which an assignment would swallow) is left for the check to
    // refuse by its name (review AES-33)
    if (Object.keys(value).some((name) => svcRank(name) === 1e6)) return value;
    const out = {};
    for (const name of Object.keys(value).sort((a, b) => svcRank(a) - svcRank(b))) {
        out[name] = name === 'mandatory' && Array.isArray(value[name]) ? [...value[name]].sort((a, b) => svcRank(a) - svcRank(b)) : value[name];
    }
    return out;
}
// hex, as fingerprints and hashes are often written: with spaces or colons, in either case
const cleanHex = (value) => (typeof value === 'string' ? value.replace(/[\s:]/g, '').toLowerCase() : value);
const UINT8 = 'an integer from 0 to 255';
const UINT16 = 'an integer from 0 to 65535';
const UINT32 = 'an integer from 0 to 4294967295';
const TTL = 'a number of seconds from 0 to 2147483647';

// The fields of the data of each record type, named as the properties of the record classes of
// njord-ns-server: `new named.MXRecord(data.exchange, data)`. SOA is not here: it belongs to the zone.
const RECORD_TYPES = {
    A: { target: { expects: 'an IPv4 address' } },
    AAAA: { target: { expects: 'an IPv6 address' } },
    CNAME: { target: HOST },
    MX: { exchange: HOST, priority: { expects: UINT16, fallback: 0 } },
    NS: { target: HOST },
    PTR: { target: HOST },
    SRV: {
        target: { clean: cleanName, expects: 'a fully qualified domain name' },
        port: { expects: 'an integer from 1 to 65535' },
        priority: { expects: UINT16, fallback: 0 },
        weight: { expects: UINT16, fallback: 10 },
    },
    TXT: { target: { expects: 'a text of at most 65535 bytes' } },
    // since 2.14.0 (todo 4.1), with njord-ns-server 2.6.0
    CAA: {
        flags: { expects: `${UINT8} (128: critical)`, fallback: 0 },
        tag: { clean: (value) => (typeof value === 'string' ? value.trim().toLowerCase() : value), expects: 'letters and digits, at most 15 (issue, issuewild, iodef)', fallback: 'issue' },
        value: { expects: 'a text, e.g. letsencrypt.org' },
    },
    TLSA: {
        usage: { expects: 'an integer from 0 to 3 (3: the certificate of the service itself)', fallback: 3 },
        selector: { expects: '0 (the whole certificate) or 1 (its public key)', fallback: 1 },
        matchingType: { expects: '0 (the data itself), 1 (SHA-256) or 2 (SHA-512)', fallback: 1 },
        certificate: { clean: cleanHex, expects: 'hex: 64 digits for SHA-256, 128 for SHA-512' },
    },
    SSHFP: {
        algorithm: { expects: 'an integer from 1 to 255 (1 RSA, 2 DSA, 3 ECDSA, 4 Ed25519, 6 Ed448)', fallback: 4 },
        fingerprintType: { expects: '1 (SHA-1) or 2 (SHA-256)', fallback: 2 },
        fingerprint: { clean: cleanHex, expects: 'hex: 40 digits for SHA-1, 64 for SHA-256' },
    },
    NAPTR: {
        order: { expects: UINT16, fallback: 100 },
        preference: { expects: UINT16, fallback: 10 },
        flags: { expects: 'letters and digits (S, A, U, P), at most 255', fallback: '' },
        service: { expects: 'a text of at most 255 bytes, e.g. SIP+D2U', fallback: '' },
        regexp: { expects: 'a text of at most 255 bytes', fallback: '' },
        replacement: { ...NAME_OR_ROOT, fallback: '.' },
    },
    SVCB: {
        priority: { expects: `${UINT16} (0: an alias to the target)`, fallback: 1 },
        target: { ...NAME_OR_ROOT, fallback: '.' },
        params: { clean: cleanParams, expects: 'an object, e.g. { "alpn": ["h2"], "port": 8443 }', fallback: {} },
    },
    HTTPS: {
        priority: { expects: `${UINT16} (0: an alias to the target)`, fallback: 1 },
        target: { ...NAME_OR_ROOT, fallback: '.' },
        params: { clean: cleanParams, expects: 'an object, e.g. { "alpn": ["h2", "h3"] }', fallback: {} },
    },
    DNAME: { target: { clean: cleanName, expects: 'a fully qualified domain name' } },
};

// A type without a class of its own (RFC 3597): any data type by its number (TYPE65280), or by its name when it has
// one (HINFO, LOC, DS...). Its data is { rdata: hex }, kept and answered as it is.
const GENERIC = { rdata: { clean: cleanHex, expects: 'hex, an even number of digits (may be empty)' } };
const protocolTypes = require('njord-ns-server/lib/protocol').queryTypes;

// The canonical name of a generic type (HINFO for TYPE13 and hinfo; TYPE65280 for a type without a name), or null
function genericType(value) {
    const code = /^TYPE\d+$/.test(value) ? Number(value.slice(4)) : Object.hasOwn(protocolTypes, value) ? protocolTypes[value] : undefined;
    if (!named.GenericRecord.allowed(code)) return null;
    return typeof protocolTypes[code] === 'string' ? protocolTypes[code] : `TYPE${code}`;
}

// The record of njord-ns-server for stored data: what the name server answers with, and what checks the data as a whole
function toRecord(type, data) {
    switch (type) {
        case 'MX': return new named.MXRecord(data.exchange, data);
        case 'SRV': return new named.SRVRecord(data.target, data.port, data);
        case 'CAA': return new named.CAARecord(data.value, data);
        case 'TLSA': return new named.TLSARecord(data.certificate, data);
        case 'SSHFP': return new named.SSHFPRecord(data.fingerprint, data);
        case 'NAPTR': return new named.NAPTRRecord(data.replacement, data);
        case 'SVCB': return new named.SVCBRecord(data.target, data);
        case 'HTTPS': return new named.HTTPSRecord(data.target, data);
        default:
            if (Object.hasOwn(RECORD_TYPES, type)) return new named[`${type}Record`](data.target);
            return new named.GenericRecord(/^TYPE\d+$/.test(type) ? type : protocolTypes[type], data.rdata);
    }
}

const SOA_FIELDS = {
    host: { clean: cleanName, expects: 'the host name of the primary name server' },
    admin: { clean: cleanMailbox, expects: 'a mailbox written as a domain name, e.g. hostmaster.example.com' },
    serial: { expects: UINT32 },
    refresh: { expects: UINT32, fallback: 3600 },
    retry: { expects: UINT32, fallback: 600 },
    expire: { expects: UINT32, fallback: 604800 },
    ttl: { expects: UINT32, fallback: 3600 },
};

function assertOnly(data, allowed) {
    if (!isObject(data)) throw new HttpError(400, 'The request body must be a JSON object');
    const unknown = Object.keys(data).filter((key) => !allowed.includes(key));
    if (unknown.length) throw new HttpError(400, `These fields cannot be set: ${unknown.join(', ')}`);
}

// Returns the fields of `input` cleaned and completed with their defaults, in the order of `fields`.
function parseFields(input, fields, model, path) {
    if (!isObject(input)) throw invalid({ [path]: `${path} must be an object` });

    const details = {};
    for (const key of Object.keys(input)) {
        if (!(key in fields)) details[`${path}.${key}`] = `${path}.${key} is not known; use: ${Object.keys(fields).join(', ')}`;
    }

    const result = {};
    for (const [key, field] of Object.entries(fields)) {
        const value = input[key] ?? field.fallback;
        result[key] = field.clean ? field.clean(value) : value;
        if (value === undefined) details[`${path}.${key}`] = `${path}.${key} is required`;
        else if (!model[key](result[key])) details[`${path}.${key}`] = `${path}.${key} must be ${field.expects}`;
    }

    if (Object.keys(details).length) throw invalid(details);
    return result;
}

function parseType(value) {
    const type = typeof value === 'string' ? value.trim().toUpperCase() : value;
    if (type === 'SOA') throw invalid({ type: 'The SOA record is part of the zone; change it with PATCH /zones/:zoneId' });
    if (Object.hasOwn(RECORD_TYPES, type)) return type;
    const generic = typeof type === 'string' ? genericType(type) : null;
    const known = typeof type === 'string' && /^TYPE\d+$/.test(type) ? protocolTypes[Number(type.slice(4))] : null;
    if (!generic && Object.hasOwn(RECORD_TYPES, known)) throw invalid({ type: `${type} is ${known}: use the type ${known}` });
    if (!generic) {
        throw invalid({ type: `type must be one of: ${Object.keys(RECORD_TYPES).join(', ')}, or another data type as TYPE<number> (its data as hex)` });
    }
    return generic;
}

// The data of a record: each field checked, then the record as a whole (the size of a hash, the parameters of SVCB)
function parseRecordData(type, input) {
    if (!Object.hasOwn(RECORD_TYPES, type)) {
        return parseFields(input, GENERIC, { rdata: named.GenericRecord.MODEL.rdata }, 'data');
    }
    const data = parseFields(input, RECORD_TYPES[type], named[`${type}Record`].MODEL, 'data');
    const record = toRecord(type, data);
    const wrong = record.invalid();
    if (wrong.length) {
        const field = wrong[0];
        const message = typeof record.problem === 'function' && field === 'params'
            ? `data.params: ${record.problem()}`
            : `data.${field} must be ${RECORD_TYPES[type][field].expects}`;
        throw invalid({ [`data.${field}`]: message });
    }
    return data;
}
const parseSoa = (input) => parseFields(input, SOA_FIELDS, named.SOARecord.MODEL, 'soa');

function parseZoneName(value) {
    const name = cleanName(value);
    if (!validators.nsDomain(name) || !name) throw invalid({ name: 'name must be a domain name, e.g. example.com' });
    return name;
}

// The owner of a record. Accepts "@" for the zone itself, a name relative to the zone ("www"),
// and a fully qualified name ("www.example.com" or "www.example.com."). "*" may be the first label.
function parseOwnerName(value, zoneName) {
    if (typeof value !== 'string' || !value.trim()) throw invalid({ name: 'name is required; use "@" for the zone itself' });

    const raw = value.trim().toLowerCase();
    const inZone = (name) => name === zoneName || name.endsWith(`.${zoneName}`);
    let name;
    if (raw === '@') name = zoneName;
    else if (raw.endsWith('.')) name = raw.slice(0, -1);
    else name = inZone(raw) ? raw : `${raw}.${zoneName}`;

    if (!inZone(name)) throw invalid({ name: `name must be inside the zone ${zoneName}` });
    if (!validators.nsDomain(name.startsWith('*.') ? name.slice(2) : name)) {
        throw invalid({ name: 'name must be a domain name' });
    }
    return name;
}

// A fully qualified domain name, for what is not tied to a zone. "*" may be the first label when `wildcard` is set.
function parseDomainName(value, { field = 'name', wildcard = false } = {}) {
    const name = cleanName(value);
    const bare = wildcard && typeof name === 'string' && name.startsWith('*.') ? name.slice(2) : name;
    if (!bare || !validators.nsDomain(bare)) {
        throw invalid({ [field]: `${field} must be a fully qualified domain name, e.g. www.example.com` });
    }
    return name;
}

// null: no TTL of its own.
function parseTtl(value, field = 'ttl') {
    if (value === undefined || value === null) return null;
    if (!validators.ttl(value)) throw invalid({ [field]: `${field} must be ${TTL}` });
    return value;
}

// A time of the schedule of a record (AES-42): an ISO 8601 date and time with its offset (or Z), or null for none
function parseTime(value, field) {
    if (value === undefined || value === null) return null;
    const at = typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$/.test(value) ? new Date(value) : null;
    if (!at || Number.isNaN(at.getTime())) throw invalid({ [field]: `${field} must be a date and time with its offset, e.g. 2026-12-18T17:00:00+01:00, or null` });
    return at;
}

function parseActive(value) {
    if (typeof value !== 'boolean') throw invalid({ active: 'active must be true or false' });
    return value;
}

module.exports = {
    RECORD_TYPES,
    toRecord,
    invalid,
    isObject,
    assertOnly,
    parseType,
    parseRecordData,
    parseSoa,
    parseZoneName,
    parseOwnerName,
    parseDomainName,
    parseTtl,
    parseActive,
    parseTime,
};
