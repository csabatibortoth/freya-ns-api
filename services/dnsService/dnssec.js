// DNSSEC signing of the own zones (AES-34): the wire formats and signatures of RFC 4034, with ECDSA P-256 / SHA-256
// (algorithm 13, RFC 6605). One key pair per zone, used for the keys and for the data. No database and no settings here.
const crypto = require('crypto');
const named = require('njord-ns-server');

const ALGORITHM = 13;
const FLAGS = 257; // a zone key, and the secure entry point
const DIGEST_SHA256 = 2;
const TYPES = { DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, CDS: 59, CDNSKEY: 60 };

const typeCode = (type) => (/^TYPE\d+$/.test(type) ? Number(type.slice(4)) : TYPES[type] ?? named.Protocol.queryTypes[type]);

const labelsOf = (name) => name.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean).map((label) => Buffer.from(label));

function wireName(name) {
    return Buffer.concat([...labelsOf(name).flatMap((label) => [Buffer.from([label.length]), label]), Buffer.from([0])]);
}

const uint16 = (value) => {
    const buffer = Buffer.alloc(2);
    buffer.writeUInt16BE(value);
    return buffer;
};
const uint32 = (value) => {
    const buffer = Buffer.alloc(4);
    buffer.writeUInt32BE(value >>> 0);
    return buffer;
};

// The canonical order of names (RFC 4034 6.1): label by label from the right, a missing label first
function compareNames(a, b) {
    const x = labelsOf(a).reverse();
    const y = labelsOf(b).reverse();
    for (let i = 0; i < Math.min(x.length, y.length); i++) {
        const order = Buffer.compare(x[i], y[i]);
        if (order) return order;
    }
    return x.length - y.length;
}

// The types whose data holds names that are written in lower case when signed (RFC 4034 6.2, RFC 6840 5.1)
const NAME_FIELDS = { NS: ['target'], CNAME: ['target'], PTR: ['target'], DNAME: ['target'], MX: ['exchange'], SRV: ['target'], SOA: ['host', 'admin'], NAPTR: ['replacement'] };

// The data of a record of njord-ns-server, in the canonical form
function rdataOf(record) {
    let data = record;
    const fields = NAME_FIELDS[record._type];
    if (fields) {
        data = Object.assign(Object.create(Object.getPrototypeOf(record)), record);
        for (const field of fields) if (typeof data[field] === 'string') data[field] = data[field].toLowerCase();
    }
    return named.Protocol.encodeRdata(typeCode(record._type), data);
}

// A new key pair of a zone: the private key as PEM (PKCS #8). It has to be stored encrypted.
function createKey() {
    return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
}

// The sum of RFC 4034 appendix B, which names a key in signatures and DS records
function keyTag(rdata) {
    let sum = 0;
    for (let i = 0; i < rdata.length; i++) sum += i & 1 ? rdata[i] : rdata[i] << 8;
    return (sum + (sum >>> 16)) & 0xffff;
}

// The key of a zone, ready to sign with: its DNSKEY data, key tag and the DS record for the parent zone
function loadKey(zoneName, pem) {
    const privateKey = crypto.createPrivateKey(pem);
    const { crv, x, y } = privateKey.export({ format: 'jwk' });
    if (crv !== 'P-256') throw new Error('the key of a zone is an ECDSA P-256 key');
    const dnskey = Buffer.concat([uint16(FLAGS), Buffer.from([3, ALGORITHM]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]);
    const tag = keyTag(dnskey);
    const digest = crypto.createHash('sha256').update(wireName(zoneName)).update(dnskey).digest();
    return {
        zone: zoneName.toLowerCase(),
        privateKey,
        dnskey,
        tag,
        ds: Buffer.concat([uint16(tag), Buffer.from([ALGORITHM, DIGEST_SHA256]), digest]),
        dsText: `${tag} ${ALGORITHM} ${DIGEST_SHA256} ${digest.toString('hex').toUpperCase()}`,
    };
}

// The data of the RRSIG record over one set of records. owner: the name they are at; for records made from a wildcard
// the wildcard itself (*.example.com), and the signature is sent with the name that was asked for.
// rdatas: their data (rdataOf); inception and expiration in seconds.
function sign(key, { owner, type, ttl, rdatas, inception, expiration }) {
    const code = typeCode(type);
    const labels = labelsOf(owner).length - (owner.startsWith('*.') ? 1 : 0);
    const head = Buffer.concat([
        uint16(code), Buffer.from([ALGORITHM, labels]), uint32(ttl), uint32(expiration), uint32(inception), uint16(key.tag), wireName(key.zone),
    ]);
    const name = wireName(owner);
    // sorted by their data, and every one once (RFC 4034 6.3)
    const sorted = [...rdatas].sort(Buffer.compare).filter((rdata, i, all) => !i || !rdata.equals(all[i - 1]));
    const records = sorted.map((rdata) => Buffer.concat([name, uint16(code), uint16(1), uint32(ttl), uint16(rdata.length), rdata]));
    const signature = crypto.sign('sha256', Buffer.concat([head, ...records]), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
    return Buffer.concat([head, signature]);
}

// The data of an NSEC record: the next name of the zone, and the types that are at this one (RFC 4034 4)
function nsec(next, types) {
    const windows = new Map();
    for (const code of new Set(types.map(typeCode))) {
        const window = code >> 8;
        if (!windows.has(window)) windows.set(window, Buffer.alloc(32));
        windows.get(window)[(code & 0xff) >> 3] |= 0x80 >> (code & 7);
    }
    const maps = [...windows].sort(([a], [b]) => a - b).map(([window, bits]) => {
        let length = 32;
        while (!bits[length - 1]) length--;
        return Buffer.concat([Buffer.from([window, length]), bits.subarray(0, length)]);
    });
    return Buffer.concat([wireName(next), ...maps]);
}

// A record of njord-ns-server for the data made here
const record = (type, rdata) => new named.GenericRecord(typeCode(type), rdata.toString('hex'));

module.exports = { ALGORITHM, createKey, loadKey, sign, nsec, record, rdataOf, wireName, compareNames, keyTag, typeCode };
