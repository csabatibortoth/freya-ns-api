// Zone files in the standard text format (RFC 1035 5, as BIND, Knot and the providers write them): the text of a zone
// for export, and the zone of a text for import (AES-37). The parser does not throw for what is wrong in the file: it
// lists the problems with their line, and what is readable is kept, so that an import can say what it did not take.
const rdata = require('njord-ns-server/lib/rdata');

const CLASSES = new Set(['IN', 'CH', 'HS', 'CS']);
// made by a signing server, and made again here when the zone is signed (AES-34): never imported
const SIGNED_TYPES = new Set(['RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY', 'CDS', 'CDNSKEY']);
const UNITS = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
const MAX_TTL = 2147483647;

///--- Reading

// Seconds from "300", "1h", "1d2h30m" (BIND), or null
function ttlOf(token) {
    if (!/^(\d+[smhdw]?)+$/i.test(token)) return null;
    let total = 0;
    for (const [, count, unit] of token.matchAll(/(\d+)([smhdw]?)/gi)) total += Number(count) * (UNITS[unit.toLowerCase()] ?? 1);
    return total <= MAX_TTL ? total : null;
}

// The text of a token: quotes removed, \DDD and \X resolved
function text(raw) {
    const bytes = [];
    for (let i = 0; i < raw.length; i += 1) {
        const char = raw[i];
        if (char === '"') continue;
        if (char === '\\' && i + 1 < raw.length) {
            const decimal = /^\d{3}/.exec(raw.slice(i + 1));
            if (decimal && Number(decimal[0]) < 256) {
                bytes.push(Number(decimal[0]));
                i += 3;
            } else {
                bytes.push(...Buffer.from(raw[i + 1]));
                i += 1;
            }
            continue;
        }
        bytes.push(...Buffer.from(char));
    }
    return Buffer.from(bytes).toString('utf8');
}

// The lines of a file as entries: a record or a directive may span lines inside parentheses. A token keeps its quotes
// and backslashes (text() resolves them), a comment goes to the end of the line.
function entries(source, problems) {
    const out = [];
    let current = null;
    let depth = 0;
    const lines = source.replace(/^﻿/, '').split(/\r\n|\n|\r/);

    lines.forEach((line, index) => {
        const number = index + 1;
        if (!current) current = { line: number, indented: /^[ \t]/.test(line), tokens: [] };
        let token = '';
        let quoted = false;
        const flush = () => {
            if (token) current.tokens.push(token);
            token = '';
        };
        for (let i = 0; i < line.length; i += 1) {
            const char = line[i];
            if (quoted) {
                token += char;
                if (char === '\\' && i + 1 < line.length) token += line[++i];
                else if (char === '"') quoted = false;
            } else if (char === '"') {
                quoted = true;
                token += char;
            } else if (char === '\\' && i + 1 < line.length) {
                token += char + line[++i];
            } else if (char === ';') {
                break;
            } else if (char === '(' || char === ')') {
                flush();
                depth += char === '(' ? 1 : -1;
            } else if (/\s/.test(char)) {
                flush();
            } else {
                token += char;
            }
        }
        if (quoted) problems.push({ line: number, message: 'a quoted string is not closed' });
        flush();
        if (depth < 0) {
            problems.push({ line: number, message: 'a closing parenthesis without an opening one' });
            depth = 0;
        }
        if (depth === 0) {
            if (current.tokens.length) out.push(current);
            current = null;
        }
    });
    if (current?.tokens.length) {
        problems.push({ line: current.line, message: 'a parenthesis is not closed' });
        out.push(current);
    }
    return out;
}

const isIPv4 = (value) => /^\d{1,3}(\.\d{1,3}){3}$/.test(value);

// A name of the file as the API stores it: absolute, lower case, no final dot. "." is the root.
function nameOf(token, origin) {
    const value = text(token).toLowerCase();
    if (value === '@') return origin;
    if (value === '.') return '.';
    if (value.endsWith('.')) return value.slice(0, -1);
    return origin ? `${value}.${origin}` : value;
}

function need(tokens, count, what) {
    if (tokens.length < count) throw new Error(`${what} needs ${count} fields, found ${tokens.length}`);
}
function number(token, what) {
    if (!/^\d+$/.test(token)) throw new Error(`${what} must be a number, not ${token}`);
    return Number(token);
}

// SvcParams of SVCB/HTTPS: alpn=h2,h3 no-default-alpn port=8443 ipv4hint=... ech=... mandatory=... key65000=...
function svcParams(tokens) {
    const params = {};
    for (const token of tokens) {
        const at = token.indexOf('=');
        const name = (at < 0 ? token : token.slice(0, at)).toLowerCase();
        const raw = at < 0 ? null : text(token.slice(at + 1));
        switch (name) {
            case 'no-default-alpn': params[name] = true; break;
            case 'port': params[name] = number(raw, 'port'); break;
            case 'alpn':
                params[name] = raw.split(/(?<!\\),/).map((id) => id.replace(/\\([\\,])/g, '$1'));
                break;
            case 'mandatory': case 'ipv4hint': case 'ipv6hint': params[name] = raw.split(','); break;
            case 'ech': case 'dohpath': params[name] = raw; break;
            default:
                if (!/^key\d+$/.test(name)) throw new Error(`unknown parameter ${name}`);
                params[name] = Buffer.from(raw ?? '', 'utf8').toString('hex');
        }
    }
    return params;
}

// The data of one record from the fields after its type. Throws what is wrong, for the problem list.
function dataOf(type, tokens, origin) {
    switch (type) {
        case 'A': case 'AAAA':
            need(tokens, 1, type);
            return { target: text(tokens[0]) };
        case 'CNAME': case 'NS': case 'PTR': case 'DNAME':
            need(tokens, 1, type);
            return { target: nameOf(tokens[0], origin) };
        case 'MX':
            need(tokens, 2, type);
            return { priority: number(tokens[0], 'the preference'), exchange: nameOf(tokens[1], origin) };
        case 'SRV':
            need(tokens, 4, type);
            return {
                priority: number(tokens[0], 'the priority'),
                weight: number(tokens[1], 'the weight'),
                port: number(tokens[2], 'the port'),
                target: nameOf(tokens[3], origin),
            };
        case 'TXT':
            need(tokens, 1, type);
            return { target: tokens.map(text).join('') };
        case 'CAA':
            need(tokens, 3, type);
            return { flags: number(tokens[0], 'the flags'), tag: text(tokens[1]), value: text(tokens.slice(2).join(' ')) };
        case 'TLSA':
            need(tokens, 4, type);
            return {
                usage: number(tokens[0], 'the usage'),
                selector: number(tokens[1], 'the selector'),
                matchingType: number(tokens[2], 'the matching type'),
                certificate: tokens.slice(3).join(''),
            };
        case 'SSHFP':
            need(tokens, 3, type);
            return {
                algorithm: number(tokens[0], 'the algorithm'),
                fingerprintType: number(tokens[1], 'the fingerprint type'),
                fingerprint: tokens.slice(2).join(''),
            };
        case 'NAPTR':
            need(tokens, 6, type);
            return {
                order: number(tokens[0], 'the order'),
                preference: number(tokens[1], 'the preference'),
                flags: text(tokens[2]),
                service: text(tokens[3]),
                regexp: text(tokens[4]),
                replacement: nameOf(tokens[5], origin),
            };
        case 'SVCB': case 'HTTPS':
            need(tokens, 2, type);
            return { priority: number(tokens[0], 'the priority'), target: nameOf(tokens[1], origin), params: svcParams(tokens.slice(2)) };
        default:
            throw new Error(`${type} is not written in its own form: use the form of RFC 3597, \\# <length> <hex>`);
    }
}

// RFC 3597: \# 4 0a0b0c0d, for any type
function genericData(tokens) {
    need(tokens, 2, 'the data');
    const length = number(tokens[1], 'the length');
    const hex = tokens.slice(2).join('').toLowerCase();
    if (!/^([0-9a-f]{2})*$/.test(hex) || hex.length / 2 !== length) throw new Error(`the data is not ${length} bytes of hex`);
    return { rdata: hex };
}

// DS (RFC 4034 5.3) as text: key tag, algorithm, digest type, digest in hex; it is kept as generic data
function dsData(tokens) {
    need(tokens, 4, 'DS');
    const head = Buffer.alloc(4);
    head.writeUInt16BE(number(tokens[0], 'the key tag'));
    head[2] = number(tokens[1], 'the algorithm');
    head[3] = number(tokens[2], 'the digest type');
    return { rdata: Buffer.concat([head, Buffer.from(tokens.slice(3).join(''), 'hex')]).toString('hex') };
}

/**
 * The zone of a zone file. Gives { origin, ttl, soa, records, problems }: origin is the name of the zone (the `origin`
 * option, or the owner of the SOA record), soa the data of its SOA record, records [{ name, type, ttl, data, line }]
 * and problems [{ line, message, skipped?, fatal? }]: `skipped` marks what was left out on purpose, `fatal` a fault of
 * the file as a whole (no SOA, a second one, a SOA that is not at the top of the zone): nothing of it is imported.
 */
function parse(source, { origin = null } = {}) {
    const problems = [];
    const result = { origin: origin ? origin.toLowerCase().replace(/\.$/, '') : null, ttl: null, soa: null, records: [], problems };
    let current = result.origin;
    let defaultTtl = null;
    let previous = null;

    for (const entry of entries(String(source), problems)) {
        const { line } = entry;
        const fail = (message, skipped = false) => problems.push({ line, message, ...(skipped ? { skipped: true } : {}) });
        let tokens = entry.tokens;

        if (tokens[0].startsWith('$')) {
            const directive = tokens[0].toUpperCase();
            if (directive === '$ORIGIN' && tokens[1]) {
                const value = text(tokens[1]).toLowerCase();
                if (!value.endsWith('.')) fail('$ORIGIN should be a full name with a final dot');
                current = value.replace(/\.$/, '');
                result.origin ??= current;
            } else if (directive === '$TTL' && tokens[1] && ttlOf(tokens[1]) !== null) {
                defaultTtl = ttlOf(tokens[1]);
                result.ttl ??= defaultTtl;
            } else if (directive === '$INCLUDE' || directive === '$GENERATE') {
                fail(`${directive} is not supported: write the records out`, true);
            } else {
                fail(`${tokens[0]} is not understood`);
            }
            continue;
        }

        // the owner: the first field, or the one before when the line is indented
        let owner;
        if (entry.indented) {
            if (previous === null) {
                fail('a record without an owner name, and no record before it');
                continue;
            }
            owner = previous;
        } else {
            owner = nameOf(tokens[0], current);
            tokens = tokens.slice(1);
        }

        // [ttl] [class] in either order, then the type
        let ttl = null;
        let sawClass = false;
        while (tokens.length) {
            const upper = tokens[0].toUpperCase();
            if (ttl === null && ttlOf(tokens[0]) !== null) ttl = ttlOf(tokens[0]);
            else if (!sawClass && CLASSES.has(upper)) sawClass = upper;
            else break;
            tokens = tokens.slice(1);
        }
        if (sawClass && sawClass !== 'IN') {
            fail(`the class ${sawClass} is not supported, only IN`, true);
            continue;
        }
        if (!tokens.length) {
            fail('the record has no type');
            continue;
        }
        const type = tokens[0].toUpperCase();
        const fields = tokens.slice(1);
        previous = owner;

        if (SIGNED_TYPES.has(type)) {
            fail(`${type} record of ${owner} left out: the signatures are made by this server when the zone is signed`, true);
            continue;
        }

        try {
            if (type === 'SOA') {
                need(fields, 7, 'SOA');
                if (result.soa) {
                    problems.push({ line, message: 'the file has a second SOA record: nothing is imported', fatal: true });
                    continue;
                }
                const at = (index, what) => {
                    const value = ttlOf(fields[index]);
                    if (value === null) throw new Error(`${what} must be a number of seconds, not ${fields[index]}`);
                    return value;
                };
                result.origin ??= owner;
                current ??= owner;
                result.soa = {
                    host: nameOf(fields[0], current),
                    admin: nameOf(fields[1], current),
                    serial: number(fields[2], 'the serial'),
                    refresh: at(3, 'the refresh time'),
                    retry: at(4, 'the retry time'),
                    expire: at(5, 'the expiry time'),
                    ttl: at(6, 'the minimum time'),
                };
                result.soaOwner = owner;
                result.soaLine = line;
                continue;
            }

            const data = fields[0] === '\\#' ? genericData(fields)
                : type === 'DS' ? dsData(fields)
                    : dataOf(type, fields, current);
            result.records.push({ name: owner, type, ttl: ttl ?? defaultTtl ?? null, data, line });
        } catch (err) {
            fail(`${type} ${owner}: ${err.message}`);
        }
    }

    if (!result.soa) problems.push({ line: 0, message: 'the file has no SOA record', fatal: true });
    else if (result.soaOwner !== result.origin) {
        problems.push({ line: result.soaLine, message: `the SOA record belongs to ${result.soaOwner}, not to the zone ${result.origin}: nothing is imported`, fatal: true });
    }
    // a record without a TTL: the minimum of the SOA record (RFC 2308 4)
    for (const record of result.records) record.ttl ??= result.ttl ?? result.soa?.ttl ?? null;
    return result;
}

/**
 * The document of the import (the format of the export of the configuration) for a parsed file: its `data` is
 * { zones: [{ name, soa, ttl, records }] }.
 */
function toDocument(parsed) {
    const document = (zones) => ({ format: 'freya-ns-api-export', formatVersion: 1, data: { zones } });
    // a fault of the file as a whole: nothing is written, not even for the parts that could be read
    if (!parsed.origin || !parsed.soa || parsed.problems.some((problem) => problem.fatal)) return document([]);
    return document([{
            name: parsed.origin,
            soa: parsed.soa,
            ...(parsed.ttl === null ? {} : { ttl: parsed.ttl }),
            records: parsed.records.map(({ name, type, ttl, data }) => ({ name, type, ttl, data })),
        }]);
}

/**
 * The data of one record from its value written as in a zone file, for the CSV import of records (AES-40): "10
 * mail.example.com" for an MX record. Unlike a zone file, the names are full names (a final dot is allowed, nothing is
 * relative to the zone): as in the record form of Odin. TXT text without quotes is taken as it is, spaces and
 * semicolons included; "\\# <length> <hex>" (RFC 3597) works for any type; "@" is the zone (zoneName). Throws an
 * Error that says what is wrong.
 */
function dataFromValue(type, value, zoneName = null) {
    const raw = String(value ?? '').trim();
    if (!raw) throw new Error('the value is empty');
    if (SIGNED_TYPES.has(type)) throw new Error(`${type} records are made by this server when the zone is signed`);
    if (type === 'TXT' && !raw.startsWith('"')) return { target: raw };
    const problems = [];
    const parsed = entries(raw, problems);
    if (problems.length) throw new Error(problems[0].message);
    if (parsed.length !== 1) throw new Error('the value must be on one line');
    const tokens = parsed[0].tokens.map((token) => (token === '@' && zoneName ? `${zoneName}.` : token));
    if (tokens[0] === '\\#') return genericData(tokens);
    if (type === 'DS') return dsData(tokens);
    return dataOf(type, tokens, null);
}

///--- Writing

const absolute = (name) => (!name || name === '.' ? '.' : `${String(name).replace(/\.$/, '')}.`);

// A string of the file: in quotes, " and \ escaped, a byte that does not print as \DDD
function quote(bytes) {
    let out = '';
    for (const byte of bytes) {
        if (byte === 0x22 || byte === 0x5c) out += `\\${String.fromCharCode(byte)}`;
        else if (byte >= 0x20 && byte < 0x7f) out += String.fromCharCode(byte);
        else out += `\\${String(byte).padStart(3, '0')}`;
    }
    return `"${out}"`;
}

// TXT: the strings of at most 255 bytes it is made of
function txtText(value) {
    const bytes = Buffer.from(value, 'utf8');
    const parts = [];
    for (let at = 0; at < bytes.length || !parts.length; at += 255) parts.push(quote(bytes.subarray(at, at + 255)));
    return parts.join(' ');
}

function dataText(type, data) {
    switch (type) {
        case 'A': case 'AAAA': return data.target;
        case 'CNAME': case 'NS': case 'PTR': return absolute(data.target);
        case 'MX': return `${data.priority} ${absolute(data.exchange)}`;
        case 'SRV': return `${data.priority} ${data.weight} ${data.port} ${absolute(data.target)}`;
        case 'TXT': return txtText(data.target);
        case 'DS': {
            const bytes = Buffer.from(data.rdata, 'hex');
            if (bytes.length > 4) return `${bytes.readUInt16BE(0)} ${bytes[2]} ${bytes[3]} ${bytes.subarray(4).toString('hex').toUpperCase()}`;
            return rdata.toText(type, data);
        }
        default: return rdata.toText(type, data);
    }
}

// The owner as it is written: @ for the zone, the name relative to it inside it
function ownerText(name, zone) {
    if (name === zone) return '@';
    return name.endsWith(`.${zone}`) ? name.slice(0, -(zone.length + 1)) : absolute(name);
}

/**
 * The text of a zone: its stored fields and records ([{ name, type, ttl, data, active }]), with $ORIGIN, $TTL and the
 * SOA record first. A record that is switched off is written as a comment: the file is the zone as it answers.
 */
function format(zone, records) {
    const soa = zone.soa;
    const lines = [
        `$ORIGIN ${absolute(zone.name)}`,
        `$TTL ${zone.ttl ?? soa.ttl}`,
        `@ IN SOA ${absolute(soa.host)} ${absolute(soa.admin)} ( ${soa.serial} ${soa.refresh} ${soa.retry} ${soa.expire} ${soa.ttl} )`,
    ];
    const order = (record) => (record.name === zone.name ? '' : record.name);
    const sorted = [...records].sort((a, b) => order(a).localeCompare(order(b)) || a.type.localeCompare(b.type));
    for (const record of sorted) {
        const ttl = record.ttl ?? '';
        const line = `${ownerText(record.name, zone.name)} ${ttl}${ttl === '' ? '' : ' '}IN ${record.type} ${dataText(record.type, record.data)}`;
        lines.push(record.active === false ? `; (switched off) ${line}` : line);
    }
    return `${lines.join('\n')}\n`;
}

module.exports = { parse, toDocument, format, ttlOf, dataFromValue };
