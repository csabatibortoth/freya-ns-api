// The TXT records of mail that people write wrongly (AES-41): SPF (RFC 7208), DMARC (RFC 7489) and DKIM (RFC 6376).
// Pure checks of one value; what needs the other records (two SPF records at one name, the DNS lookups of included
// domains) is given by the caller. A problem is { code, severity: 'error' | 'warning', message }: an error makes
// receivers ignore the record or fail every mail, a warning is legal but probably not meant.
const crypto = require('node:crypto');
const net = require('node:net');

const SPF_PREFIX = /^v=spf1(\s|$)/i;
const DMARC_PREFIX = /^v=DMARC1\s*(;|$)/i;
const DKIM_PREFIX = /^v=DKIM1\s*(;|$)/i;
const LOOKUP_LIMIT = 10;
// The terms of SPF that cost a DNS lookup (RFC 7208 4.6.4); exp does not count
const LOOKUP_TERMS = new Set(['include', 'a', 'mx', 'ptr', 'exists', 'redirect']);
// a domain-spec: a name, or one with macros (%{d}); no spaces
const DOMAIN_SPEC = /^(?:[A-Za-z0-9_.-]|%\{[slodiphcrtv]\d*r?[.\-+,/_=]*\}|%%|%_|%-)+$/;

const problem = (code, severity, message) => ({ code, severity, message });

/** What the value is: 'spf', 'dmarc', 'dkim' or null. name helps for DKIM (a value at <selector>._domainkey). */
function kindOf(value, name = '') {
    const text = String(value ?? '').trim();
    if (SPF_PREFIX.test(text)) return 'spf';
    if (DMARC_PREFIX.test(text)) return 'dmarc';
    if (DKIM_PREFIX.test(text) || /(^|\.)_domainkey\./i.test(name)) return 'dkim';
    return null;
}

const cidr = (text, max) => text === undefined || (/^\d{1,3}$/.test(text) && Number(text) <= max);

/**
 * One SPF value. Returns { problems, terms: [{ qualifier, name, value }], lookups, targets, macros }: lookups is the
 * count of the terms that cost one (not the ones of the included domains), targets the domains of include and
 * redirect (without macros), to be followed by the caller; macros: an include or redirect with a macro (%{d}), whose
 * domain is only known when a mail is checked.
 */
function parseSpf(value) {
    const problems = [];
    const words = String(value).trim().split(/\s+/);
    if (!/^v=spf1$/i.test(words[0])) return { problems: [problem('spf-syntax', 'error', 'An SPF record starts with v=spf1.')], terms: [], lookups: 0, targets: [] };
    const terms = [];
    const modifiers = new Map();
    let lookups = 0;
    const targets = [];
    let macros = false;
    let allAt = -1;
    for (const word of words.slice(1)) {
        const modifier = /^([A-Za-z][A-Za-z0-9_.-]*)=(.*)$/.exec(word);
        if (modifier) {
            const name = modifier[1].toLowerCase();
            if (modifiers.has(name) && (name === 'redirect' || name === 'exp')) problems.push(problem('spf-syntax', 'error', `${name}= is in the record twice: receivers reject it.`));
            modifiers.set(name, modifier[2]);
            if ((name === 'redirect' || name === 'exp') && !DOMAIN_SPEC.test(modifier[2])) problems.push(problem('spf-syntax', 'error', `${word}: ${name}= needs a domain.`));
            if (name === 'redirect') {
                lookups += 1;
                if (modifier[2].includes('%')) macros = true;
                else targets.push(modifier[2].toLowerCase().replace(/\.$/, ''));
            }
            terms.push({ qualifier: '', name, value: modifier[2], modifier: true });
            continue;
        }
        const mechanism = /^([+?~-]?)([A-Za-z0-9]+)(?::(.*?))?(\/.*)?$/.exec(word);
        if (!mechanism) {
            problems.push(problem('spf-syntax', 'error', `"${word}" is not an SPF term: receivers reject the record.`));
            continue;
        }
        const [, qualifier, rawName, arg, slash] = mechanism;
        const name = rawName.toLowerCase();
        const bad = (why) => problems.push(problem('spf-syntax', 'error', `"${word}": ${why}: receivers reject the record.`));
        switch (name) {
            case 'all':
                if (arg !== undefined || slash) bad('all takes nothing after it');
                if (allAt === -1) allAt = terms.length;
                break;
            case 'include':
            case 'exists':
                if (!arg || !DOMAIN_SPEC.test(arg) || slash) bad(`${name} needs a domain (${name}:example.com)`);
                else if (name === 'include' && arg.includes('%')) macros = true;
                else if (name === 'include') targets.push(arg.toLowerCase().replace(/\.$/, ''));
                break;
            case 'a':
            case 'mx': {
                if (arg !== undefined && !DOMAIN_SPEC.test(arg)) bad(`${name}: the domain is not valid`);
                const lengths = /^(?:\/(\d+))?(?:\/\/(\d+))?$/.exec(slash ?? '');
                if (!lengths || !cidr(lengths[1], 32) || !cidr(lengths[2], 128)) bad('the prefix length is not valid (/0 to /32, //0 to //128)');
                break;
            }
            case 'ptr':
                if (arg !== undefined && !DOMAIN_SPEC.test(arg)) bad('ptr: the domain is not valid');
                problems.push(problem('spf-ptr', 'warning', 'ptr is slow and unreliable, and RFC 7208 asks not to use it; many receivers skip it. Use ip4, ip6, a or mx.'));
                break;
            case 'ip4': {
                const length = slash?.slice(1);
                if (!arg || !net.isIPv4(arg) || (slash !== undefined && !cidr(length, 32))) bad('ip4 needs an IPv4 address or network (ip4:192.0.2.0/24)');
                break;
            }
            case 'ip6': {
                const length = slash?.slice(1);
                if (!arg || !net.isIPv6(arg) || (slash !== undefined && !cidr(length, 128))) bad('ip6 needs an IPv6 address or network (ip6:2001:db8::/32)');
                break;
            }
            default:
                bad(`${name} is not an SPF mechanism`);
                continue;
        }
        if (LOOKUP_TERMS.has(name)) lookups += 1;
        terms.push({ qualifier, name, value: arg ?? null, slash: slash ?? null });
    }

    const all = allAt === -1 ? null : terms[allAt];
    if (all && (all.qualifier === '' || all.qualifier === '+')) {
        problems.push(problem('spf-all-pass', 'error', `${all.qualifier}all lets every server on the internet send mail in the name of this domain. Use -all (or ~all while testing).`));
    }
    if (all && all.qualifier === '?') problems.push(problem('spf-all-neutral', 'warning', '?all says nothing about the other servers: it protects nothing. Use -all (or ~all while testing).'));
    if (all && terms.slice(allAt + 1).some((term) => !term.modifier)) problems.push(problem('spf-after-all', 'warning', 'The terms after all are never looked at: put all last.'));
    if (all && modifiers.has('redirect')) problems.push(problem('spf-redirect-ignored', 'warning', 'redirect= is ignored when the record has all: remove one of them.'));
    if (!all && !modifiers.has('redirect')) problems.push(problem('spf-no-all', 'warning', 'The record does not end in -all (or ~all): the mail of every other server gets "neutral", which protects nothing.'));
    return { problems, terms, lookups, targets, macros };
}

/**
 * The DNS lookups of an SPF value, with the ones of the domains it includes or redirects to, counted as a receiver
 * evaluates them: a domain included twice counts twice, and a loop runs into the limit. spfOf(domain) answers the SPF
 * value of a domain served here (and readable by the one who asks), null for one served here without SPF, or
 * undefined for one that is not looked up (elsewhere, not readable, or the work of the request is used up): it counts
 * as 1, and the count is "at least". The walk stops as soon as the limit is passed. Returns { lookups, exact,
 * missing: [domains] }; exact is false when the count is a lower bound.
 */
async function countLookups(value, spfOf) {
    let total = 0;
    let exact = true;
    const missing = [];
    const walk = async (text) => {
        const { lookups, targets, macros } = parseSpf(text);
        total += lookups;
        if (macros) exact = false;
        for (const target of targets) {
            if (total > LOOKUP_LIMIT) {
                exact = false; // over the limit already: the rest is not needed to say so
                return;
            }
            const found = await spfOf(target);
            if (found === undefined) exact = false;
            else if (found === null) { if (!missing.includes(target)) missing.push(target); }
            else await walk(found);
        }
    };
    await walk(value);
    return { lookups: total, exact, missing };
}

/** The problems of the lookups found by countLookups */
function lookupProblems({ lookups, exact, missing }) {
    const problems = [];
    if (lookups > LOOKUP_LIMIT) {
        problems.push(problem('spf-lookups', 'error', `The record needs ${exact ? '' : 'at least '}${lookups} DNS lookups (include, a, mx, ptr, exists and redirect, with the ones of the included domains); receivers stop at ${LOOKUP_LIMIT} and fail every mail. Replace includes with ip4 and ip6, or drop the ones that are not needed.`));
    }
    for (const domain of missing) {
        problems.push(problem('spf-include-none', 'error', `${domain} is included but has no SPF record on this server: receivers fail every mail.`));
    }
    return problems;
}

/** One DMARC value. { problems, tags: Map } */
function parseDmarc(value) {
    const problems = [];
    const bad = (why) => problems.push(problem('dmarc-syntax', 'error', `${why}: receivers ignore the DMARC record.`));
    const parts = String(value).trim().split(';').map((part) => part.trim()).filter(Boolean);
    const tags = new Map();
    for (const part of parts) {
        const match = /^([A-Za-z]+)\s*=\s*(.*)$/.exec(part);
        if (!match) { bad(`"${part}" is not a tag (name=value)`); continue; }
        const name = match[1].toLowerCase();
        if (tags.has(name)) bad(`${name}= is in the record twice`);
        tags.set(name, match[2].trim());
    }
    if (!/^v=DMARC1$/.test(parts[0]?.replace(/\s+/g, '') ?? '')) bad('A DMARC record starts with v=DMARC1');
    const policies = ['none', 'quarantine', 'reject'];
    if (!tags.has('p')) bad('p= (the policy: none, quarantine or reject) is missing');
    else if (!policies.includes(tags.get('p').toLowerCase())) bad(`p=${tags.get('p')}: the policy is none, quarantine or reject`);
    if (tags.has('sp') && !policies.includes(tags.get('sp').toLowerCase())) bad(`sp=${tags.get('sp')}: the policy is none, quarantine or reject`);
    if (tags.has('pct') && !(/^\d{1,3}$/.test(tags.get('pct')) && Number(tags.get('pct')) <= 100)) bad(`pct=${tags.get('pct')}: a percent, 0 to 100`);
    for (const name of ['adkim', 'aspf']) {
        if (tags.has(name) && !['r', 's'].includes(tags.get(name).toLowerCase())) bad(`${name}=${tags.get(name)}: r (relaxed) or s (strict)`);
    }
    if (tags.has('fo') && !tags.get('fo').split(':').every((option) => ['0', '1', 'd', 's'].includes(option.trim().toLowerCase()))) bad(`fo=${tags.get('fo')}: 0, 1, d or s, separated by colons`);
    if (tags.has('ri') && !/^\d+$/.test(tags.get('ri'))) bad(`ri=${tags.get('ri')}: seconds`);
    for (const name of ['rua', 'ruf']) {
        if (!tags.has(name)) continue;
        for (const uri of tags.get(name).split(',').map((item) => item.trim())) {
            if (!/^mailto:[^@\s]+@[^@\s]+\.[^@\s!]+(![0-9]+[kmgt]?)?$/i.test(uri)) bad(`${name}: "${uri}" is not a mailto: address (mailto:dmarc@example.com)`);
        }
    }
    const known = new Set(['v', 'p', 'sp', 'pct', 'adkim', 'aspf', 'fo', 'ri', 'rua', 'ruf', 'rf', 'np', 't', 'psd']);
    for (const name of tags.keys()) {
        if (!known.has(name)) problems.push(problem('dmarc-unknown-tag', 'warning', `${name}= is not a DMARC tag: receivers skip it (a typing error?).`));
    }
    if (tags.get('p')?.toLowerCase() !== 'none' && tags.has('pct') && Number(tags.get('pct')) === 0) {
        problems.push(problem('dmarc-pct-zero', 'warning', 'pct=0 applies the policy to no mail at all.'));
    }
    return { problems, tags };
}

/** One DKIM value (the public key at <selector>._domainkey). { problems, tags: Map, bits } */
function parseDkim(value) {
    const problems = [];
    const bad = (why) => problems.push(problem('dkim-syntax', 'error', `${why}: receivers can not check the signatures.`));
    const parts = String(value).trim().split(';').map((part) => part.trim()).filter(Boolean);
    const tags = new Map();
    for (const [index, part] of parts.entries()) {
        const match = /^([A-Za-z]+)\s*=\s*([\s\S]*)$/.exec(part);
        if (!match) { bad(`"${part.slice(0, 40)}" is not a tag (name=value)`); continue; }
        const name = match[1].toLowerCase();
        if (tags.has(name)) bad(`${name}= is in the record twice`);
        if (name === 'v' && index !== 0) bad('v= has to come first');
        tags.set(name, match[2].replace(/\s+/g, ''));
    }
    if (tags.has('v') && tags.get('v') !== 'DKIM1') bad(`v=${tags.get('v')}: it is v=DKIM1`);
    const kind = (tags.get('k') ?? 'rsa').toLowerCase();
    if (!['rsa', 'ed25519'].includes(kind)) bad(`k=${tags.get('k')}: the key type is rsa or ed25519`);
    let bits = null;
    if (!tags.has('p')) bad('p= (the public key) is missing');
    else if (tags.get('p') === '') problems.push(problem('dkim-revoked', 'warning', 'p= is empty: the key is revoked, every signature with this selector fails.'));
    else if (!/^[A-Za-z0-9+/]+={0,2}$/.test(tags.get('p'))) bad('p= is not base64');
    else {
        const der = Buffer.from(tags.get('p'), 'base64');
        if (kind === 'ed25519') {
            if (der.length !== 32) bad(`p= is ${der.length} bytes: an ed25519 key is 32`);
        } else if (kind === 'rsa') {
            try {
                const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
                // a public key of another algorithm parses as well: k=rsa needs an RSA key
                if (key.asymmetricKeyType === 'rsa') bits = key.asymmetricKeyDetails?.modulusLength ?? null;
                else bad(`p= is an ${key.asymmetricKeyType} key, k= says rsa`);
            } catch {
                bad('p= is not an RSA public key');
            }
            if (bits !== null && bits < 1024) bad(`The key has ${bits} bits; receivers do not accept less than 1024 (RFC 8301)`);
            else if (bits !== null && bits < 2048) problems.push(problem('dkim-weak-key', 'warning', `The key has ${bits} bits: use 2048 (RFC 8301), 1024 bit keys can be broken.`));
        }
    }
    if (tags.has('t') && tags.get('t').split(':').includes('y')) problems.push(problem('dkim-testing', 'warning', 't=y: the domain is testing DKIM, receivers may treat failed signatures like unsigned mail.'));
    return { problems, tags, bits };
}

/** The problems of one value at one name, by its kind (none for other TXT values) */
function checkValue(name, value) {
    const kind = kindOf(value, name);
    const lower = String(name).toLowerCase();
    if (kind === 'spf') return { kind, ...parseSpf(value) };
    if (kind === 'dmarc') {
        const result = parseDmarc(value);
        if (!lower.startsWith('_dmarc.')) result.problems.push(problem('dmarc-misplaced', 'warning', `A DMARC record is read at _dmarc.<domain> only: here (${name}) nobody reads it.`));
        return { kind, ...result };
    }
    if (kind === 'dkim') {
        const result = parseDkim(value);
        if (!/^[^.]+\._domainkey\./.test(lower)) result.problems.push(problem('dkim-misplaced', 'warning', `A DKIM key is read at <selector>._domainkey.<domain> only: here (${name}) nobody reads it.`));
        return { kind, ...result };
    }
    return { kind: null, problems: [] };
}

module.exports = { kindOf, parseSpf, countLookups, lookupProblems, parseDmarc, parseDkim, checkValue, SPF_PREFIX, DMARC_PREFIX, LOOKUP_LIMIT };
