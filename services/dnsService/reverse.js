// Reverse zones (AES-39): the names of RFC 1035 3.5 (IPv4, in-addr.arpa) and RFC 3596 2.5 (IPv6, ip6.arpa). Pure functions.
// - zoneNameForCidr('192.168.1.0/24') -> '1.168.192.in-addr.arpa'; '2001:db8::/32' -> '8.b.d.0.1.0.0.2.ip6.arpa'
// - ptrName('192.168.1.10') -> '10.1.168.192.in-addr.arpa'
// A reverse zone follows the label borders: IPv4 /8 /16 /24, IPv6 every 4 bits. A prefix between them would need
// classless delegation (RFC 2317), which this server does not do: the error says so and names the nearest zones.
const net = require('node:net');

const { invalid } = require('./dnsData');

const bad = (field, message) => invalid({ [field]: message });

// the 32 hex digits of an IPv6 address (no zone id, no embedded IPv4), or null
function nibbles6(ip) {
    if (net.isIPv6(ip) !== true || ip.includes('.') || ip.includes('%')) return null;
    const [head, tail, more] = ip.toLowerCase().split('::');
    if (more !== undefined) return null;
    const groups = (text) => (text ? text.split(':') : []);
    const left = groups(head);
    const right = tail === undefined ? [] : groups(tail);
    const missing = 8 - left.length - right.length;
    if (tail === undefined ? missing !== 0 : missing < 1) return null;
    return [...left, ...Array(tail === undefined ? 0 : missing).fill('0'), ...right].map((group) => group.padStart(4, '0')).join('');
}

const octets4 = (ip) => (net.isIPv4(ip) ? ip.split('.').map(Number) : null);

// the name of the PTR record of an address, fully qualified, lower case, no trailing dot
function ptrName(ip) {
    if (typeof ip !== 'string') throw bad('address', 'an IPv4 or IPv6 address is expected');
    const v4 = octets4(ip.trim());
    if (v4) return `${[...v4].reverse().join('.')}.in-addr.arpa`;
    const v6 = nibbles6(ip.trim());
    if (v6) return `${[...v6].reverse().join('.')}.ip6.arpa`;
    throw bad('address', `${ip} is not an IPv4 or IPv6 address`);
}

// the reverse zone of a network written as CIDR
function zoneNameForCidr(cidr) {
    if (typeof cidr !== 'string' || !cidr.includes('/')) throw bad('cidr', 'a network such as 192.168.1.0/24 or 2001:db8::/32 is expected');
    const [address, bits, ...rest] = cidr.trim().split('/');
    if (rest.length || !/^\d{1,3}$/.test(bits)) throw bad('cidr', 'the prefix length must be a number, as in 192.168.1.0/24');
    const prefix = Number(bits);

    const v4 = octets4(address);
    if (v4) {
        if (prefix < 8 || prefix > 24 || prefix % 8) {
            throw bad('cidr', `a reverse zone for IPv4 covers a /8, /16 or /24 (not /${prefix}); for a smaller network create the /24 zone and add only its PTR records`);
        }
        const keep = prefix / 8;
        if (v4.slice(keep).some((part) => part !== 0)) {
            throw bad('cidr', `${address}/${prefix} has host bits set; the network is ${[...v4.slice(0, keep), ...Array(4 - keep).fill(0)].join('.')}/${prefix}`);
        }
        return `${v4.slice(0, keep).reverse().join('.')}.in-addr.arpa`;
    }

    const v6 = nibbles6(address);
    if (!v6) throw bad('cidr', `${address} is not an IPv4 or IPv6 address`);
    if (prefix < 4 || prefix > 124 || prefix % 4) {
        throw bad('cidr', `a reverse zone for IPv6 follows the hex digits: the prefix must be a multiple of 4 from /4 to /124 (not /${prefix})`);
    }
    const keep = prefix / 4;
    if (/[^0]/.test(v6.slice(keep))) throw bad('cidr', `${address}/${prefix} has host bits set`);
    return `${[...v6.slice(0, keep)].reverse().join('.')}.ip6.arpa`;
}

// the address a PTR record name stands for, or null when the name is not a full reverse name ('10.1.168.192.in-addr.arpa')
function addressOfPtrName(name) {
    if (typeof name !== 'string') return null;
    const lower = name.toLowerCase();
    if (lower.endsWith('.in-addr.arpa')) {
        const parts = lower.slice(0, -'.in-addr.arpa'.length).split('.');
        if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255 || (part.length > 1 && part[0] === '0'))) return null;
        return parts.reverse().join('.');
    }
    if (lower.endsWith('.ip6.arpa')) {
        const parts = lower.slice(0, -'.ip6.arpa'.length).split('.');
        if (parts.length !== 32 || parts.some((part) => !/^[0-9a-f]$/.test(part))) return null;
        const digits = parts.reverse().join('');
        return digits.match(/.{4}/g).join(':');
    }
    return null;
}

// the reverse names that can hold the PTR record of an address, longest first: for 192.168.1.10 the zones
// 1.168.192.in-addr.arpa, 168.192.in-addr.arpa, 192.in-addr.arpa (the zone that is found decides)
function candidateZones(ip) {
    const labels = ptrName(ip).split('.');
    const arpa = labels.slice(-2).join('.');
    const digits = labels.slice(0, -2);
    const out = [];
    for (let keep = digits.length - 1; keep >= 1; keep -= 1) out.push(`${digits.slice(digits.length - keep).join('.')}.${arpa}`);
    return out;
}

module.exports = { ptrName, zoneNameForCidr, addressOfPtrName, candidateZones };
