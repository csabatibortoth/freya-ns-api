// What a health check may reach (AES-43, Gordon's criteria): only the literal address of the record, only when it is in
// the admin's list of networks and the port is in the admin's list for that kind, and NEVER an address of the always
// denied kinds below (even when the admin lists a network that holds one). Checked again before every connection.
const net = require('net');
const os = require('os');

const KINDS = ['tcp', 'http', 'https'];

// Always denied: no socket is opened to these, whatever the policy says
const ALWAYS_DENIED = new net.BlockList();
for (const [address, prefix] of [
    ['0.0.0.0', 8], // "this network", unspecified
    ['127.0.0.0', 8], // loopback
    ['169.254.0.0', 16], // link-local, holds the cloud metadata address 169.254.169.254
    ['224.0.0.0', 4], // multicast
    ['240.0.0.0', 4], // reserved, holds the broadcast 255.255.255.255
    ['100.100.100.200', 32], // metadata of Alibaba Cloud
    ['168.63.129.16', 32], // the host endpoint of Azure
]) ALWAYS_DENIED.addSubnet(address, prefix, 'ipv4');
for (const [address, prefix] of [
    ['::', 128], // unspecified
    ['::1', 128], // loopback
    ['fe80::', 10], // link-local
    ['ff00::', 8], // multicast
    ['fd00:ec2::254', 128], // metadata of AWS over IPv6
]) ALWAYS_DENIED.addSubnet(address, prefix, 'ipv6');

// The addresses of this machine (its own management endpoints): read once, a check never connects back to the server
let own = null;
function ownAddresses() {
    if (!own) {
        own = new Set();
        for (const list of Object.values(os.networkInterfaces())) for (const item of list ?? []) own.add(normalize(item.address)?.address);
        own.delete(undefined);
    }
    return own;
}

/**
 * The literal address in one form: { address, family } with family 'ipv4' or 'ipv6'. An IPv4-mapped IPv6 address
 * (::ffff:192.0.2.1) is the IPv4 address. Anything else (a name, a zone id "fe80::1%eth0", a short IPv4 form) is null.
 */
function normalize(value) {
    if (typeof value !== 'string' || value.length > 45 || value.includes('%')) return null;
    const kind = net.isIP(value);
    if (kind === 4) return /^(\d{1,3})(\.\d{1,3}){3}$/.test(value) ? { address: value, family: 'ipv4' } : null;
    if (kind !== 6) return null;
    const sock = new net.SocketAddress({ address: value, family: 'ipv6' }); // the canonical text of the address
    // an IPv4-mapped address in any spelling (::ffff:192.0.2.1, ::ffff:c000:201, 0:0:0:0:0:ffff:...) is the IPv4 address
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(sock.address);
    if (mapped && net.isIPv4(mapped[1])) return { address: mapped[1], family: 'ipv4' };
    const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(sock.address);
    if (hex) {
        const n = parseInt(hex[1], 16) * 65536 + parseInt(hex[2], 16);
        return { address: [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'), family: 'ipv4' };
    }
    return { address: sock.address.toLowerCase(), family: 'ipv6' };
}

/** "192.0.2.0/24" or "2001:db8::/32" -> { address, prefix, family }; null when it is no network */
function parseCidr(text) {
    if (typeof text !== 'string') return null;
    const [address, prefixText, ...rest] = text.trim().split('/');
    if (rest.length) return null;
    const literal = normalize(address);
    if (!literal) return null;
    const max = literal.family === 'ipv4' ? 32 : 128;
    const prefix = prefixText === undefined ? max : /^\d{1,3}$/.test(prefixText) ? Number(prefixText) : NaN;
    if (!(prefix >= 0 && prefix <= max)) return null;
    return { address: literal.address, prefix, family: literal.family };
}

/** The allowed networks of a policy as a BlockList (made once per policy revision by the caller) */
function allowList(cidrs) {
    const list = new net.BlockList();
    for (const cidr of cidrs ?? []) {
        const parsed = parseCidr(cidr);
        if (parsed) list.addSubnet(parsed.address, parsed.prefix, parsed.family);
    }
    return list;
}

/**
 * May a check of `kind` connect to `address`:`port` under `policy` ({ cidrs, ports: { tcp, http, https } })?
 * Returns { ok: true, address, family } or { ok: false, reason } with a fixed reason code.
 */
function decide(policy, allowed, kind, address, port, testHooks = null) {
    const literal = normalize(address);
    if (!literal) return { ok: false, reason: 'denied-address' };
    // the tests run their stand-in servers on loopback: only a test can set this (healthCheckService.setTestHooks)
    const testLoopback = testHooks?.allowLoopback === true && (literal.address === '127.0.0.1' || literal.address === '::1');
    if (!testLoopback && (ALWAYS_DENIED.check(literal.address, literal.family) || ownAddresses().has(literal.address))) return { ok: false, reason: 'denied-address' };
    if (!allowed.check(literal.address, literal.family)) return { ok: false, reason: 'denied-address' };
    if (!KINDS.includes(kind) || !(policy.ports?.[kind] ?? []).includes(port)) return { ok: false, reason: 'denied-port' };
    return { ok: true, ...literal };
}

module.exports = { KINDS, normalize, parseCidr, allowList, decide, alwaysDenied: (address) => { const l = normalize(address); return !l || ALWAYS_DENIED.check(l.address, l.family) || ownAddresses().has(l.address); } };
