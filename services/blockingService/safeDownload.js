// Downloads a block list from a public server, and only from there (AES-24).
//
// The address of a list is typed in by a user, so the server must not be made to fetch from the inside of
// its own network (an admin page, a cloud metadata service, a database without a password):
// - only http and https, no user name or password in the address, on every hop;
// - every address a name resolves to must be public: when one of them is private, loopback, link-local,
//   multicast or reserved (IPv4-mapped and other IPv6 forms of them too), the download is refused;
// - the connection goes to the address that was checked (it is handed to the socket by `lookup`), so the
//   name can not be resolved again to something else in between (DNS rebinding); Host and SNI keep the name;
// - at most `maxRedirects` redirects, each one checked again; nothing of the first request is sent on;
// - a deadline for the connection and one for the whole download, and a size limit that counts the bytes
//   after decompression (a small gzip can unpack to gigabytes).
// Networks of the own LAN that may serve lists can be allowed with FREYA_BLOCKLIST_ALLOW_NETWORKS.

const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const zlib = require('zlib');

// Not public: https://www.iana.org/assignments/iana-ipv4-special-registry and the IPv6 one, plus multicast
const SPECIAL_V4 = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
    '224.0.0.0/4', '240.0.0.0/4',
];
const SPECIAL_V6 = [
    '::/128', '::1/128', '64:ff9b::/96', '64:ff9b:1::/48', '100::/64', '2001::/23', '2001:db8::/32', '2002::/16',
    '3fff::/20', '5f00::/16', 'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
];
// Only global unicast IPv6 is public at all; the rest of the IPv6 space is reserved
const GLOBAL_V6 = '2000::/3';

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

function subnetList(cidrs) {
    const list = new net.BlockList();
    for (const cidr of cidrs) {
        const [address, bits] = String(cidr).trim().split('/');
        const type = net.isIPv4(address) ? 'ipv4' : net.isIPv6(address) ? 'ipv6' : null;
        const prefix = Number(bits);
        if (!type || bits === undefined || !Number.isInteger(prefix) || prefix < 0 || prefix > (type === 'ipv4' ? 32 : 128)) {
            throw new Error(`"${cidr}" is not a network such as 192.168.1.0/24 or fd00::/8`);
        }
        list.addSubnet(address, prefix, type);
    }
    return list;
}

const special = subnetList([...SPECIAL_V4, ...SPECIAL_V6]);
const globalV6 = subnetList([GLOBAL_V6]);

/** The networks of a comma separated text, e.g. "192.168.2.0/24, fd00::/8". Empty: none. */
function parseNetworks(text) {
    const cidrs = String(text ?? '').split(',').map((item) => item.trim()).filter(Boolean);
    return { list: subnetList(cidrs), count: cidrs.length };
}

/** Whether a download may go to this address: public, or in one of the allowed networks. */
function addressAllowed(address, allowed) {
    const type = net.isIPv4(address) ? 'ipv4' : net.isIPv6(address) ? 'ipv6' : null;
    if (!type) return false;
    if (allowed?.count && allowed.list.check(address, type)) return true;
    // net.BlockList also matches the IPv4-mapped form (::ffff:127.0.0.1) against the IPv4 networks
    if (special.check(address, type)) return false;
    if (type === 'ipv6' && !/^::ffff:/i.test(address) && !globalV6.check(address, 'ipv6')) return false;
    return true;
}

const refused = (host, address) => new Error(`${host} is refused: it resolves to ${address}, which is not a public address`);

// The `lookup` of the socket: resolves every address, refuses all of them when one is not allowed, and
// hands the checked ones to the socket. Node may ask for all of them (autoSelectFamily) or for one.
function guardedLookup(allowed, resolve) {
    return (hostname, options, callback) => {
        if (typeof options === 'function') { callback = options; options = {}; }
        resolve(hostname, { all: true, verbatim: true }, (err, addresses) => {
            if (err) return callback(err);
            const list = (addresses ?? []).filter((entry) => !options.family || entry.family === options.family);
            if (!list.length) return callback(Object.assign(new Error(`${hostname} has no address`), { code: 'ENOTFOUND' }));
            const bad = (addresses ?? []).find((entry) => !addressAllowed(entry.address, allowed));
            if (bad) return callback(refused(hostname, bad.address));
            if (options.all) return callback(null, list);
            return callback(null, list[0].address, list[0].family);
        });
    };
}

function checkUrl(url, allowed) {
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error(`Only http and https addresses can be downloaded, not ${url.protocol}`);
    if (url.username || url.password) throw new Error('An address with a user name or password is not downloaded');
    const host = url.hostname.replace(/^\[|\]$/g, '');
    // An address written as a number is not looked up, so it is checked here
    if (net.isIP(host) && !addressAllowed(host, allowed)) throw refused(host, host);
}

function decoder(encoding) {
    switch (String(encoding ?? 'identity').trim().toLowerCase()) {
    case 'identity': case '': return null;
    case 'gzip': case 'x-gzip': return zlib.createGunzip();
    case 'deflate': return zlib.createInflate();
    case 'br': return zlib.createBrotliDecompress();
    default: throw new Error(`The server sent the list encoded as "${encoding}", which is not supported`);
    }
}

// One request; resolves to { redirect } or { text }
function request(url, { allowed, resolve, signal, connectTimeoutMs, maxBytes, maxMb }) {
    return new Promise((done, fail) => {
        let finished = false;
        const end = (fn, value) => { if (!finished) { finished = true; fn(value); } };
        const client = url.protocol === 'https:' ? https : http;
        const req = client.get(url, {
            agent: false, // a new socket for every request: no connection is reused for another name
            lookup: guardedLookup(allowed, resolve),
            signal,
            headers: { accept: 'text/plain, */*', 'accept-encoding': 'gzip, deflate, br', 'user-agent': 'freya-ns-api block list download' },
        });
        req.on('socket', (socket) => {
            if (!socket.connecting) return;
            const timer = setTimeout(() => req.destroy(new Error(`The connection to ${url.host} took longer than ${connectTimeoutMs / 1000} seconds`)), connectTimeoutMs);
            socket.once(url.protocol === 'https:' ? 'secureConnect' : 'connect', () => clearTimeout(timer));
            socket.once('close', () => clearTimeout(timer));
        });
        req.on('error', (err) => end(fail, err));
        req.on('response', (res) => {
            if (REDIRECTS.has(res.statusCode) && res.headers.location) {
                res.resume();
                req.destroy();
                return end(done, { redirect: res.headers.location });
            }
            if (res.statusCode < 200 || res.statusCode > 299) {
                res.resume();
                req.destroy();
                return end(fail, new Error(`The server answered with status ${res.statusCode}`));
            }
            const tooLarge = () => new Error(`The list is larger than ${maxMb} MB`);
            if (Number(res.headers['content-length']) > maxBytes && !res.headers['content-encoding']) {
                req.destroy();
                return end(fail, tooLarge());
            }
            let body = res;
            try {
                const unpack = decoder(res.headers['content-encoding']);
                if (unpack) body = res.pipe(unpack);
            } catch (err) {
                req.destroy();
                return end(fail, err);
            }
            const chunks = [];
            let size = 0;
            body.on('data', (chunk) => {
                size += chunk.length;
                if (size > maxBytes) {
                    req.destroy();
                    body.destroy?.();
                    return end(fail, tooLarge());
                }
                chunks.push(chunk);
            });
            body.on('error', (err) => end(fail, err));
            res.on('error', (err) => end(fail, err));
            body.on('end', () => end(done, { text: Buffer.concat(chunks).toString('utf8') }));
        });
    });
}

/**
 * Downloads the text at `address`.
 * @param {string} address http or https
 * @param {object} options
 * @param {number} options.maxMb size limit after decompression
 * @param {string} [options.allowNetworks] comma separated networks that may be downloaded from although not public
 * @param {number} [options.timeoutMs=60000] the whole download, redirects included
 * @param {number} [options.connectTimeoutMs=10000] each connection
 * @param {number} [options.maxRedirects=3]
 * @param {Function} [options.resolve] dns.lookup (tests replace it)
 */
async function safeDownload(address, options) {
    const { maxMb, allowNetworks = '', timeoutMs = 60_000, connectTimeoutMs = 10_000, maxRedirects = 3, resolve = dns.lookup } = options;
    let allowed;
    try {
        allowed = parseNetworks(allowNetworks);
    } catch (err) {
        throw new Error(`FREYA_BLOCKLIST_ALLOW_NETWORKS: ${err.message}`);
    }
    const signal = AbortSignal.timeout(timeoutMs);
    let url = new URL(address);
    try {
        for (let hop = 0; ; hop += 1) {
            checkUrl(url, allowed);
            const result = await request(url, { allowed, resolve, signal, connectTimeoutMs, maxBytes: maxMb * 1024 * 1024, maxMb });
            if (!('redirect' in result)) return result.text;
            if (hop >= maxRedirects) throw new Error(`The server redirected more than ${maxRedirects} times`);
            url = new URL(result.redirect, url);
        }
    } catch (err) {
        if (signal.aborted) throw new Error(`The download took longer than ${timeoutMs / 1000} seconds`);
        throw err;
    }
}

/** The address without user name, password and query, for the log. */
// Only the scheme and the host: a path, a query or a fragment can carry a secret (a token in the path of a
// download link), so none of them is written to a log (AES-24). "/…" shows that there was more.
function addressForLog(address) {
    try {
        const url = new URL(address);
        const more = url.pathname.length > 1 || url.search || url.hash ? '/…' : '';
        return `${url.protocol}//${url.host}${more}`;
    } catch {
        return '(not an address)';
    }
}

module.exports = { safeDownload, addressAllowed, parseNetworks, addressForLog };
