// One probe of a health check (AES-43). The socket is opened to the LITERAL address that the policy allowed (no name
// lookup, no proxy: the environment's proxy settings are never used, the connection is made here), one deadline covers
// the whole probe, and only a fixed reason code comes back: never the text of an answer or of an error.
//   tcp:   the connection is made, then closed.
//   http:  GET <path> with Host = the record name; healthy on 2xx (and 3xx when allowed: a redirect is never followed);
//          the body is never read: the socket is closed when the headers are in; at most 8 KiB of headers.
//   https: the same over TLS; SNI = the record name; the chain and the name are verified (the public roots, and the
//          admin's private CA when there is one). There is no "accept any certificate".
const http = require('http');
const net = require('net');
const tls = require('tls');

const MAX_HEADER_BYTES = 8192;
const USER_AGENT = 'Aesir-health-check/1';

const TLS_CODES = new Set([
    'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_GET_ISSUER_CERT',
    'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_REVOKED', 'CERT_UNTRUSTED',
    'CERT_SIGNATURE_FAILURE', 'CERT_CHAIN_TOO_LONG', 'INVALID_CA', 'HOSTNAME_MISMATCH',
]);

/** A fixed reason code for an error: nothing of its message leaves this module */
function reasonOf(err) {
    const code = err?.code ?? '';
    if (code === 'ETIMEDOUT' || code === 'probe-timeout') return 'timeout';
    if (code === 'ECONNREFUSED') return 'refused';
    if (code === 'ECONNRESET' || code === 'EPIPE' || code === 'ECONNABORTED') return 'reset';
    if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH' || code === 'EADDRNOTAVAIL') return 'unreachable';
    if (code === 'HPE_HEADER_OVERFLOW') return 'headers-too-large';
    if (code.startsWith('HPE_')) return 'bad-answer';
    if (TLS_CODES.has(code) || code.startsWith('ERR_SSL') || code.startsWith('ERR_TLS')) return 'tls-invalid';
    return 'error';
}

/**
 * probe({ kind, address, family, port, host, path, timeoutMs, accept3xx, ca }) -> Promise<{ ok, reason, status? }>
 * address/family: the literal address the policy allowed; host: the record name (SNI and Host); ca: extra PEM or null
 */
function probe(target) {
    return new Promise((resolve) => {
        let settled = false;
        let socket = null;
        let request = null;
        const finish = (result) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            request?.destroy();
            socket?.destroy();
            resolve(result);
        };
        const fail = (err) => finish({ ok: false, reason: reasonOf(err) });
        const timer = setTimeout(() => fail({ code: 'probe-timeout' }), target.timeoutMs);
        const options = { host: target.address, port: target.port, family: target.family === 'ipv6' ? 6 : 4 };
        // the socket of this probe: plain or TLS, to the literal address
        const connect = () => {
            if (target.kind !== 'https') return net.connect(options);
            return tls.connect({
                ...options,
                servername: target.host,
                // the name the certificate must carry is the record's name, not the address we dial
                checkServerIdentity: (_name, cert) => tls.checkServerIdentity(target.host, cert),
                ca: target.ca ? [...tls.rootCertificates, target.ca] : undefined,
                rejectUnauthorized: true,
                ALPNProtocols: ['http/1.1'],
            });
        };
        try {
            if (target.kind === 'tcp') {
                socket = connect();
                socket.once('connect', () => finish({ ok: true, reason: 'ok' }));
                socket.once('error', fail);
                return;
            }
            request = http.request({
                method: 'GET',
                path: target.path,
                setHost: false,
                headers: { Host: target.host, 'User-Agent': USER_AGENT, Accept: '*/*', Connection: 'close' },
                // no agent at all: with createConnection and no agent, Node uses exactly this socket (agent: false would make
                // a new agent that ignores createConnection, and the global agent may follow NODE_USE_ENV_PROXY)
                maxHeaderSize: MAX_HEADER_BYTES,
                createConnection: () => { socket = connect(); return socket; },
                insecureHTTPParser: false,
            });
            request.once('response', (res) => {
                const status = res.statusCode;
                const ok = (status >= 200 && status < 300) || (target.accept3xx === true && status >= 300 && status < 400);
                finish({ ok, reason: ok ? 'ok' : 'status', status });
            });
            request.once('error', fail);
            request.end();
        } catch (err) {
            fail(err);
        }
    });
}

module.exports = { probe, reasonOf, MAX_HEADER_BYTES };
