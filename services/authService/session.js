// The browser session as a cookie (AES-17): a script in the page can not read it. The cookie holds the same signed
// token as the Bearer header (stateless, ended by tokenVersion), and is HttpOnly and SameSite=Strict; on HTTPS it is
// Secure and named with the __Host- prefix (no other host or path can set or overwrite it).
// CSRF, three layers: SameSite=Strict; every change that comes with the cookie carries X-CSRF-Protection: 1 (a page
// of another site can not add a header without a CORS preflight, and there is no CORS); and its Origin, when the
// browser sends one, must be exactly this server's origin. A Bearer request needs none of this.
const config = require('../../config/config');
const HttpError = require('../httpError');

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const CSRF_HEADER = 'x-csrf-protection';

const secureName = () => `__Host-${config.sessionCookie}`;
const plainName = () => config.sessionCookie;

// the cookies of the request: { name: value }
function cookiesOf(req) {
    const cookies = {};
    for (const part of String(req.headers.cookie ?? '').split(';')) {
        const at = part.indexOf('=');
        if (at < 1) continue;
        const name = part.slice(0, at).trim();
        if (!(name in cookies)) cookies[name] = part.slice(at + 1).trim();
    }
    return cookies;
}

// The token of the session cookie, or null. On HTTPS only the __Host- cookie counts.
function readToken(req) {
    const cookies = cookiesOf(req);
    const value = req.secure ? cookies[secureName()] : (cookies[plainName()] ?? cookies[secureName()]);
    return value ? decodeURIComponent(value) : null;
}

function serialize(name, value, maxAgeSeconds, secure) {
    return [`${name}=${encodeURIComponent(value)}`, 'Path=/', `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`, 'HttpOnly', 'SameSite=Strict', secure ? 'Secure' : null]
        .filter(Boolean).join('; ');
}

function setToken(req, res, token, maxAgeSeconds) {
    const secure = Boolean(req.secure);
    res.append('Set-Cookie', serialize(secure ? secureName() : plainName(), token, maxAgeSeconds, secure));
}

// Both names: the session ends also after a change between HTTP and HTTPS
function clear(req, res) {
    res.append('Set-Cookie', serialize(plainName(), '', 0, false));
    if (req.secure) res.append('Set-Cookie', serialize(secureName(), '', 0, true));
}

// The origin of this server, as a browser sees it: the setting, or the request's own (scheme and host; behind a
// trusted proxy from X-Forwarded-Proto and -Host, see FREYA_TRUSTED_PROXIES).
function expectedOrigin(req) {
    if (config.publicOrigin) return config.publicOrigin;
    try {
        return new URL(`${req.protocol}://${req.host}`).origin;
    } catch {
        return null;
    }
}

/** For a change that comes with the cookie (and for the sign-in that sets it): the header and the Origin. */
function checkCsrf(req) {
    if (req.get(CSRF_HEADER) !== '1') throw new HttpError(403, 'This request needs the header X-CSRF-Protection: 1');
    const origin = req.get('origin');
    if (origin === undefined) return; // older browsers send none on a same-origin request; the header is there
    let parsed;
    try {
        parsed = new URL(origin);
    } catch {
        parsed = null;
    }
    // "null" (a sandboxed or opaque page), a malformed value, a path (even a lone "/") is refused, and any other origin:
    // the exact value only
    if (!parsed || origin === 'null' || parsed.origin !== origin || parsed.origin !== expectedOrigin(req)) {
        throw new HttpError(403, 'The request comes from another site');
    }
}

const needsCsrf = (req) => !SAFE.has(req.method);

module.exports = { readToken, setToken, clear, checkCsrf, needsCsrf, expectedOrigin, cookiesOf };
