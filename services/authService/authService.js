const crypto = require('crypto');
const { promisify } = require('util');
const jwt = require('jsonwebtoken');

const config = require('../../config/config');
const User = require('../../model/mongoDB/userModel');
const HttpError = require('../httpError');
const logService = require('../logService/logService');
const loginGuard = require('./loginGuard');
const session = require('./session');
const auditService = require('../auditService/auditService');

const scrypt = promisify(crypto.scrypt);
const KEY_LENGTH = 64;
const JWT_ALGORITHM = 'HS256';

async function hashPassword(password) {
    const salt = crypto.randomBytes(16);
    const key = await scrypt(password, salt, KEY_LENGTH);
    return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
    const [scheme, salt, key] = String(stored).split('$');
    if (scheme !== 'scrypt' || !salt || !key) return false;
    const expected = Buffer.from(key, 'base64');
    const actual = await scrypt(password, Buffer.from(salt, 'base64'), expected.length);
    return crypto.timingSafeEqual(actual, expected);
}

// Verified against when the user does not exist, so that a login attempt takes
// the same time whether or not the username is known.
let dummyHash;
const getDummyHash = () => (dummyHash ??= hashPassword(crypto.randomBytes(16).toString('hex')));

// A session for the user. { limited: true }: an admin who must set up two-factor sign-in first (AES-19): such a
// session can only do that, read who it is and sign out, and lasts 15 minutes.
const LIMITED_SECONDS = 15 * 60;
function signToken(user, { limited = false } = {}) {
    return jwt.sign({ role: user.role, tv: user.tokenVersion, ...(limited ? { lim: 'enrol' } : {}) }, config.secret, {
        subject: String(user._id),
        expiresIn: limited ? LIMITED_SECONDS : config.tokenExpiresIn,
        algorithm: JWT_ALGORITHM,
    });
}

// What a limited session may reach: who am I, sign out, and the setup of two-factor sign-in
const LIMITED_PATHS = /\/auth\/(me|logout|2fa|2fa\/enrol|2fa\/enrol\/confirm)$/;

// The end of a sign-in that succeeded (after the password, or after the second factor)
async function signedIn(user, account, address, { via = 'password', extra = {} } = {}) {
    const totpService = require('../totpService/totpService');
    await loginGuard.succeeded(account, address);
    user.lastLoginAt = new Date();
    await user.save();
    // an admin who must use two-factor sign-in and has not set it up: a session that can only set it up
    const limited = totpService.required() && user.role === 'admin' && !user.twoFactor;
    logService.addSecurityLogInfoEntry('Successful login for ', user.username, limited ? ' (limited: must set up two-factor sign-in)' : '');
    auditService.recordSignIn({ action: 'auth.login', outcome: 'ok', user, ip: address, via, reason: limited ? 'limited: two-factor setup required' : undefined });
    const result = { token: signToken(user, { limited }), tokenType: 'Bearer', expiresIn: limited ? `${LIMITED_SECONDS}s` : config.tokenExpiresIn, user: user.toJSON(), ...extra };
    if (limited) result.twoFactorSetupRequired = true;
    return result;
}

// creds: { username, password } - username may also be the e-mail address.
// from: { ip } - the address of the client, for the limits of failed sign-ins (AES-18).
async function authentication(creds, { ip } = {}) {
    const { username, password } = creds ?? {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
        throw new HttpError(400, 'username and password are required');
    }
    if (username.length > 320 || password.length > 1024) throw new HttpError(401, 'Invalid username or password');

    const login = username.trim().toLowerCase();
    const address = ip || 'unknown';
    // The failures are counted per ACCOUNT, not per name typed (AES-18 review): the user name and the e-mail address of
    // one account share one count, so switching between them gains nothing. A name that is no account is counted as
    // itself. Both get the same limits, waits and answers, so the counting tells nothing about which accounts exist.
    const user = await User.findOne({ $or: [{ username: login }, { email: login }] }).select('+passwordHash');
    const account = user ? `user:${user._id}` : `name:${login}`;
    // An address that waits is refused with 429 before the password is looked at: the same for every name.
    let accountWaits;
    try {
        accountWaits = await loginGuard.check(account, address);
    } catch (err) {
        if (err.status === 429) {
            logService.addSecurityLogWarnEntry('Sign-in refused during a wait of the address: ', login, ' from ', address);
            auditService.recordSignIn({ action: 'auth.login', outcome: 'denied', user, ip: address, reason: 'address waits' });
        }
        throw err;
    }
    // The password is checked also when the account waits, so that answer takes as long as a wrong password.
    const passwordOk = await verifyPassword(password, user ? user.passwordHash : await getDummyHash());

    if (accountWaits) {
        // answered like a wrong password and not counted: the wait stays as long as it is (see loginGuard.seen)
        await loginGuard.seen(account, address);
        logService.addSecurityLogWarnEntry('Sign-in refused during a wait of the account: ', login, ' from ', address);
        auditService.recordSignIn({ action: 'auth.login', outcome: 'denied', user, ip: address, reason: 'account waits' });
        throw new HttpError(401, 'Invalid username or password');
    }
    if (!user || !passwordOk || !user.active) {
        await loginGuard.failed(account, address);
        logService.addSecurityLogWarnEntry('Failed login for ', login, ' from ', address);
        // the name typed is NOT put into the audit for an unknown account: people type passwords into that field
        auditService.recordSignIn({ action: 'auth.login', outcome: 'failed', user, ip: address, reason: !user ? 'unknown account' : !passwordOk ? 'wrong password' : 'inactive account' });
        throw new HttpError(401, 'Invalid username or password');
    }

    // Two-factor sign-in (AES-19): the right password gives a challenge, never a session. The counts of the
    // failures are not reset yet: the code decides, and a wrong code counts like a wrong password.
    if (user.twoFactor) {
        const totpService = require('../totpService/totpService');
        const challenge = await totpService.createChallenge(user);
        auditService.recordSignIn({ action: 'auth.login.password', outcome: 'ok', user, ip: address, reason: 'second factor asked' });
        return { twoFactor: true, challenge, expiresIn: totpService.CHALLENGE_SECONDS, recoveryOnly: !totpService.available() };
    }
    return signedIn(user, account, address);
}

// The second step of a sign-in with two-factor sign-in: { challenge, code } or { challenge, recoveryCode }.
async function secondFactor(body, { ip } = {}) {
    const totpService = require('../totpService/totpService');
    const { challenge, code, recoveryCode } = body ?? {};
    const address = ip || 'unknown';
    const gone = () => new HttpError(401, 'The sign-in has expired: sign in again');
    if ((code === undefined || code === null || code === '') && (recoveryCode === undefined || recoveryCode === null || recoveryCode === '')) throw new HttpError(400, 'code or recoveryCode is required');
    if ([code, recoveryCode].some((value) => value !== undefined && value !== null && (typeof value !== 'string' || value.length > 40))) throw new HttpError(400, 'code and recoveryCode must be text');
    const found = await totpService.getChallenge(challenge);
    if (!found) throw gone();
    const user = await User.findById(found.user);
    if (!user || !user.active || !user.twoFactor || (user.tokenVersion ?? 0) !== found.tokenVersion) {
        await totpService.claimChallenge(challenge);
        throw gone();
    }
    const account = `user:${user._id}`;
    const kind = recoveryCode ? 'recovery code' : 'code';
    if (await loginGuard.check(account, address)) {
        await loginGuard.seen(account, address);
        auditService.recordSignIn({ action: 'auth.login.2fa', outcome: 'denied', user, ip: address, reason: 'account waits' });
        throw new HttpError(401, 'The code is not right');
    }
    let factor;
    try {
        factor = await totpService.verifyFactor(user._id, { code, recoveryCode });
    } catch (err) {
        if (err.status === 403) auditService.recordSignIn({ action: 'auth.login.2fa', outcome: 'denied', user, ip: address, reason: 'second factor not available' });
        throw err;
    }
    if (!factor?.ok) {
        await totpService.failChallenge(challenge);
        await loginGuard.failed(account, address);
        logService.addSecurityLogWarnEntry('Wrong ', kind, ' at sign-in for ', user.username, ' from ', address);
        auditService.recordSignIn({ action: 'auth.login.2fa', outcome: 'failed', user, ip: address, reason: `wrong ${kind}` });
        throw new HttpError(401, 'The code is not right');
    }
    if (!(await totpService.claimChallenge(challenge))) throw gone();
    return signedIn(user, account, address, { via: recoveryCode ? 'recoveryCode' : 'totp', extra: recoveryCode ? { recoveryCodesLeft: factor.left } : {} });
}

// Express middleware: resolves the bearer token to req.user = { id, username, role }.
async function authenticate(req, res, next) {
    if (!config.authEnabled) {
        req.user = { id: null, username: 'anonymous', role: 'admin' };
        return next();
    }

    const [scheme, bearer] = (req.headers.authorization || '').split(' ');
    // A Bearer header wins (scripts, API tokens); else the session cookie of the browser (AES-17), whose changes must
    // carry the CSRF header and come from this server's origin
    let token = scheme === 'Bearer' && bearer ? bearer : null;
    if (!token && !req.headers.authorization) {
        token = session.readToken(req);
        if (token) {
            req.sessionCookie = true;
            if (token.startsWith('odin_')) throw new HttpError(401, 'Authentication token is invalid or expired'); // an API token is never a cookie
            if (session.needsCsrf(req)) session.checkCsrf(req);
        }
    }
    if (!token) throw new HttpError(401, 'Authentication token is missing');

    // An API token (AES-20): its owner's CURRENT rights, limited by the token's scopes (see access.can)
    const apiTokens = require('../apiTokenService/apiTokenService');
    if (apiTokens.isToken(token)) {
        const found = await apiTokens.resolve(token, req.ip, (owner, reason) => {
            logService.addSecurityLogWarnEntry('API token refused (', reason, ') from ', req.ip);
            auditService.recordSignIn({ action: 'token.use', outcome: 'denied', user: owner, ip: req.ip, reason, via: 'apiToken' });
        });
        req.user = await asRequestUser(found.user);
        req.user.token = found.token;
        return next();
    }

    let payload;
    try {
        payload = jwt.verify(token, config.secret, { algorithms: [JWT_ALGORITHM] });
    } catch {
        throw new HttpError(401, 'Authentication token is invalid or expired');
    }

    // Looked up on every request so that deleted, deactivated or re-keyed users lose access immediately.
    const user = await User.findById(payload.sub).select('username role active tokenVersion allZones zones').lean();
    if (!user || !user.active || user.tokenVersion !== payload.tv) {
        throw new HttpError(401, 'Authentication token is no longer valid');
    }

    req.user = await asRequestUser(user);
    if (payload.lim) {
        // a limited session (AES-19): only the setup of two-factor sign-in
        req.user.limited = true;
        if (!LIMITED_PATHS.test((req.originalUrl || '').split('?')[0])) throw new HttpError(403, 'Set up two-factor sign-in first');
    }
    next();
}

// req.user of a signed-in user. An admin only when the last-admin guard counts them too (AES-21): a change cut short
// fails closed, as a reader.
async function asRequestUser(user) {
    let role = user.role;
    if (role === 'admin' && !(await require('../userService/adminGuard').isCounted(user._id))) role = 'reader';
    return { id: String(user._id), username: user.username, role, allZones: user.allZones, zones: user.zones ?? [] };
}

const refuseToken = (req) => {
    if (req.user?.token) throw new HttpError(403, 'An API token can not do this');
};

// For people of these roles. An API token is refused (a token never carries an admin's rights, AES-20), unless
// `scope` is given: then a token with that scope whose owner has one of the roles may.
function requireRole(...roles) {
    return roleCheck(null, roles);
}
function requireRoleOrScope(scope, ...roles) {
    return roleCheck(scope, roles);
}
function roleCheck(scope, roles) {
    const check = (req, res, next) => {
        // a token limited to some zones never reaches what belongs to no zone (monitoring, the export)
        if (req.user?.token && !(scope && req.user.token.scopes.includes(scope) && !req.user.token.zones?.length)) refuseToken(req);
        if (!roles.includes(req.user?.role)) throw new HttpError(403, 'You are not allowed to do this');
        next();
    };
    // the route inventory test finds the checks by this mark
    check.authorizes = scope ? [...roles, scope] : roles;
    return check;
}

// Lets a user through for their own record, and admins for any record; never an API token.
function requireSelfOrAdmin(req, res, next) {
    refuseToken(req);
    if (req.user?.role !== 'admin' && req.user?.id !== req.params.id) {
        throw new HttpError(403, 'You are not allowed to do this');
    }
    next();
}
requireSelfOrAdmin.authorizes = ['self', 'admin'];

// Invalidates every token issued so far for the user.
async function revokeTokens(userId) {
    await User.updateOne({ _id: userId }, { $inc: { tokenVersion: 1 } });
}

module.exports = {
    hashPassword,
    verifyPassword,
    authentication,
    secondFactor,
    signToken,
    authenticate,
    requireRole,
    requireRoleOrScope,
    requireSelfOrAdmin,
    revokeTokens,
};
