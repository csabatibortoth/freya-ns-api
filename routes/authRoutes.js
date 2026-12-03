const express = require('express');

const authService = require('../services/authService/authService');
const userService = require('../services/userService/userService');
const auditService = require('../services/auditService/auditService');
const apiTokenService = require('../services/apiTokenService/apiTokenService');
const HttpError = require('../services/httpError');
const session = require('../services/authService/session');
const jwt = require('jsonwebtoken');
const totpService = require('../services/totpService/totpService');
const { audited } = auditService;
const { interactive } = require('../services/authService/access');

const router = express.Router();

// The only endpoint of the API that can be used without signing in.
// With { session: "cookie" } (the browser, AES-17) the token is set as an HttpOnly cookie and NOT sent in the
// answer; such a sign-in needs the CSRF header too (an attacker's page must not sign the browser in to its account).
// The answer of a sign-in: the token, or with a cookie session the cookie and no token. A challenge (the password
// was right, the second factor is asked, AES-19) is answered as it is.
function answer(req, res, result, cookie) {
    res.set('Cache-Control', 'no-store');
    if (!result.token) return res.json(result);
    if (!cookie) return res.json(result);
    const { exp, iat } = jwt.decode(result.token);
    session.setToken(req, res, result.token, exp - iat);
    const { token: _token, tokenType: _type, ...rest } = result;
    res.json({ ...rest, tokenType: 'Cookie' });
}

router.post('/login', async (req, res) => {
    const cookie = req.body?.session === 'cookie';
    if (cookie) session.checkCsrf(req);
    const { session: _transport, ...creds } = req.body ?? {};
    answer(req, res, await authService.authentication(creds, { ip: req.ip }), cookie);
});

// The second step of a sign-in with two-factor sign-in (AES-19): { challenge, code | recoveryCode, session? }
router.post('/login/2fa', async (req, res) => {
    const cookie = req.body?.session === 'cookie';
    if (cookie) session.checkCsrf(req);
    answer(req, res, await authService.secondFactor(req.body, { ip: req.ip }), cookie);
});

router.get('/me', authService.authenticate, async (req, res) => {
    const me = req.user.id ? await userService.getUser(req.user.id) : req.user;
    // with an API token: which token, and what it may do (AES-20); a limited session: two-factor setup first (AES-19)
    res.json({ ...me, ...(req.user.token ? { token: req.user.token } : {}), ...(req.user.limited ? { twoFactorSetupRequired: true } : {}) });
});

// Sessions are stateless, so signing out ends every session of the user. With { everywhere: true } every API token of
// the user stops working too (AES-20). An API token can not sign out: it is not a session.
router.post('/logout', authService.authenticate, async (req, res) => {
    if (req.user.token) throw new HttpError(403, 'An API token can not sign out: revoke it instead');
    session.clear(req, res);
    if (req.user.id) {
        await authService.revokeTokens(req.user.id);
        if (req.body?.everywhere === true) await apiTokenService.revokeAll(req.user.id);
        auditService.recordSignIn({ action: 'auth.logout', outcome: 'ok', user: req.user, ip: req.ip });
    }
    res.status(204).end();
});

// ---- Two-factor sign-in of the signed-in user (AES-19). People only: never an API token.

// The session again after a change that ended every session of the user (switching 2FA on or off)
async function reissue(req, res, userId) {
    const User = require('../model/mongoDB/userModel');
    const user = await User.findById(userId);
    const token = authService.signToken(user);
    if (req.sessionCookie) {
        const { exp, iat } = jwt.decode(token);
        session.setToken(req, res, token, exp - iat);
        return {};
    }
    return { token, tokenType: 'Bearer' };
}
const person = (req) => {
    if (!req.user.id) throw new HttpError(409, 'Signing in is switched off on this server');
};

router.get('/2fa', authService.authenticate, interactive, async (req, res) => {
    person(req);
    const User = require('../model/mongoDB/userModel');
    const user = await User.findById(req.user.id).select('twoFactor totp.enabledAt recovery').lean();
    res.set('Cache-Control', 'no-store').json({
        available: totpService.available(),
        required: totpService.required() && req.user.role === 'admin',
        enabled: Boolean(user?.twoFactor),
        enabledAt: user?.totp?.enabledAt ?? null,
        recoveryCodesLeft: user?.twoFactor ? (user.recovery ?? []).filter((item) => !item.used).length : 0,
        serverTime: new Date().toISOString(),
    });
});

// { password }: a new secret, pending until a code of the app proves it. The answer holds the secret: no-store.
router.post('/2fa/enrol', authService.authenticate, audited('user.2fa.enrol', { kind: 'user' }), interactive, async (req, res) => {
    person(req);
    res.set('Cache-Control', 'no-store').json(await totpService.startEnrol(req.user.id, req.body));
});

// { code }: two-factor sign-in is on; the recovery codes, once; every other session ends, this one is issued again
router.post('/2fa/enrol/confirm', authService.authenticate, audited('user.2fa.enable', { kind: 'user' }), interactive, async (req, res) => {
    person(req);
    const { recoveryCodes } = await totpService.confirmEnrol(req.user.id, req.body);
    res.set('Cache-Control', 'no-store').json({ recoveryCodes, ...(await reissue(req, res, req.user.id)) });
});

// { password, code | recoveryCode }: off; every other session ends, this one is issued again
router.post('/2fa/disable', authService.authenticate, audited('user.2fa.disable', { kind: 'user' }), interactive, async (req, res) => {
    person(req);
    await totpService.disable(req.user.id, req.body);
    res.set('Cache-Control', 'no-store').json(await reissue(req, res, req.user.id));
});

module.exports = router;
