const express = require('express');

const authService = require('../services/authService/authService');
const userService = require('../services/userService/userService');
const auditService = require('../services/auditService/auditService');
const apiTokenService = require('../services/apiTokenService/apiTokenService');
const HttpError = require('../services/httpError');
const session = require('../services/authService/session');
const jwt = require('jsonwebtoken');

const router = express.Router();

// The only endpoint of the API that can be used without signing in.
// With { session: "cookie" } (the browser, AES-17) the token is set as an HttpOnly cookie and NOT sent in the
// answer; such a sign-in needs the CSRF header too (an attacker's page must not sign the browser in to its account).
router.post('/login', async (req, res) => {
    const cookie = req.body?.session === 'cookie';
    if (cookie) session.checkCsrf(req);
    const { session: _transport, ...creds } = req.body ?? {};
    const result = await authService.authentication(creds, { ip: req.ip });
    if (!cookie) return res.json(result);
    const { exp, iat } = jwt.decode(result.token);
    session.setToken(req, res, result.token, exp - iat);
    res.set('Cache-Control', 'no-store').json({ tokenType: 'Cookie', expiresIn: result.expiresIn, user: result.user });
});

router.get('/me', authService.authenticate, async (req, res) => {
    const me = req.user.id ? await userService.getUser(req.user.id) : req.user;
    // with an API token: which token, and what it may do (AES-20)
    res.json(req.user.token ? { ...me, token: req.user.token } : me);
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

module.exports = router;
