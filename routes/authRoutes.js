const express = require('express');

const authService = require('../services/authService/authService');
const userService = require('../services/userService/userService');
const auditService = require('../services/auditService/auditService');
const apiTokenService = require('../services/apiTokenService/apiTokenService');
const HttpError = require('../services/httpError');

const router = express.Router();

// The only endpoint of the API that can be used without signing in.
router.post('/login', async (req, res) => {
    res.json(await authService.authentication(req.body, { ip: req.ip }));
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
    if (req.user.id) {
        await authService.revokeTokens(req.user.id);
        if (req.body?.everywhere === true) await apiTokenService.revokeAll(req.user.id);
        auditService.recordSignIn({ action: 'auth.logout', outcome: 'ok', user: req.user, ip: req.ip });
    }
    res.status(204).end();
});

module.exports = router;
