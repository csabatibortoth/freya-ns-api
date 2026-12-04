const express = require('express');

const { interactive } = require('../services/authService/access');
const { audited } = require('../services/auditService/auditService');
const apiTokenService = require('../services/apiTokenService/apiTokenService');

// The API tokens of the signed-in user (AES-20). Only a person who signed in manages them: a token can not make,
// list or revoke tokens. Signing in is enforced for the whole API in app.js.
const router = express.Router();

router.get('/', interactive, async (req, res) => {
    res.json(await apiTokenService.listTokens(req.user.id));
});

// The answer holds the token itself: the only time it is shown. It is not stored, so it can not be shown again.
router.post('/', audited('token.create', { kind: 'apitoken' }), interactive, async (req, res) => {
    const token = await apiTokenService.createToken(req.user, req.body);
    res.set('Cache-Control', 'no-store').status(201).location(`${req.baseUrl}/${token.id}`).json(token);
});

router.delete('/:tokenId', audited('token.revoke', { kind: 'apitoken', param: 'tokenId' }), interactive, async (req, res) => {
    res.locals.auditTarget = await apiTokenService.revokeToken(req.user.id, req.params.tokenId);
    res.status(204).end();
});

module.exports = router;
