const express = require('express');

const { requireRole, requireSelfOrAdmin } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const userService = require('../services/userService/userService');
const apiTokenService = require('../services/apiTokenService/apiTokenService');

// Signing in is enforced for the whole API in app.js.
const router = express.Router();
const adminOnly = requireRole('admin');

router.get('/', adminOnly, async (req, res) => {
    res.json(await userService.listUsers(req.query));
});

router.post('/', audited('user.create', { kind: 'user' }), adminOnly, async (req, res) => {
    const user = await userService.createUser(req.body);
    res.status(201).location(`${req.baseUrl}/${user.id}`).json(user);
});

router.get('/:id', requireSelfOrAdmin, async (req, res) => {
    res.json(await userService.getUser(req.params.id));
});

router.patch('/:id', audited('user.update', { kind: 'user', param: 'id' }), requireSelfOrAdmin, async (req, res) => {
    res.json(await userService.updateUser(req.params.id, req.body, req.user));
});

router.put('/:id/password', audited('user.password', { kind: 'user', param: 'id' }), requireSelfOrAdmin, async (req, res) => {
    await userService.changePassword(req.params.id, req.body, req.user);
    res.status(204).end();
});

// The API tokens of a user (AES-20): an admin sees and revokes them (a token's secret is never shown again).
router.get('/:id/tokens', adminOnly, async (req, res) => {
    res.json(await apiTokenService.listTokens(req.params.id));
});

router.delete('/:id/tokens/:tokenId', audited('token.revoke', { kind: 'apitoken', param: 'tokenId' }), adminOnly, async (req, res) => {
    res.locals.auditTarget = await apiTokenService.revokeToken(req.params.id, req.params.tokenId);
    res.status(204).end();
});

// Every token of the user stops working: by an admin, or by the user (never by a token)
// The reset of another user's two-factor sign-in by an admin (AES-19): it is off, their sessions end; their API tokens
// stay (decided), the answer counts them so the interface can offer to revoke them too
router.post('/:id/2fa/reset', audited('user.2fa.reset', { kind: 'user', param: 'id' }), adminOnly, async (req, res) => {
    const done = await require('../services/totpService/totpService').reset(req.params.id, req.user);
    const apiTokens = (await require('../services/apiTokenService/apiTokenService').listTokens(req.params.id)).items.filter((token) => token.state === 'active').length;
    res.json({ ...done, apiTokens });
});

router.post('/:id/tokens/revoke-all', audited('token.revoke-all', { kind: 'user', param: 'id' }), requireSelfOrAdmin, async (req, res) => {
    await userService.getUser(req.params.id); // 404 for a user that does not exist
    await apiTokenService.revokeAll(req.params.id);
    res.status(204).end();
});

router.delete('/:id', audited('user.delete', { kind: 'user', param: 'id' }), adminOnly, async (req, res) => {
    res.locals.auditTarget = await userService.deleteUser(req.params.id, req.user);
    res.status(204).end();
});

module.exports = router;
