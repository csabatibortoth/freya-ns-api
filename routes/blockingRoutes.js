const express = require('express');

const { can, requireCan } = require('../services/authService/access');
const { audited } = require('../services/auditService/auditService');
const blockingService = require('../services/blockingService/blockingService');
const blockListService = require('../services/blockingService/blockListService');
const blockRuleService = require('../services/blockingService/blockRuleService');

// Signing in is enforced for the whole API in app.js.
const router = express.Router();
// Every signed-in user may read the blocking; only these roles may change it.
const canWrite = requireCan('blocking.edit');
const canRead = requireCan('blocking.read');
// The address of a block list can hold a token: only who may change the lists sees it whole (AES-24 review).
const showUrl = (req) => ({ showUrl: can(req.user, 'blocking.edit') });

router.get('/settings', canRead, async (req, res) => {
    res.json(await blockingService.getSettings());
});

router.patch('/settings', audited('blocking.settings.update', { kind: 'blocking' }), canWrite, async (req, res) => {
    res.json(await blockingService.updateSettings(req.body, req.user));
});

router.get('/check', canRead, async (req, res) => {
    res.json(await blockingService.check(req.query.domain));
});

router.get('/lists', canRead, async (req, res) => {
    res.json(await blockListService.listLists(req.query, showUrl(req)));
});

router.post('/lists', audited('blocklist.create', { kind: 'blocklist' }), canWrite, async (req, res) => {
    const list = await blockListService.createList(req.body, req.user);
    res.status(201).location(`${req.baseUrl}/lists/${list.id}`).json(list);
});

// Answers at once; the lists are downloaded in the background.
router.post('/lists/refresh', audited('blocklist.refresh', { kind: 'blocklist' }), canWrite, async (req, res) => {
    const { started, done } = await blockListService.refreshAllInBackground();
    // the audit event gets its outcome when the downloads are done: failed when one of them failed (AES-22 review)
    res.locals.auditLater = done.then((result) => (!result || result.failed ? 'failed' : 'ok'));
    res.status(202).json({ started });
});

router.get('/lists/:listId', canRead, async (req, res) => {
    res.json(await blockListService.getList(req.params.listId, showUrl(req)));
});

router.patch('/lists/:listId', audited('blocklist.update', { kind: 'blocklist', param: 'listId' }), canWrite, async (req, res) => {
    res.json(await blockListService.updateList(req.params.listId, req.body, req.user));
});

router.delete('/lists/:listId', audited('blocklist.delete', { kind: 'blocklist', param: 'listId' }), canWrite, async (req, res) => {
    res.locals.auditTarget = await blockListService.deleteList(req.params.listId, req.user);
    res.status(204).end();
});

// Answers when the download is done; its outcome is the status of the list.
router.post('/lists/:listId/refresh', audited('blocklist.refresh', { kind: 'blocklist', param: 'listId' }), canWrite, async (req, res) => {
    const list = await blockListService.refreshList(req.params.listId);
    // answered with the list and its error: for the audit, a failed download is a failed change (AES-22 review)
    if (list.status === 'error') res.locals.auditOutcome = 'failed';
    res.json(list);
});

router.get('/lists/:listId/entries', canRead, async (req, res) => {
    res.json(await blockListService.listEntries(req.params.listId, req.query));
});

router.get('/rules', canRead, async (req, res) => {
    res.json(await blockRuleService.listRules(req.query));
});

router.post('/rules', audited('blockrule.create', { kind: 'blockrule' }), canWrite, async (req, res) => {
    const rule = await blockRuleService.createRule(req.body, req.user);
    res.status(201).location(`${req.baseUrl}/rules/${rule.id}`).json(rule);
});

router.get('/rules/:ruleId', canRead, async (req, res) => {
    res.json(await blockRuleService.getRule(req.params.ruleId));
});

router.patch('/rules/:ruleId', audited('blockrule.update', { kind: 'blockrule', param: 'ruleId' }), canWrite, async (req, res) => {
    res.json(await blockRuleService.updateRule(req.params.ruleId, req.body, req.user));
});

router.delete('/rules/:ruleId', audited('blockrule.delete', { kind: 'blockrule', param: 'ruleId' }), canWrite, async (req, res) => {
    res.locals.auditTarget = await blockRuleService.deleteRule(req.params.ruleId, req.user);
    res.status(204).end();
});

module.exports = router;
