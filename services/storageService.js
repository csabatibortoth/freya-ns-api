// Transactions and the zone guard (AES-38).
//
// On a MongoDB replica set (a single-node one is enough) a change of the records of a zone is one transaction: the
// records, the serial and what goes with them are committed together or not at all. Every writer of the records of a
// zone first claims the document of the zone in its transaction (the zone guard), so two writers of one zone never
// overlap: the later one meets a write conflict and runs again from the start, with fresh reads, and its checks (a
// CNAME alone at its name, delegations) see what the earlier one committed.
//
// On a standalone MongoDB the writers work as before, one write after the other; what needs transactions (dynamic
// updates) is then off: transactionsReady() says why.
const mongoose = require('mongoose');

// The session of the transaction is passed to every operation inside it, without handing it down by hand
mongoose.set('transactionAsyncLocalStorage', true);

const CHECK_MS = 30_000;
const NOT_A_REPLICA_SET = 'MongoDB is not a replica set: transactions are not possible (run "install.sh update", or see the documentation of MongoDB to make it a single-node replica set)';

let topology = null; // { replicaSet, at }
let readiness = null; // { ready, reason, at }

const hello = () => mongoose.connection.db.admin().command({ hello: 1 });
const session = () => mongoose.transactionAsyncLocalStorage?.getStore()?.session ?? null;
const fresh = (state) => state && Date.now() - state.at < CHECK_MS;

/** Is the database a replica set? Asked again after CHECK_MS. A failure to ask is thrown: nothing is written unguarded on a guess. */
async function replicaSet() {
    if (fresh(topology)) return topology.replicaSet;
    const answer = await hello();
    topology = { replicaSet: Boolean(answer.setName), at: Date.now() };
    return topology.replicaSet;
}

/**
 * Can a change be committed in one transaction now? { ready, reason }. A replica set, this process connected to its
 * writable primary, and a transaction that really commits (a probe). Anything else, or a failure to ask, is "no".
 */
async function transactionsReady() {
    if (fresh(readiness)) return { ready: readiness.ready, reason: readiness.reason };
    let result;
    try {
        const answer = await hello();
        if (!answer.setName) result = { ready: false, reason: NOT_A_REPLICA_SET };
        else if (!answer.isWritablePrimary) result = { ready: false, reason: 'This server is not connected to the writable primary of the MongoDB replica set' };
        else {
            await mongoose.connection.transaction(async (own) => {
                await mongoose.connection.db.collection('storageprobes').updateOne({ _id: 'transactions' }, { $set: { at: new Date() } }, { upsert: true, session: own });
            });
            result = { ready: true, reason: null };
        }
    } catch (err) {
        result = { ready: false, reason: `MongoDB transactions do not work: ${err.message}` };
    }
    readiness = { ...result, at: Date.now() };
    return result;
}

/** Forget what was found out (a change was refused by MongoDB, or in tests). */
function forget() {
    topology = null;
    readiness = null;
}

/** A change that must be one transaction, refused because MongoDB can not run one now. Nothing was written. */
class NoTransactionError extends Error {
    constructor(reason) {
        super(reason);
        this.name = 'NoTransactionError';
    }
}

async function claim(zoneIds, own) {
    const Zone = require('../model/mongoDB/zoneModel');
    for (const id of zoneIds) {
        await Zone.collection.updateOne({ _id: new mongoose.Types.ObjectId(id) }, { $inc: { writeGuard: 1 } }, { session: own });
    }
}

/**
 * Runs fn as one change of the records of the given zones (ids; null and undefined are left out): in a transaction
 * that first claims each zone, on a replica set; as it is, on a standalone MongoDB. fn can run more than once (a write
 * conflict runs it again), so it reads what it needs itself. Inside a running transaction the zones are claimed in it.
 * options.transaction 'required' (dynamic DNS, AES-38 review): never without a transaction, whatever the caches say.
 * MongoDB is asked again (not the cache); not a replica set: a NoTransactionError is thrown before fn runs.
 * Returns what fn returns.
 */
async function zoneWrite(zoneIds, fn, { transaction = 'when-possible' } = {}) {
    const required = transaction === 'required';
    const ids = [...new Set(zoneIds.filter((id) => id !== null && id !== undefined).map(String))]
        .filter((id) => mongoose.isValidObjectId(id))
        .sort();
    if (!ids.length && !required) return fn();
    const running = session();
    if (running) {
        await claim(ids, running);
        return fn();
    }
    if (required) {
        const answer = await hello();
        if (!answer.setName) {
            forget();
            throw new NoTransactionError(NOT_A_REPLICA_SET);
        }
    } else if (!(await replicaSet())) return fn();
    // A model is made ready (its collection and indexes) once, in the background. Started inside the transaction, that
    // would inherit its session and wait on it: the models are made ready before, and none is loaded inside.
    await Promise.all(Object.values(mongoose.connection.models).map((model) => model.init()));
    let result;
    await mongoose.connection.transaction(async (own) => {
        await claim(ids, own);
        result = await fn();
    });
    return result;
}

module.exports = { replicaSet, transactionsReady, zoneWrite, forget, NoTransactionError, inTransaction: () => Boolean(session()), NOT_A_REPLICA_SET };
