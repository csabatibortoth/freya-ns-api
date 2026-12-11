// Which records a name server answers with (AES-43): of an A or AAAA set, the addresses whose health is `down` are left
// out, unless every active address of the set is down: then all of them are answered (fail open: a wrong check must not
// take a name off the air). A state is about the address it names: one whose address is no longer the record's counts as
// unknown. Every other record is answered as it is. Pure: the name server (odin) builds its zones with it.
const isDown = (record) => record.health?.state === 'down' && record.health.address === record.data?.target;

/** records: the active records of a zone (lean documents) -> the records to answer with, in the same order */
function servedRecords(records) {
    const sets = new Map(); // "name|type" -> { total, down }
    for (const record of records) {
        if (record.type !== 'A' && record.type !== 'AAAA') continue;
        const key = `${record.name}|${record.type}`;
        const set = sets.get(key) ?? { total: 0, down: 0 };
        set.total++;
        if (isDown(record)) set.down++;
        sets.set(key, set);
    }
    return records.filter((record) => {
        if (!isDown(record)) return true;
        const set = sets.get(`${record.name}|${record.type}`);
        return set.down === set.total; // all down: fail open
    });
}

module.exports = { servedRecords, isDown };
