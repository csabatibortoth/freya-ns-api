// A CSV text as rows (RFC 4180): fields separated by commas (or semicolons, as a spreadsheet in many languages saves
// them: the separator is the one of the first line), a field in double quotes may hold the separator, line breaks and
// "" for a quote. A byte order mark is dropped. Used by the CSV import of records (AES-40).
//
//   parse(text, { maxRows }) -> { rows: [{ line, fields: [string], malformed? }], problems: [{ line, message }] }
// `line` is the line of the file where the row starts. Empty lines are left out. More than maxRows rows: an Error.
// A row that can not be read reliably (text after a closing quote, a quote not closed) has malformed: true and its
// problem under its line: it is not to be used.

function separatorOf(text) {
    let quoted = false;
    for (const char of text) {
        if (char === '"') quoted = !quoted;
        else if (!quoted && (char === ',' || char === ';')) return char;
        else if (!quoted && (char === '\n' || char === '\r')) break;
    }
    return ',';
}

function parse(source, { maxRows = Infinity } = {}) {
    const text = String(source).replace(/^﻿/, '');
    const separator = separatorOf(text);
    const rows = [];
    const problems = [];
    let fields = [];
    let field = '';
    let quoted = false;
    let wasQuoted = false;
    let line = 1;
    let start = 1;
    let malformed = false;

    const endField = () => {
        fields.push(wasQuoted ? field : field.trim());
        field = '';
        wasQuoted = false;
    };
    const endRow = () => {
        endField();
        if (fields.length > 1 || fields[0] !== '') {
            if (rows.length >= maxRows) throw new Error(`more than ${maxRows} rows`);
            rows.push({ line: start, fields, ...(malformed ? { malformed: true } : {}) });
        }
        fields = [];
        malformed = false;
    };

    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quoted) {
            if (char === '"' && text[i + 1] === '"') {
                field += '"';
                i += 1;
            } else if (char === '"') {
                quoted = false;
            } else {
                if (char === '\n') line += 1;
                field += char;
            }
        } else if (char === '"' && field.trim() === '' && !wasQuoted) {
            quoted = true;
            wasQuoted = true;
            field = '';
        } else if (char === separator) {
            endField();
        } else if (char === '\n' || char === '\r') {
            if (char === '\r' && text[i + 1] === '\n') i += 1;
            endRow();
            line += 1;
            start = line;
        } else {
            if (wasQuoted && char.trim() && !malformed) {
                problems.push({ line: start, message: 'text after a closing quote' });
                malformed = true;
            }
            field += char;
        }
    }
    if (quoted) {
        problems.push({ line: start, message: 'a quoted field is not closed' });
        malformed = true;
    }
    endRow();
    return { rows, problems, separator };
}

module.exports = { parse };
