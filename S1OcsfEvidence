/*
 * s1 ocsf evidence v1.2.0
 *
 * The alert's process blocks, exactly as the console's OCSF Evidence tab
 * shows them: ten rows under a numbered Process heading, in the
 * console's own order, and nothing else.
 *
 * WHERE THE DATA COMES FROM
 *
 * The poll writes the raw OCSF record into a field on the case - by
 * default the one keyed sentineone-raw-data. That field holds text with
 * the document somewhere inside it, so this finds the JSON rather than
 * assuming the whole field is JSON: it takes the first { to its
 * matching }, respecting strings, and parses that. Where there is no
 * JSON it falls back to the labelled "Process detail" lines the poll
 * writes.
 *
 * Nothing is fetched. The widget reads the record it is on.
 *
 * No optional chaining (?.) or nullish coalescing (??) anywhere in this
 * file. Swimlane's widget editor rejects both, and a file it will not
 * parse does not load at all.
 */

import { SwimlaneElement, css, html } from '@swimlane/swimlane-element@1';

/* ======================================================================
 * settings
 * ====================================================================== */

// Fields to read, in order. The first one holding something usable
// wins. Use the field KEY exactly as the Field Properties panel shows
// it, not the display name.
const SOURCE_FIELDS = [
  'sentineone-raw-data',
  'sentinelone-raw-data',
  's1-ocsf-evidence',
];

// The rows, in the console's order. Each is a label and the paths
// that may hold it; the first path with a value wins. Add or remove a
// line here and the panel follows.
// Two spellings each, because two different documents can end up in
// that field. The OCSF record is snake_case and nests the parent under
// parent_process; the unified alert is camelCase and flattens it to
// parentName. Reading only the first found three rows out of ten.
const ROWS = [
  ['Process Name', ['name', 'file.name', 'fileName']],
  ['Process Command Line', ['cmd_line', 'cmdLine', 'commandLine']],
  ['Process User Name', ['owner.name', 'user.name', 'owner', 'user',
                         'userName', 'integrityLevel']],
  ['Process File Name', ['file.name', 'fileName', 'name']],
  ['Process File Path', ['file.path', 'filePath', 'path']],
  ['Process File Hash Value (SHA1)', ['@SHA1', 'file.sha1', 'sha1',
                                      'fileHashSha1']],
  ['Process File Hash Value (SHA256)', ['@SHA256', 'file.sha256', 'sha256',
                                        'fileHashSha256']],
  ['Process PID', ['pid', 'processId', 'parent_process.child_pid']],
  ['Parent Process Name', ['parent_process.name', 'parentName',
                           'parentProcess.name', 'parentProcessName']],
  ['Parent Process Command Line', ['parent_process.cmd_line',
                                   'parentProcess.cmdLine',
                                   'parentCmdLine', 'parentCommandLine']],
];

const EMPTY_TEXT =
  'No OCSF record on this case. Run PollAlerts with this alert id to ' +
  'fetch it.';

/* ======================================================================
 * reading the record
 * ====================================================================== */

function str(value) {
  return value === null || value === undefined ? '' : String(value);
}

/**
 * A dotted path through nested objects and arrays, or ''.
 * A numeric step indexes an array: parent_process.0.name.
 */
function dig(root, path) {
  let value = root;
  const parts = String(path).split('.');
  for (let i = 0; i < parts.length; i++) {
    if (value === null || value === undefined) return '';
    const part = parts[i];
    if (Array.isArray(value)) {
      const index = parseInt(part, 10);
      if (isNaN(index) || index >= value.length) return '';
      value = value[index];
      continue;
    }
    if (typeof value !== 'object') return '';
    value = value[part];
  }
  if (value === null || value === undefined) return '';
  return value;
}

/**
 * The JSON object inside a block of text.
 *
 * The field is a dump with headings around it, so JSON.parse on the
 * whole thing fails. This walks from the first brace counting depth and
 * respecting strings, so a brace inside a quoted Windows path and an
 * escaped quote both behave, and parses the first complete object.
 */
function jsonIn(text) {
  const source = str(text);
  const start = source.indexOf('{');
  if (start < 0) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < source.length; i++) {
    const ch = source[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) {
        try {
          return JSON.parse(source.slice(start, i + 1));
        } catch (error) {
          return null;
        }
      }
    }
  }
  return null;
}

/**
 * The "Process detail (raw record)" block, read back as pairs.
 * Used only when the field holds no JSON.
 */
function labelledPairs(text) {
  const pairs = [];
  const lines = str(text).split('\n');
  let inside = false;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].indexOf('Process detail') >= 0) {
      inside = true;
      continue;
    }
    if (!inside) continue;
    const match = lines[i].match(/^\s{2,}(\S.*?)\s{2,}(\S.*)$/);
    if (match) pairs.push([match[1].trim(), match[2].trim()]);
  }
  return pairs;
}

/** Every process block in the record, the actor's included. */
function processesIn(doc) {
  const found = [];
  const seen = {};

  function take(block) {
    if (!block || typeof block !== 'object') return;
    const mark = str(block.pid) + '|' + str(block.cmd_line) + '|' +
                 str(block.name);
    if (seen[mark]) return;
    seen[mark] = true;
    found.push(block);
  }

  const evidences = doc.evidences;
  if (Array.isArray(evidences)) {
    for (let i = 0; i < evidences.length; i++) {
      take(evidences[i].process);
      take(dig(evidences[i], 'actor.process'));
    }
  }
  take(doc.process);
  take(dig(doc, 'actor.process'));
  return found;
}

/** OCSF names its hashes by number. These are the names. */
const HASH_NAMES = { 1: 'MD5', 2: 'SHA1', 3: 'SHA256', 4: 'SHA512' };

function hashesOf(block) {
  const out = {};
  const list = dig(block, 'file.hashes');
  if (Array.isArray(list)) {
    for (let i = 0; i < list.length; i++) {
      const entry = list[i];
      if (!entry || !entry.value) continue;
      const name = HASH_NAMES[entry.algorithm_id] ||
                   str(entry.algorithm) || str(entry.algorithm_id);
      out[name] = entry.value;
    }
  }
  // The unified alert carries them as plain fields rather than as a
  // list keyed by number, so both shapes are read.
  const plain = [['SHA1', 'file.sha1'], ['SHA256', 'file.sha256'],
                 ['MD5', 'file.md5']];
  for (let i = 0; i < plain.length; i++) {
    if (!out[plain[i][0]]) {
      const value = dig(block, plain[i][1]);
      if (value) out[plain[i][0]] = value;
    }
  }
  return out;
}

/**
 * One row's value. A path of "@SHA1" means the named hash, which lives
 * in a list keyed by number rather than at a path of its own.
 */
function valueAt(block, hashes, paths) {
  for (let i = 0; i < paths.length; i++) {
    const path = paths[i];
    const value = path.charAt(0) === '@'
      ? hashes[path.slice(1)]
      : dig(block, path);
    if (value !== '' && value !== null && value !== undefined) return value;
  }
  return '';
}

/* ======================================================================
 * styles
 * ====================================================================== */

const widgetCss = css`
  /* Turbine renders dark without setting prefers-color-scheme, so the
     chrome is drawn from the host's own text colour at low opacity and
     reads on either background. */
  :host { display: block; --edge: rgba(127, 127, 127, .28); }

  section { margin: 0 0 14px; }
  section:last-of-type { margin-bottom: 0; }

  h4 {
    margin: 0 0 10px;
    font-size: 14px;
    font-weight: 600;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  h4 .n {
    font-size: 11px;
    font-weight: 500;
    line-height: 1;
    padding: 3px 7px;
    border: 1px solid var(--edge);
    border-radius: 999px;
    opacity: .75;
  }

  dl {
    margin: 0;
    display: grid;
    grid-template-columns: minmax(10em, 16em) 1fr;
    gap: 8px 16px;
  }
  dt { font-size: 12px; opacity: .62; }
  dd {
    margin: 0;
    font-size: 12px;
    min-width: 0;
    overflow-wrap: anywhere;
    word-break: break-word;
  }

  .empty {
    font-size: 12px;
    opacity: .62;
    border: 1px dashed var(--edge);
    border-radius: 8px;
    padding: 14px;
  }
`;

/* ======================================================================
 * the widget
 * ====================================================================== */

export default class extends SwimlaneElement {
  static get styles() {
    return [super.styles, widgetCss];
  }

  /** The text of the first source field holding anything. */
  sourceText() {
    if (!this.record) return '';
    for (let i = 0; i < SOURCE_FIELDS.length; i++) {
      const value = this.record[SOURCE_FIELDS[i]];
      if (value !== null && value !== undefined && String(value).trim()) {
        return String(value);
      }
    }
    return '';
  }

  /** One label and value, or nothing when the record has no value. */
  row(label, value) {
    if (value === '' || value === null || value === undefined) return '';
    return html`<dt>${label}</dt><dd>${str(value)}</dd>`;
  }

  /** One process, as the console lays it out. */
  process(block, index, total) {
    const hashes = hashesOf(block);
    return html`
      <section>
        <h4>Process ${total > 1
          ? html`<span class="n">${index + 1}</span>`
          : html`<span class="n">1</span>`}</h4>
        <dl>
          ${ROWS.map((row) => this.row(row[0],
                                       valueAt(block, hashes, row[1])))}
        </dl>
      </section>
    `;
  }

  render() {
    const source = this.sourceText();
    if (!source) return html`<p class="empty">${EMPTY_TEXT}</p>`;

    // The labelled block first. The poll writes it from the OCSF
    // record and labels it with these exact ten names, so where it is
    // present it is both complete and already in the console's words.
    // The JSON in that same field is usually the unified alert, which
    // carries three of the ten.
    const pairs = labelledPairs(source);
    if (pairs.length) {
      return html`
        <section>
          <h4>Process <span class="n">1</span></h4>
          <dl>${pairs.map((pair) => this.row(pair[0], pair[1]))}</dl>
        </section>
      `;
    }

    const doc = jsonIn(source);
    if (!doc) {
      return html`
        <p class="empty">
          The field holds no OCSF record this widget can read. Point
          SOURCE_FIELDS at the field the poll writes it to.
        </p>
      `;
    }

    const blocks = processesIn(doc);
    if (!blocks.length) {
      return html`<p class="empty">This alert's record carries no process
        block.</p>`;
    }
    return html`${blocks.map((block, index) =>
      this.process(block, index, blocks.length))}`;
  }
}
