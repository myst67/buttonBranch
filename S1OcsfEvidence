/*
 * s1 ocsf evidence v1.0.0
 *
 * The SentinelOne alert's OCSF record, laid out the way the console lays
 * it out: File and Process Properties, Detection Details, Target Asset,
 * MITRE ATT&CK, and the record itself behind a toggle.
 *
 * WHERE THE DATA COMES FROM
 *
 * The poll writes the raw record into a field on the case - by default
 * the one keyed sentineone-raw-data. That field holds text, and the
 * OCSF document is somewhere inside it, so this widget finds the JSON
 * rather than assuming the whole field is JSON: it takes the first {
 * to its matching }, parses that, and falls back to reading the
 * labelled "Process detail" lines if there is no JSON to be had.
 *
 * Point SOURCE_FIELDS at a field holding the document on its own and it
 * parses that directly. Both work; the second is cleaner.
 *
 * Nothing is fetched. The widget reads the record it is on and renders
 * it, so it costs nothing and works offline from SentinelOne.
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

// Shown when the record has nothing to render.
const EMPTY_TEXT =
  'No OCSF record on this case. Run PollAlerts with this alert id to ' +
  'fetch it.';

// Collapse the raw JSON by default. It is long, and the panels above
// are the point.
const RAW_OPEN = false;

/* ======================================================================
 * reading the record
 * ====================================================================== */

/** A string, never null or undefined. */
function str(value) {
  return value === null || value === undefined ? '' : String(value);
}

/**
 * A dotted path through nested objects and arrays, or ''.
 * A numeric step indexes an array: device.agent.policies.0.name.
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

/** The first of these paths that holds something. */
function firstAt(root, paths) {
  for (let i = 0; i < paths.length; i++) {
    const value = dig(root, paths[i]);
    if (value !== '' && value !== null && value !== undefined) return value;
  }
  return '';
}

/**
 * The JSON object inside a block of text.
 *
 * The field the poll writes is a dump with headings around it, so
 * JSON.parse on the whole thing fails. This walks from the first brace,
 * counting depth and respecting strings, and parses the first complete
 * object it closes.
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
 *
 * Only used when there is no JSON: the poll writes that block as
 * two-space-separated label and value, which is readable by a person
 * and recoverable by this.
 */
function labelledPairs(text) {
  const pairs = [];
  const lines = str(text).split('\n');
  let inside = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.indexOf('Process detail') === 0 ||
        line.indexOf('Process detail') === 2) {
      inside = true;
      continue;
    }
    if (!inside) continue;
    const match = line.match(/^\s{2,}(\S.*?)\s{2,}(\S.*)$/);
    if (match) pairs.push({ label: match[1].trim(), value: match[2].trim() });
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
  if (!Array.isArray(list)) return out;
  for (let i = 0; i < list.length; i++) {
    const entry = list[i];
    if (!entry || !entry.value) continue;
    const name = HASH_NAMES[entry.algorithm_id] ||
                 str(entry.algorithm) || str(entry.algorithm_id);
    out[name] = entry.value;
  }
  return out;
}

/** OCSF reports confidence as a number; the console shows a word. */
const CONFIDENCE_WORDS = { 1: 'Suspicious', 2: 'Suspicious', 3: 'Malicious' };

/* ======================================================================
 * formatting
 * ====================================================================== */

/** 4754792 -> "4.53 MB", as the console shows it. */
function bytes(value) {
  const size = Number(value);
  if (!value || isNaN(size)) return str(value);
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = size;
  let unit = 0;
  while (n >= 1024 && unit < units.length - 1) {
    n = n / 1024;
    unit++;
  }
  return (unit === 0 ? n : n.toFixed(2)) + ' ' + units[unit];
}

/** An epoch in milliseconds, as a readable local time. */
function when(value) {
  const ms = Number(value);
  if (!value || isNaN(ms)) return str(value);
  const date = new Date(ms < 1e12 ? ms * 1000 : ms);
  if (isNaN(date.getTime())) return str(value);
  return date.toLocaleString();
}

/** The MITRE pairs on the record, each with its id and link. */
function attacks(doc) {
  const out = [];
  const seen = {};
  const events = dig(doc, 'finding_info.related_events');
  const list = Array.isArray(events) ? events : [];
  for (let i = 0; i < list.length; i++) {
    const group = list[i].attacks;
    if (!Array.isArray(group)) continue;
    for (let j = 0; j < group.length; j++) {
      const attack = group[j];
      const tactic = attack.tactic || {};
      const technique = attack.technique || {};
      const mark = str(tactic.uid) + '|' + str(technique.uid);
      if (seen[mark]) continue;
      seen[mark] = true;
      out.push({
        tacticName: str(tactic.name),
        tacticId: str(tactic.uid),
        techniqueName: str(technique.name),
        techniqueId: str(technique.uid),
        link: str(technique.src_url) || str(tactic.src_url),
      });
    }
  }
  return out;
}

/* ======================================================================
 * styles
 * ====================================================================== */

const widgetCss = css`
  /* Turbine renders dark without setting prefers-color-scheme, so the
     chrome is drawn from the host's own text colour at low opacity and
     reads correctly on either background. */
  :host {
    display: block;
    --edge: rgba(127, 127, 127, .28);
    --muted: .62;
    --bad: #e05260;
    --warn: #d9a441;
    --ok: #3fa672;
  }

  .head {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 8px;
    margin: 0 0 12px;
  }
  .head h3 { margin: 0; font-size: 15px; font-weight: 600; }

  .chip {
    font-size: 11px;
    line-height: 1;
    padding: 4px 8px;
    border-radius: 999px;
    border: 1px solid var(--edge);
    opacity: .9;
    white-space: nowrap;
  }
  .chip.bad { border-color: var(--bad); color: var(--bad); }
  .chip.warn { border-color: var(--warn); color: var(--warn); }
  .chip.ok { border-color: var(--ok); color: var(--ok); }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 12px;
  }

  section {
    border: 1px solid var(--edge);
    border-radius: 8px;
    padding: 10px 12px 12px;
    min-width: 0;
  }
  section h4 {
    margin: 0 0 8px;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: .04em;
    text-transform: uppercase;
    opacity: .7;
  }

  dl { margin: 0; display: grid; grid-template-columns: 11em 1fr; gap: 5px 10px; }
  dt { font-size: 12px; opacity: var(--muted); align-self: baseline; }
  dd {
    margin: 0;
    font-size: 12px;
    min-width: 0;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  dd.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 11px; }

  .copy {
    font: inherit;
    font-size: 10px;
    margin-left: 6px;
    padding: 1px 5px;
    border: 1px solid var(--edge);
    border-radius: 4px;
    background: transparent;
    color: inherit;
    opacity: .55;
    cursor: pointer;
  }
  .copy:hover { opacity: 1; }

  .attack { display: flex; flex-wrap: wrap; gap: 6px; }
  .attack a { color: inherit; text-decoration: none; }
  .attack a:hover .chip { opacity: 1; border-color: currentColor; }

  details { margin-top: 12px; }
  summary { cursor: pointer; font-size: 12px; opacity: .75; }
  pre {
    margin: 8px 0 0;
    padding: 10px;
    border: 1px solid var(--edge);
    border-radius: 8px;
    font-size: 11px;
    line-height: 1.45;
    max-height: 420px;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .empty {
    font-size: 12px;
    opacity: var(--muted);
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

  initialize() {
    super.initialize();
    this.copied = '';
  }

  /* ---- what is on the record --------------------------------------- */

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

  /* ---- one row ------------------------------------------------------ */

  row(label, value, mono) {
    if (value === '' || value === null || value === undefined) return '';
    const shown = str(value);
    return html`
      <dt>${label}</dt>
      <dd class="${mono ? 'mono' : ''}">
        ${shown}
        ${mono ? this.copyButton(shown) : ''}
      </dd>
    `;
  }

  copyButton(value) {
    const done = this.copied === value;
    return html`
      <button
        class="copy"
        title="Copy"
        @click=${() => this.copy(value)}
      >${done ? 'copied' : 'copy'}</button>
    `;
  }

  copy(value) {
    try {
      if (navigator && navigator.clipboard) navigator.clipboard.writeText(value);
    } catch (error) {
      /* a browser that will not allow it is not worth an error on screen */
    }
    this.copied = value;
    this.requestUpdate();
  }

  /* ---- the panels --------------------------------------------------- */

  fileAndProcess(block, index, total) {
    const hashes = hashesOf(block);
    const title = total > 1
      ? 'File and Process Properties ' + (index + 1)
      : 'File and Process Properties';
    return html`
      <section>
        <h4>${title}</h4>
        <dl>
          ${this.row('File Name', firstAt(block, ['file.name', 'name']))}
          ${this.row('File Path', dig(block, 'file.path'), true)}
          ${this.row('File Size', bytes(dig(block, 'file.size')))}
          ${this.row('Signature Verification',
                     dig(block, 'file.signature.algorithm'))}
          ${this.row('SHA1', hashes.SHA1, true)}
          ${this.row('SHA256', hashes.SHA256, true)}
          ${this.row('MD5', hashes.MD5, true)}
          ${this.row('Process User',
                     firstAt(block, ['owner.name', 'user.name']))}
          ${this.row('Process PID', dig(block, 'pid'))}
          ${this.row('Originating Process', dig(block, 'parent_process.name'))}
          ${this.row('Originating Command',
                     dig(block, 'parent_process.cmd_line'), true)}
          ${this.row('Command Line Arguments', dig(block, 'cmd_line'), true)}
        </dl>
      </section>
    `;
  }

  detection(doc) {
    const confidence = CONFIDENCE_WORDS[doc.confidence_id] ||
                       str(doc.confidence);
    return html`
      <section>
        <h4>Detection Details</h4>
        <dl>
          ${this.row('Confidence Level', confidence)}
          ${this.row('Classification',
                     firstAt(doc, ['finding_info.analytic.category',
                                   'analytic.category']))}
          ${this.row('Detection Type',
                     firstAt(doc, ['analytic.type',
                                   'finding_info.analytic.type']))}
          ${this.row('Detection Engine',
                     firstAt(doc, ['analytic.name',
                                   'finding_info.analytic.name']))}
          ${this.row('Rule', firstAt(doc, ['analytic.desc',
                                           'finding_info.analytic.desc']))}
          ${this.row('Event Type', doc.type_name)}
          ${this.row('Status', firstAt(doc, ['status', 'state']))}
          ${this.row('Description', dig(doc, 'finding_info.desc'))}
          ${this.row('First Seen',
                     when(dig(doc, 'finding_info.first_seen_time')))}
          ${this.row('Last Seen',
                     when(dig(doc, 'finding_info.last_seen_time')))}
          ${this.row('Created', when(firstAt(doc,
                     ['finding_info.created_time', 'time', 'start_time'])))}
        </dl>
      </section>
    `;
  }

  asset(doc) {
    return html`
      <section>
        <h4>Target Asset</h4>
        <dl>
          ${this.row('Asset Name',
                     firstAt(doc, ['device.hostname', 'device.name']))}
          ${this.row('UUID', firstAt(doc, ['device.uid',
                                           'device.agent.uuid']), true)}
          ${this.row('OS', dig(doc, 'device.os.name'))}
          ${this.row('Agent Version', dig(doc, 'device.agent.version'))}
          ${this.row('Policy', dig(doc, 'device.agent.policies.0.name'))}
          ${this.row('Last Logged In User', dig(doc, 'device.owner.name'))}
          ${this.row('IP v4', firstAt(doc, ['device.ip', 'device.ipv4']))}
          ${this.row('Domain', firstAt(doc, ['device.domain',
                                             'device.hostname_domain']))}
        </dl>
      </section>
    `;
  }

  mitre(doc) {
    const pairs = attacks(doc);
    if (!pairs.length) return '';
    return html`
      <section>
        <h4>MITRE ATT&amp;CK</h4>
        <div class="attack">
          ${pairs.map((pair) => {
            const label = (pair.techniqueId ? pair.techniqueId + ' ' : '') +
                          (pair.techniqueName || pair.tacticName);
            const title = pair.tacticId
              ? pair.tacticId + ' ' + pair.tacticName
              : pair.tacticName;
            const chip = html`<span class="chip" title=${title}>${label}</span>`;
            return pair.link
              ? html`<a href=${pair.link} target="_blank"
                        rel="noopener noreferrer">${chip}</a>`
              : chip;
          })}
        </div>
      </section>
    `;
  }

  /** Used when the field holds the labelled block and no JSON. */
  fromPairs(pairs) {
    return html`
      <section>
        <h4>Process Detail</h4>
        <dl>
          ${pairs.map((pair) => this.row(
            pair.label,
            pair.value,
            /hash|sha|md5|path|command/i.test(pair.label)))}
        </dl>
      </section>
    `;
  }

  /* ---- render -------------------------------------------------------- */

  render() {
    const source = this.sourceText();
    if (!source) return html`<p class="empty">${EMPTY_TEXT}</p>`;

    const doc = jsonIn(source);
    if (!doc) {
      const pairs = labelledPairs(source);
      if (!pairs.length) {
        return html`
          <p class="empty">
            The field holds no OCSF record this widget can read. Point
            SOURCE_FIELDS at the field the poll writes it to.
          </p>
        `;
      }
      return html`<div class="grid">${this.fromPairs(pairs)}</div>`;
    }

    const blocks = processesIn(doc);
    const confidence = CONFIDENCE_WORDS[doc.confidence_id] ||
                       str(doc.confidence);
    const classification = firstAt(doc, ['finding_info.analytic.category',
                                         'analytic.category']);
    const name = firstAt(doc, ['finding_info.title', 'finding_info.desc',
                               'type_name']);

    return html`
      <div class="head">
        <h3>${name || 'OCSF evidence'}</h3>
        ${confidence
          ? html`<span class="chip ${confidence === 'Malicious' ? 'bad'
                                                                : 'warn'}"
                  >${confidence}</span>`
          : ''}
        ${classification
          ? html`<span class="chip">${classification}</span>`
          : ''}
        ${blocks.length > 1
          ? html`<span class="chip">${blocks.length} processes</span>`
          : ''}
      </div>

      <div class="grid">
        ${blocks.map((block, index) =>
          this.fileAndProcess(block, index, blocks.length))}
        ${this.detection(doc)}
        ${this.asset(doc)}
        ${this.mitre(doc)}
      </div>

      <details ?open=${RAW_OPEN}>
        <summary>Raw OCSF record</summary>
        <pre>${JSON.stringify(doc, null, 2)}</pre>
      </details>
    `;
  }
}
