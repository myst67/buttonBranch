/*
 * mitre dependent dropdown v1.0.0
 *
 * Two dropdowns, the second following the first: pick a tactic and the
 * technique list narrows to the techniques that belong to it.
 *
 * Built on swimlane's dynamic dropdown v2.0.0
 * https://swimlane.github.io/custom-widgets/dynamic-dropdown/
 *
 * No optional chaining (?.) or nullish coalescing (??) anywhere in this
 * file. Swimlane's widget editor rejects both, and a file it will not parse
 * does not load at all.
 */
import { SwimlaneElement, css, html, svg } from '@swimlane/swimlane-element@1';

/* ======================================================================
 * settings
 * ====================================================================== */

// The two fields the options are read from. Use the field KEY exactly as
// the Field Properties panel shows it, not the display name.
const TACTIC_FIELD = 'mitre-tactic';
const TECHNIQUE_FIELD = 'mitre-technique';

// Where the choice is written. Leave either empty to write back to the
// field it was read from.
//
// Read this before leaving them empty with SOURCE 'record'. The options
// come out of those same fields, so writing one value into one of them
// leaves a single option behind: the alert's other tactics and techniques
// are gone from the record, and from the dropdown with them. Within one
// visit the widget keeps the list it first read, so the dropdown still
// works, but a reload of the form reads the collapsed field and that is
// that. Point these at two plain text fields of their own and the alert's
// data stays intact. The widget says on screen when it is set up this way.
const TACTIC_TARGET = '';
const TECHNIQUE_TARGET = '';

// Where the options come from.
//
//   'record'     the two fields above, paired by position: the first
//                tactic goes with the first technique, the second with the
//                second, and so on. This is how the sync writes them, one
//                pair per indicator. Nothing is offered that this alert
//                did not carry.
//   'catalogue'  the TACTICS and TECHNIQUES tables below, which is the
//                ATT&CK matrix rather than this alert.
//   'both'       the catalogue, narrowed to what the record carries, and
//                the whole catalogue when the record carries nothing.
const SOURCE = 'record';

// false makes this a viewer: it shows what the record holds and changes
// nothing. Useful while you are still deciding on the target fields.
const WRITE_BACK = true;

// Offer every technique when no tactic has been picked yet. false shows an
// empty technique list until a tactic is chosen, which makes the dependency
// obvious but costs a click.
const TECHNIQUES_BEFORE_TACTIC = true;

const TACTIC_LABEL = 'MITRE tactic';
const TECHNIQUE_LABEL = 'MITRE technique';

/* ======================================================================
 * the catalogue
 *
 * Used when SOURCE is 'catalogue' or 'both'. The fourteen enterprise
 * tactics are complete. The techniques under them are the common ones,
 * not the whole matrix - enough to be useful, and a list to extend rather
 * than one to trust as exhaustive. Add to it from attack.mitre.org and
 * keep the "Txxxx Name" spelling.
 * ====================================================================== */

const TACTICS = [
  'TA0043 Reconnaissance',
  'TA0042 Resource Development',
  'TA0001 Initial Access',
  'TA0002 Execution',
  'TA0003 Persistence',
  'TA0004 Privilege Escalation',
  'TA0005 Defense Evasion',
  'TA0006 Credential Access',
  'TA0007 Discovery',
  'TA0008 Lateral Movement',
  'TA0009 Collection',
  'TA0011 Command and Control',
  'TA0010 Exfiltration',
  'TA0040 Impact'
];

const TECHNIQUES = {
  'TA0043': [
    'T1595 Active Scanning',
    'T1592 Gather Victim Host Information',
    'T1589 Gather Victim Identity Information',
    'T1590 Gather Victim Network Information',
    'T1591 Gather Victim Org Information',
    'T1598 Phishing for Information',
    'T1593 Search Open Websites/Domains',
    'T1596 Search Open Technical Databases',
    'T1594 Search Victim-Owned Websites'
  ],
  'TA0042': [
    'T1583 Acquire Infrastructure',
    'T1586 Compromise Accounts',
    'T1584 Compromise Infrastructure',
    'T1587 Develop Capabilities',
    'T1585 Establish Accounts',
    'T1588 Obtain Capabilities',
    'T1608 Stage Capabilities'
  ],
  'TA0001': [
    'T1189 Drive-by Compromise',
    'T1190 Exploit Public-Facing Application',
    'T1133 External Remote Services',
    'T1200 Hardware Additions',
    'T1566 Phishing',
    'T1091 Replication Through Removable Media',
    'T1195 Supply Chain Compromise',
    'T1078 Valid Accounts'
  ],
  'TA0002': [
    'T1059 Command and Scripting Interpreter',
    'T1203 Exploitation for Client Execution',
    'T1106 Native API',
    'T1053 Scheduled Task/Job',
    'T1129 Shared Modules',
    'T1569 System Services',
    'T1204 User Execution',
    'T1047 Windows Management Instrumentation'
  ],
  'TA0003': [
    'T1098 Account Manipulation',
    'T1547 Boot or Logon Autostart Execution',
    'T1543 Create or Modify System Process',
    'T1136 Create Account',
    'T1546 Event Triggered Execution',
    'T1574 Hijack Execution Flow',
    'T1053 Scheduled Task/Job',
    'T1505 Server Software Component',
    'T1078 Valid Accounts'
  ],
  'TA0004': [
    'T1548 Abuse Elevation Control Mechanism',
    'T1134 Access Token Manipulation',
    'T1547 Boot or Logon Autostart Execution',
    'T1543 Create or Modify System Process',
    'T1068 Exploitation for Privilege Escalation',
    'T1574 Hijack Execution Flow',
    'T1055 Process Injection',
    'T1053 Scheduled Task/Job',
    'T1078 Valid Accounts'
  ],
  'TA0005': [
    'T1140 Deobfuscate/Decode Files or Information',
    'T1222 File and Directory Permissions Modification',
    'T1562 Impair Defenses',
    'T1070 Indicator Removal',
    'T1036 Masquerading',
    'T1112 Modify Registry',
    'T1027 Obfuscated Files or Information',
    'T1055 Process Injection',
    'T1620 Reflective Code Loading',
    'T1553 Subvert Trust Controls',
    'T1218 System Binary Proxy Execution',
    'T1497 Virtualization/Sandbox Evasion',
    'T1078 Valid Accounts'
  ],
  'TA0006': [
    'T1110 Brute Force',
    'T1555 Credentials from Password Stores',
    'T1212 Exploitation for Credential Access',
    'T1056 Input Capture',
    'T1621 Multi-Factor Authentication Request Generation',
    'T1040 Network Sniffing',
    'T1003 OS Credential Dumping',
    'T1558 Steal or Forge Kerberos Tickets',
    'T1539 Steal Web Session Cookie',
    'T1552 Unsecured Credentials'
  ],
  'TA0007': [
    'T1087 Account Discovery',
    'T1083 File and Directory Discovery',
    'T1046 Network Service Discovery',
    'T1069 Permission Groups Discovery',
    'T1057 Process Discovery',
    'T1012 Query Registry',
    'T1018 Remote System Discovery',
    'T1518 Software Discovery',
    'T1082 System Information Discovery',
    'T1016 System Network Configuration Discovery',
    'T1049 System Network Connections Discovery',
    'T1033 System Owner/User Discovery',
    'T1497 Virtualization/Sandbox Evasion'
  ],
  'TA0008': [
    'T1210 Exploitation of Remote Services',
    'T1534 Internal Spearphishing',
    'T1570 Lateral Tool Transfer',
    'T1021 Remote Services',
    'T1091 Replication Through Removable Media',
    'T1072 Software Deployment Tools',
    'T1550 Use Alternate Authentication Material'
  ],
  'TA0009': [
    'T1560 Archive Collected Data',
    'T1123 Audio Capture',
    'T1119 Automated Collection',
    'T1115 Clipboard Data',
    'T1005 Data from Local System',
    'T1039 Data from Network Shared Drive',
    'T1074 Data Staged',
    'T1114 Email Collection',
    'T1056 Input Capture',
    'T1113 Screen Capture'
  ],
  'TA0011': [
    'T1071 Application Layer Protocol',
    'T1132 Data Encoding',
    'T1568 Dynamic Resolution',
    'T1573 Encrypted Channel',
    'T1105 Ingress Tool Transfer',
    'T1095 Non-Application Layer Protocol',
    'T1572 Protocol Tunneling',
    'T1090 Proxy',
    'T1219 Remote Access Software',
    'T1102 Web Service'
  ],
  'TA0010': [
    'T1020 Automated Exfiltration',
    'T1030 Data Transfer Size Limits',
    'T1048 Exfiltration Over Alternative Protocol',
    'T1041 Exfiltration Over C2 Channel',
    'T1052 Exfiltration Over Physical Medium',
    'T1567 Exfiltration Over Web Service',
    'T1029 Scheduled Transfer'
  ],
  'TA0040': [
    'T1531 Account Access Removal',
    'T1485 Data Destruction',
    'T1486 Data Encrypted for Impact',
    'T1565 Data Manipulation',
    'T1491 Defacement',
    'T1490 Inhibit System Recovery',
    'T1498 Network Denial of Service',
    'T1496 Resource Hijacking',
    'T1489 Service Stop',
    'T1529 System Shutdown/Reboot'
  ]
};

/* ======================================================================
 * reading the fields
 * ====================================================================== */

// Values are separated by a comma, a semicolon, a pipe or a newline.
// Deliberately NOT by "/" - "Exfiltration Over Web Service" and
// "Scheduled Task/Job" both carry one.
const SEPARATORS = /[,;|\n\r]+/;

// "T1567.002 Exfiltration to Cloud Storage" -> id T1567.002, name the rest.
// "TA0010 Exfiltration" -> id TA0010. A value with no id keeps its whole
// text as the name and matches on that instead.
const WITH_ID = /^((?:TA|T)\d{4}(?:\.\d{3})?)\s*[-:.\s]\s*(.+)$/i;
const BARE_ID = /^((?:TA|T)\d{4}(?:\.\d{3})?)$/i;

function split(text) {
  if (text === null || text === undefined) return [];
  if (Array.isArray(text)) {
    let out = [];
    for (let i = 0; i < text.length; i++) {
      out = out.concat(split(text[i]));
    }
    return out;
  }
  return String(text)
    .split(SEPARATORS)
    .map(function (piece) {
      return piece.trim();
    })
    .filter(function (piece) {
      return piece.length > 0;
    });
}

function parse(raw) {
  const text = String(raw).trim();
  const bare = BARE_ID.exec(text);
  if (bare) {
    return { id: bare[1].toUpperCase(), name: '', raw: text };
  }
  const matched = WITH_ID.exec(text);
  if (matched) {
    return {
      id: matched[1].toUpperCase(),
      name: matched[2].trim(),
      raw: text
    };
  }
  return { id: '', name: text, raw: text };
}

// What the dropdown shows for an entry. The id is worth keeping in front:
// two techniques can read almost the same and the number tells them apart.
function label(entry) {
  if (entry.id && entry.name) return entry.id + ' ' + entry.name;
  return entry.id || entry.name;
}

// The id a technique's parent tactic is keyed by in TECHNIQUES.
function tacticKey(entry) {
  if (entry.id) return entry.id.toUpperCase();
  for (let i = 0; i < TACTICS.length; i++) {
    const known = parse(TACTICS[i]);
    if (known.name.toLowerCase() === entry.name.toLowerCase()) return known.id;
  }
  return '';
}

/* ======================================================================
 * styles - the reference widget's, with a second dropdown and a note line
 * ====================================================================== */

const widgetCss = css`
  .widget--container {
    padding: 5px 10px 10px;
    position: relative;
    font-size: 13px;
  }
  .dropdown--label {
    font-weight: bold;
    margin-bottom: 5px;
    color: #dee2ea;
  }
  .dropdown--block {
    margin-bottom: 12px;
  }
  .dropdown--block:last-child {
    margin-bottom: 0;
  }
  .dropdown--container {
    position: relative;
    min-height: 26px;
    width: 100%;
    border: 1px solid #455066;
    background-color: #313847;
  }
  .dropdown--container.disabled {
    opacity: 0.55;
  }
  .selected--container {
    width: 100%;
    height: 26px;
    display: flex;
    align-items: center;
    cursor: pointer;
  }
  .selected--container .clear-selection {
    color: #888888;
    font-weight: bold;
    margin-right: 10px;
    font-size: 14px;
    z-index: 9999;
    cursor: pointer;
  }
  .selected--container .selected {
    display: flex;
    align-items: center;
    height: inherit;
    flex-grow: 1;
    padding-left: 8px;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
    color: white;
  }
  .selected--container .placeholder {
    color: #8893a7;
  }
  .selected--container .arrow {
    height: 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-left: auto;
    border-left: 1px solid #313847;
    width: 17px;
    font-size: 12px;
    color: #888888;
    background-color: #3f495d;
  }
  .selected--container .arrow.opened {
    background-color: unset;
  }
  .dropdown-menu--container {
    position: absolute;
    left: -1px;
    border: 1px solid #455066;
    border-top: none;
    width: 100%;
    cursor: pointer;
    max-height: 200px;
    overflow-y: auto;
    z-index: 9999;
    background-color: #313847;
  }
  .dropdown--search {
    display: flex;
    position: relative;
    margin-bottom: 8px;
  }
  .dropdown--search input {
    flex-grow: 1;
    padding: 4px 20px 4px 5px;
    border: 1px solid #ccc;
    border-radius: 0;
    background-color: #313847;
    color: #dee2ea;
  }
  .dropdown--search input:focus {
    outline: none;
  }
  .dropdown--search .search-icon {
    position: absolute;
    right: 5px;
    top: 4px;
    cursor: default;
  }
  .dropdown-menu--container ul {
    margin: 4px;
    padding: 0;
    list-style: none;
  }
  .option--container {
    padding: 4px;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
    color: #dee2ea;
  }
  .option--container.active {
    background-color: #3875d7 !important;
  }
  .option--container:hover {
    background: #1b2124;
  }
  .empty--note {
    padding: 6px 4px;
    color: #8893a7;
    font-style: italic;
  }
  .widget--note {
    margin-top: 8px;
    padding: 5px 7px;
    border-left: 2px solid #b7791f;
    color: #c9a227;
    line-height: 1.4;
  }
`;

const searchIcon = svg`
  <svg class="svg-icon" width="13px" height="13px" viewBox="0 0 20 20">
    <path fill="#888888" d="M19.129,18.164l-4.518-4.52c1.152-1.373,1.852-3.143,1.852-5.077c0-4.361-3.535-7.896-7.896-7.896
      c-4.361,0-7.896,3.535-7.896,7.896s3.535,7.896,7.896,7.896c1.934,0,3.705-0.698,5.078-1.853l4.52,4.519
      c0.266,0.268,0.699,0.268,0.965,0C19.396,18.863,19.396,18.431,19.129,18.164z M8.567,15.028c-3.568,0-6.461-2.893-6.461-6.461
      s2.893-6.461,6.461-6.461c3.568,0,6.46,2.893,6.46,6.461S12.135,15.028,8.567,15.028z"></path>
  </svg>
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
    this.tactic = '';
    this.technique = '';
    this.openDropdown = '';
    this.tacticSearch = '';
    this.techniqueSearch = '';
    // The pairs are read once and kept. Writing a choice back into the
    // field it came from would otherwise leave the dropdown with a single
    // option for the rest of the visit.
    this.cachedPairs = null;
    this.readSelection = false;
  }

  /* ---- where the options come from ---------------------------------- */

  // [{ tactic, technique }], each side parsed. A pair with no technique is
  // a tactic the alert carried on its own.
  recordPairs() {
    const tactics = split(this.record[TACTIC_FIELD]).map(parse);
    const techniques = split(this.record[TECHNIQUE_FIELD]).map(parse);
    const pairs = [];

    if (tactics.length === techniques.length && tactics.length > 0) {
      // The usual case: one pair per indicator, written in step.
      for (let i = 0; i < tactics.length; i++) {
        pairs.push({ tactic: tactics[i], technique: techniques[i] });
      }
      return pairs;
    }

    // The counts disagree, so position means nothing. Fall back to the
    // catalogue to pair them where it can, and to every-with-every where
    // it cannot. Better a technique offered under the wrong tactic than a
    // technique the alert carried going missing.
    for (let i = 0; i < tactics.length; i++) {
      const key = tacticKey(tactics[i]);
      const known = TECHNIQUES[key] || [];
      let matchedAny = false;
      for (let j = 0; j < techniques.length; j++) {
        let belongs = false;
        for (let k = 0; k < known.length; k++) {
          const candidate = parse(known[k]);
          const base = techniques[j].id.split('.')[0];
          if (candidate.id && base && candidate.id === base) belongs = true;
        }
        if (belongs) {
          pairs.push({ tactic: tactics[i], technique: techniques[j] });
          matchedAny = true;
        }
      }
      if (!matchedAny) {
        if (techniques.length === 0) {
          pairs.push({ tactic: tactics[i], technique: null });
        } else {
          for (let j = 0; j < techniques.length; j++) {
            pairs.push({ tactic: tactics[i], technique: techniques[j] });
          }
        }
      }
    }
    if (tactics.length === 0) {
      for (let j = 0; j < techniques.length; j++) {
        pairs.push({ tactic: null, technique: techniques[j] });
      }
    }
    return pairs;
  }

  cataloguePairs() {
    const pairs = [];
    for (let i = 0; i < TACTICS.length; i++) {
      const tactic = parse(TACTICS[i]);
      const under = TECHNIQUES[tactic.id] || [];
      if (under.length === 0) {
        pairs.push({ tactic: tactic, technique: null });
        continue;
      }
      for (let j = 0; j < under.length; j++) {
        pairs.push({ tactic: tactic, technique: parse(under[j]) });
      }
    }
    return pairs;
  }

  pairs() {
    if (this.cachedPairs) return this.cachedPairs;

    let built;
    if (SOURCE === 'catalogue') {
      built = this.cataloguePairs();
    } else if (SOURCE === 'both') {
      const onRecord = this.recordPairs();
      if (onRecord.length === 0) {
        built = this.cataloguePairs();
      } else {
        // The catalogue, kept to the tactics this alert actually carried.
        const wanted = {};
        for (let i = 0; i < onRecord.length; i++) {
          if (onRecord[i].tactic) wanted[tacticKey(onRecord[i].tactic)] = true;
        }
        built = this.cataloguePairs().filter(function (pair) {
          return pair.tactic && wanted[pair.tactic.id];
        });
        if (built.length === 0) built = onRecord;
      }
    } else {
      built = this.recordPairs();
    }

    this.cachedPairs = built;
    return built;
  }

  /* ---- the two option lists ----------------------------------------- */

  tacticOptions() {
    const pairs = this.pairs();
    const seen = {};
    const out = [];
    for (let i = 0; i < pairs.length; i++) {
      const tactic = pairs[i].tactic;
      if (!tactic) continue;
      const text = label(tactic);
      if (seen[text]) continue;
      seen[text] = true;
      out.push(text);
    }
    return out;
  }

  techniqueOptions() {
    const pairs = this.pairs();
    const chosen = this.tactic;
    const seen = {};
    const out = [];
    for (let i = 0; i < pairs.length; i++) {
      const pair = pairs[i];
      if (!pair.technique) continue;
      if (chosen) {
        if (!pair.tactic) continue;
        if (label(pair.tactic) !== chosen) continue;
      } else if (!TECHNIQUES_BEFORE_TACTIC) {
        continue;
      }
      const text = label(pair.technique);
      if (seen[text]) continue;
      seen[text] = true;
      out.push(text);
    }
    return out;
  }

  /* ---- the record ---------------------------------------------------- */

  // Read what the record already holds, once, so the dropdowns open on the
  // current values rather than empty.
  adoptSelection() {
    if (this.readSelection) return;
    this.readSelection = true;

    const tacticField = TACTIC_TARGET || TACTIC_FIELD;
    const techniqueField = TECHNIQUE_TARGET || TECHNIQUE_FIELD;

    const currentTactic = split(this.record[tacticField]).map(parse);
    const currentTechnique = split(this.record[techniqueField]).map(parse);

    // Only adopt a single value. A field still holding the alert's whole
    // list is a list, not a choice, and picking its first entry would be
    // inventing a decision nobody made.
    if (currentTactic.length === 1) this.tactic = label(currentTactic[0]);
    if (currentTechnique.length === 1) {
      this.technique = label(currentTechnique[0]);
    }
  }

  write(field, value) {
    // Read and keep the options BEFORE touching the record. Every write
    // goes through here, and a write to a source field collapses it to one
    // value; reading afterwards would leave the dropdown with one option.
    this.pairs();
    if (!WRITE_BACK) return;
    if (!field) return;
    this.updateRecordValue(field, value);
  }

  // True when a choice would overwrite the list it was read from.
  writesOverSource() {
    if (!WRITE_BACK) return false;
    if (SOURCE === 'catalogue') return false;
    return !TACTIC_TARGET || !TECHNIQUE_TARGET;
  }

  /* ---- handlers ------------------------------------------------------ */

  toggle(which) {
    this.openDropdown = this.openDropdown === which ? '' : which;
    this.requestUpdate();
  }

  chooseTactic(value) {
    this.tactic = value;
    this.openDropdown = '';
    this.tacticSearch = '';

    // The technique may not belong to the new tactic. Drop it rather than
    // leave a pair on the record that the matrix does not have.
    if (this.technique) {
      const still = this.techniqueOptions();
      if (still.indexOf(this.technique) === -1) {
        this.technique = '';
        this.write(TECHNIQUE_TARGET || TECHNIQUE_FIELD, '');
      }
    }

    this.write(TACTIC_TARGET || TACTIC_FIELD, value);
    this.requestUpdate();
  }

  chooseTechnique(value) {
    this.technique = value;
    this.openDropdown = '';
    this.techniqueSearch = '';

    // Picking a technique first settles the tactic too, when only one
    // tactic has it.
    if (!this.tactic) {
      const pairs = this.pairs();
      const owners = {};
      for (let i = 0; i < pairs.length; i++) {
        const pair = pairs[i];
        if (pair.technique && pair.tactic && label(pair.technique) === value) {
          owners[label(pair.tactic)] = true;
        }
      }
      const names = Object.keys(owners);
      if (names.length === 1) {
        this.tactic = names[0];
        this.write(TACTIC_TARGET || TACTIC_FIELD, names[0]);
      }
    }

    this.write(TECHNIQUE_TARGET || TECHNIQUE_FIELD, value);
    this.requestUpdate();
  }

  clearTactic() {
    this.tactic = '';
    this.openDropdown = '';
    this.write(TACTIC_TARGET || TACTIC_FIELD, '');
    this.requestUpdate();
  }

  clearTechnique() {
    this.technique = '';
    this.openDropdown = '';
    this.write(TECHNIQUE_TARGET || TECHNIQUE_FIELD, '');
    this.requestUpdate();
  }

  search(which, event) {
    if (which === 'tactic') {
      this.tacticSearch = event.target.value;
    } else {
      this.techniqueSearch = event.target.value;
    }
    this.requestUpdate();
  }

  /* ---- templates ------------------------------------------------------ */

  optionTemplate(which, text, selected) {
    const term = which === 'tactic' ? this.tacticSearch : this.techniqueSearch;
    if (!text) return '';
    if (term && text.toLowerCase().indexOf(term.toLowerCase()) === -1) {
      return '';
    }
    const self = this;
    return html`
      <li
        title="${text}"
        class="option--container ${text === selected ? 'active' : ''}"
        @click="${function () {
          if (which === 'tactic') self.chooseTactic(text);
          else self.chooseTechnique(text);
        }}"
      >
        ${text}
      </li>
    `;
  }

  dropdownTemplate(which, labelText, options, selected, placeholder, disabled) {
    const self = this;
    const opened = this.openDropdown === which && !disabled;
    const shown = options.map(function (text) {
      return self.optionTemplate(which, text, selected);
    });
    const anyShown = shown.some(function (entry) {
      return entry !== '';
    });

    return html`
      <div class="dropdown--block">
        <div class="dropdown--label">${labelText}</div>
        <div class="dropdown--container ${disabled ? 'disabled' : ''}">
          <div class="selected--container">
            <div
              class="selected ${selected ? '' : 'placeholder'}"
              @click="${function () {
                if (!disabled) self.toggle(which);
              }}"
            >
              ${selected || placeholder}
            </div>
            ${selected
              ? html`
                  <div
                    class="clear-selection"
                    @click="${function () {
                      if (which === 'tactic') self.clearTactic();
                      else self.clearTechnique();
                    }}"
                  >
                    x
                  </div>
                `
              : ''}
            <div
              class="arrow ${opened ? 'opened' : ''}"
              @click="${function () {
                if (!disabled) self.toggle(which);
              }}"
            >
              ${opened ? '▲' : '▼'}
            </div>
          </div>
          ${opened
            ? html`
                <div class="dropdown-menu--container">
                  <ul>
                    <div class="dropdown--search">
                      <input
                        type="text"
                        autocomplete="off"
                        autocorrect="off"
                        autocapitalize="off"
                        @input="${function (event) {
                          self.search(which, event);
                        }}"
                      />
                      <div class="search-icon">${searchIcon}</div>
                    </div>
                    ${anyShown
                      ? shown
                      : html`
                          <div class="empty--note">nothing to choose from</div>
                        `}
                  </ul>
                </div>
              `
            : ''}
        </div>
      </div>
    `;
  }

  render() {
    if (!this.record) return html``;
    this.adoptSelection();

    const tactics = this.tacticOptions();
    const techniques = this.techniqueOptions();

    const techniquePlaceholder = this.tactic
      ? 'select a technique'
      : TECHNIQUES_BEFORE_TACTIC
      ? 'select a technique'
      : 'pick a tactic first';

    return html`
      <div class="widget--container">
        ${this.dropdownTemplate(
          'tactic',
          TACTIC_LABEL,
          tactics,
          this.tactic,
          tactics.length ? 'select a tactic' : 'no tactics on this record',
          tactics.length === 0
        )}
        ${this.dropdownTemplate(
          'technique',
          TECHNIQUE_LABEL +
            (this.tactic ? ' — under ' + this.tactic : ''),
          techniques,
          this.technique,
          techniquePlaceholder,
          techniques.length === 0
        )}
        ${this.writesOverSource()
          ? html`
              <div class="widget--note">
                A choice here is written back into the field it was read
                from, so the alert's other values are replaced. Set
                TACTIC_TARGET and TECHNIQUE_TARGET to two fields of their
                own to keep them.
              </div>
            `
          : ''}
      </div>
    `;
  }
}
