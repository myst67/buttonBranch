// ---------------------------------------------------------------------------
// Patch for the MITRE ATT&CK Framework widget
//
// Why: the widget matches a report series name against the matrix exactly -
// "Exfiltration / Exfiltration Over Web Service". The Swimlane fields hold
// something else: several values in one field, comma separated, each carrying
// its MITRE id -
//
//   mitre_tactic      TA0010 Exfiltration
//   mitre_techniques  T1567 Exfiltration Over Web Service, T1048 Exfiltration
//                     Over Alternative Protocol
//
// Nothing in that matches, so the grid renders empty.
//
// This makes the widget read those values: it splits a series name on commas,
// strips the TA.../T... id from each piece, and looks the remainder up in the
// matrix. A technique that belongs to several tactics lights up in each of
// their columns, which is what the matrix says about it.
//
// Three changes, all below. The matrix itself is untouched.
// ---------------------------------------------------------------------------


// === 1. ADD, immediately after the existing seriesKey() function ===========

/** Lowercase, collapse the whitespace, so "Scheduled Task/Job " matches. */
function normalise(text) {
  return String(text == null ? '' : text)
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Drop a leading MITRE id: T1567, T1567.002, TA0010, and the dash or colon
 * some sources put after it. "T1567 Exfiltration Over Web Service" becomes
 * "Exfiltration Over Web Service".
 */
function stripId(text) {
  return String(text == null ? '' : text)
    .replace(/^\s*TA?\d{3,4}(\.\d{1,3})?\s*[-:–]?\s*/i, '')
    .trim();
}

/**
 * One field holding several values. Commas, semicolons, pipes and newlines
 * separate them; a forward slash does not, because technique names contain
 * one - Scheduled Task/Job, SMB/Windows Admin Shares.
 */
function splitValues(text) {
  return String(text == null ? '' : text)
    .split(/[,;|\n\r]+/)
    .map(piece => piece.trim())
    .filter(Boolean);
}

/** normalised technique name -> every "Tactic / Technique" it appears under. */
const TECHNIQUE_INDEX = new Map();
/** normalised "tactic / technique" -> the canonical key. */
const PAIR_INDEX = new Map();

for (const column of matrix) {
  for (const technique of column.children) {
    const key = seriesKey(column.name, technique);

    const byName = normalise(technique);
    if (!TECHNIQUE_INDEX.has(byName)) {
      TECHNIQUE_INDEX.set(byName, []);
    }
    TECHNIQUE_INDEX.get(byName).push(key);

    PAIR_INDEX.set(normalise(key), key);
  }
}

/**
 * What the report says, mapped onto the matrix.
 *
 * Each series name is taken apart and every piece looked up: first as a
 * "Tactic / Technique" pair, then as a technique on its own. A piece that
 * matches nothing is ignored rather than guessed at - a technique the matrix
 * does not have has no cell to colour.
 */
function countsFromSeries(series) {
  const counts = new Map();
  if (!Array.isArray(series)) {
    return counts;
  }

  const add = (key, value) => {
    counts.set(key, (counts.get(key) || 0) + value);
  };

  for (const entry of series) {
    if (!entry) {
      continue;
    }
    const value = Number(entry.value) || 0;

    for (const piece of splitValues(entry.name)) {
      const cleaned = stripId(piece);
      if (!cleaned) {
        continue;
      }

      const pair = PAIR_INDEX.get(normalise(cleaned));
      if (pair) {
        add(pair, value);
        continue;
      }

      const keys = TECHNIQUE_INDEX.get(normalise(cleaned));
      if (keys) {
        for (const key of keys) {
          add(key, value);
        }
      }
    }
  }

  return counts;
}


// === 2. REPLACE the three reader methods at the bottom of the class ========
//
//     getMaxValue()  getValue(key)  doesKeyHaveValue(key)
//
// with these four. They read the counts worked out above rather than the
// series directly, and the counts are worked out once per report.

  /** The counts for the current report, recomputed when the report changes. */
  counts() {
    const series = this.report && this.report.data && this.report.data[0]
      ? this.report.data[0].series
      : null;

    if (this._countsFor !== series) {
      this._countsFor = series;
      this._counts = countsFromSeries(series);
    }
    return this._counts;
  }

  // Returns the max value in the grid
  getMaxValue() {
    let max = 0;
    for (const value of this.counts().values()) {
      if (value > max) {
        max = value;
      }
    }
    return max;
  }

  // Returns the value for the given item
  getValue(key) {
    return this.counts().get(key) || 0;
  }

  doesKeyHaveValue(key) {
    return this.counts().has(key);
  }


// === 3. OPTIONAL - bump the version so you can tell them apart ============
//
//   const VERSION = '2.1.0';   ->   const VERSION = '2.1.0-mitre-fields';


// === How to bind the report ==============================================
//
// Group the report on the TECHNIQUE field - mitre_techniques - and aggregate
// a count. The technique is what the grid's cells are; a tactic on its own
// has no cell, so a report grouped on mitre_tactic matches nothing and the
// grid stays dark. The tactic is worked out from the technique by the matrix.
//
// Tested against the shapes the field actually holds:
//
//   "T1567 Exfiltration Over Web Service, T1048 Exfiltration Over
//    Alternative Protocol"        -> both cells, under Exfiltration
//   "T1053 Scheduled Task/Job"    -> both Collection and Execution, because
//                                    the matrix lists it under each
//   "Collection / Data from Cloud Storage Object"
//                                 -> matched as a pair, so an existing
//                                    report in that form keeps working
//   "  t1567   exfiltration over WEB service "
//                                 -> matched; case and spacing do not count
//   "T9999 Something Invented"    -> no cell, left dark rather than guessed
//   "TA0010 Exfiltration"         -> a tactic alone, no cell. Group on the
//                                    technique field.
//
// The forward slash is deliberately not a separator: Scheduled Task/Job and
// SMB/Windows Admin Shares are single technique names.


// === 4. Optional chaining, if the editor rejects it =======================
//
// Two lines in render() use `?.`, which an older parser will not accept.
// They are the original widget's, not part of this change, but they stop
// the file loading where `?.` is unsupported.
//
//   const maxHeight = this.config?.maxHeight;
// becomes
//   const maxHeight = this.config && this.config.maxHeight;
//
//   const useOriginalControls = this.config?.originalControls !== false;
// becomes
//   const useOriginalControls = !(this.config && this.config.originalControls === false);
//
// The second is not a direct swap. `this.config?.originalControls !== false`
// is true when config is undefined, because undefined !== false - which is
// how the classic controls stay the default when nobody set a config. The
// rewrite keeps that; `this.config && this.config.originalControls !== false`
// would not, and would silently switch the legend on an unconfigured widget.
