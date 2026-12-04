"""SentinelOne unified alerts -> Swimlane 10.x case management records.

Two modes, set by DISCOVERY below.

  DISCOVERY = True   Calls the API, prints exactly what came back, and writes
                     nothing. Run this first: it answers "what data am I
                     actually getting" and prints the app's field names beside
                     the alert's keys so the mapping can be filled in from
                     evidence rather than guessed.

  DISCOVERY = False  Normal run: creates a record for a new alert, updates the
                     record for one already stored, and reports a count of
                     each at the end.

Inputs expected on the task
---------------------------
swimlane_user, swimlane_pwd, sentinelone_api_token   (required)
s1_console_url    e.g. "https://xyz.sentinelone.net"  (required)
app_name          overrides APP_NAME below           (optional)
lookback_hours    default 2                          (optional)
lookback_minutes  wins over lookback_hours when set   (optional)
                  Use it for a frequent poll: lookback_hours is a whole
                  number of hours, so the smallest window it can ask for
                  is an hour, re-fetched in full on every run.
page_size         default 100, max 1000              (optional)
max_pages         default 10, a stop on runaway paging (optional)
"""

import json
import numbers
import re
import time
from datetime import datetime, timedelta, timezone

import requests
from swimlane import Swimlane
from swimlane.core.search import EQ

# ======================================================================
# Settings
# ======================================================================

#: Print the running commentary, or say nothing.
#:
#: False is right for a scheduled task. A run every two minutes that talks
#: about every alert it saw buries the one run that went wrong, and nobody
#: reads the other seven hundred a day.
#:
#: What still prints with this False: the one line summary at the end, and
#: anything that actually failed. Those are the two things worth having in
#: a task's output.
#:
#: Set it True to get the commentary back. It is how every problem in this
#: script has been found so far, so it is switched off rather than deleted.
#: Which build of this script the task is actually running.
#:
#: Printed before anything else, and first thing in the output. Several
#: rounds of this work were spent on changes that could not have been
#: reached, because nothing in a result said which version produced it -
#: a task holds a COPY of this file, and a copy is only as new as the
#: last time somebody pasted it in.
#:
#: If a run's output does not start with this line, the task is running
#: an older copy and nothing changed here is in it.
#:
#: BUMP THIS ON EVERY CHANGE. It sat unchanged across four pushes
#: and said "timeout-clamp" for all of them, so the one thing it
#: exists to answer - is this the new code? - it could not answer.
SCRIPT_VERSION = "2026-12-04-k never-read-the-whole-app"
print("SentinelOne sync, build {}".format(SCRIPT_VERSION))

VERBOSE = False


def say(*args, **kwargs):
    """print(), unless the run is meant to be quiet."""
    if VERBOSE:
        print(*args, **kwargs)

#: True inspects and prints; False writes records. Start with True.
DISCOVERY = False

#: The Swimlane application alerts are stored in. Pass app_name as an input to
#: override it, so the same script can serve dev and prod without an edit.
APP_NAME = "Olin Case Management"

#: The field on the application holding the SentinelOne alert id. This is the
#: key the script de-duplicates on, so it must be unique per alert.
KEY_FIELD = "alert-id"

#: A multi-line field on the application to hold the whole alert, formatted.
#: Everything the API returned is stored, including the fields FIELD_MAP does
#: not break out, so nothing is lost even where no column exists for it.
#: Set to None to store nothing.
#:
#: Spelled as the application spells it - "sentineone", without the l. The
#: key has to match the field exactly or the text goes nowhere, quietly.
DETAILS_FIELD = ("sentineone-raw-data", "Sentineone Raw Data",
                 "sentinelone-raw-data", "SentinelOne Raw Data")

#: Round a stored timestamp down to the second.
#:
#: The console sends microseconds, Swimlane keeps them to the millisecond,
#: and a detection time reading 05:11:04.649000 is harder to read than one
#: reading 05:11:04 and no more use. Nothing here measures anything finer
#: than a minute.
#:
#: False keeps whatever the console sent.
DROP_MICROSECONDS = True

#: How a timestamp is written into a field that is not a date field.
#:
#: Swimlane renders a date field itself, so one of those is handed the
#: datetime and this is not used. A text field gets str(datetime)
#: otherwise, which carries the UTC offset - "2026-12-03 22:26:00+00:00" -
#: and that is both ugly in a case and unparseable by the button scripts,
#: which is why the arrival time they look for kept coming back empty.
TEXT_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

#: How to render it: "json" indented, "paths" as one a.b.c = value per line,
#: or "both" with the paths first and the JSON after.
DETAILS_FORMAT = "both"

#: Swimlane text fields have a size limit and a very long alert can exceed it.
#: The text is cut at this length with a line saying so, rather than the write
#: failing and losing the record.
DETAILS_MAX_CHARS = 120000

#: Alert key -> Swimlane field. The right side is either a display name, a
#: field key, or a tuple of candidates tried in order - the first one the
#: application actually has wins. Candidates exist because a field is
#: addressable by display name but is usually referred to by its key, and
#: getting it wrong writes nothing and raises nothing.
#:
#: An unmapped alert key is ignored rather than crashing the run. Discovery
#: prints both names for every field, which is what to fill this in from.
FIELD_MAP = {
    # A SentinelOne alert id is a UUID, so it needs a text field. offense-id
    # is a number field - this application was built around QRadar, whose
    # offence ids are integers - and Swimlane refuses the SEARCH on a number
    # field given a UUID, not just the write, so every alert failed before
    # anything reached the record. KEY_FIELD above names this same field.
    "id": ("alert-id", "Alert-ID", "Alert ID"),
    "name": "description",
    "description": "Alert Description",
    "status": ("record-status",),
    "severity": ("offense-severity-tag",),
    "classification": ("alert-classification", "Alert Classification"),

    "confidenceLevel": ("confidence-level", "Confidence Level"),
    # The application's External ID field is keyed uid, so uid is tried
    # first; the display name and the other spellings stay as fallbacks so
    # the same script still works against an app that was not renamed.
    "externalId": ("uid", "external-id", "External ID", "externalId"),
    # The numeric code behind the state. The raw record carries status_code
    # on some alerts, state_id on all of them (New is 1), and status_id,
    # which is the result of the detection rather than the workflow - so
    # that one is last.
    "statusCode": ("status-code", "status_code", "Status Code"),
    "attackSurfaces": "Attack Surfaces",
    "dataSources": "Data Sources",
    "detectedAt": "Detected At",
    "createdAt": "Created At",
    "updatedAt": "Updated At",
    "fileName": "File Name",
    "fileHash": "File Hash",
    "filePath": "File Path",
    "ticketId": "Ticket ID",
    # Commented out in the original because a null timestamp crashed the run.
    # to_datetime() returns None for those now, so they can come back.
    "firstSeenAt": "First Seen At",
    "lastSeenAt": "Last Seen At",
    "noteExists": "Note Exists",
    "detectionProduct": "Detection Product",
    "detectionVendor": "Detection Vendor",

    # Who the console has the alert assigned to. assignee is a nested object,
    # so these come from flatten rather than from the top level - the email is
    # under assignee.email, not an assigneeEmail field on the alert.
    "assigneeEmail": ("na.offense-assigned-to", "Offense Assigned To",
                      "offense-assigned-to"),
    # Not mapped. usergroups is a Swimlane Users & Groups field and it
    # takes a user record, not a name: handed the console's "Jane Smith"
    # it keeps nothing, with no error. The buttons write it properly,
    # because a press knows which Swimlane user pressed it; a sync has
    # only a name from SentinelOne and no way to turn it into a user.
    # The address still goes to na.offense-assigned-to below.
    # "assigneeName": ("usergroups",),
    "assigneeId": ("Offense Assigned To",),
    "assetId": ("Asset ID",),
    "assetName": ("Asset Name",),
    "assetCategory": ("Asset Category",),
    "assetType": ("Asset Type",),
    "assetOsType": ("Asset Os Type",),
    "assetStatus": ("Asset Status",),
    "assetSubcategory": ("Asset Subcategory", "asset-subcategory"),
    "assetOsVersion": ("Asset Os Version",),
    "assetLastUser": ("Asset Last User",),
    "assetTags": ("Asset Tags",),
    "assetIpV4": ("Asset Ip V4",),
    "assetIpV6": ("Asset Ip V6",),
    "assetDomain": ("Asset Domain",),
    "assetOsName": ("Asset Os Name", "Asset OS Name", "asset-os-name"),
    "assetOsRevision": ("Asset Os Revision", "asset-os-revision"),
    "assetPolicy": ("Asset Policy", "asset-policy"),
    "assetConsoleIp": ("Asset Console Ip", "asset-console-ip"),
    # The nearest thing this alert has to an indicator: one line of prose
    # naming the behaviour that fired. The Indicators tab in the console is
    # not on this API, so this is what stands in for it.
    "primaryIndicatorType": ("Primary Indicator Type",
                             "primary-indicator-type", "Indicator"),
    "labels": ("Labels", "labels"),

    # Clock fields. The two timestamps go in as datetimes; the durations are
    # numbers in DURATION_UNIT.
    # detection-time, the text field added for this. Not detect-time, which
    # is a different field: it has Automatic Date Difference ticked, so
    # Swimlane computes it and discards anything written to it, and it
    # cannot be changed because other sources depend on it. It is left out
    # of the candidates entirely rather than kept as a fallback - falling
    # back to a field that silently keeps nothing is not a fallback.
    "detectionTime": ("detection-time", "Detection Time", "Detection-Time"),
    "openedTime": ("Opened Time", "opened-time"),
    "resolvedTime": ("Resolved Time", "resolved-time"),
    "timeToDetect": ("Time To Detect", "time-to-detect"),
    "timeToRespond": ("Time To Respond", "time-to-respond"),
    "timeToResolve": ("Time To Resolve", "time-to-resolve"),
    "slaRespondMinutes": ("SLA Time Respond", "sla-time-respond"),
    "slaResolveMinutes": ("SLA Time Resolve", "sla-time-resolve"),
    "sevTag": ("Sev Tag", "sev-tag"),
    "rbpMax": ("rbp-max",),
    # MITRE ATT&CK, as the console's Raw Data tab shows it. Three shapes so a
    # tenant can use whichever it has: the two lists separately, or one line.
    "mitreTactics": ("Mitre Tactic",),
    "mitreTechniques": ("Mitre Techniques",),

    # The console's severity again, for a dropdown rather than a text field.
    # Three fields carry the same fact in different shapes: severity as the
    # console sends it, sevTag and severityDropdown as options. They are kept
    # separate because a text field and a dropdown want different spellings,
    # and a tenant may have any one of the three.
    "severityDropdown": ("severity-dropdown", "Severity Dropdown",
                         "Severity DropDown"),
    "tiTag": ("Ti Tag", "TI Tag", "ti-tag"),
    "tiType": ("Ti Type", "TI Type", "ti-type"),

    # Verdict and outcome, which drive the tags above and are worth storing
    # in their own right.
    "result": ("Result", "result"),
    "analystVerdict": ("threat-detections",),
}

if DETAILS_FIELD:
    # Keyed on a name no SentinelOne field uses, so it cannot collide with one.
    FIELD_MAP["_details"] = DETAILS_FIELD

#: Sent to SentinelOne so informational alerts are never fetched at all - no
#: bandwidth, no page spent on them, no record. The operator name has to match
#: your console's FilterInput; discovery prints what it accepts, and the three
#: shapes below are the usual ones. Set to None to filter client-side only.
#:
#:   {"fieldId": "severity", "stringNotIn": {"values": ["INFO"]}}
#:   {"fieldId": "severity", "stringNotEqual": {"value": "INFO"}}
#:   {"fieldId": "severity", "stringIn": {"values": ["LOW","MEDIUM","HIGH","CRITICAL"]}}
#:
#: A rejected filter is detected on the first call and dropped, so a wrong
#: guess costs one retry rather than the run - EXCLUDE_SEVERITIES below still
#: catches the alerts either way.
#:
#: stringEqual is the shape this console is known to accept; it is what the
#: HIGH-only filter used. An exclusion needs a different operator, and which
#: one this console has is not yet known - so the guess below falls back
#: cleanly and the client-side exclusion does the work regardless.
SEVERITY_FILTER = {"fieldId": "severity", "stringNotEqual": {"value": "INFO"}}

#: Fetch one named alert and nothing else. Put the alert id here, or pass it
#: as the alert_id input, which takes precedence and needs no edit to run.
#:
#: This is a different question from "the alerts in the last two hours", so it
#: does not simply add a filter to that one - it replaces it:
#:
#:   - the time window is dropped. An alert you name by id is usually one you
#:     are looking at in the console, and it is as likely as not to be older
#:     than lookback_hours; a window would quietly return nothing.
#:   - the severity filter is dropped, server-side and client-side both.
#:     Asking for one alert and being handed nothing because it happens to be
#:     INFO is not a useful answer.
#:   - one page of one alert is fetched.
#:
#: If the console will not filter on id - not every FilterInput exposes it -
#: the window is fetched instead and the alert picked out on this side, which
#: works only if it falls inside lookback_hours. The run says which happened.
ONLY_ALERT_ID = ""

#: The FilterInput field that holds the alert id. Discovery prints the list
#: FilterInput accepts; "id" is the usual name.
ALERT_ID_FILTER_FIELD = "id"

#: Keep ONLY these severities, matched case-insensitively. An allow-list,
#: because a severity the console adds later slips through a deny-list.
#: Empty, as here, falls back to EXCLUDE_SEVERITIES.
#:
#: To go back to high only:  ONLY_SEVERITIES = {"high"}
#: High and above:           ONLY_SEVERITIES = {"high", "critical"}
ONLY_SEVERITIES = set()

#: Severities to drop, used only when ONLY_SEVERITIES is empty. Informational
#: alerts are the bulk of most consoles and each one stored is a Record Create
#: Event, so excluding them is the cheapest filter there is.
EXCLUDE_SEVERITIES = {"info", "informational"}

#: Statuses to drop, same treatment. Empty by default.
EXCLUDE_STATUSES = set()

#: Print the first response body exactly as SentinelOne sent it, before any
#: parsing or flattening. This is the only view that shows what the API really
#: returned rather than what this script made of it.
RAW_RESPONSE = False

#: How much of a raw dump to print. The task log truncates eventually; raise
#: this if an alert is cut off mid-object.
RAW_CHARS = 120000

#: How many "a.b.c = value" lines to print from the response. One alert with
#: every nested object expanded runs to a few hundred.
RAW_LINES = 3000

#: SLA targets in minutes, by severity, lowercased. These are policy: nothing
#: in a SentinelOne alert says what your targets are, so they are declared
#: here and the clock is measured against them.
SLA_MINUTES = {
    "critical": {"respond": 15, "resolve": 240},
    "high": {"respond": 30, "resolve": 480},
    "medium": {"respond": 120, "resolve": 1440},
    "low": {"respond": 480, "resolve": 4320},
    "info": {"respond": None, "resolve": None},
}

#: severity -> Sev Tag. This is a SELECTION field on the application, and a
#: selection field ignores anything that is not already one of its options -
#: no error, no value. So these must match the dropdown's entries exactly,
#: including their casing. The ones below mirror what the field displays;
#: change them if your options are named differently.
SEVERITY_TAGS = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info",
}

#: severity -> rbp-max, the numeric weight of the severity. This is the field
#: a dashboard sums or averages, so the scale matters more than the numbers:
#:
#:   - 0 to 100, because an average over a mixed queue reads directly as a
#:     percentage of worst case, and there is room between bands to insert one
#:     later without renumbering.
#:   - info is 0, not 1. An informational alert carries no risk, and a nonzero
#:     floor means a quiet day of nothing but info still shows a score.
#:   - the gaps widen towards the top rather than being evenly spaced, so one
#:     critical outweighs two mediums in a sum. Evenly spaced weights make a
#:     queue of mediums look like an emergency.
#:
#: For a 0-10 scale instead, use {critical: 10, high: 7, medium: 4, low: 1,
#: info: 0}; nothing else needs changing. A severity not listed here leaves
#: the field empty rather than scoring 0, so an unrecognised severity is
#: visible as a gap instead of looking like a harmless alert.
SEVERITY_WEIGHTS = {
    "critical": 100,
    "high": 70,
    "medium": 40,
    "low": 10,
    "info": 0,
    "informational": 0,
}

#: SentinelOne's verdict -> ti-tag, also a selection field. result is BENIGN
#: on a resolved false positive; analystVerdict carries the analyst's own call
#: where one was made, and is preferred when both exist.
TI_TAGS = {
    "benign": "Benign",
    "false_positive": "Benign",
    "suspicious": "Suspicious",
    "true_positive": "Malicious",
    "malicious": "Malicious",
    "undefined": None,
}

#: ti-type is the source this record came from - constant for every alert this
#: script writes. Set to None to leave the field alone.
TI_TYPE = "SentinelOne SIEM"

#: Values for SELECTION fields, which ignore anything that is not already one
#: of their options - no error, no value. Keyed by the flattened alert key,
#: then by the console's value lowercased, giving the option to write.
#:
#: A value not listed here is passed through unchanged, so an unexpected status
#: either matches an option or shows up in the "stored nothing" report rather
#: than disappearing. Add a dropdown by adding its key: nothing else changes.
SELECTION_VALUES = {
    # record-status on Olin offers exactly: New, Investigate, On Hold,
    # Re-Investigate, Auto Closed, Bulk Closed, Auto On Hold, Closed.
    #
    # There is no In Progress, which is what this used to map onto. A
    # selection field keeps nothing for an option it does not have, so
    # every alert the console reported as IN_PROGRESS was landing with an
    # empty status and the write looked like it had worked.
    #
    # Most of that list is Olin's own - Investigate and Re-Investigate are
    # what the buttons set, Auto and Bulk are other workflows - and the
    # console knows about none of it. Only what SentinelOne actually
    # reports is mapped. RESOLVED and MITIGATED both mean the console is
    # finished, which is Closed here.
    "status": {
        "new": "New",
        "unresolved": "New",
        "in_progress": "Investigate",
        "inprogress": "Investigate",
        "resolved": "Closed",
        "closed": "Closed",
        "mitigated": "Closed",
    },
    "analystVerdict": {
        "undefined": None,
        "true_positive": "True Positive",
        "false_positive": "False Positive",
        "suspicious": "Suspicious",
        "benign": "Benign",
    },
    "classification": {
        "unknown": None,
        "manual": "Manual",
        "malware": "Malware",
        "ransomware": "Ransomware",
        "pua": "PUA",
    },
    "confidenceLevel": {
        "suspicious": "Suspicious",
        "malicious": "Malicious",
    },
    # UNMITIGATED is what a live alert actually carries, and the table had no
    # entry for it; Unmitigated is matched by spelling where the dropdown has
    # it, and these remain for the values that are decisions.
    "result": {
        "benign": "Benign",
        "malicious": "Malicious",
        "mitigated": "Mitigated",
        "unmitigated": "Unmitigated",
        "not_mitigated": "Unmitigated",
        "undefined": None,
    },
    # Critical, High, Medium and Low differ from the console's CRITICAL, HIGH,
    # MEDIUM and LOW only in spelling, so they are matched against the
    # dropdown's own options and need no entries here. INFO is a different
    # word from Informational, which no amount of normalising will bridge, so
    # it is the one entry this dropdown needs.
    "severityDropdown": {
        "info": "Informational",
        "informational": "Informational",
    },
}

#: Source values seen that SELECTION_VALUES does not name, reported once at
#: the end so the dropdown can be extended rather than quietly missing them.
UNMAPPED_SELECTIONS = {}

#: When a field's options cannot be read from the application, a dropdown
#: value has to be guessed at. SCREAMING_SNAKE is how SentinelOne writes
#: these and is almost never how a Swimlane dropdown displays them, so the
#: console's value is retitled - CRITICAL becomes Critical, IN_PROGRESS
#: becomes In Progress - rather than being sent as it arrived. It is a guess,
#: so it is reported, and it is only ever used where nothing better exists:
#: a field whose options were read is matched against them instead.
#:
#: Set False to send the console's wording unchanged.
TITLE_CASE_UNKNOWN_OPTIONS = True

#: field -> "console value -> guess", for each value retitled this way.
RETITLED = {}

#: alert key -> the option to use when nothing else matches, including when
#: the alert carries no value at all. This is for a dropdown that has an
#: option for exactly that case: a severity dropdown offering Unknown means an
#: unplaceable severity belongs in Unknown, not in an empty field, because an
#: empty dropdown disappears from a report's grouping while Unknown is a row
#: that can be seen and chased.
#:
#: Used only after the table and the spelling match have both failed, and only
#: when the fallback is itself one of the field's options. Every use is
#: reported, so a severity the console started sending is still visible rather
#: than being quietly swept into Unknown.
SELECTION_FALLBACK = {
    "severityDropdown": "Unknown",
}

#: field -> "value -> fallback" for each use of SELECTION_FALLBACK.
FELL_BACK = {}

#: Alert keys whose field is cleared when the console sends nothing, rather
#: than keeping what it last held. Everywhere else an empty value means "no
#: news, leave the field alone", which is right for a timestamp or a hash: it
#: never changes once set. An assignee does change. An alert handed back to
#: the queue arrives with assignee null, and a field that only ever gets
#: written would go on naming the previous owner - so the stale value is worse
#: than an empty one, and work gets sent to someone who no longer has it.
#:
#: Only applied to a record that already exists; a new record simply has
#: nothing to clear. Remove a key to have that field keep its last value.
CLEAR_WHEN_EMPTY = {"assigneeEmail", "assigneeId"}

#: Dropdown options that belong to the analyst, not to SentinelOne. A record
#: already showing one of these keeps it: the console knows nothing about On
#: Hold and would otherwise push the record back to New on the next sync,
#: undoing the triage every ten minutes. Keyed by alert key -> options.
ANALYST_OWNED = {
    # Every state on record-status that Olin sets and SentinelOne cannot
    # report. New and Closed are the only two the console also has an
    # opinion about; everything else here would be pushed back to New on
    # the next sync if it were not listed.
    "status": {"on hold", "auto on hold", "investigate", "re-investigate",
               "auto closed", "bulk closed"},
}

#: Stamp a response time when a sync first sees an alert that has been acted
#: on, having previously seen it untouched.
#:
#: SentinelOne records that an analyst acted - analystVerdict leaves UNDEFINED,
#: status leaves NEW, a note appears - but never when. The only honest reading
#: available here is "between the previous sync and this one", so the figure is
#: accurate to the interval this script runs on: hourly runs give hourly
#: resolution. A tighter number has to come from the Swimlane record's own
#: status change, or from the first note's timestamp via the notes API.
#:
#: Nothing is stamped for an alert that already shows a response the first
#: time it is seen: the response happened before this script was watching, and
#: an invented duration is worse than an empty field.
DETECT_RESPONSE_ON_SYNC = True

#: What a run does with an alert whose record is already in Swimlane.
#:
#: False leaves it entirely alone. This is the setting a frequent poll
#: wants. SentinelOne's alert status cannot be written back from here - the
#: console was exhaustively proved to refuse it - so the console's view of
#: an alert never changes, and every run brings back the same values the
#: first run brought. Laying them over the record again undoes the triage:
#: Alert Status goes back to New over the analyst's In Progress, Offense
#: Assigned To is cleared outright because the console has no assignee to
#: send, and Time To Respond is overwritten with a figure measured between
#: syncs rather than the one the claim measured. At a two minute interval
#: that happens thirty times an hour.
#:
#: True refreshes an existing record from the console on every run, which
#: is right only where nobody works the records in Swimlane.
#:
#: Either way a record is still created for an alert that has none, and the
#: match is on Alert ID, so nothing is fetched twice and nothing duplicates.
#:
#: False, and set so deliberately. The console does not revise an alert
#: after it raises it - the fields it sends on the thirtieth pull are the
#: fields it sent on the first - so refreshing a record cannot bring
#: anything new, and can only put the original values back over whatever
#: has happened to the case since. On a two minute schedule that is thirty
#: chances an hour to undo an analyst's work, in exchange for nothing.
#:
#: What this gives up: an alert whose status or verdict really does move
#: on the console will not follow here. If that starts to matter, the
#: answer is to refresh the few fields the console owns rather than all of
#: them, not to turn this back on.
#:
#: A record with no record is still created, every run. This only decides
#: what happens to an alert that already has one: it is left exactly as it
#: is, and counted as "already stored".
UPDATE_EXISTING = False

#: Does a backfill refresh the records it finds already stored?
#:
#: False, and for a reason the timings made plain. A backfill re-walks
#: windows a previous run already covered - that is what makes it
#: resumable - so most of what it fetches is already in Swimlane. With
#: UPDATE_EXISTING True each of those costs a search and a save, about a
#: second and a half, and a run's whole budget goes on rewriting records
#: that are already right while the alerts that have no record at all
#: wait behind them.
#:
#: False, a stored alert costs nothing at all: the bulk set below answers
#: from memory, with no round trip. The backfill then reaches new ground
#: at the speed of the console rather than the speed of Swimlane.
#:
#: This does not touch the live poll. A run with no slice_minutes keeps
#: whatever UPDATE_EXISTING says.
BACKFILL_REFRESHES_EXISTING = False

#: Alerts asked of the console per page while backfilling.
#:
#: A backfill's windows are chosen to hold a few hundred alerts, and at
#: 100 a page that is three or four round trips before a single record is
#: written - twelve seconds of a twenty second budget, measured. One page
#: is one round trip. The live poll keeps the page_size input, whose
#: windows are small enough that the difference does not arise.
BACKFILL_PAGE_SIZE = 1000

#: Fields set to the same value on every record this sync creates,
#: regardless of what the alert says. field -> value, where the field is a
#: display name, a key, or a tuple of candidates like FIELD_MAP's.
#:
#: What this is for: a record created by a script takes the application's
#: default for anything nobody fills in, and a layout condition reading
#: that field then decides what the analyst sees. A tab present in the
#: designer and absent on the record is usually this - the record landed
#: on a Case Type the tab is not shown for.
#:
#: A selection field is checked against its options exactly as any other
#: value is, so a value its dropdown does not have is held back and
#: reported rather than silently stored as nothing.
#:
#: platform-breakup says which platform the record came from, and every
#: record this script creates came from SentinelOne. Nothing in the alert
#: carries it, because the console has no reason to name itself.
CONSTANT_FIELDS = {
    ("platform-breakup", "Platform Breakup", "Platform-Breakup"):
        "SentinelOne",
}

#: Fill a constant on a record that already exists and has none.
#:
#: UPDATE_EXISTING False leaves an existing record completely alone, which
#: is right for everything the console sends - it would undo the analyst's
#: triage. A constant is different: it says where the record came from,
#: the console has no opinion about it, and a record created before the
#: constant existed simply has a blank where the answer belongs.
#:
#: Only a blank is ever filled. A field that already holds something is
#: left exactly as it is, so this cannot overwrite anybody's work, which
#: is the whole reason an existing record is otherwise untouched.
BACKFILL_CONSTANTS = True

#: Seconds any one Swimlane call may take.
#:
#: The SDK's own default is 60, which is a long time to find out a call is
#: not coming back, and it applies to every call the sync makes.
SWIMLANE_TIMEOUT = 15

#: Seconds any one SentinelOne call may take.
#:
#: Was hard-coded at 60. One introspection call could therefore sit for
#: longer than the whole task is allowed, which is how a run reaches its
#: limit having done nothing and reported nothing.
S1_TIMEOUT = 15

#: Where each stage of a run spent its time, printed at the end whether or
#: not VERBOSE is on. A run that is too slow and does not say where the time
#: went can only be guessed at, and guessing has cost enough already.
STAGES = []

#: The stage running right now, so a run that never finishes can still say
#: what it was doing when the time ran out.
NOW_DOING = ["starting"]


def step(label, since=None):
    """Close the stage that was running, and name the one starting now."""
    now = time.time()
    if since is not None and NOW_DOING[0]:
        STAGES.append((NOW_DOING[0], now - since))
    NOW_DOING[0] = label
    return now


#: Seconds the whole run may take before it gives up and reports.
#:
#: RUN_BUDGET_SECONDS below bounds the writing loop only. Everything before
#: it - connecting, fetching the application, building the query,
#: introspecting the schema, fetching the alerts - was unbounded, so a run
#: that hung there was killed by Swimlane and returned nothing at all: no
#: summary, no stage timings, no message. Three timeouts have been reported
#: that way and none of them said where the time went.
#:
#: main() runs on a thread now and this is how long it is given. When it
#: runs out the task comes back anyway, with the stages it completed and
#: the name of the one it was in the middle of. Set it under whatever
#: Swimlane allows the task.
#:
#: 45, not 240. A deadline only helps if it fires before the platform's
#: own: Swimlane killed the task first, so the report this exists to
#: produce never got out and three more timeouts said nothing. Better a
#: run that stops early and names the stage than one that is killed
#: having named nothing. Raise it once the slow stage is known and fixed.
#:
#: 12, not 30, and lower than the sibling script uses, because this task
#: is killed before 30: a single alert_id - one filtered query and one
#: record search, the cheapest run there is - came back as Swimlane's own
#: Timeout Error with no report at all, which can only happen if the
#: platform's limit on this task is under 30 seconds. Whatever is slow
#: here is still unnamed, and it cannot be named until this fires first.
#: Raise it once the stage timings say where the time goes.
#: 6, lower again, and the aim is not to finish - it is to come back at
#: all. Swimlane has killed this task at 240, 45, 30 and 12 seconds
#: without the report ever reaching anybody, so whatever its limit is,
#: it is under all of those. A run that stops at 6 seconds and names the
#: stage it was in is worth more right now than one that might have
#: finished.
TASK_DEADLINE = 6


#: Walk a long window in slices of this many minutes, one fetch each.
#:
#: 0 fetches the whole window in one go, which is what a two minute poll
#: wants. A backfill does not: two days is one enormous fetch, one
#: enormous page walk, and a task killed partway with nothing to show.
#: 100 slices it into pieces small enough that each finishes.
#:
#: Slices are walked oldest first, so a run that stops partway has done a
#: contiguous stretch and the rest is one date forward - not a scattering.
SLICE_MINUTES = 0

#: Start the walk here instead of at the beginning of the window.
#:
#: A run that runs out of time prints the boundary it reached. Pass that
#: back as resume_from and the next run carries on from it. No state is
#: kept anywhere: the boundary is the state, and it is in the output.
#: Given as an input, not edited here.
RESUME_FROM = ""

#: Which node selection to try first.
#:
#: "static"     STATIC_QUERY_FIELDS, and introspect only if the console
#:              rejects it.
#: "introspect" build from the schema on every run.
#:
#: Static first, because introspection is the one cost this sync pays on
#: every run that has nothing to do with how much work the run has: four
#: calls at AUTO_QUERY_DEPTH 4, falling back through 3, 2 and 1 if the
#: console refuses, before a single alert is fetched. The counting task
#: next to this one asks the same console for the same window with a
#: fixed query and comes back in seconds, which is the measurement that
#: settled it.
#:
#: Nothing is lost by trying. A static field the console does not have is
#: named in the error, the schema is introspected, and the run carries on
#: - one wasted round trip rather than a run that never starts.
QUERY_FIRST = "static"


#: Create new records this many at a time, in one request each.
#:
#: 0 creates them one by one, which is what this did: one HTTP round trip
#: per alert, measured at twenty alerts in thirty-five seconds. A backfill
#: of a few thousand at that rate is dozens of runs.
#:
#: bulk_create sends a batch in one request. The SDK says two things about
#: it that shape the code below: it does not return the records it made,
#: so a created record cannot be read back and verified, and a validation
#: failure anywhere in a batch aborts the whole batch - none of them are
#: created. So a batch that fails is retried one at a time, which finds
#: the offending alert, names it, and stores the rest.
#:
#: Only creates are batched. An update has to read the record first and
#: is left alone.
BULK_CREATE = 50

#: New records waiting to be written, and the ids they carry.
PENDING = []
PENDING_IDS = []

#: Count, do not write.
#:
#: Answers one question: of the alerts SentinelOne has in this window, how
#: many are in Swimlane, and where did the rest go. Nothing is created,
#: nothing is updated.
#:
#: Three things make the two numbers differ, and the report names all
#: three rather than leaving them to be guessed at:
#:
#:   - severity. The console counts INFO alerts; this sync drops them,
#:     server-side and again here. That alone can be most of a day.
#:   - the clock field. The console's list is filtered on Reported Time.
#:     This sync windows on createdAt. An alert can be inside one window
#:     and outside the other.
#:   - alerts stored before the window, or missed and never backfilled.
#:
#: To compare like with like against a console list that includes INFO,
#: set EXCLUDE_SEVERITIES to an empty set and SEVERITY_FILTER to None for
#: the run.
RECONCILE = False

#: Stop writing after this many seconds and come back with what was done.
#: 0 means no limit.
#:
#: Updating an existing record costs a save, which is a round trip each, so
#: a wide window over an application that has not been swept yet is hundreds
#: of them. Swimlane kills a task that overruns, and a killed task returns
#: nothing: no summary, no count, no idea how far it got.
#:
#: Stopping on purpose is better. The records written before the stop are
#: saved, and the run says how many alerts are left. Running it again
#: continues from there - not by remembering anything, but because a record
#: already brought up to date now matches what the sync would write, comes
#: back "unchanged", and costs no save. So each run spends its whole budget
#: on records that still need one, and repeated runs converge.
#:
#: Set it comfortably under whatever Swimlane allows the task.
RUN_BUDGET_SECONDS = 240

#: Stop after this many records are written, whatever the clock says.
#: 0 means no limit. A blunter version of the budget above, for a tenant
#: whose saves are slow enough that a count is easier to reason about.
MAX_WRITES_PER_RUN = 0
#: The writing budget has to end before the task does, or it never gets to
#: stop cleanly: the hard deadline fires first, the run is cut off mid
#: slice, and the one thing the next run needs - the boundary to resume
#: from - is never printed. Which is exactly what happened: 158 records
#: created, 45 seconds gone, and no way to carry on but start again.
#:
#: So the two are not independent. The budget is brought under the
#: deadline with room to finish the slice it is in and report.
#:
#: Done in a function because TASK_DEADLINE can still change: the
#: task_seconds input is read further down, long after this line, and the
#: budget has to be worked out again from the configured value rather
#: than from whatever this first pass clamped it to.
#: All the fetching together, in seconds. Set by _clamp_budget below.
FETCH_BUDGET_SECONDS = 5

_RUN_BUDGET_CONFIGURED = RUN_BUDGET_SECONDS
_SWIMLANE_TIMEOUT_CONFIGURED = SWIMLANE_TIMEOUT
_S1_TIMEOUT_CONFIGURED = S1_TIMEOUT


def _clamp_budget():
    """Bring the writing budget, and every HTTP call, under the deadline."""
    global RUN_BUDGET_SECONDS, SWIMLANE_TIMEOUT, S1_TIMEOUT
    RUN_BUDGET_SECONDS = _RUN_BUDGET_CONFIGURED
    SWIMLANE_TIMEOUT = _SWIMLANE_TIMEOUT_CONFIGURED
    S1_TIMEOUT = _S1_TIMEOUT_CONFIGURED
    if not TASK_DEADLINE:
        return
    if (not RUN_BUDGET_SECONDS
            or RUN_BUDGET_SECONDS >= TASK_DEADLINE - 5):
        RUN_BUDGET_SECONDS = max(5, TASK_DEADLINE - 10)

    # And now the part that was missing, which is why no timeout in this
    # whole exercise ever produced a report.
    #
    # The deadline runs main() on a thread and gives up waiting after
    # TASK_DEADLINE seconds. Giving up waiting is not the same as
    # stopping it: the thread is still inside requests, holding the task
    # open, and the platform kills the lot before the report it printed
    # reaches anybody. A deadline of 12 against a call allowed 15 could
    # never win - and with max_pages at 10, a run could sit in hung calls
    # for well over two minutes.
    #
    # So one call gets at most a third of the deadline. Two can fail and
    # the run still has time to come back and say which.
    # How long all the fetching together may take. Capping one call is
    # not enough when a run can make a hundred of them: the paging loop
    # and the raw-record loop are both "as many calls as there are",
    # and neither had any bound but a count.
    global FETCH_BUDGET_SECONDS
    FETCH_BUDGET_SECONDS = max(2, TASK_DEADLINE // 2)
    # A third of the DEADLINE was not enough, because what the write loop
    # spends is the BUDGET, and placing one alert is two calls - a search
    # for the record and a save of it. At a 30s deadline that was a 10s
    # cap, so one alert could cost 20s, which is the whole 20s budget.
    # The loop's "is there room for another" guard cannot help there: the
    # overrun is inside a single alert, not between two.
    #
    # A third of the budget instead. Two calls then fit in two thirds of
    # it, leaving the guard something to decide with.
    cap = max(2, min(int(TASK_DEADLINE // 3),
                     int((RUN_BUDGET_SECONDS or TASK_DEADLINE) // 3)))
    if SWIMLANE_TIMEOUT > cap or S1_TIMEOUT > cap:
        print("one HTTP call may take {}s, under the {}s deadline - a call "
              "allowed longer than the deadline cannot be reported on"
              .format(cap, TASK_DEADLINE))
    SWIMLANE_TIMEOUT = min(SWIMLANE_TIMEOUT, cap)
    S1_TIMEOUT = min(S1_TIMEOUT, cap)


_clamp_budget()

#: How many alerts the write loop has placed, for the deadline to report.
#: Zero means it never got into the loop at all - which is a different
#: fault from a loop that is running slowly, and the two were
#: indistinguishable in every timeout so far.
PLACED_SO_FAR = [0]

#: Where the backfill had got to, for the deadline to report if it fires
#: anyway. The slice loop runs on the worker thread and the deadline on
#: the main one, so the boundary has to be somewhere both can see.
RESUME_AT = [None]


#: How the "is this alert already stored" question is asked.
#:
#: "bulk" reads the Alert IDs already on the application once, at the start
#: of the run, and answers from that set. One search, one column, a
#: thousand records a page.
#:
#: "each" asks Swimlane once per alert, which is what this did before. On a
#: fifteen minute window that is a handful of searches and costs nothing. On
#: a twenty-four hour sweep it is one Swimlane round trip for every alert in
#: the day, serially, and that is what runs out of time - not SentinelOne,
#: which hands over a thousand alerts in one request.
#:
#: With UPDATE_EXISTING False the bulk set answers completely and no
#: per-alert search is made at all. With it True the set still saves the
#: search for every alert that turns out to be new.
EXISTING_CHECK = "auto"

#: Below this many alerts in a run, one search per alert is cheaper than
#: the bulk read, so "auto" asks per alert.
#:
#: The bulk read is one request per thousand records ON THE APPLICATION,
#: not per alert in the window, so its cost has nothing to do with how
#: much work this run has to do. Fetching a hundred thousand stored ids to
#: place three alerts is the slower way round, and fetching them to place
#: one - which is what a single alert_id run does - is absurd.
BULK_MIN_ALERTS = 25

#: Stop the bulk read above this many records and use per-alert searches
#: instead.
#:
#: A capped read is a set with holes in it, and a hole means an alert whose
#: record exists is not found and a second record is created for it. So a
#: truncated set is thrown away rather than used, and the run says so.
BULK_MAX_RECORDS = 50000

#: Fields this application stores as numbers, by name and by key. Filled
#: once per run; empty where the definitions could not be read, and then
#: nothing is checked and the SDK's own error stands.
NUMERIC_FIELDS = set()
DATE_FIELDS = set()

#: field -> the value refused for it, for the report at the end.
TYPE_REFUSED = {}

#: Fields Swimlane works out for itself, by name and by key. Filled once
#: per run from the application.
#:
#: A field marked Calculated, or a date field with Automatic Date
#: Difference, is owned by Swimlane: it computes the value from other
#: fields and discards anything written to it. Writing to one is not an
#: error - it simply does nothing, which is the worst shape a failure can
#: take, and it is indistinguishable from a mapping that is wrong.
CALCULATED_FIELDS = set()

#: The calculated fields a run actually had a value for, for the report.
SKIPPED_CALCULATED = set()

#: field -> why the record would not take it. Collected rather than printed
#: where it happens, because it happens once per alert and the answer is
#: the same every time.
#:
#: Always reported. This used to go through say(), which meant that once
#: the script was made quiet a field refusing its value said nothing at
#: all: the record simply had a blank in it and the run looked clean. That
#: is the exact failure this script exists to make visible.
WRITE_REFUSED = {}

#: Alert IDs already on the application, filled once per run when
#: EXISTING_CHECK is "bulk". Added to as records are created, so an alert
#: appearing twice in one window is not created twice.
KNOWN_IDS = None

#: Values meaning "nobody has acted yet". Anything else counts as a response.
UNTOUCHED_VERDICTS = {"undefined", "", "none"}
UNTOUCHED_STATUSES = {"new", "", "none"}

#: How a duration is written: "minutes", "seconds" or "milliseconds".
#: A Swimlane time-span field stores milliseconds; a numeric or text field is
#: easier to read in minutes. Match this to the field type you created - a
#: time-span field handed 0.51 rounds it to nothing and shows blank.
DURATION_UNIT = "minutes"

#: (start, end) for time to detect. firstSeenAt is when the activity began and
#: detectedAt is when it was caught, which is the usual definition - but
#: firstSeenAt is null on a good share of alerts, and the gap is then
#: unmeasurable rather than zero.
#:
#: ("detectedAt", "createdAt") measures console ingest lag instead: always
#: available, but a different thing. Choose deliberately.
TIME_TO_DETECT_FROM = ("firstSeenAt", "detectedAt")

#: (start, end) for time to respond, or None to leave it empty.
#:
#: There is no analyst-action timestamp in an alert. analystVerdict moves from
#: UNDEFINED without recording when, so the honest answer is None and the gap
#: has to be measured from the Swimlane record's own state changes instead.
#:
#: ("createdAt", "updatedAt") is available and tempting, and on a resolved
#: alert updatedAt lands a second before resolvedAt - it tracks the last edit
#: of any kind, automated ones included, so it measures time to resolve with
#: extra steps rather than time to respond.
TIME_TO_RESPOND_FROM = None

#: Where a value really lives when the obvious key is null. The first entry
#: that holds something wins, so the mapped field gets the value wherever the
#: console happens to put it.
#:
#: fileName and fileHash exist at the top level of an alert but come back null
#: on this tenant - the file is described under process.file instead, which is
#: what the flattener reads into the process* keys.
FALLBACKS = {
    # externalId is null on this console's alerts; the uid is what the
    # application's External ID field is meant to hold, so it is taken from
    # the alert, then from the raw record, then from finding_info.
    "externalId": ("externalId", "uid", "rawUid", "findingUid",
                   "analyticsUid"),
    # status_code is not on every alert; state_id is, and is the one that
    # tracks the workflow. status_id is the detection's own result -
    # Success on every alert we have seen - so it is the last resort.
    "statusCode": ("statusCode", "stateId", "statusId"),
    "fileName": ("fileName", "processFileName"),
    "fileHash": ("fileHash", "processSha256", "processSha1", "processMd5"),
    "filePath": ("processFilePath",),
}

#: Keys that exist to feed FALLBACKS rather than to be written anywhere.
#: Without this they are listed as unmapped on every run, which reads as
#: something missing when it is the opposite.
SOURCES_ONLY = {"uid", "rawUid", "findingUid", "analyticsUid",
                "stateId", "statusId", "rawState"}

#: Keys whose value is an ISO timestamp and must reach Swimlane as a datetime.
DATE_KEYS = {"detectedAt", "createdAt", "updatedAt", "firstSeenAt", "lastSeenAt",
             "detectionTime", "openedTime", "resolvedTime"}

#: Build the query from the schema the console actually exposes, rather than
#: from a fixed list. GraphQL rejects the whole query when one field is
#: undefined and names only the first, so a hand-written selection costs a
#: round trip per missing field. Set False to use STATIC_QUERY_FIELDS below.
AUTO_QUERY = True

#: How deep to follow object fields when building the selection. The raw data
#: field is meant to hold everything the alert carries, and a shallow
#: selection is the one thing that makes that impossible - a field the query
#: never asked for cannot appear in the response, in the details field, or in
#: the discovery listing, and looks exactly like a field the console does not
#: have. So this asks for everything within reach.
#:
#: 4 reaches indicators -> tactics -> techniques -> name, which is the deepest
#: thing seen on a live tenant. Each level multiplies the query, and a console
#: may refuse one this large on depth or complexity grounds - so a refusal is
#: not fatal: AUTO_QUERY_FALLBACKS are tried in turn and the run says which
#: depth it settled on. Lower this if the response is larger than wanted.
AUTO_QUERY_DEPTH = 4

#: Depths to try, in order, when the console refuses the query built at
#: AUTO_QUERY_DEPTH. The last of these is shallow enough that no console has
#: been seen to refuse it.
AUTO_QUERY_FALLBACKS = (3, 2, 1)

#: Field name -> how deep to follow that one branch, overriding
#: AUTO_QUERY_DEPTH from that point down.
#:
#: This is what MITRE needs. The console's Raw Data tab shows tactics and
#: techniques, but they are not alert fields - they hang off the indicators,
#: three or four levels down (indicators -> tactics -> techniques -> name), so
#: a selection that stops at 2 never asks for them and the response looks as
#: though the console does not have them.
#:
#: Only branches named here go deeper, so the query grows where it needs to
#: and nowhere else. A name that is not on this schema is ignored.
DEEP_FIELDS = {
    "indicators": 4,
    "indicator": 4,
    "tactics": 4,
    "techniques": 3,
    "mitre": 4,
    "mitreAttack": 4,
    "attackTechniques": 3,
    "analytics": 3,
}

#: Used only when AUTO_QUERY is False, or introspection is not permitted.
STATIC_QUERY_FIELDS = """
  id name description status severity analystVerdict classification
  confidenceLevel externalId storylineId detectedAt createdAt updatedAt
  firstSeenAt lastSeenAt noteExists fileHash fileName ticketId
  assets { id name osType status category type agentUuid agentVersion }
  detectionSource { engine product vendor }
  assignee { userId fullName email }
"""

#: Status codes worth calling again. 429 is the rate limit; the 5xx entries are
#: transient. A 4xx other than 429 will fail again identically.
RETRY_ON = {429, 500, 502, 503, 504}
MAX_ATTEMPTS = 4
BASE_DELAY = 2
MAX_DELAY = 60


# ======================================================================
# Inputs
# ======================================================================

#: What Swimlane sends for an input that is bound but holds nothing.
#:
#: An input bound to a record field on a run with no record does not
#: arrive empty - it arrives as the control's own placeholder, which is a
#: real string and passes every empty check there is. "Text Value" has
#: already cost one afternoon on this project, parsed as a UUID.
#:
#: This matters most now that one set of inputs has to serve every mode:
#: a backfill, a rolling poll and a reconcile differ only in which of them
#: are filled in, so "filled in" has to mean what a person means by it.
PLACEHOLDERS = {"text value", "date value", "numeric value", "number value",
                "value", "none", "null", "n/a", "na", "-", "--"}


def given(value):
    """True when an input actually carries something.

    Whitespace counts as nothing. A field cleared by selecting its text
    and pressing space leaves " ", which is not "" and passed every check
    until it reached int() and took the run with it.
    """
    if value in (None, [], {}):
        return False
    text = str(value).strip()
    return bool(text) and text.lower() not in PLACEHOLDERS


def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if not given(value):
        if required:
            raise ValueError(
                "Input '{}' is required but was empty. Add it to the task's "
                "inputs and bind it.".format(name))
        return default
    return value


def whole(name, default):
    """A whole number from an input, or the default.

    An input left blank on purpose must not fail the run - the whole point
    of one input list for every mode is that the unused ones are blank -
    and nor must a value nobody can read be silently treated as zero,
    which for slice_minutes would quietly turn a backfill into one fetch.
    """
    raw = _input(name, None)
    if raw is None:
        return default
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        print("{} was {!r}, which is not a whole number; using {} instead"
              .format(name, raw, default))
        return default


#: Every input this script reads. An input bound on the task and not in
#: here is not read by anything, however sensible its name looks.
KNOWN_INPUTS = {
    "swimlane_user", "swimlane_pwd", "sentinelone_api_token",
    "s1_console_url", "app_name", "alert_id",
    "lookback_minutes", "lookback_hours", "start_time", "end_time",
    "slice_minutes", "resume_from", "page_size", "max_pages",
    "task_seconds", "stop_after", "raw_data", "existing_check",
}


def check_inputs():
    """Name any input the task passes that this script does not read.

    A misspelt input is the quietest failure there is: Swimlane accepts it,
    the script asks for the name it expects, gets nothing, and falls back
    to a default - so the run works perfectly and does the wrong thing.
    resume_form cost a backfill that restarted from the beginning on every
    run and never advanced a single slice.
    """
    try:
        passed = set(sw_context.inputs or {})
    except Exception:
        return
    unread = sorted(passed - KNOWN_INPUTS)
    if not unread:
        return
    import difflib
    print("these inputs are bound on the task but nothing reads them:")
    for name in unread:
        near = difflib.get_close_matches(name, sorted(KNOWN_INPUTS), 1, 0.7)
        print("  {}{}".format(
            name, "   did you mean {}?".format(near[0]) if near else ""))
    print("  (a name that does not match is ignored silently, and the run "
          "then uses the default - which is how a backfill can restart from "
          "the beginning every time and look like it is working)")


check_inputs()

swimlane_user = _input("swimlane_user", required=True)
swimlane_pwd = _input("swimlane_pwd", required=True)
api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")

app_name = _input("app_name", APP_NAME)
#: How far back the window reaches, in minutes.
#:
#: lookback_hours is a whole number of hours. That is the wrong unit for a
#: task running every minute or two: the smallest window it can ask for is
#: an hour, fetched in full on every run. lookback_minutes takes precedence
#: where it is given, so a frequent poll can ask for the fifteen minutes it
#: actually needs.
#: An explicit window, in place of lookback_minutes.
#:
#: start_time and end_time together name a window outright - which is what
#: a backfill of specific days needs, and what makes a run repeatable:
#: lookback_minutes measures from now, so the same input covers a different
#: window every time it runs.
_explicit_start = _input("start_time")
_explicit_end = _input("end_time")


def _parse_when(value, what):
    """A date and time typed by a person, as a UTC datetime."""
    if value in (None, "", []):
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        when = None
        for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
                        "%d/%m/%Y %H:%M", "%d/%m/%Y"):
            try:
                when = datetime.strptime(text, pattern)
                break
            except ValueError:
                continue
    if when is None:
        raise ValueError(
            "{} was {!r}, which is not a date and time this understands. "
            "Try 2026-12-02 00:00, or 2026-12-02T00:00:00Z."
            .format(what, value))
    return (when.replace(tzinfo=timezone.utc) if when.tzinfo is None
            else when.astimezone(timezone.utc))


_minutes = _input("lookback_minutes", None)
if _minutes in (None, ""):
    lookback_minutes = whole("lookback_hours", 2) * 60
else:
    lookback_minutes = int(str(_minutes).strip())
if lookback_minutes < 1:
    raise ValueError(
        "The window must be at least a minute. lookback_minutes came "
        "through as {!r}.".format(_minutes))

#: The window in words, for the messages that report it. "15 minutes" reads
#: better than "0.25h" and is what the input was given as.
if lookback_minutes < 60 or lookback_minutes % 60:
    WINDOW_TEXT = "{} minute{}".format(
        lookback_minutes, "" if lookback_minutes == 1 else "s")
else:
    _hours = lookback_minutes // 60
    WINDOW_TEXT = "{} hour{}".format(_hours, "" if _hours == 1 else "s")
page_size = min(whole("page_size", 100), 1000)
max_pages = whole("max_pages", 10)

# The input wins, so one alert can be fetched without editing the script.
ONLY_ALERT_ID = str(_input("alert_id", ONLY_ALERT_ID) or "").strip()
#: Set False if the console turns the id filter down, so the alert is picked
#: out of the window on this side instead.
_id_filter_ok = bool(ONLY_ALERT_ID)
if ONLY_ALERT_ID:
    say("fetching the single alert {!r}: the time window, the severity "
          "filter and the severity exclusions are all set aside for it."
          .format(ONLY_ALERT_ID))

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)

# Printed every run. A 404 here is almost always the URL rather than the
# token, and the only way to tell is to see the one that was actually called -
# a base URL that already carries the path doubles it.
say("POST {}".format(API_URL))
if API_URL.count("/web/api/") > 1:
    raise ValueError(
        "The API path appears twice in {!r}. s1_console_url takes the console's "
        "base address only, e.g. https://your-tenant.sentinelone.net - the path "
        "is appended for you.".format(API_URL))

HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Authorization": "ApiToken {}".format(api_token),
}

# One window, used by the filter. The original script computed both a 24-hour
# window and a separate 2-hour cutoff and then filtered on the 24-hour one, so
# the comment and the behaviour disagreed. One value now decides it.
end_time = datetime.now(timezone.utc)
start_time = end_time - timedelta(minutes=lookback_minutes)

_explicit_start = _parse_when(_explicit_start, "start_time")
_explicit_end = _parse_when(_explicit_end, "end_time")
if _explicit_start and not _explicit_end:
    _explicit_end = datetime.now(timezone.utc)
if _explicit_end and not _explicit_start:
    raise ValueError("end_time was given without start_time. Give both, or "
                     "neither and use lookback_minutes.")
if _explicit_start:
    if _explicit_start >= _explicit_end:
        raise ValueError("start_time {} is not before end_time {}."
                         .format(_explicit_start.isoformat(),
                                 _explicit_end.isoformat()))
    start_time, end_time = _explicit_start, _explicit_end
    lookback_minutes = max(
        1, int((end_time - start_time).total_seconds() // 60))
    if lookback_minutes < 60 or lookback_minutes % 60:
        WINDOW_TEXT = "{} minute{}".format(
            lookback_minutes, "" if lookback_minutes == 1 else "s")
    else:
        _hours = lookback_minutes // 60
        WINDOW_TEXT = "{} hour{}".format(_hours, "" if _hours == 1 else "s")

#: How long this run may take, in seconds, from the task rather than the
#: script. A backfill's pace is set by how many slices fit in one run, and
#: how long a slice takes depends on the console - so the number that
#: decides it should not need a file edit to change.
#:
#: Raise it until Swimlane itself objects. A run killed by Swimlane's own
#: limit reports nothing, not even the boundary to resume from, so step up
#: rather than jump: a deadline this script owns ends the run cleanly and
#: says where it got to.
TASK_DEADLINE = whole("task_seconds", TASK_DEADLINE)

#: Stop the run after a named stage and come back at once.
#:
#: For when the platform kills the task and keeps the output, which is
#: every timeout in this work so far: no stage timings, no stuck_at, no
#: stdout, just the words Timeout Error. Nothing can be read out of a
#: run that reports nothing - but whether it finished at all is still
#: one bit of information, and that is enough to find the slow stage by
#: halving.
#:
#: Run it with each of these in turn. The first one that times out is
#: the stage that is slow, because every stage before it finished:
#:
#:     connect   open the Swimlane session and stop
#:     app       also fetch the application
#:     query     also settle the GraphQL query
#:     fetch     also fetch the alerts from the console
#:     fields    also read the application's field definitions
#:
#: Empty runs the whole thing, as always.
#: "auto", "bulk" or "each", from the task, so the right answer for one
#: application is not baked in for the other. bulk reads every stored id
#: in one go and is right for a small application; each asks Swimlane per
#: alert and is the only thing that works on a large one.
EXISTING_CHECK = (str(_input("existing_check", EXISTING_CHECK) or "")
                  .strip().lower() or "auto")
if EXISTING_CHECK not in ("auto", "bulk", "each"):
    print("existing_check {!r} is not auto, bulk or each - using auto"
          .format(EXISTING_CHECK))
    EXISTING_CHECK = "auto"

STOP_AFTER = str(_input("stop_after", "") or "").strip().lower()
_STOP_POINTS = ("connect", "app", "query", "fetch", "fields")
if STOP_AFTER and STOP_AFTER not in _STOP_POINTS:
    print("stop_after {!r} is not one of {} - running the whole thing"
          .format(STOP_AFTER, ", ".join(_STOP_POINTS)))
    STOP_AFTER = ""
if STOP_AFTER:
    print("stop_after {!r}: the run stops once that stage is done"
          .format(STOP_AFTER))
_clamp_budget()

slice_minutes = whole("slice_minutes", SLICE_MINUTES)
resume_from = _parse_when(_input("resume_from", RESUME_FROM), "resume_from")

if slice_minutes:
    # A backfill fills gaps. It does not refresh, and it does not page in
    # hundreds. Both of these are set here rather than asked of whoever
    # runs it, because both follow from slice_minutes being given at all.
    if UPDATE_EXISTING and not BACKFILL_REFRESHES_EXISTING:
        UPDATE_EXISTING = False
        print("backfilling, so alerts already in Swimlane are left alone "
              "rather than refreshed - they cost no write and no search")
    if page_size < BACKFILL_PAGE_SIZE:
        print("backfilling, so asking the console for {} alerts a page "
              "rather than {}".format(BACKFILL_PAGE_SIZE, page_size))
        page_size = BACKFILL_PAGE_SIZE

#: What this run is, decided by which inputs were filled in rather than by
#: editing the script. One input list serves every mode; the unused ones
#: are left blank.
#:
#: Printed always. An input filled in by mistake - a backfill's dates left
#: on a task meant to poll - changes what the run does, and the one line
#: that says which is the difference between noticing and not.
if RECONCILE:
    MODE = "counting only (RECONCILE), nothing will be written"
elif slice_minutes:
    MODE = "backfill: {} UTC to {} UTC in slices of {} minute(s){}".format(
        start_time.strftime("%Y-%m-%d %H:%M"),
        end_time.strftime("%Y-%m-%d %H:%M"), slice_minutes,
        ", resuming at {} UTC".format(resume_from.strftime("%Y-%m-%d %H:%M"))
        if resume_from else "")
elif _explicit_start:
    MODE = "one named window: {} UTC to {} UTC".format(
        start_time.strftime("%Y-%m-%d %H:%M"),
        end_time.strftime("%Y-%m-%d %H:%M"))
else:
    MODE = "rolling window: the last {}".format(WINDOW_TEXT)
# A time typed into a task input has no zone on it, and this script reads
# it as UTC. The SentinelOne console shows every timestamp in the zone of
# whoever is looking, so a window copied off that screen is a window in
# somebody's local time, and the two differ by the offset.
#
# That is worth a line rather than a comment, because the failure is
# silent: a window ahead of the clock here is simply empty. A whole day
# asked for, nothing wrong reported, nothing fetched, and the alerts on
# the console the entire time.
if _explicit_start or slice_minutes:
    _now_utc = datetime.now(timezone.utc)
    print("the window is read as UTC. It is {} UTC now."
          .format(_now_utc.strftime("%Y-%m-%d %H:%M")))
    if start_time > _now_utc:
        print("  start_time is in the future here, so nothing can match "
              "it. Your console's clock is ahead of UTC; take the "
              "difference off the times you typed.")
    elif end_time > _now_utc + timedelta(hours=1):
        print("  end_time is {:.0f} hour(s) past now, so the slices beyond "
              "it will be empty - which is harmless, but if you meant "
              "\"up to now\" the console's clock is ahead of UTC."
              .format((end_time - _now_utc).total_seconds() / 3600.0))

if resume_from and not (start_time <= resume_from < end_time):
    raise ValueError(
        "resume_from {} is outside the window {} to {}. It should be a "
        "boundary a previous run printed."
        .format(resume_from.isoformat(), start_time.isoformat(),
                end_time.isoformat()))
def window_ms():
    """The window the next page asks for, in milliseconds.

    A function, and called at the moment of asking, because the window
    moves. A backfill reassigns start_time and end_time for every slice -
    that is what slicing is - and this was two module-level numbers worked
    out once at import, from whatever the inputs happened to say.

    So every slice of every run asked the console for the same window and
    got the same alerts back. Three slices, 837 alerts seen, which was 279
    alerts counted three times; 474 "already stored", which was 158
    counted three times; nothing created, and a backfill that could never
    reach past its first window however many times it was run.
    """
    return (int(start_time.timestamp() * 1000),
            int(end_time.timestamp() * 1000))


# ======================================================================
# The query
# ======================================================================

def build_query(node_fields):
    """The listAlerts query, around whatever selection the schema allows."""
    return """
query listAlerts($filters: [FilterInput!], $sortBy: String!, $sortOrder: SortOrderType!,
                 $first: Int, $after: String) {
  alerts(filters: $filters, sort: {by: $sortBy, order: $sortOrder},
         first: $first, after: $after) {
    totalCount
    pageInfo { hasNextPage endCursor }
    edges { cursor node { %s } }
  }
}
""" % node_fields


INTROSPECT = """
query IntrospectType($name: String!) {
  __type(name: $name) {
    name
    kind
    possibleTypes { kind name }
    fields {
      name
      args { name type { kind name ofType { kind name } } }
      type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } }
    }
  }
}
"""


def base_type(node):
    """Unwrap NON_NULL and LIST to the kind and name underneath."""
    kind, name = None, None
    while isinstance(node, dict):
        kind, name = node.get("kind"), node.get("name")
        if kind in ("NON_NULL", "LIST"):
            node = node.get("ofType")
            continue
        break
    return kind, name


def needs_arguments(field):
    """True when a field cannot be selected without supplying an argument."""
    for arg in field.get("args") or []:
        kind, _ = arg.get("type", {}).get("kind"), None
        if arg.get("type", {}).get("kind") == "NON_NULL":
            return True
    return False


_type_cache = {}


def type_info(name, post):
    """The introspected record for a type: its kind, fields and members."""
    if name not in _type_cache:
        payload = post(INTROSPECT, {"name": name})
        _type_cache[name] = (payload.get("data") or {}).get("__type") or {}
    return _type_cache[name]


def type_fields(name, post):
    return type_info(name, post).get("fields") or []


def member_types(name, post):
    """The concrete types a union or interface can actually be.

    A union has no fields of its own - selecting one bare is invalid GraphQL -
    and an interface has only the fields every member shares. Either way the
    detail lives on the members and is reachable only through an inline
    fragment, which is why a field of this kind was coming back empty or being
    skipped outright.
    """
    members = type_info(name, post).get("possibleTypes") or []
    return [m.get("name") for m in members
            if isinstance(m, dict) and m.get("name")]


#: reason -> the field paths left out of the selection for it. The honest
#: answer to "is everything being fetched": these are what is not, and why.
SKIPPED = {}


def selection_for(type_name, post, level=0, limit=None, seen=None, prefix=""):
    """Every selectable field on a type, following objects to a depth limit.

    Fields requiring an argument are skipped: they cannot be selected bare, and
    guessing an argument is how a query starts returning the wrong thing.

    level is the distance from the root and limit is how far down it may go, so
    a DEEP_FIELDS entry raises the limit for its branch and the rest of the
    tree keeps the one it had. Both are absolute. A relative allowance handed
    down and topped up per field looks equivalent and is not: a chain of named
    branches tops itself up at every level and never terminates, which is how
    lowering the depth produced the same query three times over.
    """
    if limit is None:
        limit = AUTO_QUERY_DEPTH
    seen = set(seen or ())
    if type_name in seen:
        return ""
    seen.add(type_name)

    parts = []
    for field in type_fields(type_name, post):
        path = "{}.{}".format(prefix, field["name"]) if prefix else field["name"]
        kind, name = base_type(field.get("type"))
        if needs_arguments(field):
            SKIPPED.setdefault("needs an argument", set()).add(path)
            continue
        if kind in ("SCALAR", "ENUM"):
            parts.append(field["name"])
            continue
        if kind not in ("OBJECT", "INTERFACE", "UNION") or not name:
            SKIPPED.setdefault("unselectable kind {}".format(kind),
                               set()).add(path)
            continue
        # A branch named in DEEP_FIELDS may go deeper than its parent was
        # allowed, and never shallower.
        allowed = max(limit, DEEP_FIELDS.get(field["name"], 0))
        if level >= allowed:
            SKIPPED.setdefault(
                "deeper than {} - raise AUTO_QUERY_DEPTH or add it to "
                "DEEP_FIELDS".format(allowed), set()).add(path)
            continue
        if name in seen:
            SKIPPED.setdefault("{} already on this branch - a cycle"
                               .format(name), set()).add(path)
            continue
        inner = selection_for(name, post, level + 1, allowed, seen, path)
        # A union has no fields of its own, and an interface only the shared
        # ones, so each member is asked for by name inside an inline fragment.
        if kind in ("UNION", "INTERFACE"):
            fragments = []
            for member in member_types(name, post):
                if member in seen:
                    continue
                body = selection_for(member, post, level + 1, allowed, seen,
                                     "{}<{}>".format(path, member))
                if body:
                    fragments.append("... on {} {{ {} }}".format(member, body))
            if fragments:
                inner = " ".join(filter(None, ["__typename", inner] + fragments))
            elif kind == "UNION":
                # Nothing selectable: a bare union field is invalid GraphQL
                # and would have the whole query refused.
                SKIPPED.setdefault("union with no readable member",
                                   set()).add(path)
                continue
        if inner:
            parts.append("{} {{ {} }}".format(field["name"], inner))
    return " ".join(parts)


#: The discovered plan for fetching a raw record, or False once the schema has
#: been read and found not to offer one. None means "not looked yet".
_RAW_PLAN = None


def raw_data_plan(post):
    """Work out, from the schema, how to ask this console for a raw record.

    Nothing here is guessed: a root query is accepted only if it takes a
    single required id-shaped argument and its return type actually carries
    one of RAW_DATA_FIELDS. If no such pair exists, the console does not serve
    the record through this endpoint and the run says so once.
    """
    global _RAW_PLAN
    if _RAW_PLAN is not None:
        return _RAW_PLAN or None
    _RAW_PLAN = False
    try:
        roots = type_fields("Query", post)
    except Exception as error:
        say("could not read the root Query type ({}); not fetching raw "
              "records.".format(error))
        return None

    def id_argument(field):
        """The single id-shaped argument this query needs, if that is all."""
        args = field.get("args") or []
        required = [a for a in args
                    if (a.get("type") or {}).get("kind") == "NON_NULL"]
        if len(required) != 1:
            return None
        arg = required[0]
        kind, name = base_type(arg.get("type"))
        if kind != "SCALAR" or "id" not in (arg.get("name") or "").lower():
            return None
        return arg.get("name"), name or "String"

    # Named candidates first, then anything else shaped like one.
    ordered = sorted(roots, key=lambda f: (
        SINGLE_ALERT_QUERIES.index(f.get("name"))
        if f.get("name") in SINGLE_ALERT_QUERIES else len(SINGLE_ALERT_QUERIES)))
    for field in ordered:
        argument = id_argument(field)
        if not argument:
            continue
        kind, type_name = base_type(field.get("type"))
        if kind not in ("OBJECT", "INTERFACE") or not type_name:
            continue
        try:
            candidates = {f.get("name"): f for f in type_fields(type_name, post)}
        except Exception:
            continue
        for wanted in RAW_DATA_FIELDS:
            if wanted not in candidates:
                continue
            raw_kind, raw_type = base_type(candidates[wanted].get("type"))
            if raw_kind in ("SCALAR", "ENUM"):
                body = wanted            # a JSON scalar: select it bare
            else:
                inner = selection_for(raw_type, post, 0, AUTO_QUERY_DEPTH)
                if not inner:
                    continue
                body = "{} {{ {} }}".format(wanted, inner)
            _RAW_PLAN = {
                "query": field["name"], "arg": argument[0],
                "argType": argument[1], "field": wanted, "body": body,
            }
            say("raw record: {}({}: ${}) {{ {} }} - fetching it per alert."
                  .format(field["name"], argument[0], argument[0], wanted))
            return _RAW_PLAN
    say("raw record: no root query on this console takes an alert id and "
          "returns a raw or OCSF field, so the Raw data tab's record is not "
          "reachable from this endpoint. The root queries and the matching "
          "schema fields are listed under DISCOVERY.")
    return None


def fetch_raw_data(alert_id, post):
    """The raw record for one alert, or None if it cannot be had."""
    plan = raw_data_plan(post)
    if not plan or not alert_id:
        return None
    query = ("query AlertRaw(${arg}: {argType}!) {{ {query}({arg}: ${arg}) "
             "{{ {body} }} }}").format(**plan)
    try:
        payload = post(query, {plan["arg"]: alert_id})
    except Exception as error:
        say("  {}: could not fetch the raw record ({})".format(
            alert_id, str(error)[:160]))
        return None
    holder = (payload.get("data") or {}).get(plan["query"]) or {}
    raw = holder.get(plan["field"]) if isinstance(holder, dict) else None
    if isinstance(raw, str):
        # A JSON scalar comes back as text; parse it so the harvester and the
        # details field see its structure rather than one long string.
        try:
            raw = json.loads(raw)
        except ValueError:
            pass
    return raw


def schema_tree(type_name, post, budget=3, seen=None, prefix=""):
    """The type's fields as readable lines, for seeing what the console has.

    Introspection is the only authority on whether a field exists, and reading
    it directly settles a question like "where did the MITRE data go" that no
    amount of looking at a response can: a field absent from the response may
    be absent from the schema, or merely deeper than the selection reached.
    """
    seen = set(seen or ())
    if type_name in seen or budget < 0:
        return
    seen.add(type_name)
    try:
        fields = type_fields(type_name, post)
    except Exception as error:
        yield "{}  (could not read {}: {})".format(prefix, type_name, error)
        return
    for field in fields:
        kind, name = base_type(field.get("type"))
        note = " [needs an argument, so it is skipped]" if needs_arguments(field) else ""
        path = "{}.{}".format(prefix, field["name"]) if prefix else field["name"]
        yield "{:<58} {}{}".format(path, name or kind, note)
        if kind in ("OBJECT", "INTERFACE") and name and budget > 0 and not note:
            for line in schema_tree(name, post, budget - 1, seen, path):
                yield line


#: The raw dump is worth seeing once, not once per page and not for the
#: introspection call that happens first.
_raw_printed = False


def paths(value, prefix=""):
    """Every leaf in a nested structure as "a.b[0].c = value", one per line.

    The task log stores stdout as a JSON string, so a pretty-printed block
    comes back with its newlines and quotes escaped and reads as one long
    line. A flat list of paths survives that: each line is short, and nothing
    in it needs unescaping to be understood.
    """
    if isinstance(value, dict):
        if not value:
            yield "{} = {{}}".format(prefix or "(root)")
        for key in sorted(value):
            child = "{}.{}".format(prefix, key) if prefix else key
            for line in paths(value[key], child):
                yield line
    elif isinstance(value, list):
        if not value:
            yield "{} = []".format(prefix or "(root)")
        for index, item in enumerate(value):
            for line in paths(item, "{}[{}]".format(prefix, index)):
                yield line
    else:
        yield "{} = {!r}".format(prefix or "(root)", value)


def dump_response(text):
    """The response body, printed so it can actually be read in the task log."""
    try:
        parsed = json.loads(text)
    except ValueError:
        say("\n=== raw response body (not JSON) ===")
        say(text[:RAW_CHARS])
        say("=== end ===\n")
        return

    say("\n=== response, field by field ===")
    shown = 0
    for line in paths(parsed):
        say("  " + line)
        shown += 1
        if shown >= RAW_LINES:
            say("  ... stopped at {} lines; raise RAW_LINES".format(RAW_LINES))
            break

    say("\n=== the same response as indented JSON ===")
    pretty = json.dumps(parsed, indent=2, sort_keys=True)
    say(pretty[:RAW_CHARS])
    if len(pretty) > RAW_CHARS:
        say("... truncated at {} of {} characters; raise RAW_CHARS"
              .format(RAW_CHARS, len(pretty)))
    say("=== end response ===\n")


def post_graphql(query, variables):
    """One GraphQL call, retrying the transient failures.

    The original called response.json() straight off the request. A 429 or a
    gateway error returns a body that is not the expected shape - sometimes not
    JSON at all - so the failure surfaced as a confusing parse error rather
    than as the rate limit it was.
    """
    body = {"query": query, "variables": variables}
    last_error = None

    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = requests.post(API_URL, headers=HEADERS,
                                     data=json.dumps(body),
                                     timeout=S1_TIMEOUT)
        except requests.RequestException as error:
            last_error = "transport: {}".format(error)
            status = 0
        else:
            status = response.status_code
            if 200 <= status < 300:
                global _raw_printed
                if RAW_RESPONSE and not _raw_printed:
                    _raw_printed = True
                    dump_response(response.text)
                try:
                    payload = response.json()
                except ValueError:
                    raise RuntimeError(
                        "{} but the body was not JSON. First 300 characters: {}"
                        .format(status, response.text[:300]))
                # GraphQL reports its own errors inside a 200. A validation
                # error names one undefined field at a time, so say which and
                # point at the setting that stops it recurring.
                if payload.get("errors"):
                    raise RuntimeError(graphql_message(payload["errors"]))
                return payload
            last_error = "{}: {}".format(status, response.text[:300])

        if status not in RETRY_ON and status != 0:
            # 404 against an HTML body means the path is wrong, not the token:
            # the API answers JSON even when it rejects you. Say which it is,
            # rather than listing every possible cause.
            html = "<html" in (last_error or "").lower()
            if status == 404 and html:
                hint = ("Nothing is served at this path. The response is a web "
                        "server's own error page, not the API. Check "
                        "s1_console_url is the console base address with no path, "
                        "and that this tenant exposes "
                        "/web/api/v2.1/unifiedalerts/graphql.")
            elif status in (401, 403):
                hint = ("The path is right but the token was rejected. Check "
                        "sentinelone_api_token and the role behind it.")
            else:
                hint = "Check the token, the console URL and the query."
            raise RuntimeError("POST {} returned {}. {} Body: {}"
                               .format(API_URL, status, hint, (last_error or "")[:300]))

        if attempt == MAX_ATTEMPTS:
            break

        # The server's own Retry-After beats a guess, because it is the only
        # value that knows when the window actually resets.
        wait = BASE_DELAY * (2 ** (attempt - 1))
        if status == 429:
            header = response.headers.get("Retry-After") if status else None
            try:
                wait = max(wait, int(float(header)))
            except (TypeError, ValueError):
                pass
        wait = min(wait, MAX_DELAY)
        say("attempt {}/{} failed ({}); waiting {}s"
              .format(attempt, MAX_ATTEMPTS, last_error, wait))
        time.sleep(wait)

    raise RuntimeError("SentinelOne call failed after {} attempts. Last: {}"
                       .format(MAX_ATTEMPTS, last_error))


def graphql_message(errors):
    """A GraphQL error list, read back as something actionable."""
    lines = []
    for error in errors if isinstance(errors, list) else [errors]:
        message = (error or {}).get("message", str(error))
        lines.append(message)
    text = " | ".join(lines)
    if "FieldUndefined" in text or "is undefined" in text:
        text += ("  --  this field is not on your console's schema. With "
                 "AUTO_QUERY = True the query is built from the schema itself "
                 "and this cannot happen; check that introspection is enabled "
                 "for this token.")
    return "GraphQL errors: {}".format(text)


#: Cleared when the console rejects SEVERITY_FILTER, so the retry and every
#: later page go without it instead of failing the same way repeatedly.
_server_filter = SEVERITY_FILTER


def build_filters():
    """The filters sent with each page."""
    if ONLY_ALERT_ID and _id_filter_ok:
        # On its own: a date range would exclude the very alert being asked
        # for, and a severity filter would answer "nothing" for an INFO one.
        return [{"fieldId": ALERT_ID_FILTER_FIELD,
                 "stringEqual": {"value": ONLY_ALERT_ID}}]
    start_at, end_at = window_ms()
    filters = [{
        "fieldId": "createdAt",
        "dateTimeRange": {
            "start": start_at, "end": end_at,
            "startInclusive": True, "endInclusive": True,
        },
    }]
    if _server_filter:
        filters.append(_server_filter)
    return filters


#: What a console says when the query names a field it does not have.
UNDEFINED_FIELD = ("cannot query field", "undefined field", "fieldundefined",
                   "is undefined", "unknown field", "did you mean")

#: What a console says when it will not take the severity filter. Checked
#: before the node-selection words below, because the two overlap: a
#: refused filter and a missing field can both come back as "unknown
#: field" or "did you mean", and only one of them is worth a schema walk.
REFUSED_FILTER = ("filterinput", "fieldid", "severity", "wrongtype",
                  "validationerror")

#: True once the schema has been read, so a rejected static query costs one
#: introspection and not one per page.
_introspected = False


def introspect_now():
    """Rebuild the query from the schema. True if that changed anything."""
    global QUERY, _introspected, _raw_printed
    if _introspected:
        return False
    _introspected = True
    say("the console rejected a field in the static list; introspecting the "
        "schema and trying again.")
    try:
        was = _raw_printed
        _raw_printed = True
        selection = selection_for("UnifiedAlert", post_graphql)
        _raw_printed = was
    except Exception as error:
        say("could not introspect either ({}); the static list is all there "
            "is, so the field it named has to come out of "
            "STATIC_QUERY_FIELDS.".format(str(error)[:140]))
        return False
    if not selection:
        return False
    QUERY = build_query(selection)
    return True


def fetch_page(after=None):
    """One page of alerts, with the severity filter applied server-side.

    If the console rejects the filter - the operator differs between versions -
    it is dropped and the page is fetched again without it. The client-side
    EXCLUDE_SEVERITIES check then does the same job a little later.
    """
    global _server_filter, _id_filter_ok

    def call():
        variables = {
            "filters": build_filters(),
            "sortBy": "createdAt",
            "sortOrder": "DESC",
            "first": 1 if (ONLY_ALERT_ID and _id_filter_ok) else page_size,
        }
        if after:
            variables["after"] = after
        return post_graphql(QUERY, variables)

    # Each of the three recoveries below changes something and asks again, so
    # the attempt is a loop: a query refused for its size can need more than
    # one step down, and a run that gives up after the first would report a
    # console limit as a dead end.
    while True:
        try:
            return call()
        except RuntimeError as error:
            text = str(error).lower()
            # The filter goes first, and this ordering is the whole point.
            # A refused filter and a missing field say much the same thing
            # - "unknown field", "did you mean" - but introspection
            # rebuilds the node selection, which cannot fix a filter the
            # console will not accept. It just costs a full schema walk,
            # and a schema walk is what made every early run time out.
            #
            # Which is why a single alert_id worked while an ordinary run
            # did not: with an id filter the severity filter is never
            # attached, so this was never reached.
            if _server_filter and any(word in text for word in REFUSED_FILTER):
                print("the console rejected the severity filter ({}); "
                      "fetching without it and excluding on this side "
                      "instead".format(str(error)[:160]))
                _server_filter = None
                continue
            if (any(word in text for word in UNDEFINED_FIELD)
                    and introspect_now()):
                # A name in the static list this console does not have.
                # The schema says what it does have; one round trip, then
                # on as normal.
                continue
            if not (any(word in text for word in TOO_BIG)
                    and rebuild_shallower()):
                break
    try:
        return call()
    except RuntimeError as error:
        text = str(error)
        if ONLY_ALERT_ID and _id_filter_ok and (
                ALERT_ID_FILTER_FIELD in text or "fieldId" in text
                or "FilterInput" in text):
            # Not every FilterInput exposes the id. Fall back to the window
            # and pick the alert out on this side - which only finds it if it
            # was created inside lookback_hours, so say so plainly.
            say("this console will not filter on {!r} ({}). Fetching the "
                  "last {} instead and picking the alert out here - it will "
                  "only be found if it was created in that window; widen it "
                  "if it was not."
                  .format(ALERT_ID_FILTER_FIELD, text[:140], WINDOW_TEXT))
            _id_filter_ok = False
            return call()
        rejected = _server_filter and any(
            word in text for word in ("FilterInput", "fieldId", "severity",
                                      "WrongType", "ValidationError",
                                      "Unknown field", "is undefined"))
        if not rejected:
            raise
        say("the console rejected the severity filter ({}); fetching without "
              "it and excluding on this side instead. Set SEVERITY_FILTER to a "
              "shape its FilterInput accepts - discovery prints the list."
              .format(text[:160]))
        _server_filter = None
        return call()


#: Set once by resolve_query() before the first page is fetched.
QUERY = None


def resolve_query():
    """The node selection this console will actually accept.

    Introspection is the only way to know, and it is cheap: one call, cached.
    If the token is not allowed to introspect, fall back to the static list and
    say so, rather than failing before a single alert is read.
    """
    if not AUTO_QUERY:
        say("AUTO_QUERY off: using the static field list.")
        return build_query(STATIC_QUERY_FIELDS)
    if QUERY_FIRST == "static":
        say("trying the static field list first; the schema is introspected "
            "only if the console rejects it.")
        return build_query(STATIC_QUERY_FIELDS)
    global _raw_printed
    try:
        _raw_printed = True          # the schema dump is not what was asked for
        selection = selection_for("UnifiedAlert", post_graphql)
        _raw_printed = not RAW_RESPONSE
    except Exception as error:
        _raw_printed = not RAW_RESPONSE
        say("Could not introspect the schema ({}); falling back to the "
              "static field list. If this run then fails on an undefined "
              "field, remove it from STATIC_QUERY_FIELDS.".format(error))
        return build_query(STATIC_QUERY_FIELDS)
    if not selection:
        say("Introspection returned no fields for UnifiedAlert; falling back "
              "to the static field list.")
        return build_query(STATIC_QUERY_FIELDS)
    say("schema: built the selection from UnifiedAlert itself at depth {} "
          "({} characters). No field in it can be undefined."
          .format(AUTO_QUERY_DEPTH, len(selection)))
    report_skipped()
    return build_query(selection)


def report_skipped():
    """Say what the selection leaves out, and why.

    Without this, "everything the schema exposes" is a claim rather than a
    fact, and a field missing from the raw data could be any of four things.
    """
    if not SKIPPED:
        say("  nothing on UnifiedAlert was left out of the selection.")
        return
    say("  left out of the selection:")
    for reason, fields in sorted(SKIPPED.items()):
        shown = sorted(fields)
        say("    {} ({}):".format(reason, len(shown)))
        for path in shown[:25]:
            say("      {}".format(path))
        if len(shown) > 25:
            say("      ... and {} more".format(len(shown) - 25))
    say("  anything in the console's Raw Data tab but not listed here and "
          "not in the response is not on UnifiedAlert at all - that tab shows "
          "the underlying threat or event, which is a different API.")


#: Signs that the query itself was refused for its size, rather than for
#: naming something the schema does not have. A rejection of that second kind
#: must not be retried shallower - it would hide the real cause.
TOO_BIG = ("depth", "complexity", "too large", "exceeds", "maximum",
           "cost", "nesting", "limit")


def rebuild_shallower():
    """Rebuild the query one level shallower, or None once out of fallbacks."""
    global AUTO_QUERY_DEPTH, QUERY
    remaining = [d for d in AUTO_QUERY_FALLBACKS if d < AUTO_QUERY_DEPTH]
    if not remaining or not AUTO_QUERY:
        return None
    AUTO_QUERY_DEPTH = remaining[0]
    # DEEP_FIELDS grants a branch its own allowance regardless of the global
    # one, which is the point of it - but it also means lowering the global
    # alone leaves the deepest branch exactly as it was, and the console
    # refuses the same query again. Cap the overrides to the new depth too.
    for branch in list(DEEP_FIELDS):
        if DEEP_FIELDS[branch] > AUTO_QUERY_DEPTH:
            DEEP_FIELDS[branch] = AUTO_QUERY_DEPTH
    # The type cache is keyed on the type name and the schema has not changed,
    # so it is still valid; only the depth the walk stops at is different.
    SKIPPED.clear()
    try:
        selection = selection_for("UnifiedAlert", post_graphql)
    except Exception:
        return None
    if not selection:
        return None
    QUERY = build_query(selection)
    report_skipped()
    say("retrying at depth {} ({} characters). Fields below that depth will "
          "be missing from the response and from the raw data field; lower "
          "AUTO_QUERY_DEPTH to start here and skip the refused attempt."
          .format(AUTO_QUERY_DEPTH, len(selection)))
    return QUERY


def attach_raw_data(nodes):
    """Fetch each alert's raw record and hang it on the node.

    Merged into the node rather than kept beside it, so everything downstream
    sees it without knowing it arrived separately: the details field renders
    it with the rest of the alert, and the MITRE harvester - which searches by
    key name at any depth - finds tactics and techniques in it with no
    further change.
    """
    budget = min(len(nodes), RAW_DATA_MAX_ALERTS)
    if raw_data_plan(post_graphql) is None:
        return
    if len(nodes) > budget:
        say("raw records: fetching for the first {} of {} alerts "
              "(RAW_DATA_MAX_ALERTS).".format(budget, len(nodes)))
    got, printed = 0, 0
    began = time.time()
    for node in nodes[:budget]:
        if got and time.time() - began > FETCH_BUDGET_SECONDS:
            print("stopped after {} raw record(s): they have used their {}s "
                  "of the deadline".format(got, FETCH_BUDGET_SECONDS))
            break
        alert_id = node.get("id")
        raw = fetch_raw_data(alert_id, post_graphql)
        if raw in (None, "", {}, []):
            continue
        node["rawData"] = raw
        got += 1
        # The record is what the console's Raw data tab shows, so print it
        # the way the response is printed: every leaf as a path, then the
        # indented JSON. One by default; the alert asked for by id always.
        wanted = printed < DUMP_RAW_RECORDS or str(alert_id) == ONLY_ALERT_ID
        if RAW_RESPONSE and wanted:
            printed += 1
            dump_raw_record(alert_id, raw)
    say("raw records: {} of {} alert(s) carried one{}."
          .format(got, budget,
                  "; {} printed in full".format(printed) if printed else ""))


def dump_raw_record(alert_id, raw):
    """One alert's raw record, printed so it can be read in the task log."""
    say("\n=== raw record for alert {}, field by field ===".format(alert_id))
    shown = 0
    for line in paths(raw):
        say("  " + line)
        shown += 1
        if shown >= RAW_LINES:
            say("  ... stopped at {} lines; raise RAW_LINES".format(RAW_LINES))
            break
    pretty = json.dumps(raw, indent=2, sort_keys=True, default=str)
    say("\n=== the same record as indented JSON ===")
    say(pretty[:RAW_CHARS])
    if len(pretty) > RAW_CHARS:
        say("... truncated at {} of {} characters; raise RAW_CHARS"
              .format(RAW_CHARS, len(pretty)))
    say("=== end raw record ===\n")


def fetch_alerts():
    """Every alert in the window, following the cursor.

    The original asked for pageInfo and then ignored it, so anything past the
    first 100 alerts was silently dropped.
    """
    nodes, cursor, pages, total = [], None, 0, None
    began = time.time()

    while pages < max_pages:
        # A page count is not a time bound. Ten pages at the per-call cap
        # is longer than the whole task is allowed, so the clock decides
        # too - and says so, because a short window is a result that
        # looks like a quiet console.
        if pages and time.time() - began > FETCH_BUDGET_SECONDS:
            print("stopped after {} page(s): fetching has used its {}s of "
                  "the deadline. Alerts past this point were not fetched."
                  .format(pages, FETCH_BUDGET_SECONDS))
            break
        payload = fetch_page(cursor)
        alerts = (payload.get("data") or {}).get("alerts") or {}
        if total is None:
            total = alerts.get("totalCount")
        for edge in alerts.get("edges") or []:
            node = edge.get("node")
            if isinstance(node, (bytes, str)):
                node = json.loads(node.decode("utf-8")
                                  if isinstance(node, bytes) else node)
            if isinstance(node, dict):
                nodes.append(node)
        pages += 1
        info = alerts.get("pageInfo") or {}
        cursor = info.get("endCursor")
        if not info.get("hasNextPage") or not cursor:
            break
    else:
        say("WARNING: stopped at the {}-page limit; raise max_pages if the "
              "window really holds this many alerts.".format(max_pages))

    if ONLY_ALERT_ID:
        # Narrow BEFORE fetching raw records. Where the console refuses to
        # filter on id the window is fetched whole, and attaching first would
        # spend a call per alert in it to keep one.
        wanted = [n for n in nodes if str(n.get("id")) == ONLY_ALERT_ID]
        if not wanted:
            say("alert {!r} was not returned. {}".format(
                ONLY_ALERT_ID,
                "Check the id - it is the alert's id, not its external or "
                "storyline id." if _id_filter_ok else
                "It was not in the last {}; widen the window."
                .format(WINDOW_TEXT)))
        elif not _id_filter_ok:
            say("picked alert {!r} out of {} fetched for the window."
                  .format(ONLY_ALERT_ID, len(nodes)))
        if FETCH_RAW_DATA and wanted:
            attach_raw_data(wanted)
        return wanted

    if FETCH_RAW_DATA and nodes:
        attach_raw_data(nodes)

    say("window {} to {} ({}): API reports {} alert(s), {} fetched over {} page(s)"
          .format(start_time.isoformat(timespec="seconds"),
                  end_time.isoformat(timespec="seconds"),
                  WINDOW_TEXT, total, len(nodes), pages))
    return nodes


# ======================================================================
# Flattening
# ======================================================================

def first_of(value):
    """The first entry of a list, or the value itself.

    ``assets`` comes back as a list. The original read ``node.get("asset")``,
    singular, which is not a key the query asks for, so it was always empty and
    every asset field landed null.
    """
    if isinstance(value, list):
        return value[0] if value else {}
    return value or {}


#: Key names that carry MITRE ATT&CK detail, and the keys inside them that
#: hold the readable value. The shape differs between console versions -
#: indicators -> tactics -> techniques on some, a flat mitreAttack list on
#: others - so the payload is searched by name rather than by a fixed path.
MITRE_TACTIC_KEYS = ("tactics", "tactic", "mitreTactics")
MITRE_TECHNIQUE_KEYS = ("techniques", "technique", "attackTechniques",
                        "mitreTechniques")
MITRE_NAME_KEYS = ("name", "title", "value", "techniqueName", "displayName")

#: Keys holding the ATT&CK id - T1082, TA0007 - which is the stable half of
#: the pair. A name gets reworded between ATT&CK versions; an id does not.
MITRE_UID_KEYS = ("uid", "id", "externalId", "techniqueId", "tacticId")

#: How each tactic or technique is written out:
#:
#:   "uid name"  T1082 System Information Discovery   (default)
#:   "name"      System Information Discovery
#:   "uid"       T1082
#:
#: "uid name" reads well and still sorts and groups by the id. Use "uid" alone
#: where these feed a report that groups on exact values, since one id can
#: carry two spellings of its name across ATT&CK versions and would then
#: split into two rows.
MITRE_LABEL = "uid name"

#: Alert keys whose value is written as a LIST rather than one joined string.
#:
#: A Swimlane text field takes a string, and several values go in joined by
#: commas - which is what a text field can hold and reads perfectly well. A
#: multi-select, or any field that renders values as tags, takes a list and
#: shows one chip per entry.
#:
#: So the field type decides this, not the data. Put a key here only once its
#: field is a list-shaped field; sending a list to a text field, or a joined
#: string to a multi-select, is how a field ends up empty. The run reports
#: which fields it could read options for, and that is the tell.
#:
#: A single-select dropdown is the wrong type for either of these: it holds
#: one value where an alert routinely has several, and it stores nothing at
#: all for an option it does not already carry - and ATT&CK has fourteen
#: tactics and several hundred techniques, with more each release.
LIST_FIELDS = set()

#: Separator for the joined form, used for every key not in LIST_FIELDS.
LIST_SEPARATOR = ", "

#: Set False once the MITRE fields are mapped, to stop printing where they
#: were found. Until then it is the only way to see which shape this console
#: uses without reading the whole raw dump.
REPORT_MITRE_PATHS = True

#: path -> the values found there, collected across the run.
MITRE_PATHS = {}


def harvest(node, wanted, prefix="", found=None):
    """Every readable value under any key named in `wanted`, at any depth.

    A fixed path would have to be right about a shape that differs between
    versions. Searching by key name finds indicators[0].tactics[1].name and a
    top-level mitreAttack[0].technique alike, and finds nothing rather than
    crashing when neither is there.
    """
    found = [] if found is None else found
    if isinstance(node, dict):
        for key, value in node.items():
            path = "{}.{}".format(prefix, key) if prefix else key
            if key in wanted:
                for text, where in readable(value, path):
                    found.append((text, where))
            else:
                harvest(value, wanted, path, found)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            harvest(item, wanted, "{}[{}]".format(prefix, index), found)
    return found


def mitre_label(entry):
    """One tactic or technique as a single string, per MITRE_LABEL."""
    def pick(keys):
        for key in keys:
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip(), key
            if isinstance(value, (int, float)):
                return str(value), key
        return None, None

    name, name_key = pick(MITRE_NAME_KEYS)
    uid, uid_key = pick(MITRE_UID_KEYS)
    if MITRE_LABEL == "uid" and uid:
        return uid, uid_key
    if MITRE_LABEL == "name" and name:
        return name, name_key
    if uid and name:
        # Not "T1082 T1082" when the name already leads with the id.
        return (name if name.startswith(uid) else
                "{} {}".format(uid, name)), name_key
    return (uid or name), (uid_key or name_key)


def readable(value, path):
    """The display strings inside a MITRE entry, with where each came from."""
    if isinstance(value, str):
        if value.strip():
            yield value.strip(), path
    elif isinstance(value, dict):
        label, key = mitre_label(value)
        if label:
            yield label, "{}.{}".format(path, key)
            return
        # No recognised name key: fall through to whatever is nested inside,
        # so a wrapper object does not hide the values it holds.
        for key in sorted(value):
            for text, where in readable(value[key],
                                        "{}.{}".format(path, key)):
                yield text, where
    elif isinstance(value, list):
        for index, item in enumerate(value):
            for text, where in readable(item, "{}[{}]".format(path, index)):
                yield text, where


def mitre_values(node):
    """tactics, techniques and a combined line, from anywhere in the alert."""
    tactics = harvest(node, set(MITRE_TACTIC_KEYS))
    techniques = harvest(node, set(MITRE_TECHNIQUE_KEYS))
    if REPORT_MITRE_PATHS:
        for _, where in tactics + techniques:
            # The index is dropped so a hundred alerts do not print a hundred
            # variations of the same path.
            MITRE_PATHS.setdefault(
                re.sub(r"\[\d+\]", "[]", where), set()).add(node.get("id"))
    # Sorted and de-duplicated: an alert's attacks array repeats a tactic
    # once per technique under it, so Discovery would otherwise appear four
    # times in a field meant to list it once.
    names = lambda pairs: sorted({text for text, _ in pairs})
    tactic_names, technique_names = names(tactics), names(techniques)
    combined = []
    if tactic_names:
        combined.append("Tactics: " + LIST_SEPARATOR.join(tactic_names))
    if technique_names:
        combined.append("Techniques: " + LIST_SEPARATOR.join(technique_names))
    return {
        # Kept as lists. as_text joins them for a text field; a key named in
        # LIST_FIELDS is passed through as a list for a multi-select instead,
        # so the field type is the only thing that has to change.
        "mitreTactics": tactic_names or None,
        "mitreTechniques": technique_names or None,
        "mitre": " | ".join(combined) or None,
    }


def first_of_value(*values):
    """The first non-empty of these, taking a list's first entry."""
    for value in values:
        if isinstance(value, (list, tuple)):
            value = next((v for v in value if v not in (None, "")), None)
        if value not in (None, "", []):
            return value
    return None


def first_present(source, *keys):
    """The first of these keys that the object actually carries a value for."""
    if not isinstance(source, dict):
        return None
    for key in keys:
        value = source.get(key)
        if value not in (None, "", []):
            return value
    return None


def flatten(node):
    """One alert as a flat dict of scalars, ready for FIELD_MAP."""
    asset = first_of(node.get("assets"))
    source = node.get("detectionSource") or {}
    assignee = node.get("assignee") or {}
    incident = node.get("incident") or {}
    resolve = node.get("resolveData") or {}
    process = node.get("process") or {}
    pfile = (process.get("file") or {}) if isinstance(process, dict) else {}

    # Observed on a live tenant: the alert carries analytics, a detectionTime
    # object holding the account/group/site scope, and primaryIndicatorType.
    # None of these were in the hand-written query.
    analytics = node.get("analytics") or {}
    detection_time = node.get("detectionTime") or {}
    attacker = (detection_time.get("attacker") or {}) if isinstance(detection_time, dict) else {}
    # The scope hangs off detectionTime itself. It was being read from
    # detectionTime.attacker.scope, and attacker is null on a live alert, so
    # the account, group and site names were empty on every record. realTime
    # carries the same scope in a nested shape, as a second source.
    real_time = node.get("realTime") or {}
    cloud_scope = {}
    for candidate in (detection_time.get("scope") if isinstance(detection_time, dict) else None,
                      (attacker.get("scope") if isinstance(attacker, dict) else None),
                      first_of(detection_time.get("assets")
                               if isinstance(detection_time, dict) else None).get("scope")):
        if isinstance(candidate, dict) and candidate:
            cloud_scope = candidate
            break
    if not cloud_scope and isinstance(real_time.get("scope"), dict):
        # realTime.scope.account.id / .name rather than accountId / accountName.
        nested = real_time["scope"]
        for part in ("account", "group", "site"):
            block = nested.get(part) or {}
            if isinstance(block, dict):
                cloud_scope["{}Id".format(part)] = block.get("id")
                cloud_scope["{}Name".format(part)] = block.get("name")

    # The detection-time asset carries the network and OS detail that the
    # alert's own assets block does not.
    dt_asset = (detection_time.get("asset") or {}) if isinstance(detection_time, dict) else {}
    if not dt_asset:
        dt_asset = first_of(detection_time.get("assets")
                            if isinstance(detection_time, dict) else None).get("asset") or {}
    if not isinstance(dt_asset, dict):
        dt_asset = {}

    flat = {key: node.get(key) for key in (
        "id", "name", "description", "status", "severity", "analystVerdict",
        "classification", "confidenceLevel", "externalId", "storylineId",
        "attackSurfaces", "dataSources", "labels", "detectedAt", "createdAt",
        "updatedAt", "firstSeenAt", "lastSeenAt", "noteExists", "fileHash",
        "fileName", "exclusionHash", "ticketId", "result", "attackPathExists",
        "availableActionIds", "aiInvestigationStatus", "primaryIndicatorType",
        "uid")}

    # The uid, which is what the External ID field is for. The unified alert
    # carries externalId and it is often null; the raw OCSF record carries a
    # uid on the record itself and again under finding_info. All three are
    # read so the field is filled from whichever one this console populates.
    raw_record = node.get("rawData")
    raw_record = raw_record if isinstance(raw_record, dict) else {}
    finding = raw_record.get("finding_info")
    finding = finding if isinstance(finding, dict) else {}
    flat_uid = first_present(raw_record, "uid", "id")
    flat_finding_uid = first_present(finding, "uid", "id")

    # Searched over the whole node, so a console that nests MITRE under
    # indicators and one that puts it at the top level both work.
    flat.update({
        "rawUid": flat_uid, "findingUid": flat_finding_uid,
        "statusCode": raw_record.get("status_code"),
        "stateId": raw_record.get("state_id"),
        "statusId": raw_record.get("status_id"),
        "rawState": raw_record.get("state"),
    })

    flat.update(mitre_values(node))

    flat.update({
        "assetId": asset.get("id"),
        "assetName": asset.get("name"),
        "assetOsType": asset.get("osType"),
        "assetStatus": asset.get("status"),
        "assetCategory": asset.get("category"),
        # There is no "type" on the asset. The live payload carries
        # assetTypeClassifier ("Windows desktop") and subcategory ("Desktop"),
        # so asking for "type" returned null on every alert.
        "assetType": first_present(asset, "assetTypeClassifier", "type",
                                   "subcategory"),
        "assetSubcategory": asset.get("subcategory"),
        "assetOsVersion": asset.get("osVersion"),
        "assetLastUser": asset.get("lastLoggedInUser"),
        "assetConnectivity": asset.get("connectivityToConsole"),
        # Tags are on the asset, not on the alert - which is why selecting
        # "tags" at the top level was rejected as an undefined field.
        "assetTags": asset.get("tags"),
        "agentUuid": asset.get("agentUuid"),
        "agentVersion": asset.get("agentVersion"),
        # From detectionTime.asset, which the alert's own assets block omits.
        "assetIpV4": first_of_value(dt_asset.get("ipV4"),
                                    dt_asset.get("ipV4Addresses")),
        "assetIpV6": first_of_value(dt_asset.get("ipV6"),
                                    dt_asset.get("ipV6Addresses")),
        "assetDomain": dt_asset.get("domain"),
        "assetOsName": dt_asset.get("osName"),
        "assetOsRevision": dt_asset.get("osRevision"),
        "assetPolicy": dt_asset.get("policy"),
        "assetConsoleIp": dt_asset.get("consoleIpAddress"),
        "detectionEngine": source.get("engine"),
        "detectionProduct": source.get("product"),
        "detectionVendor": source.get("vendor"),
        "assigneeId": assignee.get("userId"),
        "assigneeName": assignee.get("fullName"),
        "assigneeEmail": assignee.get("email"),
        "incidentId": incident.get("id"),
        "incidentName": incident.get("name"),
        "resolvedAt": resolve.get("resolvedAt"),
        "resolvedDuration": resolve.get("resolvedDuration"),
        "processCmdLine": process.get("cmdLine"),
        "processParentName": process.get("parentName"),
        "processFileName": pfile.get("name"),
        "processFilePath": pfile.get("path"),
        "processSha256": pfile.get("sha256"),
        "processSha1": pfile.get("sha1"),
        "processMd5": pfile.get("md5"),
        "processCertSubject": pfile.get("certSubject"),
        # The rule that fired.
        "analyticsCategory": analytics.get("category"),
        "analyticsName": analytics.get("name"),
        "analyticsType": analytics.get("typeValue"),
        "analyticsUid": analytics.get("uid"),
        # Which account, group and site the alert belongs to - the fields a
        # multi-tenant console needs to route an alert to the right queue.
        "accountId": cloud_scope.get("accountId"),
        "accountName": cloud_scope.get("accountName"),
        "groupId": cloud_scope.get("groupId"),
        "groupName": cloud_scope.get("groupName"),
        "siteId": cloud_scope.get("siteId"),
        "siteName": cloud_scope.get("siteName"),
        # Asset detail beyond id and name.
        "assetSubcategory": asset.get("subcategory"),
        "assetTypeClassifier": asset.get("assetTypeClassifier"),
        "assetRole": asset.get("role"),
        "assetOrigin": asset.get("origin"),
        "assetOsVersion": asset.get("osVersion"),
        "assetLastLoggedInUser": asset.get("lastLoggedInUser"),
    })

    # tags sit on the asset, not on the alert - the hand-written query asked
    # for them at the top level, which is the field that failed validation.
    asset_tags = asset.get("tags") if isinstance(asset, dict) else None
    flat["assetTags"] = ", ".join(
        "{}={}".format(t.get("key"), t.get("value"))
        for t in (asset_tags or []) if isinstance(t, dict))

    # Lists of objects are joined rather than dropped, so a text field can hold
    # them and nothing silently disappears.
    flat["tags"] = ", ".join(
        "{}={}".format(t.get("key"), t.get("value"))
        for t in (node.get("tags") or []) if isinstance(t, dict))
    flat["attackPaths"] = ", ".join(
        str(p.get("name")) for p in (node.get("attackPaths") or [])
        if isinstance(p, dict))

    # Resolve the fallbacks last, so they can draw on every key above. The
    # target is always set, even to None: a key that exists only when it has a
    # value is invisible to the discovery listing and raises on direct access.
    for target, sources in FALLBACKS.items():
        if flat.get(target) in (None, "", []):
            flat[target] = next(
                (flat.get(s) for s in sources if flat.get(s) not in (None, "", [])),
                flat.get(target))

    flat.update(timings(node, flat))

    if DETAILS_FIELD:
        flat["_details"] = format_details(node)
    return flat


def format_details(node):
    """The whole alert as text for a multi-line field.

    Stored in full rather than only the mapped fields: the console returns far
    more than the application has columns for, and an analyst reading a record
    should not have to go back to SentinelOne for the rest of it.
    """
    parts = []
    if DETAILS_FORMAT in ("paths", "both"):
        parts.append("\n".join(paths(node)))
    if DETAILS_FORMAT in ("json", "both"):
        if parts:
            parts.append("")
            parts.append("-" * 60)
            parts.append("")
        parts.append(json.dumps(node, indent=2, sort_keys=True, default=str))
    text = "\n".join(parts)
    if len(text) > DETAILS_MAX_CHARS:
        text = (text[:DETAILS_MAX_CHARS]
                + "\n\n... truncated at {} of {} characters "
                  "(raise DETAILS_MAX_CHARS)".format(DETAILS_MAX_CHARS, len(text)))
    return text


def aware(value):
    """A datetime that can be subtracted from another.

    to_datetime returns an aware datetime for a timestamp carrying Z or an
    offset and a naive one otherwise. Subtracting one from the other raises,
    so everything is pulled to UTC before any arithmetic.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def duration(start, end):
    """end - start in DURATION_UNIT, or None if either end is missing.

    A negative result is returned as None rather than as a negative duration:
    clocks between a sensor and a console do drift, and a "time to detect" of
    minus four seconds is noise, not a measurement.
    """
    first, last = aware(to_datetime(start)), aware(to_datetime(end))
    if not first or not last:
        return None
    seconds = (last - first).total_seconds()
    if seconds < 0:
        return None
    if DURATION_UNIT == "seconds":
        return round(seconds, 3)
    if DURATION_UNIT == "milliseconds":
        return int(seconds * 1000)
    return round(seconds / 60.0, 2)


def timings(node, flat):
    """The clock fields, from what the alert actually carries.

    Only three timestamps are available: when the activity was first seen,
    when SentinelOne detected it, and when the alert was created. Time to
    detect falls out of the first two. Time to resolve needs resolveData,
    which is null until somebody resolves the alert.

    Time to respond is deliberately absent. It measures the gap to the first
    analyst action, and nothing in this payload records when that happened -
    analystVerdict changes but carries no timestamp. Computing it from
    updatedAt would measure any edit, including an automated one, and a
    plausible wrong number is worse than an empty field.
    """
    resolve = node.get("resolveData") or {}
    resolved_at = resolve.get("resolvedAt")
    severity = str(flat.get("severity") or "").strip().lower()
    sla = SLA_MINUTES.get(severity) or {}
    # The console's own SLA block. Null on every alert seen so far, but if it
    # ever populates it beats anything computed here, so it is carried through
    # rather than ignored.
    slo = node.get("sloDetails") or {}

    values = {
        "detectionTime": flat.get("detectedAt"),
        "openedTime": flat.get("createdAt"),
        "resolvedTime": resolved_at,
        # first seen -> detected: how long the activity ran before it was caught
        "timeToDetect": duration(flat.get(TIME_TO_DETECT_FROM[0]),
                                 flat.get(TIME_TO_DETECT_FROM[1])),
        # Empty unless TIME_TO_RESPOND_FROM names a pair. See the setting.
        "timeToRespond": (duration(flat.get(TIME_TO_RESPOND_FROM[0]),
                                   flat.get(TIME_TO_RESPOND_FROM[1]))
                          if TIME_TO_RESPOND_FROM else None),
        # created -> resolved: the whole case, end to end
        "timeToResolve": duration(flat.get("createdAt"), resolved_at),
        "slaRespondMinutes": sla.get("respond"),
        "slaResolveMinutes": sla.get("resolve"),
        "sevTag": SEVERITY_TAGS.get(severity),
        # Passed through as the console sends it. for_selection matches it
        # against the dropdown's own options, so no table is needed unless
        # this tenant words an option differently from the console.
        "severityDropdown": flat.get("severity"),
        # The weight of the severity, for the dashboard to sum or average.
        "rbpMax": SEVERITY_WEIGHTS.get(severity),
        "tiType": TI_TYPE,
    }

    # The analyst's own call beats the engine's where one has been made;
    # analystVerdict is UNDEFINED until somebody decides.
    for source in (flat.get("analystVerdict"), flat.get("result")):
        tag = TI_TAGS.get(str(source or "").strip().lower())
        if tag:
            values["tiTag"] = tag
            break
    values.setdefault("tiTag", None)

    if isinstance(slo, dict) and slo:
        for key, value in slo.items():
            values["slo_{}".format(key)] = value

    # The console reports its own figure in SECONDS, measured created ->
    # resolved. Confirmed against a resolved alert: created 15:01:47.351,
    # resolved 18:51:02.688, resolvedDuration 13755 - the same 13755.337s.
    # Converted to our unit so the two are comparable rather than one being
    # seconds and the other minutes.
    reported = resolve.get("resolvedDuration")
    if reported is not None:
        try:
            seconds = float(reported)
        except (TypeError, ValueError):
            seconds = None
        if seconds is not None:
            if DURATION_UNIT == "seconds":
                values["resolvedDurationReported"] = round(seconds, 3)
            elif DURATION_UNIT == "milliseconds":
                values["resolvedDurationReported"] = int(seconds * 1000)
            else:
                values["resolvedDurationReported"] = round(seconds / 60.0, 2)

            # Ours and theirs should agree. A gap means one of the timestamps
            # is not what it appears, which is worth knowing before the number
            # reaches a report.
            ours = values.get("timeToResolve")
            if ours is not None:
                scale = {"seconds": 1.0, "milliseconds": 1000.0}.get(
                    DURATION_UNIT, 1 / 60.0)
                drift = abs(ours - seconds * scale)
                if drift > max(2 * scale, abs(ours) * 0.01):
                    say("  {}: time to resolve {} disagrees with the "
                          "console's {} - check which timestamps each measures"
                          .format(flat.get("id"), ours,
                                  values["resolvedDurationReported"]))

    # Whether the resolve landed inside its target, once both exist.
    if values["timeToResolve"] is not None and sla.get("resolve"):
        as_minutes = values["timeToResolve"]
        if DURATION_UNIT == "seconds":
            as_minutes = as_minutes / 60.0
        elif DURATION_UNIT == "milliseconds":
            as_minutes = as_minutes / 60000.0
        values["resolveSlaMet"] = as_minutes <= sla["resolve"]
    return values


def excluded_reason(flat):
    """Why this alert is not being stored, or None to store it.

    Applied after fetching rather than in the query: the GraphQL filter
    operators differ between console versions, and a filter that silently
    matches nothing is worse than one that costs a little bandwidth. Discovery
    prints what this schema's FilterInput accepts, so it can move server-side
    once the operator name is known.
    """
    if ONLY_ALERT_ID:
        # It was asked for by name. Excluding it now would answer a question
        # nobody asked, and leave no record of the alert being looked at.
        return None
    severity = str(flat.get("severity") or "").strip().lower()
    if ONLY_SEVERITIES:
        # The allow-list wins: anything not named is dropped, including a
        # severity this console starts returning tomorrow.
        if severity not in {s.lower() for s in ONLY_SEVERITIES}:
            return "severity {} (not in {})".format(
                flat.get("severity"), sorted(ONLY_SEVERITIES))
    elif severity in {s.lower() for s in EXCLUDE_SEVERITIES}:
        return "severity {}".format(flat.get("severity"))
    status = str(flat.get("status") or "").strip().lower()
    if status in {s.lower() for s in EXCLUDE_STATUSES}:
        return "status {}".format(flat.get("status"))
    return None


def to_datetime(value):
    """An ISO timestamp as a datetime in UTC, or None.

    The original did value.split('.') with no guard, so a null timestamp -
    which this API does return for firstSeenAt and lastSeenAt - raised
    AttributeError and killed the whole run on one alert. It also assumed a
    trailing Z, so an offset like +00:00 failed to parse.

    What comes back is always timezone-aware and always UTC. A naive
    datetime would be read as UTC by the SDK anyway, which happens to be
    right for SentinelOne, but only by luck: the moment one timestamp
    arrives with an offset and another without, the two are compared
    against each other and the arithmetic is wrong by the offset. Being
    explicit costs a line.

    Microseconds go, when DROP_MICROSECONDS says so. The console sends
    them, Swimlane keeps them to the millisecond, and nobody reading a
    case wants to see .649000 on a detection time.
    """
    if not value or not isinstance(value, str):
        return None
    text = value.strip().replace("Z", "+00:00")
    when = None
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        head = text.split(".")[0].split("+")[0]
        for pattern in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                when = datetime.strptime(head, pattern)
                break
            except ValueError:
                continue
    if when is None:
        say("could not parse timestamp {!r}; stored as empty".format(value))
        return None

    if when.tzinfo is None:
        # The console sends UTC. Said rather than assumed.
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = when.astimezone(timezone.utc)
    if DROP_MICROSECONDS:
        when = when.replace(microsecond=0)
    return when


def as_text(value, key=None):
    """Anything Swimlane cannot take as-is, rendered readably.

    A list is joined for a text field and left alone for a list-shaped one,
    because those are the two shapes Swimlane accepts and sending the wrong
    one stores nothing.
    """
    if isinstance(value, (list, tuple)):
        kept = [v for v in value if v is not None]
        if key in LIST_FIELDS:
            return [str(v) for v in kept] or None
        return LIST_SEPARATOR.join(str(v) for v in kept)
    if isinstance(value, dict):
        return json.dumps(value)
    return value


# ======================================================================
# Discovery
# ======================================================================

def describe(alerts, app):
    """Print what came back, and what the application can hold.

    This is the step the mapping should be written from. It lists every key the
    API actually populated, every key that came back null across all alerts,
    and the application's own field names, so the two can be matched by eye
    instead of by assumption.
    """
    if not alerts:
        say("No alerts in the window. Widen it - lookback_minutes, or "
              "lookback_hours - and run again; an empty window tells you "
              "nothing about the shape.")
        return

    say("\n=== one alert, field by field ===")
    shown = 0
    for line in paths(alerts[0]):
        say("  " + line)
        shown += 1
        if shown >= RAW_LINES:
            say("  ... stopped at {} lines; raise RAW_LINES".format(RAW_LINES))
            break

    flats = [flatten(a) for a in alerts]
    keys = sorted({k for f in flats for k in f if k != "_details"})
    populated, always_null = [], []
    for key in keys:
        sample = next((f[key] for f in flats if f.get(key) not in (None, "", [])), None)
        (populated if sample is not None else always_null).append((key, sample))

    say("\n=== keys with data ({} of {}) ===".format(len(populated), len(keys)))
    for key, sample in populated:
        text = str(sample)
        say("  {:<24} {:<10} {}".format(
            key, type(sample).__name__, text[:60] + ("..." if len(text) > 60 else "")))

    say("\n=== keys that were null in all {} alert(s) ===".format(len(flats)))
    say("  " + (", ".join(k for k, _ in always_null) or "none"))

    # A blank duration has two quite different causes - the timestamps it
    # needs were missing, or it was computed and the field did not take it -
    # and only the first is visible from here. Say which.
    say("\n=== why a duration is blank ===")
    total = len(flats)
    for stamp in ("firstSeenAt", "detectedAt", "createdAt", "updatedAt",
                  "lastSeenAt", "resolvedTime"):
        have = sum(1 for f in flats if f.get(stamp))
        say("  {:<16} present on {} of {} alert(s)".format(stamp, have, total))

    for label, computed, sources in (
            ("timeToDetect", "timeToDetect", TIME_TO_DETECT_FROM),
            ("timeToRespond", "timeToRespond", TIME_TO_RESPOND_FROM),
            ("timeToResolve", "timeToResolve", ("createdAt", "resolvedTime"))):
        got = sum(1 for f in flats if f.get(computed) is not None)
        if sources is None:
            say("  {:<16} not computed - TIME_TO_RESPOND_FROM is None, and "
                  "no alert carries an analyst-action timestamp".format(label))
            continue
        missing = [s for s in sources
                   if not any(f.get(s) for f in flats)]
        note = ""
        if got == 0 and missing:
            note = "  <- {} is null on every alert".format(" and ".join(missing))
        say("  {:<16} computed on {} of {} ({} -> {}){}".format(
            label, got, total, sources[0], sources[1], note))
    say("  durations are written in {}; a Swimlane time-span field expects "
          "milliseconds".format(DURATION_UNIT))

    counts = {}
    for f in flats:
        key = str(f.get("severity"))
        counts[key] = counts.get(key, 0) + 1
    say("\n=== severity distribution ===")
    keeping = 0
    scored = []
    for value, count in sorted(counts.items(), key=lambda i: -i[1]):
        dropped = excluded_reason({"severity": value}) is not None
        keeping += 0 if dropped else count
        weight = SEVERITY_WEIGHTS.get(str(value).strip().lower())
        if not dropped and weight is not None:
            scored.append((weight, count))
        say("  {:<14} {:>4}   rbp-max {:<6}{}".format(
            value, count,
            "-" if weight is None else weight,
            "   <- excluded" if dropped else "   kept"))
    if scored:
        # What the dashboard will actually read, so the scale can be judged
        # against a real queue rather than in the abstract.
        total = sum(w * c for w, c in scored)
        alerts_scored = sum(c for _, c in scored)
        say("  rbp-max over the kept alerts: total {}, mean {:.1f}, peak {}"
              .format(total, total / alerts_scored, max(w for w, _ in scored)))
    unweighted = [v for v in counts
                  if SEVERITY_WEIGHTS.get(str(v).strip().lower()) is None]
    if unweighted:
        say("  no SEVERITY_WEIGHTS entry, so rbp-max stays empty: {}"
              .format(", ".join(sorted(unweighted))))
    rule = ("ONLY_SEVERITIES = {}".format(sorted(ONLY_SEVERITIES)) if ONLY_SEVERITIES
            else "EXCLUDE_SEVERITIES = {}".format(sorted(EXCLUDE_SEVERITIES) or "nothing"))
    say("  {} keeps {} of {} alert(s)".format(rule, keeping, len(flats)))

    if LIST_ROOT_QUERIES:
        say("\n=== every query this console exposes ===")
        try:
            roots = type_fields("Query", post_graphql)
        except Exception as error:
            roots = []
            say("  could not read the root Query type ({})".format(error))
        for field in sorted(roots, key=lambda f: f.get("name") or ""):
            kind, name = base_type(field.get("type"))
            args = ", ".join(
                "{}: {}".format(a.get("name"), base_type(a.get("type"))[1]
                                or base_type(a.get("type"))[0])
                for a in field.get("args") or [])
            say("  {:<34} -> {:<28} ({})".format(
                field.get("name"), name or kind, args or "no arguments"))
        if roots:
            say("  this script uses 'alerts' only. A raw or OCSF record, if "
                  "the console serves one at all, comes from one of the "
                  "others - name it and it can be fetched per alert.")

    say("\n=== schema fields matching {} ===".format(
        ", ".join(FIND_IN_SCHEMA)))
    try:
        hunted = list(schema_tree("UnifiedAlert", post_graphql, budget=4))
    except Exception as error:
        hunted = []
        say("  could not read the schema ({})".format(error))
    matched = [line for line in hunted
               if any(word in line.lower() for word in FIND_IN_SCHEMA)]
    if matched:
        for line in matched[:120]:
            say("  " + line)
        say("  a match needing an argument is fetchable once the argument "
              "is supplied; say which and it can be added.")
    else:
        say("  none. Nothing on UnifiedAlert carries the raw record.")

    say("\n=== UnifiedAlert, as the schema describes it ===")
    try:
        lines = list(schema_tree("UnifiedAlert", post_graphql, budget=3))
    except Exception as error:
        lines = []
        say("  could not read the schema ({})".format(error))
    shown = 0
    for line in lines:
        say("  " + line)
        shown += 1
        if shown >= 400:
            say("  ... stopped at 400 lines")
            break
    if lines:
        hits = [l for l in lines
                if any(word in l.lower()
                       for word in ("mitre", "tactic", "technique", "attack",
                                    "indicator"))]
        say("\n=== anything MITRE-shaped in that tree ===")
        if hits:
            for line in hits[:60]:
                say("  " + line)
            say("  a branch listed here but missing from the response was "
                  "not followed deep enough: add its name to DEEP_FIELDS.")
        else:
            say("  nothing. This console does not carry tactics or "
                  "techniques on the alert itself - the Raw Data tab is "
                  "showing the underlying threat, which is a different API "
                  "(/web/api/v2.1/threats) and a separate call.")

    say("\n=== FilterInput accepts ===")
    try:
        names = [f.get("name") for f in type_fields("FilterInput", post_graphql)]
        say("  " + (", ".join(n for n in names if n) or "none reported"))
        say("  (to filter server-side instead, add a clause to fetch_page's "
              "filters list using one of these)")
    except Exception as error:
        say("  could not read FilterInput ({})".format(error))

    global KEY_NAMES, KNOWN_NAMES, SELECTION_OPTIONS, BARE_KEYS, LOOSE_NAMES
    KEY_NAMES = key_to_name(app)
    KNOWN_NAMES = set(app_field_names(app))
    SELECTION_OPTIONS = selection_options(app)
    BARE_KEYS = bare_keys(app)
    LOOSE_NAMES = loose_names(app)
    dump_field_defs(app)

    say("\n=== fields on '{}' (display name <- key) ===".format(app_name))
    pairs = field_pairs(app)
    if pairs:
        for name, key in pairs:
            say("  {:<34} {}".format(name, key or "(no key reported)"))
        say("  FIELD_MAP must use the display name on the left. A key on the "
              "right is accepted by records.create and silently ignored.")
    else:
        say("  could not read the field list from this SDK version")
    say("\n=== dropdowns, and the options they will accept ===")
    if SELECTION_OPTIONS:
        for name in sorted(SELECTION_OPTIONS):
            say("  {:<26} {}".format(name, ", ".join(SELECTION_OPTIONS[name])))
        say("  SELECTION_VALUES must map each SentinelOne value to one of "
              "these, spelled exactly. A dropdown stores nothing else.")
        for key, table in sorted(SELECTION_VALUES.items()):
            field = resolve_field(FIELD_MAP.get(key))
            options = SELECTION_OPTIONS.get(field)
            if not options:
                continue
            wrong = sorted({v for v in table.values()
                            if v is not None and str(v) not in options})
            if wrong:
                say("  {} -> {}: not options: {}".format(
                    key, field, ", ".join(wrong)))
    else:
        say("  this SDK version does not report a field's options; the "
              "wording has to come from the application builder")

    names = app_field_names(app)

    if names:
        missing = [(k, v) for k, v in FIELD_MAP.items()
                   if resolve_field(v) not in names]
        unmapped = [k for k, _ in populated
                    if k not in FIELD_MAP and k not in SOURCES_ONLY]
        say("\n=== mapping check ===")
        if missing:
            say("  FIELD_MAP points at fields the app does not have:")
            for key, field in missing:
                say("    {!r} -> {!r}".format(key, field))
        else:
            say("  every FIELD_MAP target exists on the application")
        if unmapped:
            say("  populated keys not in FIELD_MAP (data you are discarding):")
            say("    " + ", ".join(unmapped))


def field_pairs(app):
    """(display name, key) for every field, however this SDK exposes them.

    An application field has both a display name and a key - "Alert ID" and
    something like ssa.alert-id. records.create takes the display name and
    quietly ignores anything else, so a key in FIELD_MAP writes nothing and
    raises nothing: the field just stays empty.
    """
    pairs = []
    for attribute in ("field_definitions", "_fields_by_name", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            for name, definition in value.items():
                key = None
                if isinstance(definition, dict):
                    key = definition.get("key") or definition.get("id")
                else:
                    key = getattr(definition, "key", None) or getattr(definition, "id", None)
                pairs.append((name, key))
        elif isinstance(value, (list, tuple)):
            for definition in value:
                if isinstance(definition, dict):
                    name = definition.get("name")
                    key = definition.get("key") or definition.get("id")
                else:
                    name = getattr(definition, "name", None)
                    key = getattr(definition, "key", None) or getattr(definition, "id", None)
                if name:
                    pairs.append((name, key))
        if pairs:
            return sorted(pairs)
    return pairs


def app_field_names(app):
    """Just the display names."""
    return sorted({name for name, _ in field_pairs(app) if name})


def selection_options(app):
    """Display name -> option list, for every selection field on the app.

    A selection field carries its own set of allowed values, and that set is
    the only thing it will store. Reading it here means a mismatch between
    SELECTION_VALUES and the dropdown is reported with both lists side by
    side, rather than showing up as an empty field weeks later.
    """
    found = {}
    # _fields_by_name first: the SDK's App has no field_definitions and no
    # fields, so this read nothing and every dropdown went unchecked. A
    # multi-select then refused a value outright and lost the whole record,
    # which is the one failure the check exists to prevent.
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            definitions = [(name, d) for name, d in value.items()]
        elif isinstance(value, (list, tuple)):
            definitions = [(None, d) for d in value]
        else:
            continue
        for name, definition in definitions:
            # Which of these a build uses is not knowable in advance, and
            # looking under one name only means the options read as absent and
            # every dropdown falls back to the console's own wording.
            holders = ("values", "options", "selectionValues", "valuesList",
                       "items", "choices", "selection_values")
            if isinstance(definition, dict):
                name = name or definition.get("name")
                raw = next((definition[h] for h in holders
                            if isinstance(definition.get(h), (list, tuple))
                            and definition[h]), None)
            else:
                name = name or getattr(definition, "name", None)
                raw = next((getattr(definition, h) for h in holders
                            if isinstance(getattr(definition, h, None),
                                          (list, tuple))
                            and getattr(definition, h)), None)
            if not name or not isinstance(raw, (list, tuple)) or not raw:
                continue
            options = []
            for option in raw:
                if isinstance(option, dict):
                    text = (option.get("name") or option.get("value")
                            or option.get("text") or option.get("label"))
                elif isinstance(option, str):
                    text = option
                else:
                    text = (getattr(option, "name", None)
                            or getattr(option, "value", None))
                if text:
                    options.append(str(text))
            if options:
                # Under both spellings. FIELD_MAP resolves to whichever of
                # the two the application answers to, and the lookup has to
                # find the options either way.
                found[str(name)] = options
                field_key = (definition.get("key")
                             if isinstance(definition, dict)
                             else getattr(definition, "key", None))
                if field_key:
                    found[str(field_key)] = options
        if found:
            return found
    return found


def key_to_name(app):
    """Field key -> display name, so either can be used in FIELD_MAP."""
    mapping = {}
    for name, key in field_pairs(app):
        if key and name:
            mapping[str(key)] = name
            mapping[str(key).lower()] = name
    return mapping


#: Field key -> display name, keyed on the part after the applet prefix. A key
#: is shown in the builder as na.offense-assigned-to or ssa.alert-id, and which
#: prefix a field carries depends on the applet it came from - so a mapping
#: written from one tenant's builder can name the right field under the wrong
#: prefix and match nothing. Consulted only after the exact spellings fail.
BARE_KEYS = {}


def bare_keys(app):
    """The same mapping as key_to_name, with the applet prefix dropped.

    Ambiguous suffixes are discarded rather than guessed at: if two applets
    both carry an offense-assigned-to, there is no way to tell from the
    mapping which was meant, and picking one silently is how a value ends up
    in the wrong field.
    """
    seen = {}
    for name, key in field_pairs(app):
        if not (key and name) or "." not in str(key):
            continue
        bare = str(key).rsplit(".", 1)[-1].strip().lower()
        if not bare:
            continue
        seen.setdefault(bare, set()).add(name)
    return {bare: next(iter(names)) for bare, names in seen.items()
            if len(names) == 1}


# ======================================================================
# Writing
# ======================================================================

#: Fields the application rejected. Populated at runtime from the first write
#: that names one, so a wrong entry in FIELD_MAP costs one retry rather than
#: every alert in the window - which matters when the field list is not known
#: in advance and the SDK will not report it.
UNKNOWN_FIELDS = set()


#: Field key -> display name, filled once from the application. A FIELD_MAP
#: entry naming a key is translated through this before the write.
KEY_NAMES = {}

#: Every display name on the application, so a candidate can be checked before
#: it is sent rather than after it has been silently dropped.
KNOWN_NAMES = set()

#: Display name -> the options a selection field will accept, read from the
#: application. A dropdown takes nothing else: hand it a value that is not on
#: its list and it stores nothing and says nothing, which is how Sev Tag came
#: to read Low for every alert. Empty when the SDK does not report options,
#: and then no check is made.
SELECTION_OPTIONS = {}

#: Field -> "console value -> option" for every value matched by spelling
#: rather than by a table entry. Nothing needs fixing when this appears; it is
#: printed so the translation a run performed is on the record.
OPTION_MATCHED = {}

#: Field -> values that no option matches, by table or by spelling. The field
#: is left alone rather than being sent a value the dropdown would refuse, and
#: these are named at the end of the run beside the options that do exist -
#: the fix is either an entry in SELECTION_VALUES or a new option on the field.
BAD_OPTIONS = {}


def _one_field(field):
    """A single candidate as a display name, or None if the app lacks it."""
    if field in KNOWN_NAMES:
        return field
    for probe in (field, str(field).lower()):
        if probe in KEY_NAMES:
            return KEY_NAMES[probe]
    # Last resort: the same key under a different applet prefix. Only taken
    # when the suffix names exactly one field, so this cannot pick the wrong
    # one of two look-alikes.
    bare = str(field).rsplit(".", 1)[-1].strip().lower()
    if bare in BARE_KEYS:
        matched = BARE_KEYS[bare]
        if str(field) != matched:
            PREFIX_MATCHED[str(field)] = matched
        return matched
    # Then the same name written with different separators. mitre_tactic and
    # mitre-tactics are one field to a person and two strings to a lookup,
    # and a mapping written from one tenant's builder routinely differs from
    # another's by exactly that. Singular and plural are also tried, since a
    # field holding several values gets named either way.
    for probe in (normalised(field), normalised(field).rstrip("s"),
                  normalised(field) + "s"):
        if not probe:
            continue
        matched = LOOSE_NAMES.get(probe)
        if matched:
            if str(field) != matched:
                PREFIX_MATCHED[str(field)] = matched
            return matched
    # A key the application did not report, or an app whose field list could
    # not be read: send it as given and let the write decide.
    return None if KNOWN_NAMES else field


#: Candidates matched only by dropping the applet prefix, reported at the end
#: of a run so the mapping can be corrected to the spelling the app uses.
PREFIX_MATCHED = {}

#: Every field name and key reduced to letters and single spaces -> the
#: display name. An ambiguous reduction is dropped rather than guessed at.
LOOSE_NAMES = {}


def loose_names(app):
    """name and key, separator-insensitive, for the last-resort match."""
    seen = {}
    for name, key in field_pairs(app):
        if not name:
            continue
        for spelling in (name, key):
            if not spelling:
                continue
            bare = normalised(str(spelling).rsplit(".", 1)[-1])
            if bare:
                seen.setdefault(bare, set()).add(name)
    return {bare: next(iter(names)) for bare, names in seen.items()
            if len(names) == 1}


def resolve_field(field):
    """The display name to write under, from a name, a key, or candidates.

    With several candidates the first the application actually has is used, so
    a mapping does not have to know whether this tenant spells it "Asset OS
    Type", "Asset Os Type" or ssa.asset-os-type.
    """
    candidates = field if isinstance(field, (tuple, list)) else (field,)
    for candidate in candidates:
        resolved = _one_field(candidate)
        if resolved:
            return resolved
    # Nothing matched. Return the first candidate so the failure is reported
    # under the name the mapping asked for.
    return candidates[0] if candidates else None


def normalised(text):
    """A value reduced to what two spellings of the same option share.

    SentinelOne writes IN_PROGRESS, a Swimlane dropdown displays In Progress,
    and they are the same option. Case, underscores, hyphens and runs of
    whitespace are the only differences in practice, so they are removed from
    both sides before comparing.
    """
    plain = str(text).strip().lower()
    for character in ("_", "-", "/"):
        plain = plain.replace(character, " ")
    return " ".join(plain.split())


def match_option(value, field):
    """The option this value means, matched against the ones the app reports.

    SELECTION_VALUES stays for the mappings that are decisions - RESOLVED
    meaning Closed, UNDEFINED meaning blank - rather than spellings. Anything
    that differs only in spelling is matched here, against the live option
    list, so a new dropdown needs no table at all and a table written from the
    wrong tenant cannot silently send a value that does not exist.
    """
    options = SELECTION_OPTIONS.get(field)
    if not options or value is None:
        return None
    wanted = normalised(value)
    if not wanted:
        return None
    for option in options:
        if normalised(option) == wanted:
            return option
    return None


def retitled(value, field):
    """The console's value as a dropdown is likely to spell it.

    Only reached when the field's options are unknown, so this is a guess and
    not a match. It is still a better guess than the console's own wording: no
    Swimlane dropdown this script has met displays CRITICAL or IN_PROGRESS.
    """
    if not TITLE_CASE_UNKNOWN_OPTIONS or value is None:
        return value
    words = normalised(value).split()
    if not words:
        return value
    guess = " ".join(word.capitalize() for word in words)
    if guess != str(value):
        RETITLED.setdefault(field or "?", set()).add(
            "{} -> {}".format(value, guess))
    return guess


def fallback_for(key, field, original):
    """The option to fall back to for this key, or None if there is not one."""
    wanted = SELECTION_FALLBACK.get(key)
    if wanted is None:
        return None
    options = SELECTION_OPTIONS.get(field) if field else None
    if options and wanted not in options:
        # The fallback is not an option either. Sending it would store
        # nothing, so it is reported alongside the value it was meant to save.
        BAD_OPTIONS.setdefault(field, set()).add(str(wanted))
        return None
    FELL_BACK.setdefault(field or key, set()).add("{} -> {}".format(
        "(no value)" if original in (None, "") else original, wanted))
    return wanted


def for_selection(key, value, field=None):
    """A selection field's option for this value, or the value unchanged.

    Translating at write time rather than in flatten keeps the console's own
    wording in the details field and the discovery listing, where it is the
    evidence, while the record gets the option its dropdown will accept.
    """
    table = SELECTION_VALUES.get(key)
    if value is None:
        # An alert with no severity at all still belongs somewhere, if the
        # field offers a place for it.
        return fallback_for(key, field, None)
    if not (table or SELECTION_OPTIONS.get(field)):
        return value
    lowered = str(value).strip().lower()
    if table and lowered in table:
        # An explicit decision, and it wins. A table entry mapping to None is
        # a deliberate blank, so there is nothing left to match.
        value = table[lowered]
        if value is None:
            return None
    else:
        matched = match_option(value, field)
        if matched is not None:
            if str(matched) != str(value):
                OPTION_MATCHED.setdefault(field, set()).add(
                    "{} -> {}".format(value, matched))
            value = matched
        elif table is not None:
            # A table exists and has no entry, and no option reads the same.
            UNMAPPED_SELECTIONS.setdefault(key, set()).add(str(value))
    # The dropdown has the last word. Where its options are known and none of
    # them is this value, sending it anyway stores nothing at best and costs a
    # rejected create and a retry at worst - so it is held back and reported.
    options = SELECTION_OPTIONS.get(field) if field else None
    if options and isinstance(value, (list, tuple)):
        # A multi-select takes a list, and one bad entry in it is refused
        # outright - a ValidationError that loses the whole record, not a
        # field quietly staying empty. So the list is filtered rather than
        # judged whole: the entries the field will take go in, the rest are
        # reported, and the alert is still stored.
        kept, refused = [], []
        for entry in value:
            matched = match_option(entry, field)
            if matched is not None and str(matched) in options:
                kept.append(str(matched))
            elif str(entry) in options:
                kept.append(str(entry))
            else:
                refused.append(str(entry))
        if refused:
            BAD_OPTIONS.setdefault(field, set()).update(refused)
        if kept:
            return kept
        return fallback_for(key, field, value)
    if options and value is not None and str(value) not in options:
        BAD_OPTIONS.setdefault(field, set()).add(str(value))
        return fallback_for(key, field, value)
    if not options:
        # The options could not be read, so nothing above matched anything.
        # Send the likeliest spelling rather than the console's.
        return retitled(value, field)
    return value


#: alert key -> the candidates tried, for every FIELD_MAP entry whose field
#: could not be matched to a field on the application. These never reach the
#: write at all, which is the quietest of all the failures: no value, no
#: error, and nothing in the record to suggest anything was attempted. They
#: used to be left to discovery, which is off on a normal run.
UNRESOLVED_FIELDS = {}


def payload_for(flat, field_names):
    """The FIELD_MAP pairs this alert can actually fill."""
    values = {}
    for key, field in FIELD_MAP.items():
        mapping = field
        field = resolve_field(field)
        if field in UNKNOWN_FIELDS:
            continue
        if field_names and field not in field_names:
            UNRESOLVED_FIELDS[key] = mapping
            continue
        raw = flat.get(key)
        value = to_datetime(raw) if key in DATE_KEYS else as_text(raw, key)
        if (key in DATE_KEYS and isinstance(value, datetime)
                and field not in DATE_FIELDS):
            # A text field. str(datetime) would put the UTC offset in it,
            # which reads badly and does not parse back; a plain
            # YYYY-MM-DD HH:MM:SS does both. A real date field is left the
            # datetime, which is what it wants.
            value = value.strftime(TEXT_TIME_FORMAT)
        value = for_selection(key, value, field)
        if value is None:
            continue
        if field in CALCULATED_FIELDS:
            # Swimlane computes this one. A write is accepted and discarded,
            # so it is not attempted and the field is named at the end.
            SKIPPED_CALCULATED.add(field)
            continue
        if field in NUMERIC_FIELDS and not is_number(value):
            # Swimlane raises on this, and the error names no field. Dropped
            # and reported instead, so one wrong field does not cost the
            # whole alert.
            TYPE_REFUSED[field] = value
            continue
        values[field] = value

    # The constants, after the alert's own values, so a field named in both
    # is the constant. They go through for_selection like everything else.
    for wanted, constant in CONSTANT_FIELDS.items():
        name = resolve_field(wanted)
        if not name or name in UNKNOWN_FIELDS:
            continue
        if field_names and name not in field_names:
            UNRESOLVED_FIELDS["constant {!r}".format(wanted)] = wanted
            continue
        settled = for_selection(None, constant, name)
        if settled is not None:
            values[name] = settled
    return values


def blame_fields(error, values):
    """Which of these field names the error mentions.

    The SDK does not hand back a structured "unknown field" error, but it does
    put the name in the message. Matching against the names actually sent is
    safer than parsing the text, and a false positive only costs one field.
    """
    text = str(error)
    named = {field for field in values if field and field in text}
    # A selection field named in the error is ambiguous: the field may be
    # missing, or present and refusing the value. Blaming it drops it for the
    # rest of the run, so a dropdown gets the benefit of the doubt and is
    # reported instead.
    refused = {field for field in named if field in SELECTION_OPTIONS}
    for field in sorted(refused):
        say("  {!r} refused {!r}; it accepts only: {}".format(
            field, values.get(field), ", ".join(SELECTION_OPTIONS[field])))
        BAD_OPTIONS.setdefault(field, set()).add(str(values.get(field)))
    UNKNOWN_FIELDS.update(named - refused)
    return named


#: Fields the application accepted without storing anything. Reported once at
#: the end rather than per alert.
SILENT_FIELDS = set()


def verify_written(record, values, alert_id):
    """Check the values actually landed on the record.

    records.create ignores a name it does not recognise instead of raising, so
    a field key used where a display name was wanted writes nothing and
    reports nothing. Reading the record back is the only way to catch it.
    """
    if record is None:
        return
    for field, sent in values.items():
        if field in SILENT_FIELDS:
            continue
        try:
            stored = record[field]
        except Exception:
            # The name is not addressable on the record either: same problem.
            SILENT_FIELDS.add(field)
            continue
        if sent in (None, ""):
            continue                      # a deliberate blank, not a dropped write
        if stored in (None, ""):
            SILENT_FIELDS.add(field)
            options = SELECTION_OPTIONS.get(field)
            if options:
                # A dropdown, so the name resolved and the value is the suspect.
                say("  {}: {!r} stored nothing - sent {!r}, and the dropdown "
                      "accepts only: {}".format(
                          alert_id, field, sent, ", ".join(options)))
            else:
                say("  {}: {!r} was accepted but stored nothing - it is "
                      "probably a field key where the display name is wanted"
                      .format(alert_id, field))
        elif (field in SELECTION_OPTIONS and sent not in (None, "")
              and str(stored) != str(sent)):
            # Accepted, non-empty, and not what was sent. Worth saying: a
            # dropdown that rewrites the value is not storing what we think.
            say("  {}: {!r} holds {!r}, not the {!r} that was sent"
                  .format(alert_id, field, stored, sent))


def untouched(verdict, status):
    """True when neither the verdict nor the status shows anyone has acted."""
    return (str(verdict or "").strip().lower() in UNTOUCHED_VERDICTS
            and str(status or "").strip().lower() in UNTOUCHED_STATUSES)


def stored(record, candidates):
    """A field's current value on the record, by whichever name it answers to."""
    for name in (candidates if isinstance(candidates, (tuple, list))
                 else (candidates,)):
        try:
            return record[resolve_field(name)]
        except Exception:
            continue
    return None


def clear_emptied(record, flat, values, field_names):
    """Blank the fields in CLEAR_WHEN_EMPTY that the console no longer fills.

    payload_for drops an empty value, which is what keeps a sync from wiping a
    field the API happens not to return. For the few fields that genuinely go
    back to empty - the assignee above all - that is wrong, and the record
    keeps naming a previous owner indefinitely.
    """
    cleared = dict(values)
    for key in CLEAR_WHEN_EMPTY:
        field = resolve_field(FIELD_MAP.get(key))
        if not field or field in cleared or field in UNKNOWN_FIELDS:
            continue
        if field_names and field not in field_names:
            continue
        if flat.get(key) not in (None, "", []):
            continue                      # the console sent a value; not our case
        if stored(record, FIELD_MAP.get(key)) in (None, ""):
            continue                      # already empty, nothing to do
        cleared[field] = None
    return cleared


def keep_analyst_values(record, values):
    """Drop writes that would overwrite a state only an analyst sets.

    On Hold is the case this exists for: it is an option on the Swimlane
    dropdown and not a SentinelOne status, so every sync would push the record
    from On Hold back to New and the triage would not survive ten minutes.
    """
    kept = dict(values)
    for key, owned in ANALYST_OWNED.items():
        field = resolve_field(FIELD_MAP.get(key))
        if field not in kept:
            continue
        current = str(stored(record, FIELD_MAP.get(key)) or "").strip().lower()
        if current in owned:
            kept.pop(field)
    return kept


def response_values(record, flat, field_names):
    """A response time, if this sync is the one that saw the alert get picked up.

    The transition is the whole point. An alert already acted on when first
    seen was responded to before this script was watching, so it gets nothing;
    one that was untouched last sync and is not now was picked up somewhere in
    between, and the interval between syncs is the resolution available.
    """
    respond_field = resolve_field(FIELD_MAP.get("timeToRespond"))
    if not respond_field or (field_names and respond_field not in field_names):
        return {}
    if stored(record, FIELD_MAP["timeToRespond"]) not in (None, ""):
        return {}                      # already measured; never overwrite it

    was = untouched(stored(record, FIELD_MAP.get("analystVerdict")),
                    stored(record, FIELD_MAP.get("status")))
    now_untouched = untouched(flat.get("analystVerdict"), flat.get("status"))
    if not was or now_untouched:
        return {}                      # no transition this sync

    seen_at = datetime.now(timezone.utc)
    elapsed = duration(flat.get("openedTime"), seen_at.isoformat())
    if elapsed is None:
        return {}
    say("  {}: picked up between syncs ({} -> {}); time to respond {} {}"
          .format(flat.get("id"),
                  stored(record, FIELD_MAP.get("status")) or "untouched",
                  flat.get("status"), elapsed, DURATION_UNIT))

    values = {respond_field: elapsed}
    responded_field = resolve_field(("Responded Time", "responded-time"))
    if responded_field and (not field_names or responded_field in field_names):
        values[responded_field] = seen_at
    return values


#: Set False once the fields are confirmed working, to keep the task log
#: short. One alert is traced, not every alert, so the cost is a few lines.
TRACE_SELECTIONS = True

#: Fetch each alert's raw OCSF record as a second GraphQL call.
#:
#: The record behind the console's Raw data tab is not a field on the alert -
#: a full depth-4 selection with nothing left out does not contain it - but it
#: is served by the same endpoint, as a per-alert lookup. Palo Alto's
#: SentinelOne integration exposes it as sentinelone-get-alert-with-raw-
#: indicators, taking an alert_id and returning "Full OCSF-formatted raw data
#: object for the alert", so the data is reachable; the field names are not
#: published, and differ between console versions, so they are discovered from
#: the schema rather than guessed.
#:
#: This costs ONE EXTRA CALL PER ALERT. On a two-hour window of sixty alerts
#: that is sixty calls on top of the page fetches, which is worth it for a
#: single alert being investigated and usually not for a scheduled sync. Hence
#: off by default, and limited when on.
FETCH_RAW_DATA = True

#: ...but only where the cost is worth paying, and a scheduled sync is not
#: where. The comment above has said so all along and the flag did not
#: enforce it.
#:
#: What it costs on an ordinary run: one introspection of the console's
#: schema - raw_data_plan reads the root Query type to find out how to ask
#: - and then one HTTP call for every alert in the window, up to a hundred.
#: A window with thirty alerts is thirty-one extra calls that nothing in
#: the sync's own mapping needs. A schema walk is what made every run at
#: the start of this work time out, and this path was never covered by
#: QUERY_FIRST.
#:
#: And it exactly matches which runs survive: a single alert_id fetches
#: one raw record, a scheduled run fetches up to a hundred.
#:
#: So: a named alert gets its raw record, because that is somebody looking
#: at one alert and waiting. Everything else does not, unless raw_data=yes
#: asks for it.
_raw_wanted = str(_input("raw_data", "") or "").strip().lower()
RAW_DATA_FORCED = _raw_wanted.startswith(("y", "t", "1"))
if FETCH_RAW_DATA and not (ONLY_ALERT_ID or RAW_DATA_FORCED):
    FETCH_RAW_DATA = False
    print("not fetching raw records: that is an introspection plus a call "
          "per alert, and no alert_id was named. Pass raw_data=yes to "
          "fetch them anyway.")

#: Never fetch the raw record for more than this many alerts in one run, so a
#: wide window cannot quietly make hundreds of calls. Raise it if a sync must
#: carry the record for every alert; the cost is one call each.
RAW_DATA_MAX_ALERTS = 100

#: How many raw records to print in full in the task log. The field on the
#: record holds all of them regardless - this is only about what is readable
#: in the log, where a hundred OCSF documents would bury everything else. The
#: alert named by ONLY_ALERT_ID is always printed, however this is set.
DUMP_RAW_RECORDS = 1

#: Field names on a single-alert query that may hold the raw record, tried in
#: order. The first the schema actually has is used.
RAW_DATA_FIELDS = ("rawData", "rawJson", "raw", "ocsf", "ocsfEvidence",
                   "evidence", "rawIndicators", "indicators", "observables")

#: Root query names that look like "one alert by id", tried before falling
#: back to any root query taking a single id-shaped argument.
SINGLE_ALERT_QUERIES = ("alert", "unifiedAlert", "alertById", "getAlert")

#: Words to hunt for across the whole GraphQL schema, printed with each
#: match's type and arguments.
#:
#: This exists because the console's Raw data tab and the unified alert are
#: two different documents. The tab shows an OCSF record - snake_case, with
#: finding_info, related_events and attacks[].tactic - while the alert is
#: camelCase with analytics, assets and attackPaths. The MITRE detail is in
#: the first and simply is not in the second, so no depth setting on
#: UnifiedAlert will ever reach it. What it needs is a different field, or a
#: different root query, and this names the candidates rather than guessing.
FIND_IN_SCHEMA = ("raw", "ocsf", "evidence", "json", "finding", "event",
                  "indicator", "attack", "tactic", "technique", "mitre",
                  "threat", "payload", "detail")

#: Introspect the root Query type and print every query the console offers,
#: with its arguments. "alerts" is the only one this script uses, and if the
#: raw record is reachable at all it is reachable through one of the others.
LIST_ROOT_QUERIES = True

#: Field names or keys whose raw definition is printed, exactly as the SDK
#: reports it. This is the one thing that settles a dropdown that will not
#: populate: it shows whether the field is a selection field at all, and under
#: which key its options are listed - which differs between builds, and an
#: option list looked for under the wrong name reads as no options and sends
#: the console's wording instead. Matched loosely, so "severity" catches
#: Severity Dropdown and severity-dropdown alike. Empty to print nothing.
DUMP_FIELD_DEFS = {"severity-dropdown", "alert-status"}

#: Extra alert keys to trace alongside the dropdowns. Add the key of any field
#: that is coming out empty: the trace separates the causes, which the empty
#: field cannot. "" is accepted as a key so a whole-record trace is possible
#: by listing FIELD_MAP's keys here.
TRACE_FIELDS = {"assigneeEmail", "assigneeName", "_details"}

_TRACED = []


def dump_field_defs(app):
    """Print the SDK's own definition for the fields named in DUMP_FIELD_DEFS."""
    if not DUMP_FIELD_DEFS:
        return
    wanted = [normalised(w) for w in DUMP_FIELD_DEFS if str(w).strip()]
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            definitions = list(value.values())
        elif isinstance(value, (list, tuple)):
            definitions = list(value)
        else:
            continue
        shown = 0
        for definition in definitions:
            if isinstance(definition, dict):
                label = "{} {}".format(definition.get("name") or "",
                                       definition.get("key") or "")
                body = definition
            else:
                label = "{} {}".format(getattr(definition, "name", "") or "",
                                       getattr(definition, "key", "") or "")
                body = {a: getattr(definition, a) for a in dir(definition)
                        if not a.startswith("_")
                        and not callable(getattr(definition, a, None))}
            haystack = normalised(label)
            if not any(w and w in haystack for w in wanted):
                continue
            if not shown:
                say("\n=== raw field definitions, from app.{} ==="
                      .format(attribute))
            shown += 1
            say("  {}".format(label.strip()))
            for shown_line, line in enumerate(paths(body)):
                if shown_line >= 60:
                    say("      ... truncated")
                    break
                say("      " + line)
        if shown:
            say("  the option list is whichever key above holds the "
                  "dropdown's wording; selection_options looks under values, "
                  "options, selectionValues, valuesList, items and choices")
            return
    say("\n=== raw field definitions ===")
    say("  this SDK version exposes no field list to read them from")


def trace_selections(flat, values):
    """Print the whole chain for each traced field, once per run.

    A field that stays empty has several possible causes - the name did not
    resolve to anything on the application, the alert carried no value, a
    dropdown had no entry for it, or the mapped value is not one of the
    dropdown's options - and every one of them looks identical from the
    record. Printing each step for a single alert separates them.
    """
    if not TRACE_SELECTIONS or _TRACED:
        return
    _TRACED.append(True)
    say("\n=== fields, for alert {} ===".format(flat.get("id")))
    for key in sorted(set(SELECTION_VALUES) | set(TRACE_FIELDS)):
        if key not in FIELD_MAP:
            say("  {}   <- not a FIELD_MAP key, so nothing is written for it"
                  .format(key))
            continue
        mapping = FIELD_MAP.get(key)
        field = resolve_field(mapping)
        raw = flat.get(key)
        mapped = for_selection(key, as_text(raw, key), field)
        options = SELECTION_OPTIONS.get(field)
        resolved_ok = field in KNOWN_NAMES
        say("  {}".format(key))
        say("      FIELD_MAP     {!r}".format(mapping))
        say("      resolves to   {!r}{}".format(
            field, "" if resolved_ok else
            "   <- NO field on this app answers to any of those"))
        if options:
            say("      options       {}".format(", ".join(options)))
            say("      alert sends   {!r}".format(raw))
            say("      mapped to     {!r}{}".format(
                mapped, "" if mapped is None or str(mapped) in options
                else "   <- NOT an option, so it will store nothing"))
        else:
            say("      field type    {}".format(
                "not a dropdown (text, number or date)" if resolved_ok
                else "unknown - the name did not resolve"))
            say("      alert sends   {!r}{}".format(
                raw, "   <- the alert carried no value, so nothing to write"
                if raw in (None, "", []) else ""))
        if not resolved_ok:
            reason = "no - the name does not match any field"
        elif field in values:
            reason = "yes"
        elif raw in (None, "", []):
            reason = "no - the alert sent nothing"
        else:
            reason = "no - dropped on the way to the write"
        say("      in the write  {}".format(reason))


def numeric_fields(app):
    """The fields this application stores as numbers.

    A Swimlane number field handed a string raises

        ValueError: Value must be one of <class \'numbers.Number\'>

    and the message never names the field. The same check runs on a search
    filter as well as on a write, so a text alert id against a numeric key
    field fails before anything is written at all, and says nothing useful
    about why.
    """
    found = set()
    # _fields_by_name first, and it is the one that works. The SDK's App has
    # no field_definitions attribute at all - app_field_names below knew
    # that and this did not, so it looked at nothing, found nothing, and
    # the check it exists to make never ran.
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, body) for body in value]
        else:
            continue
        for name, body in items:
            if isinstance(body, dict):
                # Two spellings, because the raw definition carries both:
                # $type is what the SDK maps a field class on, fieldType is
                # the short name the application uses.
                kind = "{} {}".format(body.get("$type") or "",
                                      body.get("fieldType") or "")
                names = (name, body.get("name"), body.get("key"))
            else:
                kind = "{} {}".format(getattr(body, "field_type", "") or "",
                                      getattr(body, "fieldType", "") or "")
                names = (name, getattr(body, "name", None),
                         getattr(body, "key", None))
            if "numeric" not in kind.replace(" ", "").lower():
                continue
            for candidate in names:
                if candidate:
                    found.add(candidate)
        if found:
            break
    return found


def date_fields(app):
    """The fields this application stores as dates.

    Which decides what shape a timestamp is written in. A Swimlane date
    field wants a datetime object and renders it itself; a text field
    gets str(datetime), which is "2026-12-03 22:26:00+00:00" - an offset
    nobody wants to read, and a shape the button scripts could not parse,
    so the arrival time they look for came back empty.

    Read rather than configured, so the same script is right before and
    after somebody changes one of these fields from text to Date & Time.
    The field keys do not move either way.
    """
    found = set()
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, body) for body in value]
        else:
            continue
        for name, body in items:
            if isinstance(body, dict):
                kind = "{} {}".format(body.get("$type") or "",
                                      body.get("fieldType") or "")
                names = (name, body.get("name"), body.get("key"))
            else:
                kind = "{} {}".format(getattr(body, "field_type", "") or "",
                                      getattr(body, "fieldType", "") or "")
                names = (name, getattr(body, "name", None),
                         getattr(body, "key", None))
            if "date" not in kind.replace(" ", "").lower():
                continue
            for candidate in names:
                if candidate:
                    found.add(candidate)
        if found:
            break
    return found


def calculated_fields(app):
    """The fields this application computes for itself.

    Marked by one of several flags depending on the field type and the
    build - calculated, formula, automatic date difference - so the
    definition is searched for any of them rather than one name.
    """
    marks = ("calculated", "iscalculated", "formula", "isformula",
             "automaticdatedifference", "autodatedifference",
             "datedifference", "isdatedifference")
    found = set()
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, body) for body in value]
        else:
            continue
        for name, body in items:
            if not isinstance(body, dict):
                continue
            computed = False
            for key, flag in body.items():
                if str(key).replace("_", "").lower() in marks and flag:
                    computed = True
                    break
            if not computed:
                continue
            for candidate in (name, body.get("name"), body.get("key")):
                if candidate:
                    found.add(candidate)
        if items:
            break
    return found


def is_number(value):
    """A number Swimlane will take. A bool is an int in Python and not one here."""
    return isinstance(value, numbers.Number) and not isinstance(value, bool)


def key_field_problem(alerts):
    """Why no alert can be stored, when the key field cannot hold an id.

    Worth stopping for rather than failing alert by alert: the search that
    matches a record to its alert runs against this field, so a mismatch
    here fails every single alert, before anything is written, with an
    error that names neither the field nor the reason.
    """
    if KEY_FIELD not in NUMERIC_FIELDS:
        return None
    sample = None
    for alert in alerts:
        if isinstance(alert, dict) and alert.get("id"):
            sample = str(alert["id"])
            break
    if sample is None:
        return None
    try:
        float(sample)
        return None                 # numeric ids; the field can hold them
    except (TypeError, ValueError):
        pass
    return ("{!r} is a number field on {!r}, and a SentinelOne alert id is "
            "not a number - this one is {!r}. The sync finds a record by "
            "searching that field, and Swimlane refuses the search itself, "
            "so every alert fails before anything is written. Point "
            "KEY_FIELD and FIELD_MAP[\'id\'] at a text field, or change "
            "that field\'s type.".format(KEY_FIELD, app_name, sample))


def load_known_ids(app):
    """Every Alert ID already on the application, in one search.

    columns is the whole point: without it Swimlane returns every field of
    every record, which is the thing that would be slow. limit 0 means all
    of them, and they arrive a page of a thousand at a time.

    A failure here is not fatal. The set goes to None and the run falls back
    to asking per alert, which is slower but correct.
    """
    try:
        found = app.records.search(limit=BULK_MAX_RECORDS + 1,
                                   page_size=1000, columns=[KEY_FIELD])
    except Exception as error:
        print("could not read the stored ids in one go ({}); asking per "
              "alert instead, which is slower.".format(str(error)[:120]))
        return None

    ids = set()
    seen = 0
    began = time.time()
    for record in found:
        # An optimisation that cannot afford itself is not one.
        #
        # This reads every record on the application - a page of a
        # thousand per call - to save a search per alert. On a small
        # application that is a good trade. On Olin Case Management it
        # spent a whole thirty second run and never reached the first
        # slice, which is why the backfill reported "writing records"
        # with no boundary to resume from: it had not started one.
        #
        # So it gets the same share as the rest of the fetching, and
        # hands back None when it runs out. None means ask per alert:
        # slower per alert, but it starts placing them immediately
        # instead of spending the run getting ready to.
        if time.time() - began > FETCH_BUDGET_SECONDS:
            print("reading the stored ids has taken more than {}s and is "
                  "not finished ({} so far); asking per alert instead. "
                  "This application is too large to read in one go."
                  .format(FETCH_BUDGET_SECONDS, seen))
            return None
        seen += 1
        if seen > BULK_MAX_RECORDS:
            # Incomplete, and an incomplete set is worse than none: an
            # alert whose record is in the part not read would be created a
            # second time.
            print("'{}' holds more than {} records, so the ids could not "
                  "all be read; asking per alert instead."
                  .format(app.name, BULK_MAX_RECORDS))
            return None
        try:
            value = record[KEY_FIELD]
        except Exception:
            continue
        if value not in (None, ""):
            ids.add(str(value))
    # Printed, not said. If this number is wrong every later count is
    # wrong with it, and a run that creates nothing looks the same as a
    # run with nothing to create.
    print("{} alert id(s) already on '{}'".format(len(ids), app.name))
    return ids


def backfill_constants(record, field_names):
    """Set each constant on a record that has none, touching nothing else."""
    if not (BACKFILL_CONSTANTS and CONSTANT_FIELDS):
        return {}
    filled = {}
    for wanted, constant in CONSTANT_FIELDS.items():
        name = resolve_field(wanted)
        if not name or name in UNKNOWN_FIELDS:
            continue
        if field_names and name not in field_names:
            continue
        try:
            current = record[name]
        except Exception:
            continue
        if current not in (None, "", []):
            continue                    # already answered; leave it alone
        settled = for_selection(None, constant, name)
        if settled is None:
            continue
        try:
            record[name] = settled
            filled[name] = settled
        except Exception as error:
            WRITE_REFUSED.setdefault(str(name), str(error)[:160])
    return filled


def reconcile(app, alerts, field_names):
    """What the console has in this window against what Swimlane has.

    Written to be read next to the console's own count, so it says what it
    counted and what it left out rather than one number on its own.
    """
    print("")
    print("window        {} to {} ({})".format(
        start_time.isoformat(timespec="seconds"),
        end_time.isoformat(timespec="seconds"), WINDOW_TEXT))
    print("windowed on   createdAt  (the console's list filters on Reported "
          "Time - not always the same alert)")
    if ONLY_SEVERITIES:
        print("severities    only {}".format(sorted(ONLY_SEVERITIES)))
    elif EXCLUDE_SEVERITIES:
        print("severities    all but {}{}".format(
            sorted(EXCLUDE_SEVERITIES),
            "  (dropped server-side too)" if SEVERITY_FILTER else ""))
    else:
        print("severities    all")

    excluded_by = {}
    eligible = []
    for alert in alerts:
        flat = flatten(alert)
        why = excluded_reason(flat)
        if why:
            excluded_by[why] = excluded_by.get(why, 0) + 1
            continue
        if flat.get("id"):
            eligible.append(str(flat["id"]))

    stored = load_known_ids(app)
    print("")
    print("fetched from the console   {}".format(len(alerts)))
    for why, count in sorted(excluded_by.items(), key=lambda i: -i[1]):
        print("  excluded {:<6} {}".format(count, why))
    print("should be in Swimlane      {}".format(len(eligible)))

    if stored is None:
        print("could not read the stored ids in one go, so the rest of this "
              "cannot be counted. Set EXISTING_CHECK to \"bulk\" and raise "
              "BULK_MAX_RECORDS, or run against a narrower window.")
        return {"mode": "reconcile", "fetched": len(alerts),
                "eligible": len(eligible), "excluded_by": excluded_by}

    present = [i for i in eligible if i in stored]
    missing = [i for i in eligible if i not in stored]
    print("actually in Swimlane       {}".format(len(present)))
    print("missing from Swimlane      {}".format(len(missing)))
    if missing:
        print("  first few: {}".format(", ".join(missing[:10])))
        print("  to store them, run again with RECONCILE = False")
    print("on the application in all  {}  (every alert ever synced, not "
          "just this window)".format(len(stored)))
    return {"mode": "reconcile", "fetched": len(alerts),
            "eligible": len(eligible), "in_swimlane": len(present),
            "missing": len(missing), "missing_ids": missing[:50],
            "excluded_by": excluded_by,
            "stored_in_total": len(stored),
            "window_start": start_time.isoformat(timespec="seconds"),
            "window_end": end_time.isoformat(timespec="seconds")}


def flush_pending(app, counts, failures):
    """Write the queued records, in one request if the batch is accepted."""
    if not PENDING:
        return
    batch, ids = list(PENDING), list(PENDING_IDS)
    del PENDING[:]
    del PENDING_IDS[:]
    counts["queued"] -= len(batch)
    try:
        app.records.bulk_create(*batch)
        counts["created"] += len(batch)
        return
    except Exception as error:
        print("the batch of {} was refused ({}); creating them one at a "
              "time to find which".format(len(batch), str(error)[:120]))

    # One of them is bad and the SDK will not say which, so they go in
    # singly. The others are stored and the bad one is named.
    for values, alert_id in zip(batch, ids):
        try:
            created = app.records.create(**values)
            verify_written(created, values, alert_id)
            counts["created"] += 1
        except Exception as error:
            counts["failed"] += 1
            failures.append("{}: {}: {}".format(
                alert_id, type(error).__name__, str(error)[:200]))


def upsert(app, flat, field_names):
    """Create the record, or update the one already holding this alert id.

    The original only created, so an alert whose status later changed kept the
    status it had when first seen. Storing the change is the point of syncing.
    """
    alert_id = flat.get("id")
    if not alert_id:
        return "skipped"

    values = payload_for(flat, field_names)
    trace_selections(flat, values)
    if not values:
        return "skipped"

    # Does a record for this alert already exist? The bulk set answers
    # without a round trip; without it, one search per alert.
    if KNOWN_IDS is not None:
        stored_already = str(alert_id) in KNOWN_IDS
        if stored_already and not UPDATE_EXISTING:
            return "already stored"
        existing = (list(app.records.search((KEY_FIELD, EQ, alert_id),
                                            limit=1))
                    if stored_already else [])
    else:
        # limit=1: the question is whether a record exists, and without
        # it the search keeps reading pages after the answer is known.
        # Columns are not narrowed here because the update path below
        # reads the record it finds.
        existing = list(app.records.search((KEY_FIELD, EQ, alert_id),
                                           limit=1))

    if not existing:
        # Remembered now rather than after the create, so the same alert
        # twice in one window cannot produce two records.
        if KNOWN_IDS is not None:
            KNOWN_IDS.add(str(alert_id))
        if BULK_CREATE:
            # Queued rather than written. The caller flushes when the batch
            # is full and again before the run ends, so nothing is left
            # waiting - and a run cut off before a flush simply has not
            # created them, which the next run puts right.
            PENDING.append(values)
            PENDING_IDS.append(str(alert_id))
            return "queued"
        try:
            created = app.records.create(**values)
            verify_written(created, values, alert_id)
        except Exception as error:
            named = blame_fields(error, values)
            if not named:
                raise
            # The application named a field it does not have. Drop it and try
            # once more: every later alert skips it too, so the cost is one
            # retry for the whole run rather than one failure per alert.
            # "rejected" covers two different things. A field the app does
            # not have stays dropped for the run; a dropdown that refused one
            # value is dropped from this write only, and the next alert may
            # carry a value it does accept.
            missing = sorted(named & UNKNOWN_FIELDS)
            refused = sorted(named - UNKNOWN_FIELDS)
            if missing:
                say("  the application does not have, dropping for the run: "
                      "{}".format(", ".join(missing)))
            if refused:
                say("  {}: writing without {} - the value it refused is "
                      "named above".format(alert_id, ", ".join(refused)))
            retry = {k: v for k, v in values.items() if k not in named}
            if not retry:
                raise
            created = app.records.create(**retry)
            verify_written(created, retry, alert_id)
        return "created"

    record = existing[0]
    if not UPDATE_EXISTING:
        # Already stored. The console has nothing new to tell it, but a
        # constant added since the record was created still has a blank
        # waiting for it.
        filled = backfill_constants(record, field_names)
        if filled:
            record.save()
            for name, value in filled.items():
                say("  {}: {} <- {!r}".format(alert_id, name, value))
            return "filled"
        return "already stored"
    if DETECT_RESPONSE_ON_SYNC:
        values.update(response_values(record, flat, field_names))
    values = clear_emptied(record, flat, values, field_names)
    values = keep_analyst_values(record, values)
    changed = False
    for field, value in values.items():
        try:
            if record[field] != value:
                record[field] = value
                changed = True
        except Exception as error:        # one bad field must not lose the rest
            WRITE_REFUSED.setdefault(str(field), str(error)[:160])
    if not changed:
        return "unchanged"
    record.save()
    # The update path used to stop here. Assignment to a selection field can
    # be accepted and then store nothing, exactly as create does, so the only
    # record whose fields were ever checked was a brand new one - and after
    # the first sync there are no new ones. Verify here too.
    verify_written(record, values, alert_id)
    return "updated"


# ======================================================================
# Run
# ======================================================================

def main():
    global QUERY

    print("mode: {}".format(MODE))
    mark = step("connecting to Swimlane")
    # default_timeout is the SDK's own per-call timeout and it is 60 out of
    # the box. verify_server_version costs a GET /settings on every connect
    # and tells a run nothing. retry sleeps five seconds up to five times on
    # a 5xx, which a task on a two minute schedule does not have.
    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        swimlane_user, swimlane_pwd, verify_ssl=False,
                        default_timeout=SWIMLANE_TIMEOUT,
                        verify_server_version=False,
                        retry=False)
    if STOP_AFTER == "connect":
        return _stopped_after("connect", mark)
    mark = step("fetching the application", mark)
    app = swimlane.apps.get(name=app_name)

    if STOP_AFTER == "app":
        return _stopped_after("app", mark)
    mark = step("building the query", mark)
    QUERY = resolve_query()
    if STOP_AFTER == "query":
        return _stopped_after("query", mark)
    mark = step("fetching alerts", mark)
    alerts = [] if slice_minutes else fetch_alerts()
    if STOP_AFTER == "fetch":
        return _stopped_after("fetch", mark, len(alerts))
    mark = step("reading the field definitions", mark)

    if DISCOVERY:
        describe(alerts, app)
        say("\nDISCOVERY mode: nothing was written. Fill in FIELD_MAP from "
              "the lists above, set DISCOVERY = False, and run again.")
        return {"mode": "discovery", "alerts_seen": len(alerts)}

    global KEY_NAMES, KNOWN_NAMES, SELECTION_OPTIONS, BARE_KEYS, LOOSE_NAMES
    KEY_NAMES = key_to_name(app)
    field_names = app_field_names(app)
    KNOWN_NAMES = set(field_names)
    SELECTION_OPTIONS = selection_options(app)
    BARE_KEYS = bare_keys(app)
    LOOSE_NAMES = loose_names(app)
    say("\ndropdowns whose options could be read: {}".format(
        ", ".join(sorted(SELECTION_OPTIONS)) or "none - see the definitions below"))
    if not SELECTION_OPTIONS:
        dump_field_defs(app)
    global NUMERIC_FIELDS, CALCULATED_FIELDS, DATE_FIELDS
    NUMERIC_FIELDS = numeric_fields(app)
    CALCULATED_FIELDS = calculated_fields(app)
    DATE_FIELDS = date_fields(app)
    say("date fields on this application: {}"
        .format(", ".join(sorted(DATE_FIELDS)) or "none found - timestamps "
                "will be written as text"))
    say("fields Swimlane calculates: {}"
        .format(", ".join(sorted(CALCULATED_FIELDS)) or "none found"))
    if STOP_AFTER == "fields":
        return _stopped_after("fields", mark, len(alerts))
    mark = step("writing records", mark)
    say("number fields on this application: {}"
        .format(", ".join(sorted(NUMERIC_FIELDS)) or "none found"))

    if RECONCILE:
        return reconcile(app, alerts, field_names)

    refusal = key_field_problem(alerts)
    if refusal:
        print(refusal)
        return {"mode": "sync", "ok": False, "alerts_seen": len(alerts),
                "message": refusal}

    global KNOWN_IDS
    # One named alert needs one search, never a read of the whole
    # application - which is what made a single alert_id run time out.
    if ONLY_ALERT_ID:
        wanted = "each"
    elif EXISTING_CHECK == "auto":
        # A backfill used to force bulk here, on the reasoning that
        # `alerts` is empty at this point - each slice fetches its own -
        # so counting it says "only a few" when thousands are coming.
        #
        # True, and the cure was worse. The bulk read asks for every
        # record on the application, and on Olin Case Management that
        # call never came back inside a thirty second run: the whole
        # budget went before the first slice began, which is why the
        # result said "writing records" with no boundary to resume from.
        # The time guard inside the read cannot help, because the loop it
        # guards only starts once the call has returned.
        #
        # So a backfill asks per alert unless told otherwise. One search
        # an alert is slower per alert and starts placing them at once,
        # and existing_check=bulk is there for an application small
        # enough to read whole.
        # Counted AFTER exclusion, which is the count that matters.
        #
        # len(alerts) is every alert the console returned, and this
        # console refuses the severity filter - so the INFO alerts it
        # was asked to leave out come back anyway and are dropped on
        # this side. A fifteen minute window of two real alerts and
        # forty INFO ones counted as forty-two, chose bulk, and spent
        # the whole run reading every record on the application to save
        # two searches.
        placeable = 0
        for alert in alerts:
            try:
                if not excluded_reason(flatten(alert)):
                    placeable += 1
            except Exception:
                placeable += 1
        print("{} of {} alert(s) to place; the rest are excluded"
              .format(placeable, len(alerts)))
        # "auto" never chooses bulk any more.
        #
        # The bulk read asks for every record on the application in one
        # call, and nothing inside it can stop that call once it has
        # started - the time guard sits in the loop over the result, and
        # the loop begins only when the call returns. On a large
        # application it does not return inside a run.
        #
        # An optimisation that can take the whole run and cannot be
        # interrupted does not belong on an automatic path. existing_check
        # = bulk asks for it deliberately, for an application small enough
        # that reading it whole is quick.
        wanted = "each"
    else:
        wanted = EXISTING_CHECK
    if wanted == "bulk":
        KNOWN_IDS = load_known_ids(app)
    else:
        KNOWN_IDS = None
        say("{} alert(s) to place: asking Swimlane per alert"
            .format(len(alerts)))

    counts = {"created": 0, "updated": 0, "unchanged": 0, "skipped": 0,
              "failed": 0, "excluded": 0, "already stored": 0, "filled": 0,
              "queued": 0}
    failures = []
    excluded_by = {}

    started = time.time()
    stopped = None
    seen = 0

    #: The longest a single alert has taken, so the loop can tell whether
    #: there is room for another one.
    slowest_alert = [0.0]
    placed = [0]

    def out_of_time(for_another=False):
        """Is the budget gone - or too nearly gone to start another?

        for_another is the whole point. Checking only "is the budget
        spent" lets the loop start an alert at the last moment, and that
        alert can run for a Swimlane search plus a save after it. The
        run then overshoots the deadline by the length of a call, the
        platform kills it, and the report never gets out.

        Which is exactly what was happening: every stage finished inside
        the limit on its own - connect, app, query, fetch, fields all
        returned - and only the whole run died. The write loop was the
        one place that could start work it had no time to finish.
        """
        if not RUN_BUDGET_SECONDS:
            return False
        left = RUN_BUDGET_SECONDS - (time.time() - started)
        if not for_another:
            return left <= 0
        # What the next one COULD cost, not what the last ones did.
        #
        # Reserving the slowest so far is optimistic in the one case that
        # matters: a run whose alerts have all been fast keeps a small
        # reserve, starts another with half a second left, and that one
        # hangs for a full search and save. Past speed does not bound the
        # next call - only the call cap does.
        #
        # So the worst an alert can take: two calls, a search for the
        # record and a save of it. The loop then always ends inside the
        # budget, and the run inside the deadline, however the console
        # behaves on any one alert.
        worst = max(slowest_alert[0], 2 * SWIMLANE_TIMEOUT)
        return left < worst

    def out_of_writes():
        written = counts["created"] + counts["updated"] + counts["filled"]
        return bool(MAX_WRITES_PER_RUN and written >= MAX_WRITES_PER_RUN)

    def store(batch):
        """Every alert in one batch, as far as the budget allows."""
        nonlocal_seen = 0
        for alert in batch:
            # The first alert of a run always goes ahead, however little
            # budget there is: a run that places nothing makes no
            # progress and the next one starts from the same place.
            if out_of_time() or out_of_writes():
                return nonlocal_seen, False
            if placed[0] and out_of_time(for_another=True):
                return nonlocal_seen, False
            nonlocal_seen += 1
            flat = flatten(alert)
            reason = excluded_reason(flat)
            if reason:
                counts["excluded"] += 1
                excluded_by[reason] = excluded_by.get(reason, 0) + 1
                continue
            at = time.time()
            try:
                counts[upsert(app, flat, field_names)] += 1
                if BULK_CREATE and len(PENDING) >= BULK_CREATE:
                    flush_pending(app, counts, failures)
            except Exception as error:
                # One malformed alert must not cost the whole window.
                counts["failed"] += 1
                failures.append("{}: {}: {}".format(
                    flat.get("id"), type(error).__name__, error))
            slowest_alert[0] = max(slowest_alert[0], time.time() - at)
            placed[0] += 1
            PLACED_SO_FAR[0] = placed[0]
        return nonlocal_seen, True

    resume_at = None
    if slice_minutes:
        # A backfill. Two days asked for in one fetch is one enormous page
        # walk and a task killed partway with nothing stored; in slices it
        # is a series of small ones, each of which finishes.
        #
        # Oldest first, so a run that stops partway has done a contiguous
        # stretch and what remains is one boundary forward rather than a
        # scattering - which is what makes resume_from a single value.
        global start_time, end_time
        whole_start = resume_from or start_time
        whole_end = end_time
        width = timedelta(minutes=slice_minutes)
        edge = whole_start
        done = 0
        #: The longest a slice has taken so far, fetch and store together.
        #: What the guard below spends rather than a fixed fraction.
        slowest_slice = 0.0
        total = max(1, int((whole_end - whole_start) / width) + 1)
        print("backfilling {} to {} in {} slice(s) of {} minutes"
              .format(whole_start.strftime("%Y-%m-%d %H:%M"),
                      whole_end.strftime("%Y-%m-%d %H:%M"),
                      total, slice_minutes))

        while edge < whole_end:
            RESUME_AT[0] = edge
            # A fetch cannot be interrupted, so a slice is only started
            # if there is time left to finish it. How long that takes is
            # not a guess: the slices already done say so, and the
            # slowest of them is the honest estimate for the next.
            #
            # This was a flat fraction of the budget, which was wrong in
            # both directions. A slice fetching the whole window took 13
            # seconds and the flat rule let one start with 8 left; now
            # the windows are right a slice costs well under a second,
            # and the same rule threw away the last 40% of every run.
            if (RUN_BUDGET_SECONDS and done
                    and (RUN_BUDGET_SECONDS - (time.time() - started)
                         < slowest_slice * 1.25)):
                resume_at = edge
                stopped = "{} seconds".format(RUN_BUDGET_SECONDS)
                break
            if out_of_time() or out_of_writes():
                resume_at = edge
                stopped = ("{} writes".format(MAX_WRITES_PER_RUN)
                           if out_of_writes()
                           else "{} seconds".format(RUN_BUDGET_SECONDS))
                break
            start_time = edge
            end_time = min(edge + width, whole_end)
            at = time.time()
            batch = fetch_alerts()
            fetched_in = time.time() - at
            alerts.extend(batch)
            at = time.time()
            took, finished = store(batch)
            stored_in = time.time() - at
            slowest_slice = max(slowest_slice, fetched_in + stored_in)
            seen += took
            done += 1
            # Fetching and storing timed apart. A slice that runs out of
            # budget having stored almost nothing can mean either, and the
            # two want opposite fixes - a bigger page_size against a
            # bigger batch - so the line says which.
            print("  {} to {}  {} alert(s): fetched in {:.1f}s, {} stored "
                  "in {:.1f}s, {} created so far"
                  .format(start_time.strftime("%m-%d %H:%M"),
                          end_time.strftime("%H:%M"), len(batch),
                          fetched_in, took, stored_in, counts["created"]))
            if not finished:
                # The budget ran out inside this slice. Its own start is
                # where to resume: the alerts already stored come back
                # "already stored" and cost nothing.
                resume_at = start_time
                stopped = ("{} writes".format(MAX_WRITES_PER_RUN)
                           if out_of_writes()
                           else "{} seconds".format(RUN_BUDGET_SECONDS))
                break
            edge = end_time
            RESUME_AT[0] = edge
        start_time, end_time = whole_start, whole_end
        if edge >= whole_end:
            RESUME_AT[0] = None          # finished; nothing to resume
    else:
        seen, finished = store(alerts)
        if not finished:
            stopped = ("{} writes".format(MAX_WRITES_PER_RUN)
                       if out_of_writes()
                       else "{} seconds".format(RUN_BUDGET_SECONDS))

    # Whatever is still queued goes now, however the loop ended.
    flush_pending(app, counts, failures)

    mark = step("", mark)
    left = len(alerts) - seen
    if resume_at:
        # Always printed. It is the one thing the next run needs.
        print("")
        print("ran out of {} partway. To carry on, run again with"
              .format(stopped))
        print("    resume_from = {}".format(
            resume_at.strftime("%Y-%m-%d %H:%M")))
        print("and the same start_time and end_time. Alerts already stored "
              "come back as 'already stored' and cost no write.")
    if stopped and not resume_at:
        # Always printed. A run that stopped short and does not say so looks
        # exactly like one that finished.
        print("stopped after {} of {} alert(s) at {}. {} left - run again to "
              "continue: a record already brought up to date comes back "
              "unchanged and costs no write."
              .format(seen, len(alerts), stopped, left))

    # Always printed. A run too slow to finish cannot be fixed without
    # knowing which stage took the time.
    if STAGES:
        print("where the time went: {}".format(", ".join(
            "{} {:.1f}s".format(label, seconds) for label, seconds in STAGES)))

    # Always printed. One line is what a scheduled run should leave behind.
    print("{} alert(s): {created} created, {already} already stored, "
          "{filled} filled, {updated} updated, {unchanged} unchanged, "
          "{queued} queued, "
          "{excluded} excluded, {skipped} skipped, {failed} failed".format(
              len(alerts), already=counts["already stored"], **{
                  key: value for key, value in counts.items()
                  if key != "already stored"}))
    if SKIPPED_CALCULATED:
        # Always printed. Otherwise a field left blank on purpose looks
        # exactly like one left blank by a mistake in the mapping.
        print("Swimlane calculates these, so nothing was written to them: {}"
              .format(", ".join(sorted(SKIPPED_CALCULATED))))
    if WRITE_REFUSED:
        # Always printed. A field that would not take its value leaves a
        # blank on the record and nothing else to show for it.
        print("the record would not take these, so they are empty:")
        for field, why in sorted(WRITE_REFUSED.items()):
            print("  {:<32} {}".format(field, why))
    if TYPE_REFUSED:
        # Always printed: a dropped value is a field quietly staying empty.
        print("a number field would not take these, so they were not "
              "written:")
        for field, value in sorted(TYPE_REFUSED.items()):
            print("  {:<32} {!r}".format(field, value))
    if not UPDATE_EXISTING and counts["already stored"]:
        say("  an alert already in Swimlane was left untouched "
              "(UPDATE_EXISTING is False)")
    for reason, count in sorted(excluded_by.items(), key=lambda i: -i[1]):
        say("  excluded {} on {}".format(count, reason))
    if UNKNOWN_FIELDS:
        # The real field list, learned the hard way. Remove these from
        # FIELD_MAP, or add them to the application.
        say("the application does not have: {}"
              .format(", ".join(sorted(UNKNOWN_FIELDS))))
    if MITRE_PATHS:
        say("MITRE detail was found at:")
        for where, ids in sorted(MITRE_PATHS.items()):
            say("  {:<52} on {} alert(s)".format(where, len(ids)))
        say("  set REPORT_MITRE_PATHS = False once the fields are mapped")
    elif REPORT_MITRE_PATHS and FIELD_MAP.get("mitre"):
        say("no MITRE detail anywhere in the response. Either this console "
              "does not expose tactics on the alert - they may be on the "
              "threat rather than the alert - or the branch holding them was "
              "not followed: run with DISCOVERY = True, read the schema tree "
              "it prints, and add the branch to DEEP_FIELDS.")
    if RETITLED:
        say("options could not be read, so these were retitled as a guess:")
        for field, pairs in sorted(RETITLED.items()):
            say("  {}: {}".format(field, "; ".join(sorted(pairs))))
        say("  if a field above is still empty, its options are worded "
              "differently - put the exact wording in SELECTION_VALUES")
    if FELL_BACK:
        say("no option matched, so the field took its fallback:")
        for field, pairs in sorted(FELL_BACK.items()):
            say("  {}: {}".format(field, "; ".join(sorted(pairs))))
    if OPTION_MATCHED:
        say("matched to a dropdown option by spelling:")
        for field, pairs in sorted(OPTION_MATCHED.items()):
            say("  {}: {}".format(field, "; ".join(sorted(pairs))))
    if PREFIX_MATCHED:
        say("matched only after dropping the applet prefix - worth "
              "correcting in FIELD_MAP:")
        for wanted, matched in sorted(PREFIX_MATCHED.items()):
            say("  {!r} -> {!r}".format(wanted, matched))
    if UNRESOLVED_FIELDS:
        # Never written, and nothing about the record would show it. The
        # candidates are printed because the fix is a name: run with
        # DISCOVERY = True and copy the spelling the application reports.
        say("no field on '{}' matches these FIELD_MAP entries, so they were "
              "never written:".format(app_name))
        for key, mapping in sorted(UNRESOLVED_FIELDS.items()):
            tried = mapping if isinstance(mapping, (tuple, list)) else (mapping,)
            say("  {:<18} tried {}".format(
                key, ", ".join(repr(t) for t in tried)))
    if SILENT_FIELDS:
        say("accepted but stored nothing (use the display name, not the key): "
              "{}".format(", ".join(sorted(SILENT_FIELDS))))
    if UNMAPPED_SELECTIONS:
        # Written through as-is, so they landed only if the dropdown happens to
        # carry them. Add them to SELECTION_VALUES, or to the dropdown.
        say("values with no entry in SELECTION_VALUES:")
        # Not `seen`. That name holds the count of alerts processed, and
        # a for target leaks into the function scope - so this loop used
        # to replace the count with the last set of values it printed,
        # and the task reported "alerts_processed": ["CRITICAL"].
        for key, values_seen in sorted(UNMAPPED_SELECTIONS.items()):
            say("  {:<18} {}".format(key, ", ".join(sorted(values_seen))))
    if BAD_OPTIONS:
        # Both lists are printed because the fix is either a SELECTION_VALUES
        # entry on the left or a new option on the field on the right.
        say("no option matches these, so the field was left alone:")
        for field, values_seen in sorted(BAD_OPTIONS.items()):
            say("  {}: had {}".format(field, ", ".join(sorted(values_seen))))
            say("  {}  accepts {}".format(
                " " * len(field), ", ".join(SELECTION_OPTIONS.get(field, []))))
    # Always printed. A failed alert is the one thing a quiet run must not
    # swallow; it is also in the task's outputs, under "failures".
    for line in failures[:20]:
        print("FAILED {}".format(line))

    result = {"mode": "sync", "alerts_seen": len(alerts),
              "alerts_processed": seen, "alerts_left": left,
              "mode": MODE,
              "stopped_early": stopped, "failures": failures[:20],
              "resume_from": (resume_at.strftime("%Y-%m-%d %H:%M")
                              if resume_at else None),
              "slice_minutes": slice_minutes,
              "unknown_fields": sorted(UNKNOWN_FIELDS),
              "silent_fields": sorted(SILENT_FIELDS),
              "bad_options": {f: sorted(v) for f, v in BAD_OPTIONS.items()},
              "unresolved_fields": sorted(UNRESOLVED_FIELDS),
              "write_refused": WRITE_REFUSED,
              "skipped_calculated": sorted(SKIPPED_CALCULATED),
              "excluded_by": excluded_by}
    result.update(counts)
    return result


def jsonable(value, depth=0):
    """The same value, in types json.dump will take.

    Swimlane serialises the whole task context once the script has
    returned, with json.dump and no default= - so a value it cannot encode
    is not an error this script can catch. It is a traceback in place of
    the result, on a run that has already finished and already written its
    records. The task reads as failed and says nothing about the sync.

    A set is the one that bit: several of the things worth reporting are
    collected in sets, and one reaching the sink unconverted is enough.
    Rather than convert each by hand and miss the next one, everything
    going out is put through this.
    """
    if depth > 12:                      # self-referencing structure
        return str(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(key): jsonable(item, depth + 1)
                for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(str(item) for item in value)
    if isinstance(value, (list, tuple)):
        return [jsonable(item, depth + 1) for item in value]
    return str(value)                   # datetime, Decimal, a record, ...


def publish(result):
    """Hand the result back, however this build exposes the sink.

    sw_outputs is a dict in some Swimlane versions and a list in others, and
    the run is already finished by the time it is written - so a mismatch here
    must never turn a successful sync into a failed task.
    """
    result = jsonable(result)
    scope = globals()
    sink = scope.get("sw_outputs")
    try:
        if isinstance(sink, dict):
            sink.update(result)
        elif isinstance(sink, list):
            sink.append(result)
        else:
            scope["sw_outputs"] = dict(result)
    except Exception as error:
        say("could not publish outputs ({}); the run itself succeeded"
              .format(error))
    return result


def _stopped_after(stage, mark, seen=None):
    """Come back now, having done everything up to and including stage."""
    step("", mark)
    print("stopped after {!r}, as asked. Everything up to here finished."
          .format(stage))
    return {"mode": "sync", "ok": True, "stopped_after": stage,
            "alerts_seen": seen,
            "stages": {label: round(seconds, 1)
                       for label, seconds in STAGES},
            "message": "stopped after {}".format(stage)}


def run_with_deadline():
    """main(), but it always comes back.

    A task Swimlane kills returns nothing - not the summary, not the stage
    timings, not even which stage it was in. A thread with a deadline
    returns all three, which is the difference between a timeout that can
    be diagnosed and one that can only be guessed at.
    """
    if not TASK_DEADLINE:
        return main()

    import threading
    box = {}

    def work():
        try:
            box["result"] = main()
        except Exception as error:
            import traceback
            traceback.print_exc()
            box["result"] = {"mode": "sync", "ok": False,
                             "failed_at": NOW_DOING[0],
                             "message": "{} while {}".format(
                                 str(error)[:200], NOW_DOING[0])}

    worker = threading.Thread(target=work)
    worker.daemon = True                # must not hold the task open
    worker.start()
    worker.join(TASK_DEADLINE)

    if worker.is_alive():
        done = ", ".join("{} {:.1f}s".format(label, seconds)
                         for label, seconds in STAGES) or "nothing"
        message = ("gave up after {}s while {}. Stages completed: {}."
                   .format(TASK_DEADLINE, NOW_DOING[0] or "finishing", done))
        print(message)
        if RESUME_AT[0]:
            # The backfill was partway through a slice. Everything before
            # this boundary is stored, so the next run starts here.
            print("the backfill reached {}. Run again with"
                  .format(RESUME_AT[0].strftime("%Y-%m-%d %H:%M")))
            print("    resume_from = {}".format(
                RESUME_AT[0].strftime("%Y-%m-%d %H:%M")))
            print("and the same start_time and end_time.")
        try:
            sys.stdout.flush()
        except Exception:
            pass
        return {"mode": "sync", "ok": False, "timed_out": True,
                "stuck_at": NOW_DOING[0], "seconds": TASK_DEADLINE,
                "alerts_placed_before_the_deadline": PLACED_SO_FAR[0],
                "resume_from": (RESUME_AT[0].strftime("%Y-%m-%d %H:%M")
                                if RESUME_AT[0] else None),
                "stages": {label: round(seconds, 1)
                           for label, seconds in STAGES},
                "message": message}
    return box.get("result") or {"mode": "sync", "ok": False,
                                 "message": "no result"}


outputs = publish(run_with_deadline())
