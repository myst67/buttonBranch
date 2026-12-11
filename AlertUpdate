"""One SentinelOne alert, refreshed onto its Swimlane record.

Split out of PollAlerts, which runs every two minutes and must stay
small and predictable. Everything here is work that only makes sense
for one named alert, and most of it costs a call the scheduled poll
cannot afford per alert:

  - the alert's OCSF raw document, for the process block and the
    Threat Info columns, which are not on the unified alert at all
  - a refresh of the record that already exists, rather than skipping
    it, leaving status, assignee and anything else an analyst owns
    untouched
  - the wider GraphQL selection, pruned field by field against what
    this console will actually serve
  - the Threat Info and Agent Info columns, and their aliases

PollAlerts keeps the shape it had before any of this: a window, new
records only, nothing per-alert. If this script is slow or breaks, the
two-minute schedule is unaffected.

Inputs expected on the task
---------------------------
swimlane_user, swimlane_pwd, sentinelone_api_token   (required)
s1_console_url    e.g. "https://xyz.sentinelone.net"  (required)
alert_id          the one alert to refresh            (required)

app_name          overrides APP_NAME below           (optional)
update_existing   "no" to read and report, writing nothing (optional)
list_fields       describe a console type and stop    (optional)
task_seconds      the run's own deadline, default 30  (optional)
                  It only helps if it fires before the platform's.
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
SCRIPT_VERSION = "alert-update 2026-12-11-f assignee"
print("SentinelOne single-alert update, build {}"
      .format(SCRIPT_VERSION))

VERBOSE = False


def say(*args, **kwargs):
    """print(), unless the run is meant to be quiet."""
    if VERBOSE:
        print(*args, **kwargs)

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
#: "json", "paths" or "both".
#:
#: json, not both. The paths listing is the same document written out a
#: second time, one line per leaf, so "both" put two copies of every
#: alert in the field - and the field is written on every record and
#: read back in full by a refresh, which is the slowest thing either
#: does.
DETAILS_FORMAT = "json"

#: Swimlane text fields have a size limit and a very long alert can exceed it.
#: The text is cut at this length with a line saying so, rather than the write
#: failing and losing the record.
#: 20000, not 120000. A record carrying 120k of text costs that on
#: every write, and a refresh reads it back before deciding whether
#: anything changed: a single-alert refresh was moving a quarter of a
#: megabyte to establish that nothing had. 20k holds the whole of an
#: ordinary alert; the long ones say where they were cut.
DETAILS_MAX_CHARS = 20000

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

    # The Threat Info group. Every one of these is on the OCSF record
    # and none of them is on the unified alert, which is why the whole
    # block sat empty while the asset columns beside it filled. They
    # are populated only for a named alert, because that is the only
    # run that fetches the raw record.
    "threatSha1": ("Threat Info SHA1", "threat-info-sha1"),
    "threatSha256": ("Threat Info SHA256", "threat-info-sha256"),
    "threatFilePath": ("Threat Info File Path",),
    "threatProcessUser": ("Threat Info Process User",),
    "threatFileSize": ("Threat Info File Size",),
    "threatFileVerification": ("Threat Info File Verification Type",),
    "threatFileExtension": ("Threat Info File Extension",),
    "threatFileExtensionType": ("Threat Info File Extension Type",),
    "threatPublisher": ("Threat Info Publisher Name",),
    "threatMitigationStatus": ("Threat Info Mitigation Status",),
    "threatConfidenceLevel": ("Threat Info Confidence Level",),
    "agentComputerName": ("Agent Realtime Info Agent Computer Name",),

    # The rest of the Threat Info group. Every one of these is a fact
    # the sync already has under the unified alert's own name; they are
    # listed again here because the application keeps a second copy of
    # it under the old threats API's naming, and a column nobody fills
    # reads as a broken integration rather than as a duplicate.
    "threatThreatName": ("Threat Info Threat Name",),
    "threatThreatId": ("Threat Info Threat ID",),
    "threatClassification": ("Threat Info Classification",),
    "threatStoryline": ("Threat Info Storyline",),
    "threatAnalystVerdict": ("Threat Info Analyst Verdict",),
    "threatIncidentStatus": ("Threat Info Incident Status",),
    "threatIncidentStatusDesc": ("Threat Info Incident Status Description",),
    "threatCreatedAt": ("Threat Info Created At",),
    "threatUpdatedAt": ("Threat Info Updated At",),
    "threatIdentifiedAt": ("Threat Info Identified At",),
    "threatDetectionType": ("Threat Info Detection Type",),
    "threatEngines": ("Threat Info Engines",),
    "threatDetectionEnginesKey": ("Threat Info Detection Engines Key",),
    "threatDetectionEnginesTitle": ("Threat Info Detection Engines Title",),
    "threatOriginatorProcess": ("Threat Info Originator Process",),
    "threatInitiatingUserId": ("Threat Info Initiating User ID",),
    "threatMd5": ("Threat Info MD5",),
    "threatValidCertificate": ("Threat Info Is Valid Certificate",),
    "threatCertificateId": ("Threat Info Certificate ID",),
    "threatCollectionId": ("Threat Info Collection ID",),
    "threatMitigationStatusDesc": ("Threat Info Mitigation Status Description",),
    "threatMitigatedPreemptively": ("Threat Info Mitigated Preemptively",),
    "customDetectionRuleName": ("Custom Detection Rules Rule Name",),

    # The agent, under both names the application gives it.
    "agentRealtimeComputerName": ("Agent Realtime Info Agent Computer Name",),
    "agentRealtimeOsName": ("Agent Realtime Info Agent OS Name",),
    "agentRealtimeUuid": ("Agent Realtime Info Agent UUID",),
    "agentRealtimeSiteName": ("Agent Realtime Info Site Name",),
    "agentRealtimeNetworkStatus": ("Agent Realtime Info Agent Network Status",),
    "agentRealtimeInterfacesInet": ("Agent Realtime Info Network Interfaces Inet",),
    "agentRealtimeMitigationMode": ("Agent Realtime Info Agent Mitigation Mode",),
    "agentDetectionUuid": ("Agent Detection Info Agent UUID",),
    "agentDetectionOsName": ("Agent Detection Info Agent OS Name",),
    "agentDetectionMitigationMode": ("Agent Detection Info Agent Mitigation Mode",),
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

#: Scope groups whose alerts are not wanted in Swimlane at all.
#:
#: Matched as a substring of the alert's group name, lowercased, so
#: "safebreach" catches z_SafeBreach without anyone having to spell the
#: prefix. SafeBreach is simulated attack traffic: real alerts about
#: things that were never real, and a case queue is the wrong place
#: for them.
#:
#: The exclude_groups input replaces this list; blank keeps it.
EXCLUDE_GROUPS = {"safebreach"}

#: Alerts seen with no group name at all, counted so an exclusion that
#: matches nothing can be told from one with nothing to match on.
NO_GROUP_NAME = [0]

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
#: Severities renamed on the way in, before anything reads them.
#:
#: Applied once in flatten, so the tag, the dropdown, the weight, the SLA
#: and the exclusions all agree. Renaming it later in one place and not
#: the others is how a record ends up saying High in one field and
#: Critical in another.
#:
#: Two things follow from critical -> HIGH and both are intended: the SLA
#: is the High one, and the count script folds the same way so the
#: comparison stays like for like.
SEVERITY_AS = {"critical": "HIGH"}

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
#: When this run began, for the stages that have to decide whether
#: there is time left to do their work at all.
#:
#: The deadline we set only helps if it fires before the platform's,
#: and on this tenant the platform's is under fifteen seconds - so a
#: stage that takes ten is not something to report on afterwards, it
#: is something not to start.
RUN_STARTED = time.time()


def seconds_left():
    """What remains of this run's own deadline."""
    return TASK_DEADLINE - (time.time() - RUN_STARTED)


STAGES = []

#: The stage running right now, so a run that never finishes can still say
#: what it was doing when the time ran out.
NOW_DOING = ["starting"]


def step(label, since=None):
    """Close the stage that was running, and name the one starting now.

    Printed, not whispered. Our own deadline returns the stage it was
    in, but a run the PLATFORM kills returns nothing at all - and then
    the only evidence left is what was already on stdout. One line per
    stage is the difference between "Timeout Error" and knowing which
    call did not come back.
    """
    now = time.time()
    if since is not None and NOW_DOING[0]:
        STAGES.append((NOW_DOING[0], now - since))
        print("... {} took {:.1f}s".format(NOW_DOING[0], now - since))
    NOW_DOING[0] = label
    if label:
        print("... {}".format(label))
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

#: Keys whose value is an ISO timestamp and must reach Swimlane as a datetime.
DATE_KEYS = {"detectedAt", "createdAt", "updatedAt", "firstSeenAt", "lastSeenAt",
             "detectionTime", "openedTime", "resolvedTime",
             "threatCreatedAt", "threatUpdatedAt", "threatIdentifiedAt"}

#: new key -> the key it copies. The application keeps the same fact
#: under more than one name - the agent's UUID appears under both
#: Agent Detection Info and Agent Realtime Info, and the alert's own
#: name, status and timestamps appear again under Threat Info - and
#: FIELD_MAP is keyed by the alert's key, so one key cannot fill two
#: columns. An alias is a second key holding the same value.
#:
#: Nothing here fetches anything. Every source is already on the flat
#: record by the time these are resolved.
FIELD_ALIASES = {
    # The Threat Info group, which is the old threats API's shape. The
    # unified alert carries the same facts under its own names.
    "threatThreatName": "name",
    "threatThreatId": "id",
    "threatClassification": "classification",
    "threatStoryline": "storylineId",
    "threatAnalystVerdict": "analystVerdict",
    "threatIncidentStatus": "status",
    "threatCreatedAt": "createdAt",
    "threatUpdatedAt": "updatedAt",
    "threatIdentifiedAt": "detectedAt",
    "threatDetectionType": "analyticsType",
    "threatEngines": "detectionEngine",
    "threatDetectionEnginesTitle": "analyticsCategory",
    "threatOriginatorProcess": "processParentName",
    "threatMd5": "processMd5",
    "customDetectionRuleName": "analyticsName",
    # The agent, under both of the names the application gives it.
    "agentRealtimeComputerName": "assetName",
    "agentRealtimeOsName": "assetOsName",
    "agentRealtimeUuid": "agentUuid",
    "agentRealtimeSiteName": "siteName",
    "agentRealtimeNetworkStatus": "assetConnectivity",
    "agentRealtimeInterfacesInet": "assetIpV4",
    "agentRealtimeMitigationMode": "assetPolicy",
    "agentDetectionUuid": "agentUuid",
    # These two copy their Realtime twin rather than the asset block:
    # the OS name and the mitigation mode come off the raw record, and
    # the asset block has neither on this console.
    "agentDetectionOsName": "agentRealtimeOsName",
    "agentDetectionMitigationMode": "agentRealtimeMitigationMode",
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

#: The account/group/site scope, asked for separately because it is a
#: guess at this console's schema and a wrong field name makes the whole
#: query fail. Tried once; if the console refuses it the query is rebuilt
#: without it and the group filter below simply has nothing to match on,
#: which it says rather than silently passing everything.
#: What to set on the alert in SentinelOne, if anything. Both are
#: optional and nothing is written unless one is given - this script
#: syncs an alert into Swimlane, and writing back is a separate thing
#: that happens to be worth doing from the same press.
S1_STATUS = ""
S1_VERDICT = ""
S1_ASSIGNEE = ""

STATIC_QUERY_SCOPE = """
  detectionTime { scope { accountId accountName groupId groupName siteId siteName } }
"""

#: Everything else flatten() knows how to read, which the query above
#: never asked for. That gap is why a record arrives with twenty fields
#: filled and forty empty: the mapping was complete and the request was
#: not, so the console returned nothing to map.
#:
#: These cost nothing. The alerts come back one page per call however
#: many fields each node carries, so a wider selection is the same
#: number of HTTP calls - unlike the raw OCSF record, which is one call
#: per alert and is why it is not fetched here.
#:
#: Each block is separate because a field name this console does not
#: have fails the WHOLE query, and the error names the field. A refused
#: block is dropped and the rest still go, so one wrong guess costs its
#: own block rather than every field on the record.
EXTRA_QUERY_BLOCKS = [
    ("scope", STATIC_QUERY_SCOPE),
    # uid, tags and indicators are undefined on UnifiedAlert - the
    # console said so by name, so they are not asked for rather than
    # asked for and pruned every run. The uid the External ID field
    # wants lives on the raw OCSF record, not on the alert.
    ("alert detail",
     "labels result exclusionHash attackPathExists "
     "primaryIndicatorType aiInvestigationStatus attackSurfaces dataSources"),
    ("attack paths", "attackPaths { name }"),
    ("incident", "incident { id name }"),
    ("resolve data", "resolveData { resolvedAt resolvedDuration }"),
    ("analytics", "analytics { category name typeValue uid }"),
    ("process",
     "process { cmdLine parentName "
     "file { name path sha256 sha1 md5 certSubject } }"),
    ("asset detail",
     "assets { osVersion lastLoggedInUser connectivityToConsole subcategory "
     "assetTypeClassifier role origin tags { key value } }"),
    ("detection-time asset",
     "detectionTime { asset { ipV4 ipV6 domain osName osRevision policy "
     "consoleIpAddress } }"),
]

#: How many times the selection may be narrowed before giving up on it
#: and asking for the base fields alone. Each round is one call, and it
#: happens on the first page only.
#:
#: One per block plus a couple to spare: giving up early meant falling
#: back to the base fields and losing every extra field because four
#: names were wrong, which is the opposite of the point.
MAX_QUERY_PRUNES = 14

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
    "page_size", "max_pages", "task_seconds",
    "exclude_groups", "update_existing", "list_fields",
    "s1_status", "s1_verdict", "s1_assignee", "write_back_only",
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
#: This script does not backfill. The two names are kept as fixed
#: values because the window and mode lines below read them, and a
#: poll's answer to both is simply "no".
slice_minutes = 0
resume_from = None

#: The task may name the groups to drop, replacing the list above.
_groups = str(_input("exclude_groups", "") or "").strip()
if _groups:
    EXCLUDE_GROUPS = {g.strip().lower() for g in _groups.split(",") if g.strip()}
print("dropping alerts whose group name contains: {}"
      .format(", ".join(sorted(EXCLUDE_GROUPS)) or "nothing"))

page_size = min(whole("page_size", 100), 1000)
max_pages = whole("max_pages", 10)

# The input wins, so one alert can be fetched without editing the script.
ONLY_ALERT_ID = str(_input("alert_id", ONLY_ALERT_ID) or "").strip()
# Required, with one exception: list_fields describes a console type
# and never touches an alert or the application, so asking it for an
# alert id would be asking for something it has no use for.
if not ONLY_ALERT_ID and not str(
        _input("list_fields", "") or "").strip():
    raise ValueError(
        "alert_id is required. This script is the single-alert tool: it "
        "refreshes one record and reads that alert's raw OCSF document. "
        "The scheduled window poll is PollAlerts, and running this one "
        "without an alert id would be a second poll against the same "
        "application.")

#: Write to SentinelOne and stop, without touching Swimlane.
#:
#: One call, a second or so. The sync around it is four or five and
#: this tenant kills the task before our own deadline fires, so a run
#: that does both can lose the write it was asked for. On its own it
#: cannot.
WRITE_BACK_ONLY = str(_input("write_back_only", "") or "").strip().lower(
    ).startswith(("y", "t", "1"))

S1_ASSIGNEE = str(_input("s1_assignee", "") or "").strip()
S1_STATUS = str(_input("s1_status", "") or "").strip()
S1_VERDICT = str(_input("s1_verdict", "") or "").strip()
if S1_STATUS or S1_VERDICT:
    print("will set {} on the alert in SentinelOne after the sync"
          .format(", ".join(filter(None, [
              "status={}".format(S1_STATUS) if S1_STATUS else "",
              "verdict={}".format(S1_VERDICT) if S1_VERDICT else ""]))))

# Refresh what is already in Swimlane, rather than leaving it alone.
#
# Tied to alert_id rather than left as a flag anyone can set, because
# the flag is the dangerous part. A refresh is a search that returns
# the WHOLE record plus a save, per alert - the exact read that made
# every poll time out. Left switchable, it only has to be set once on
# the scheduled task, by anyone, to take the 2-minute poll down; and
# it would look like a timeout rather than like a setting.
#
# So: one named alert refreshes, because that is somebody looking at
# one alert and waiting, and it costs two calls. A window never does,
# whatever the inputs say. The poll cannot be talked into the
# expensive path.
#
# update_existing survives only as a way to turn the single-alert
# refresh off - alert_id with update_existing=no fetches and reports
# without writing.
_update_input = str(_input("update_existing", "") or "").strip().lower()
if ONLY_ALERT_ID:
    UPDATE_EXISTING = not _update_input.startswith(("n", "f", "0"))
    if UPDATE_EXISTING:
        print("one alert named, so its record is refreshed if it already "
              "exists. Analyst-owned fields are left as they are.")
    else:
        print("update_existing is off, so the record is left alone even "
              "though one alert was named.")
elif _update_input.startswith(("y", "t", "1")):
    UPDATE_EXISTING = False
    print("update_existing needs an alert_id and is being ignored. "
          "Refreshing a whole window is a whole-record read and a save "
          "per alert, which is what times this task out - name one alert, "
          "or run the bulk refresh as its own task.")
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

_clamp_budget()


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

def blocks_text(blocks):
    """The selection these blocks add, as one string."""
    return "\n" + "\n".join(text for _, text in blocks) + "\n"


def refused_names(error_text):
    """The field names a GraphQL validation error complains about."""
    names = set()
    for pattern in (r"[Cc]annot query field [\"']([A-Za-z0-9_]+)[\"']",
                    r"[Uu]ndefined field [\"']?([A-Za-z0-9_]+)",
                    r"[Ff]ield [\"']([A-Za-z0-9_]+)[\"'] is not defined",
                    r"[Uu]nknown field [\"']?([A-Za-z0-9_]+)"):
        names.update(re.findall(pattern, error_text))
    return names


def drop_field(text, name):
    """Remove one field from a selection, with its braces if it has any.

    Whole-block pruning threw away eight good fields to be rid of one
    bad one, which is how a console that has 'labels' but not 'uid'
    ended up returning neither. This takes out the named field only.
    """
    pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name)
                         + r"(?![A-Za-z0-9_])")
    while True:
        found = pattern.search(text)
        if not found:
            return text
        start, end = found.span()
        rest = text[end:]
        stripped = rest.lstrip()
        if stripped.startswith("{"):
            # A block of its own: take it and everything it contains.
            depth, index = 0, end + (len(rest) - len(stripped))
            while index < len(text):
                if text[index] == "{":
                    depth += 1
                elif text[index] == "}":
                    depth -= 1
                    if depth == 0:
                        index += 1
                        break
                index += 1
            end = index
        text = (text[:start] + " " + text[end:])


def empty_selection(text):
    """True when a block has nothing left to ask for."""
    return not re.sub(r"[{}\s]", "", text)


def prune_blocks(blocks, error_text):
    """Remove the fields this console refused. Returns (kept, dropped).

    A block is dropped only when nothing is left of it; otherwise it
    goes back with the offending field taken out and the rest intact.
    """
    names = refused_names(error_text)
    if not names:
        return blocks, []
    kept, dropped = [], []
    for label, text in blocks:
        hits = [name for name in names
                if re.search(r"(?<![A-Za-z0-9_]){}(?![A-Za-z0-9_])"
                             .format(re.escape(name)), text)]
        if not hits:
            kept.append((label, text))
            continue
        for name in hits:
            text = drop_field(text, name)
        if empty_selection(text):
            dropped.append(label)
        else:
            dropped.append("{} ({})".format(label, ", ".join(sorted(hits))))
            kept.append((label, text))
    return kept, dropped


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




def post_graphql(query, variables, timeout=None, attempts=None):
    """One GraphQL call, retrying the transient failures.

    The original called response.json() straight off the request. A 429 or a
    gateway error returns a body that is not the expected shape - sometimes not
    JSON at all - so the failure surfaced as a confusing parse error rather
    than as the rate limit it was.

    timeout and attempts override the defaults for one call. A caller
    that knows it is working inside a few seconds of a deadline needs
    to be able to say so: four attempts with backoff between them can
    outlast the whole run, and the retries help nothing if the task is
    killed before the last one.
    """
    body = {"query": query, "variables": variables}
    last_error = None
    call_timeout = S1_TIMEOUT if timeout is None else timeout
    max_attempts = MAX_ATTEMPTS if attempts is None else max(1, attempts)

    for attempt in range(1, max_attempts + 1):
        try:
            response = requests.post(API_URL, headers=HEADERS,
                                     data=json.dumps(body),
                                     timeout=call_timeout)
        except requests.RequestException as error:
            last_error = "transport: {}".format(error)
            status = 0
        else:
            status = response.status_code
            if 200 <= status < 300:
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

        if attempt == max_attempts:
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
        # Never sleep past the deadline. A backoff longer than the time
        # left buys nothing: the platform kills the task mid-wait and
        # the run reports nothing at all.
        wait = min(wait, max(0, seconds_left() - 1))
        if wait <= 0:
            last_error = "{} (no time left to retry)".format(last_error)
            break
        say("attempt {}/{} failed ({}); waiting {}s"
              .format(attempt, max_attempts, last_error, wait))
        time.sleep(wait)

    raise RuntimeError("SentinelOne call failed after {} attempts. Last: {}"
                       .format(max_attempts, last_error))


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
            # A refused filter is dropped and the page asked for
            # again. There is nothing else to try: the query is the
            # static field list and this script does not introspect.
            if _server_filter and any(word in text for word in REFUSED_FILTER):
                print("the console rejected the severity filter ({}); "
                      "fetching without it and excluding on this side "
                      "instead".format(str(error)[:160]))
                _server_filter = None
                continue
            break
    try:
        return call()
    except RuntimeError as error:
        text = str(error)
        # Not a substring test. ALERT_ID_FILTER_FIELD is "id", and
        # "id" appears inside "FieldUndefined" - so a selection field
        # this console does not have was read as a refused id filter,
        # the filter was dropped, and the run went looking for one
        # named alert in a fifteen-minute window. It found nothing and
        # said nothing was there.
        selection_error = ("FieldUndefined" in text
                           or "edges/node/" in text
                           or "is undefined" in text)
        looks_like_the_filter = (
            "FilterInput" in text
            or "fieldId" in text
            or re.search(r"(?<![A-Za-z0-9_]){}(?![A-Za-z0-9_])"
                         .format(re.escape(ALERT_ID_FILTER_FIELD)), text))
        if (ONLY_ALERT_ID and _id_filter_ok and looks_like_the_filter
                and not selection_error):
            # Not every FilterInput exposes the id. Fall back to the window
            # and pick the alert out on this side - which only finds it if it
            # was created inside lookback_hours, so say so plainly.
            print("this console will not filter on {!r} ({}). Fetching the "
                  "last {} instead and picking the alert out here - it will "
                  "only be found if it was created in that window; widen it "
                  "if it was not."
                  .format(ALERT_ID_FILTER_FIELD, text[:140], WINDOW_TEXT))
            _id_filter_ok = False
            return call()
        rejected = (_server_filter and not selection_error and any(
            word in text for word in ("FilterInput", "fieldId", "severity",
                                      "WrongType", "ValidationError")))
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
        return wanted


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


HASH_NAMES = {1: "MD5", 2: "SHA1", 3: "SHA256", 4: "SHA512"}

#: What to read out of a process block, and what to call it. The labels
#: are the console's own, so the record reads the same as the alert.
PROCESS_FIELDS = [
    ("Process Name", ("name",)),
    ("Process Command Line", ("cmd_line",)),
    ("Process User Name", ("owner.name", "user.name")),
    ("Process File Name", ("file.name",)),
    ("Process File Path", ("file.path",)),
    ("Process File Signature", ("file.signature.algorithm",)),
    ("Process File Size", ("file.size",)),
    ("Process PID", ("pid",)),
    ("Parent Process Name", ("parent_process.name",)),
    ("Parent Process Command Line", ("parent_process.cmd_line",)),
    ("Parent Process Path", ("parent_process.path",)),
    ("Parent Process PID", ("parent_process.pid",)),
]


def dig(block, path):
    """A dotted path through nested dicts and lists, or None.

    A numeric step indexes a list - device.agent.policies.0.name - so
    a path can reach into the arrays OCSF uses for things there is
    usually exactly one of.
    """
    value = block
    for part in path.split("."):
        if isinstance(value, list):
            if not part.isdigit() or int(part) >= len(value):
                return None
            value = value[int(part)]
            continue
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def first_at(block, paths):
    for path in paths:
        value = dig(block, path)
        if value not in (None, "", [], {}):
            return value
    return None


def hashes_of(block):
    """The file hashes, by name rather than by OCSF's number."""
    found = {}
    for entry in (dig(block, "file.hashes") or []):
        if not isinstance(entry, dict):
            continue
        name = HASH_NAMES.get(entry.get("algorithm_id"),
                              str(entry.get("algorithm")
                                  or entry.get("algorithm_id")))
        if entry.get("value"):
            found[name] = entry["value"]
    return found


def processes_in(document):
    """Every process block in the OCSF record, in the order found.

    The record nests them under evidences, and an evidence may carry
    the actor's process as well as its own. Both are wanted, and
    duplicates are dropped by pid and command line rather than by
    identity, because the same process arrives under two keys.
    """
    found, seen = [], set()

    def take(block):
        if not isinstance(block, dict) or not block:
            return
        mark = (str(block.get("pid")), str(block.get("cmd_line")),
                str(block.get("name")))
        if mark in seen:
            return
        seen.add(mark)
        found.append(block)

    evidences = document.get("evidences")
    for evidence in (evidences if isinstance(evidences, list) else []):
        if not isinstance(evidence, dict):
            continue
        take(evidence.get("process"))
        take(dig(evidence, "actor.process"))
    take(document.get("process"))
    take(dig(document, "actor.process"))
    return found


def read_process(block):
    """One process block as the console's own labelled fields."""
    values = []
    for label, paths in PROCESS_FIELDS:
        value = first_at(block, paths)
        if value not in (None, "", [], {}):
            values.append((label, value))
    for name, value in sorted(hashes_of(block).items()):
        values.append(("Process File Hash Value ({})".format(name), value))
    return values


def process_text(blocks):
    """The process detail as a block of text for a multi-line field.

    Named apart from the sync's own as_text(), which turns one value
    into a string for one field and is a different job entirely - the
    two collided and the lifted one lost.
    """
    lines = []
    for index, values in enumerate(blocks, 1):
        if len(blocks) > 1:
            lines.append("Process {}".format(index))
        width = max([len(label) for label, _ in values] or [0])
        for label, value in values:
            lines.append("  {}  {}".format(label.ljust(width), value))
        lines.append("")
    return "\n".join(lines).rstrip()


#: Where the Threat Info columns come from in the OCSF record, in the
#: order tried. The process block is searched first and the record
#: second, because the same fact appears in both and the process one
#: is the one the console shows under File and Process Properties.
THREAT_INFO = {
    "threatFilePath": ("file.path",),
    "threatProcessUser": ("owner.name", "user.name"),
    "threatFileSize": ("file.size",),
    "threatFileVerification": ("file.signature.algorithm",),
    "threatPublisher": ("file.signature.certificate.issuer",
                        "file.company_name", "file.product.vendor_name"),
}

#: The same, but read from the record rather than from the process.
THREAT_INFO_RECORD = {
    "threatIncidentStatusDesc": ("status_detail", "status", "state"),
    "threatDetectionEnginesKey": ("analytic.desc", "finding_info.analytic.desc"),
    "threatMitigationStatusDesc": ("remediation.desc",
                                   "mitigation_status_description"),
    "threatMitigatedPreemptively": ("mitigated_preemptively",),
    "threatCollectionId": ("metadata.correlation_uid", "collection_uid"),
    "threatInitiatingUserId": ("actor.user.uid", "evidences.0.actor.user.uid"),
    "agentRealtimeOsName": ("device.os.name",),
    "agentRealtimeMitigationMode": ("device.agent.policies.0.name",),
    "threatMitigationStatus": ("mitigation_status", "remediation.status",
                               "malware.0.mitigation_status", "status"),
    "threatConfidenceLevel": ("confidence", "finding_info.confidence"),
    "agentComputerName": ("device.hostname", "device.name",
                          "device.agent.name"),
    "statusCode": ("status_code",),
}

#: OCSF reports confidence as a number. These are SentinelOne's words
#: for it, and the console shows the word.
CONFIDENCE_WORDS = {1: "Suspicious", 2: "Suspicious", 3: "Malicious"}


def threat_info(raw, labelled):
    """The Threat Info columns, from the raw record.

    Nothing is derived that the record does not carry: an absent value
    stays absent rather than being filled with a plausible one, because
    a column that is confidently wrong is worse than one that is empty.
    """
    process = first_of_list(processes_in(raw)) or {}
    found = {}
    for key, paths in THREAT_INFO.items():
        value = first_at(process, paths)
        if value in (None, "", [], {}):
            value = first_at(raw, paths)
        if value not in (None, "", [], {}):
            found[key] = value
    for key, paths in THREAT_INFO_RECORD.items():
        value = first_at(raw, paths)
        if value not in (None, "", [], {}):
            found[key] = value

    # The certificate, which the console shows as two columns: whether
    # the signature verified, and the id of the certificate that did.
    signature = first_at(process, ("file.signature",)) or {}
    if isinstance(signature, dict) and signature:
        state = signature.get("algorithm")
        if state:
            found["threatValidCertificate"] = (
                "false" if str(state).lower().startswith("not signed")
                else "true")
        for key in ("certificate_id", "serial_number", "uid"):
            if signature.get(key):
                found["threatCertificateId"] = signature[key]
                break

    # Both hashes, under the Threat Info names as well as the process
    # ones - the application has a column for each.
    found["threatSha1"] = labelled.get("Process File Hash Value (SHA1)")
    found["threatSha256"] = labelled.get("Process File Hash Value (SHA256)")

    # The extension, from the file name. The record does not carry it
    # separately and the console shows it, so it is taken from the one
    # place it can be taken from without guessing.
    name = labelled.get("Process File Name") or ""
    if "." in str(name):
        found["threatFileExtension"] = str(name).rsplit(".", 1)[-1].lower()
    mime = first_at(process, ("file.mime_type",))
    if mime:
        found["threatFileExtensionType"] = mime

    confidence = raw.get("confidence_id")
    if not found.get("threatConfidenceLevel") and confidence in CONFIDENCE_WORDS:
        found["threatConfidenceLevel"] = CONFIDENCE_WORDS[confidence]

    return {k: v for k, v in found.items() if v not in (None, "", [], {})}


def first_of_list(items):
    return items[0] if items else None


#: Why the raw record was not read, when it was not.
RAW_SKIPPED = []

#: alert id -> the process detail read from its OCSF record. Filled
#: only for a named alert: alert(id:) { rawData } is one call, which is
#: nothing for one alert and is the whole budget for a window of them.
RAW_PROCESS = {}

RAW_PROCESS_QUERY = "query R($id: ID!) { alert(id: $id) { rawData } }"


#: The raw record is fetched only if this much of the deadline is
#: still unspent, and it is given at most this long to answer.
#:
#: It is the one call a single-alert run makes that a window run does
#: not, and the OCSF document is the largest thing this integration
#: moves. Unbounded, it is what turns a run that would have finished
#: into one the platform kills - and a killed run reports nothing, so
#: the alert gets no record update either. Bounded, the worst case is
#: an alert that syncs without its process block and says so.
RAW_MIN_SECONDS_LEFT = 8
RAW_MAX_SECONDS = 6


def process_detail(alert_id):
    """The process blocks on one alert's raw record, or None.

    The unified alert does not carry them - the console's Raw Data tab
    is an OCSF document and the processes hang off evidences[]. This
    is the only thing that needs that document, so it is fetched only
    when one alert is named and never on a scheduled run.
    """
    left = seconds_left()
    if left < RAW_MIN_SECONDS_LEFT:
        RAW_SKIPPED.append(
            "only {:.0f}s of the {}s deadline left; the raw record needs "
            "about {}s".format(left, TASK_DEADLINE, RAW_MAX_SECONDS))
        print("not reading the raw record: {}".format(RAW_SKIPPED[0]))
        print("the alert still syncs - raise task_seconds to get the "
              "process block as well.")
        return None
    try:
        body = post_graphql(RAW_PROCESS_QUERY, {"id": alert_id},
                            timeout=min(S1_TIMEOUT, RAW_MAX_SECONDS),
                            attempts=1)
    except Exception as error:
        print("could not read the raw record for {} ({}); the rest of the "
              "sync is unaffected.".format(alert_id, str(error)[:160]))
        return None
    raw = ((body or {}).get("data") or {}).get("alert") or {}
    raw = raw.get("rawData")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            print("the raw record for {} is text that is not JSON."
                  .format(alert_id))
            return None
    if not isinstance(raw, dict):
        print("this console returned no raw record for {}.".format(alert_id))
        return None

    blocks = [read_process(block) for block in processes_in(raw)]
    blocks = [values for values in blocks if values]
    if not blocks:
        print("the raw record for {} carries no process block."
              .format(alert_id))
        return None

    # The first process fills the mapped fields; the text carries all
    # of them, because an alert can name more than one.
    first = dict(blocks[0])
    flat = {
        "processCmdLine": first.get("Process Command Line"),
        "processParentName": first.get("Parent Process Name"),
        "processFileName": first.get("Process File Name"),
        "processFilePath": first.get("Process File Path"),
        "processSha1": first.get("Process File Hash Value (SHA1)"),
        "processSha256": first.get("Process File Hash Value (SHA256)"),
        "processMd5": first.get("Process File Hash Value (MD5)"),
        "processCertSubject": first.get("Process File Signature"),
        "processName": first.get("Process Name"),
        "processUser": first.get("Process User Name"),
        "processPid": first.get("Process PID"),
        "parentProcessCmdLine": first.get("Parent Process Command Line"),
    }
    flat.update(threat_info(raw, first))

    # MITRE hangs off the raw record's related events, not the alert -
    # indicators is undefined on UnifiedAlert, so this is the only
    # place the tactic and technique can come from. harvest() finds
    # them wherever the console has put them.
    for key, value in mitre_values(raw).items():
        if value:
            flat[key] = value

    print("{}: read {} process block(s) from the raw record"
          .format(alert_id, len(blocks)))
    return {"flat": {k: v for k, v in flat.items() if v not in (None, "")},
            "text": process_text(blocks), "count": len(blocks)}


#: Setting a status or a verdict on the alert, back in SentinelOne.
#:
#: This is the shape SentinelOne's own team gave us, and it is not what
#: we were sending. Two things were wrong and both are fatal before the
#: mutation runs:
#:
#:   1. Every entry in `actions` needs an `id` - "S1/alert/statusUpdate"
#:      or "S1/alert/analystVerdictUpdate". It is ID! on
#:      TriggerActionInput, so omitting it fails validation with
#:      "Field 'id' has coerced Null value for NonNull type 'ID!'".
#:      We sent only the payload, so the engine rejected the whole
#:      mutation before touching the alert.
#:
#:   2. The values are uppercase enums. "In Progress" is not a status;
#:      IN_PROGRESS is.
#:
#: That is also why notes always worked: addAlertNote is a mutation of
#: its own and never went near this input.
#: action id and payload key per field. The values are NOT checked
#: against a list here any more.
#:
#: This console's AnalystVerdict has twenty members, not four: every
#: verdict carries a reason - TRUE_POSITIVE_MALWARE,
#: TRUE_POSITIVE_RANSOMWARE, FALSE_POSITIVE_USER_ERROR - and a plain
#: TRUE_POSITIVE is not one of them. A list written here was narrower
#: than the console's and would have refused TRUE_POSITIVE_RANSOMWARE
#: before sending it, which is a worse failure than the console's own
#: refusal: it happens silently and on our side.
#:
#: So anything that looks like an enum member is sent, and the console
#: decides. When it refuses, it names the enum, and the retry below
#: reads the real list and corrects the value.
S1_ACTIONS = {
    "status": ("S1/alert/statusUpdate", "status"),
    "verdict": ("S1/alert/analystVerdictUpdate", "analystVerdict"),
}

#: The assignee goes the same way, but its action id is not something
#: the schema will tell us: id is ID!, a free string, so there is no
#: enum to read it off. statusUpdate and analystVerdictUpdate came from
#: SentinelOne's own example; these are the shapes that example implies,
#: tried in order until the console stops refusing.
ASSIGN_ACTION_IDS = (
    "S1/alert/assignUserUpdate",
    "S1/alert/assignUser",
    "S1/alert/assigneeUpdate",
    "S1/alert/assignedToUpdate",
)

#: Which key AssignUserInput wants the user under. Read from the
#: console rather than guessed, and only when an assignee is being set.
ASSIGN_KEYS = ("id", "userId", "value", "email", "username", "name")


def assign_key():
    """The field AssignUserInput takes the user in, or 'id'."""
    query = ("query A { __type(name: \"AssignUserInput\") "
             "{ inputFields { name } } }")
    try:
        body = post_graphql(query, {},
                            timeout=min(S1_TIMEOUT, RAW_MAX_SECONDS),
                            attempts=1)
    except Exception as error:
        print("could not read AssignUserInput ({}); assuming 'id'"
              .format(str(error)[:120]))
        return "id"
    info = ((body or {}).get("data") or {}).get("__type") or {}
    names = {str(f.get("name")) for f in info.get("inputFields") or []}
    for key in ASSIGN_KEYS:
        if key in names:
            return key
    print("AssignUserInput has {}; using 'id'"
          .format(", ".join(sorted(names)) or "nothing we recognise"))
    return "id"


def assign_user(alert_id, who, filter_type, view_type, selection):
    """Set the assignee, in its own call.

    Its own, so that an action id this console does not know cannot
    take the status and the verdict down with it - those are proven
    and this is not.
    """
    key = assign_key()
    variables = {
        "viewType": "ALL",
        "filter": {"or": [{"and": [{"fieldId": "id",
                                    "stringEqual": {"value": alert_id}}]}]},
        "actions": [],
    }
    query = trigger_mutation(filter_type, view_type, selection)
    last_error = None
    for action_id in ASSIGN_ACTION_IDS:
        variables["actions"] = [{"id": action_id,
                                 "payload": {"assignUser": {key: who}}}]
        try:
            post_graphql(query, variables,
                         timeout=min(S1_TIMEOUT, RAW_MAX_SECONDS),
                         attempts=1)
        except Exception as error:
            last_error = str(error)[:300]
            print("{} was not it ({})".format(action_id, last_error[:120]))
            continue
        print("the console took {} with the user under {!r}"
              .format(action_id, key))
        return {"ok": True, "action_id": action_id, "key": key,
                "who": who, "error": None}
    return {"ok": False, "action_id": None, "key": key, "who": who,
            "error": last_error}

#: The same mutation, in the spellings this tenant's schema uses.
#:
#: SentinelOne's team wrote their example against a newer schema than
#: this console runs. Their action ids were the fix and they are kept
#: exactly - but UnifiedAlertsFilterInput, UnifiedAlertsViewType and
#: totalAlertsUpdated are all unknown here:
#:
#:   Unknown type 'UnifiedAlertsFilterInput'
#:   Unknown type 'UnifiedAlertsViewType'
#:   Field 'totalAlertsUpdated' in type 'TriggerActionsResult' is
#:   undefined
#:
#: This console declares the argument types as OrFilterSelectionInput
#: and ViewType - read from its own schema when we introspected
#: alertTriggerActions - and its result type carries no count.
#:
#: Both shapes are tried, this one first. A validation error costs a
#: tenth of a second and the second attempt settles which schema the
#: tenant is on, rather than needing another round here.
TRIGGER_SHAPES = [
    ("this console", "OrFilterSelectionInput", "ViewType", "__typename"),
    ("sentinelone's docs", "UnifiedAlertsFilterInput",
     "UnifiedAlertsViewType", "totalAlertsUpdated\n    __typename"),
]


def trigger_mutation(filter_type, view_type, selection):
    return ("""
mutation UpdateAlertStatusAndVerdict(
  $actions: [TriggerActionInput!]!
  $filter: {filter_type}!
  $viewType: {view_type}!
) {{
  alertTriggerActions(
    actions: $actions
    filter: $filter
    viewType: $viewType
  ) {{
    {selection}
  }}
}}
""".format(filter_type=filter_type, view_type=view_type,
           selection=selection))


def rejected_enum(text):
    """(enum type, the value it refused), from the console's own words.

    "Invalid input for enum 'AnalystVerdict'. No value found for name
    'TRUE_POSITIVE'" says both halves of what is needed to fix it, so
    there is no reason to guess the spelling a fourth time.
    """
    enum = re.search(r"enum '([A-Za-z0-9_]+)'", str(text))
    value = re.search(r"No value found for name '([^']+)'", str(text))
    if not enum:
        return None, None
    return enum.group(1), (value.group(1) if value else None)


def enum_values(name):
    """What this console's enum actually accepts, or []."""
    query = ("query E($name: String!) { __type(name: $name) "
             "{ enumValues { name } } }")
    try:
        body = post_graphql(query, {"name": name},
                            timeout=min(S1_TIMEOUT, RAW_MAX_SECONDS),
                            attempts=1)
    except Exception as error:
        print("could not read {} ({})".format(name, str(error)[:120]))
        return []
    info = ((body or {}).get("data") or {}).get("__type") or {}
    return [str(v.get("name")) for v in info.get("enumValues") or []]


def closest_enum(wanted, available):
    """The console's spelling of the value we asked for, or None.

    Three steps, narrowest first:

    1. The same letters. Case, underscores and hyphens are exactly what
       differs between one console's enum and another's, so they are
       ignored and nothing else is. TRUE_POSITIVE finds TruePositive.

    2. The value with the console's own "no further detail" suffix.
       This console's verdicts all carry a reason - TRUE_POSITIVE is
       not a member, TRUE_POSITIVE_UNDEFINED is - and UNDEFINED is the
       one that adds no claim we were not asked to make.

    3. A prefix, but only when exactly one member starts with what was
       asked for. TRUE_POSITIVE starts eighteen of them, so this step
       finds nothing there and is right not to: choosing
       TRUE_POSITIVE_MALWARE over TRUE_POSITIVE_RANSOMWARE is a verdict
       about the alert and not a spelling correction.
    """
    def bare(text):
        return re.sub(r"[^a-z0-9]", "", str(text).lower())

    target = bare(wanted)
    for value in available:
        if bare(value) == target:
            return value

    for value in available:
        if bare(value) == target + "undefined":
            return value

    starts = [v for v in available if bare(v).startswith(target)]
    return starts[0] if len(starts) == 1 else None


def unknown_shape(text):
    """True when the console refused the query's own type names.

    Not the actions, not the values - the declaration. That is worth
    retrying under another spelling; anything else is not.
    """
    lowered = str(text).lower()
    return ("unknowntype" in lowered or "unknown type" in lowered
            or "fieldundefined" in lowered)


def write_back(alert_id, status, verdict):
    """Set the status and the analyst verdict on one alert.

    Both go in a single call: actions is a list, and SentinelOne
    applies each entry in turn. The answer carries totalAlertsUpdated,
    which is the only thing that says the alert actually moved - a
    mutation that matches nothing returns 0 and no error at all.
    """
    actions, asked = [], {}
    for name, value in (("status", status), ("verdict", verdict)):
        if not value:
            continue
        action_id, key = S1_ACTIONS[name]
        word = str(value).strip().upper().replace(" ", "_").replace("-", "_")
        actions.append({"id": action_id, "payload": {key: {"value": word}}})
        asked[name] = word
    if not actions:
        return None

    variables = {
        "viewType": "ALL",
        "filter": {"or": [{"and": [{"fieldId": "id",
                                    "stringEqual": {"value": alert_id}}]}]},
        "actions": actions,
    }
    print("sending to SentinelOne: {}".format(
        json.dumps(variables["actions"], sort_keys=True)))

    body, used, last_error = None, None, None
    corrected = {}
    for label, filter_type, view_type, selection in TRIGGER_SHAPES:
        query = trigger_mutation(filter_type, view_type, selection)
        for attempt in (1, 2):
            try:
                body = post_graphql(
                    query, variables,
                    timeout=min(S1_TIMEOUT, RAW_MAX_SECONDS), attempts=1)
                used = label
                break
            except Exception as error:
                last_error = str(error)[:300]
                enum, refused = rejected_enum(last_error)
                if enum and refused and attempt == 1:
                    # The console named the enum and the value it would
                    # not take. Ask it what it does take, and send that.
                    available = enum_values(enum)
                    better = closest_enum(refused, available)
                    if better:
                        print("{} does not accept {!r}; this console spells "
                              "it {!r}".format(enum, refused, better))
                        for action in variables["actions"]:
                            for key, payload in action["payload"].items():
                                if payload.get("value") == refused:
                                    payload["value"] = better
                                    corrected[key] = better
                                    asked[key] = better
                        continue
                    print("{} does not accept {!r}. It accepts: {}"
                          .format(enum, refused,
                                  ", ".join(available) or "nothing it would "
                                  "tell us"))
                break
        if body is not None:
            break
        if not unknown_shape(last_error):
            print("the write was refused: {}".format(last_error))
            return {"ok": False, "asked": asked, "updated": None,
                    "shape": label, "corrected": corrected,
                    "error": last_error}
        print("not this console's schema ({}); trying the other spelling"
              .format(label))
    if body is None:
        print("the write was refused: {}".format(last_error))
        return {"ok": False, "asked": asked, "updated": None,
                "shape": None, "corrected": corrected, "error": last_error}

    print("the console took the {} shape".format(used))
    updated = (((body or {}).get("data") or {})
               .get("alertTriggerActions") or {}).get("totalAlertsUpdated")
    asked_text = ", ".join("{}={}".format(k, v)
                           for k, v in sorted(asked.items()))
    if updated == 0:
        print("the console accepted the call and updated 0 alerts, so the "
              "filter matched nothing - check the alert id.")
    elif updated is None:
        # This console's TriggerActionsResult carries no count, so an
        # accepted call is all there is to go on. Say that plainly
        # rather than reporting a number nobody returned.
        print("the console accepted the write ({}). This schema returns no "
              "count, so open the alert to confirm it moved."
              .format(asked_text))
    else:
        print("the console updated {} alert(s): {}".format(updated,
                                                           asked_text))
    if corrected:
        print("values this console spells differently: {}".format(
            ", ".join("{}={}".format(k, v)
                      for k, v in sorted(corrected.items()))))
    return {"ok": updated != 0, "asked": asked, "updated": updated,
            "shape": used, "corrected": corrected, "error": None}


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

    # Renamed here and nowhere else, so every field downstream agrees.
    _sev = str(flat.get("severity") or "").strip().lower()
    if _sev in SEVERITY_AS:
        flat["severity"] = SEVERITY_AS[_sev]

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
        # The console's Target Asset panel shows UUID
        # 3a51c29c36a249068b9f2f9c101bc112, and assets[].id is
        # ykdqdpjds7ctmz7clfouhkubqu - the alert's own handle for the
        # asset, which appears nowhere an analyst can look it up. The
        # agent UUID is the one the console shows, so that is what
        # Asset ID carries; the internal id stays available under
        # assetAlertId for anyone who needs to join on it.
        "assetId": first_present(asset, "agentUuid", "uuid", "id"),
        "assetAlertId": asset.get("id"),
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

    # The OCSF process detail, when one was fetched for this alert.
    # Before the fallbacks, so fileName, filePath and fileHash can draw
    # on it the same way they draw on the alert's own process block.
    extra = RAW_PROCESS.get(str(flat.get("id")))
    if extra:
        for key, value in (extra.get("flat") or {}).items():
            if flat.get(key) in (None, "", []):
                flat[key] = value

    # The aliases, before the fallbacks so a fallback can draw on one.
    for target, source in FIELD_ALIASES.items():
        if flat.get(target) in (None, "", []):
            flat[target] = flat.get(source)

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
        if extra and extra.get("text"):
            flat["_details"] = "{}\n\nProcess detail (raw record)\n{}".format(
                flat["_details"], extra["text"])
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
    group = str(flat.get("groupName") or "").strip().lower()
    if not group:
        NO_GROUP_NAME[0] += 1
    elif any(bad in group for bad in EXCLUDE_GROUPS):
        return "group {}".format(flat.get("groupName"))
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

#: Selection blocks this console refused, for the run's own report.
DROPPED_BLOCKS = []

#: What the console said, per round. Without this the report names a
#: block and not one field name, and the next guess is as blind as the
#: last - which is exactly how this went wrong the first time.
REFUSAL_TEXT = []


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












# ======================================================================
# Run
# ======================================================================



#: False once a narrowed search has been refused, so it is tried once
#: and not once per alert.
_COLUMNS_OK = [True]


def exists(app, alert_id):
    """Is this alert already on the application?

    One row, one column. Without the narrowing a match hands back the
    whole record - every field on the application, raw-data blob
    included - which is why the first run of a poll was always fine and
    every run after it timed out: the first matched nothing and so
    downloaded nothing, and the second downloaded an entire Olin record
    for each alert to learn one bit.

    columns may want the field's key or its display name depending on
    the build, and a refused column must not cost the alert. So it is
    tried, and if the search objects the narrowing is dropped for the
    rest of the run - slower, and still correct.
    """
    query = (KEY_FIELD, EQ, alert_id)
    if _COLUMNS_OK[0]:
        for column in (KEY_FIELD, KEY_NAMES.get(KEY_FIELD)):
            if not column:
                continue
            try:
                return bool(list(app.records.search(query, limit=1,
                                                    columns=[column])))
            except Exception as error:
                say("narrowing the search to {!r} was refused ({})"
                    .format(column, str(error)[:120]))
        _COLUMNS_OK[0] = False
        print("this Swimlane will not narrow a search to one column; "
              "existence checks will read whole records and be slower")
    return bool(list(app.records.search(query, limit=1)))


def find_record(app, alert_id):
    """The whole record for this alert, or None.

    Deliberately not exists(): a refresh has to write to the record, and
    for that it needs the record rather than one column of it. This is
    the expensive read the poll avoids, which is why it happens only
    when update_existing asks for it.
    """
    query = (KEY_FIELD, EQ, alert_id)
    try:
        found = list(app.records.search(query, limit=1))
    except Exception as error:
        say("  {}: could not read the existing record ({})"
            .format(alert_id, str(error)[:120]))
        return None
    return found[0] if found else None


def same_value(current, wanted):
    """True when writing this would change nothing."""
    if current in (None, "") and wanted in (None, ""):
        return True
    return str(current).strip() == str(wanted).strip()


def refresh(record, flat, values, field_names, alert_id):
    """Write the sync's values onto a record that already exists.

    What an analyst owns is left alone - keep_analyst_values drops a
    status the console would push back from On Hold, and a time to
    respond already measured is never overwritten. Everything else is
    the console's to correct.

    Only fields that would actually change are written, so a record
    the sync already agrees with costs a read and no save.
    """
    wanted = keep_analyst_values(record, values)
    wanted = clear_emptied(record, flat, wanted, field_names)
    wanted.update(response_values(record, flat, field_names))

    changed = {}
    for field, value in wanted.items():
        if field in UNKNOWN_FIELDS or field == resolve_field(KEY_FIELD):
            continue
        try:
            current = record[field]
        except Exception:
            continue                   # not addressable; nothing to compare
        if same_value(current, value):
            continue
        changed[field] = value
    if not changed:
        return "already current"

    for field, value in changed.items():
        try:
            record[field] = value
        except Exception as error:
            say("  {}: {!r} refused {!r} ({})".format(
                alert_id, field, value, str(error)[:100]))
            changed.pop(field, None)
    if not changed:
        return "already current"
    record.save()
    verify_written(record, changed, alert_id)
    print("  {}: updated {} field(s): {}".format(
        alert_id, len(changed), ", ".join(sorted(changed))[:200]))
    return "updated"


def place(app, flat, field_names):
    """Create a record for this alert, refresh it, or leave it alone.

    A poll creates. The console does not revise an alert after it raises
    it, so a second write could only put the original values back over
    whatever has happened to the case - which is why a refresh happens
    only when update_existing asks for one, and leaves the fields an
    analyst owns untouched when it does.
    """
    alert_id = flat.get("id")
    if not alert_id:
        return "skipped"
    values = payload_for(flat, field_names)
    if not values:
        return "skipped"
    # limit and columns, and they are the difference between a poll that
    # works and one that does not.
    #
    # Without them the search hands back whole records - every field on
    # the application, raw-data blob included - and it does that only
    # when it MATCHES. Which is why a first run was always fine and every
    # run after it timed out: the first found nothing and returned
    # nothing, and the second downloaded an entire Olin record for every
    # alert in the window to learn one bit, "it is already here".
    #
    # One column of one record answers the same question.
    if UPDATE_EXISTING:
        record = find_record(app, alert_id)
        if record is not None:
            return refresh(record, flat, values, field_names, alert_id)
    elif exists(app, alert_id):
        return "already stored"
    try:
        created = app.records.create(**values)
    except Exception as error:
        named = blame_fields(error, values)
        if not named:
            raise
        for name in named:
            WRITE_REFUSED[name] = values.get(name)
        retry = {k: v for k, v in values.items() if k not in named}
        if not retry:
            raise
        created = app.records.create(**retry)
    verify_written(created, values, alert_id)
    return "created"


#: The type to describe and return, instead of running the sync.
#:
#: Guessing field names one refusal at a time costs a run each, and
#: the report names the field that was wrong without naming the one
#: that is right. This asks. One call, no Swimlane connection, and
#: the answer is the list the selection should have been built from.
LIST_FIELDS = str(_input("list_fields", "") or "").strip()
if LIST_FIELDS.lower() in ("yes", "y", "true", "1"):
    LIST_FIELDS = "UnifiedAlert"


def describe(type_name):
    """Every field on one type, with the type of each."""
    query = """
    query D($name: String!) {
      __type(name: $name) {
        kind name
        fields { name type { kind name ofType { kind name
                 ofType { kind name } } } }
        inputFields { name type { kind name ofType { kind name } } }
        enumValues { name }
      }
    }
    """
    body = post_graphql(query, {"name": type_name})
    info = ((body or {}).get("data") or {}).get("__type")
    if not info:
        print("this console has no type called {!r}.".format(type_name))
        return {"mode": "fields", "ok": False, "type": type_name,
                "message": "no such type"}

    def named(node):
        while isinstance(node, dict):
            if node.get("name"):
                return node["name"]
            node = node.get("ofType")
        return "?"

    rows = [(str(f.get("name")), named(f.get("type")))
            for f in (info.get("fields") or info.get("inputFields") or [])]
    values = [str(v.get("name")) for v in info.get("enumValues") or []]

    print("")
    print("{} ({}) has {} field(s):".format(
        type_name, info.get("kind"), len(rows)))
    for name, kind in sorted(rows):
        print("    {:<28} {}".format(name, kind))
    if values:
        print("  values: {}".format(", ".join(values)))
    print("")
    print("Objects above are types of their own - pass one as "
          "list_fields to see inside it.")
    return {"mode": "fields", "ok": True, "type": type_name,
            "fields": ["{}: {}".format(n, k) for n, k in sorted(rows)],
            "enum_values": values,
            "message": "{} field(s) on {}".format(len(rows), type_name)}


def main():
    """One window of alerts, placed once."""
    if LIST_FIELDS:
        # Before anything else, and without Swimlane: this answers a
        # question about the console and nothing else.
        step("describing {}".format(LIST_FIELDS))
        return describe(LIST_FIELDS)

    # First, and before Swimlane. The write is the thing that was
    # asked for; the sync is what it was bundled with. A run the
    # platform kills partway through should have done the write
    # already rather than have been about to.
    written_back = None
    assigned = None
    if (S1_STATUS or S1_VERDICT or S1_ASSIGNEE) and ONLY_ALERT_ID:
        mark = step("setting status and verdict in SentinelOne")
        written_back = write_back(ONLY_ALERT_ID, S1_STATUS, S1_VERDICT)
        if S1_ASSIGNEE:
            # After, and separately: the shape of this one is still
            # being established and must not cost the two that work.
            shape = (written_back or {}).get("shape")
            spelling = next((x for x in TRIGGER_SHAPES if x[0] == shape),
                            TRIGGER_SHAPES[0])
            assigned = assign_user(ONLY_ALERT_ID, S1_ASSIGNEE,
                                   spelling[1], spelling[2], spelling[3])
        if WRITE_BACK_ONLY:
            step("", mark)
            return {"mode": "write-back", "ok": bool(
                written_back and written_back.get("ok")),
                "single_alert_id": ONLY_ALERT_ID,
                "s1_write_back": written_back,
                "s1_assignee_set": assigned,
                "stages": {label: round(secs, 1) for label, secs in STAGES},
                "message": "wrote to SentinelOne only; Swimlane untouched"}

    mark = step("connecting to Swimlane")
    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        swimlane_user, swimlane_pwd, verify_ssl=False,
                        default_timeout=SWIMLANE_TIMEOUT,
                        verify_server_version=False, retry=False)
    mark = step("fetching the application", mark)
    app = swimlane.apps.get(name=app_name)

    mark = step("building the query", mark)
    global QUERY
    blocks = list(EXTRA_QUERY_BLOCKS)
    QUERY = build_query(STATIC_QUERY_FIELDS + blocks_text(blocks))

    mark = step("fetching alerts", mark)
    # A field this console does not have fails the whole query, and the
    # error names it. So the refused block is dropped and the rest are
    # asked for again, rather than falling back to the bare minimum and
    # leaving forty fields empty because one guess was wrong.
    alerts, dropped_blocks = None, []
    for _ in range(MAX_QUERY_PRUNES):
        try:
            alerts = fetch_alerts()
            break
        except RuntimeError as error:
            if not any(word in str(error).lower() for word in UNDEFINED_FIELD):
                raise
            REFUSAL_TEXT.append(str(error)[:400])
            blocks, dropped = prune_blocks(blocks, str(error))
            if not dropped:
                break
            dropped_blocks.extend(dropped)
            DROPPED_BLOCKS.extend(dropped)
            print("this console does not have: {} ({}); asking without "
                  "{}.".format(", ".join(dropped), str(error)[:100],
                               "it" if len(dropped) == 1 else "them"))
            QUERY = build_query(STATIC_QUERY_FIELDS + blocks_text(blocks))
    if alerts is None:
        print("narrowing the selection did not help; fetching the base "
              "fields only. Most columns will be empty.")
        dropped_blocks = [label for label, _ in EXTRA_QUERY_BLOCKS]
        DROPPED_BLOCKS.extend(dropped_blocks)
        QUERY = build_query(STATIC_QUERY_FIELDS)
        alerts = fetch_alerts()
    # Asked of the selection that survived rather than of the dropped
    # list, which now names fields as well as blocks: what matters is
    # whether groupName is still being asked for, not how it went.
    if not any("groupName" in text for _, text in blocks):
        print("groupName is not among the fields this console will serve, "
              "so group names will be empty and no alert can be excluded "
              "by group.")

    # One named alert, so its raw record is worth a call. A window is
    # not: that is one call per alert on top of the pages, which is
    # what takes this task out.
    if ONLY_ALERT_ID and alerts:
        mark = step("reading the process detail", mark)
        detail = process_detail(ONLY_ALERT_ID)
        if detail:
            RAW_PROCESS[str(ONLY_ALERT_ID)] = detail

    mark = step("reading the field definitions", mark)
    global KEY_NAMES, KNOWN_NAMES, SELECTION_OPTIONS, BARE_KEYS, LOOSE_NAMES
    KEY_NAMES = key_to_name(app)
    field_names = app_field_names(app)
    KNOWN_NAMES = set(field_names)
    SELECTION_OPTIONS = selection_options(app)
    BARE_KEYS = bare_keys(app)
    LOOSE_NAMES = loose_names(app)
    global NUMERIC_FIELDS, CALCULATED_FIELDS, DATE_FIELDS
    NUMERIC_FIELDS = numeric_fields(app)
    CALCULATED_FIELDS = calculated_fields(app)
    DATE_FIELDS = date_fields(app)

    mark = step("writing records", mark)
    refusal = key_field_problem(alerts)
    if refusal:
        print(refusal)
        return {"mode": MODE, "ok": False, "alerts_seen": len(alerts),
                "message": refusal}

    counts = {"created": 0, "already stored": 0, "excluded": 0,
              "skipped": 0, "failed": 0, "updated": 0, "already current": 0}
    failures, excluded_by = [], {}
    started = time.time()
    slowest, seen, stopped = 0.0, 0, None

    for alert in alerts:
        # Room for the worst this one could cost - a search and a create -
        # not for what the last ones happened to take. The first always
        # goes ahead, so a run never makes no progress at all.
        left = RUN_BUDGET_SECONDS - (time.time() - started)
        if PLACED_SO_FAR[0] and left < max(slowest, 2 * SWIMLANE_TIMEOUT):
            stopped = "{} seconds".format(RUN_BUDGET_SECONDS)
            break
        seen += 1
        flat = flatten(alert)
        reason = excluded_reason(flat)
        if reason:
            counts["excluded"] += 1
            excluded_by[reason] = excluded_by.get(reason, 0) + 1
            continue
        at = time.time()
        try:
            counts[place(app, flat, field_names)] += 1
        except Exception as error:
            counts["failed"] += 1
            failures.append("{}: {}: {}".format(
                flat.get("id"), type(error).__name__, error))
        slowest = max(slowest, time.time() - at)
        PLACED_SO_FAR[0] += 1

    step("", mark)
    for line in failures[:20]:
        print("FAILED {}".format(line))
    if EXCLUDE_GROUPS and NO_GROUP_NAME[0]:
        print("{} of {} alert(s) carried no group name, so the group "
              "exclusion could not apply to them"
              .format(NO_GROUP_NAME[0], len(alerts)))
    print("{} alert(s): {} created, {} updated, {} already current, "
          "{} already stored, {} excluded, {} skipped, {} failed".format(
              len(alerts), counts["created"], counts["updated"],
              counts["already current"], counts["already stored"],
              counts["excluded"], counts["skipped"], counts["failed"]))
    print("where the time went: {}".format(
        ", ".join("{} {:.1f}s".format(label, secs) for label, secs in STAGES)))
    if stopped:
        print("stopped after {}; the rest of this window comes back on the "
              "next run".format(stopped))

    result = {"mode": MODE, "ok": True, "alerts_seen": len(alerts),
              "alerts_processed": seen,
              "alerts_left": len(alerts) - seen,
              "stopped_early": stopped,
              "failures": failures[:20],
              "excluded_by": excluded_by,
              "unknown_fields": sorted(UNKNOWN_FIELDS),
              "unresolved_fields": sorted(UNRESOLVED_FIELDS),
              "query_blocks_dropped": sorted(set(DROPPED_BLOCKS)),
              "query_refusals": REFUSAL_TEXT[:6],
              "single_alert_id": ONLY_ALERT_ID or None,
              "s1_write_back": written_back,
              "s1_assignee_set": assigned,
              "process_blocks": sum(d.get("count", 0)
                                    for d in RAW_PROCESS.values()),
              "raw_record_skipped": RAW_SKIPPED[0] if RAW_SKIPPED else None,
              "single_alert_filter_used": bool(ONLY_ALERT_ID and _id_filter_ok),
              "bad_options": {f: sorted(v) for f, v in BAD_OPTIONS.items()},
              "write_refused": WRITE_REFUSED,
              "skipped_calculated": sorted(SKIPPED_CALCULATED),
              "stages": {label: round(secs, 1) for label, secs in STAGES}}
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
