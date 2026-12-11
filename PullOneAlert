# -*- coding: utf-8 -*-
"""
Pull one SentinelOne alert into Olin Case Management.

Name an alert; it is fetched, its OCSF record is read for the process
block and the Threat Info columns, and a case is created for it - or
the case it already has is brought up to date.

Why this exists next to the others:

  PollAlerts / PollAlertsWide   a window, on a schedule, create-only
  AlertUpdate                   the same window machinery with a
                                single-alert mode bolted on
  this                          one alert, on demand, and nothing else

What is NOT here, because one named alert does not need it: the time
window and its paging, the backfill and its resume, the bulk id read,
the group exclusions and the severity rename (you asked for THIS
alert, so it is not filtered out of its own fetch), the backfill
bookkeeping and the run-to-run response measurement.

What IS here, because a record without it is a thin record: the whole
field mapping, including the SLA and duration columns, so that a case
pulled by hand looks like one the poll created; the value coercion
that stops Swimlane accepting a write and storing nothing; the wider
GraphQL selection with its field-by-field pruning; and the OCSF read,
which is the only place the process block, the Threat Info columns and
MITRE come from.

----------------------------------------------------------------------
Inputs

  swimlane_user          required
  swimlane_pwd           required
  sentinelone_api_token  required
  s1_console_url         required   e.g. https://your-tenant.sentinelone.net
  alert_id               required   the alert to pull

  app_name               optional   default "Olin Case Management"
  update_existing        optional   "no" to leave an existing case alone
  with_process           optional   "no" to skip the OCSF read

  stage                  optional   1 to 5: do that much and stop, so a
                                    run that reports nothing can be
                                    narrowed down. See "Staged run".
  task_seconds           optional   6 by default, which is what reports
                                    in the task debugger. A real task
                                    run can take up to 60.
----------------------------------------------------------------------
Staged run

This script reported nothing but "Timeout Error" through five
different budgets, while AlertUpdate reports at 6 and the poll pulls
alerts on a schedule. The task debugger discards a script's output
when it kills it, so there was no way to see which part was at fault.

`stage` does part of the work and stops, so the first stage that shows
"Timeout Error" instead of output is the part that cannot be done:

  1  print and return, touching nothing at all - no import, no call
  2  import requests and the Swimlane SDK
  3  one SentinelOne call for this alert, four fields
  4  connect to Swimlane and fetch the application
  5  search the application for the case with this alert id

No stage writes anything. Leave `stage` unbound for the real run.

Silence at stage 1 means the script was never the problem: look at the
task's own Timeout in the SETTINGS tab beside INPUT VALUES, and check
the task holds this code - a task keeps its own copy and does not
follow the file.
----------------------------------------------------------------------
"""

import json
import numbers
import re
import sys
import time
from datetime import datetime, timedelta, timezone

#: requests and the Swimlane SDK are imported where they are used, not
#: here. A stage-1 probe run (see `stage` below) has to be able to
#: print and return without touching anything, and an import that
#: hangs at module level happens before any deadline of ours can fire.

#: Every line leaves the process as it is written, rather than sitting
#: in a buffer until the script ends.
#:
#: This is why three runs of this script "reported nothing". A task the
#: platform kills takes its buffer with it, so a buffered line is one
#: that was never going to be read - the stage timings, the build line
#: and the reason were all computed and all lost. TimingProbe has
#: flushed after every line from the start, which is the only reason
#: its output has ever been seen.
try:
    sys.stdout.reconfigure(line_buffering=True)
except Exception:
    pass


def out(*args):
    """print(), and make sure it has actually left the process."""
    print(*args)
    try:
        sys.stdout.flush()
    except Exception:
        pass


SCRIPT_VERSION = "pull-alert 2026-12-11-i assignee-email"
out("Pull one alert into OCM, build {}".format(SCRIPT_VERSION))

#: Print the running commentary. Off: the summary and anything that
#: failed still print, and those are the two things worth having.
VERBOSE = False

#: There are TWO limits here, and confusing them cost several runs.
#:
#: A real task run - a button on a record, a playbook step - gets the
#: 60 seconds ClaimCase, CloseCase, HoldCase and ReInvestigate all run
#: with, per-call timeout 20. All four report normally.
#:
#: The TASK DEBUGGER ("Run Task for Debugging") is far shorter, and
#: when it runs out it prints "Timeout Error" into Results and throws
#: the script's output away - every line of it, flushed or not. So in
#: the debugger the script's own deadline is the only thing that can
#: produce a report at all, and it has to fire well inside a window
#: nobody has documented. AlertUpdate reports there at 6; ProbeS1Writes
#: at 15 and at 30 showed nothing but "Timeout Error".
#:
#: So: the default suits the debugger, because that is where a script
#: is tried first, and task_seconds raises it for a real run.
DEBUGGER_SAFE = 6
PLATFORM_LIMIT = 60

#: Seconds the whole run may take. Ours must fire first, or there is
#: no report - only "Timeout Error".
TASK_DEADLINE = DEBUGGER_SAFE
SWIMLANE_TIMEOUT = 20
S1_TIMEOUT = 20

def say(*args, **kwargs):
    """print(), unless the run is meant to be quiet."""
    if VERBOSE:
        print(*args, **kwargs)
        try:
            sys.stdout.flush()
        except Exception:
            pass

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

#: How a timestamp is written into a field that is not a date field.
#:
#: Swimlane renders a date field itself, so one of those is handed the
#: datetime and this is not used. A text field gets str(datetime)
#: otherwise, which carries the UTC offset - "2026-12-03 22:26:00+00:00" -
#: and that is both ugly in a case and unparseable by the button scripts,
#: which is why the arrival time they look for kept coming back empty.
TEXT_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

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
    # The console's own status. Same pair the buttons write, so a pull
    # and a press land in one place rather than two.
    "status": ("record-status", "Record Status"),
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
    # Three separate text fields on the application, so three keys, one
    # each. They used to share "Offense Assigned To" between them, and
    # whichever resolved last won - a numeric user id beating an
    # address is how that column ended up looking wrong.
    # "Assignee Email" is the text field on this application and comes
    # first. The na.offense-assigned-to spellings stay behind it as
    # fallbacks so the same script still works against an application
    # that does not have the newer field.
    "assigneeEmail": ("Assignee Email", "na.offense-assigned-to",
                      "Offense Assigned To", "offense-assigned-to"),
    "assigneeName": ("Assignee Name",),
    "assigneeId": ("Assignee Id",),
    # Not mapped. usergroups is a Swimlane Users & Groups field and it
    # takes a user record, not a name: handed the console's "Jane Smith"
    # it keeps nothing, with no error. The buttons write it properly,
    # because a press knows which Swimlane user pressed it; a sync has
    # only a name from SentinelOne and no way to turn it into a user.
    # The address still goes to na.offense-assigned-to below.
    # "assigneeName": ("usergroups",),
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
    # Threat Detection, singular and spelled out: a single-select whose
    # options are True Positive, False Positive, Benign Positive and
    # Duplicate. "threat-detections" was a guess at the key and the
    # application has no such field, so every verdict was accepted by
    # nothing.
    "analystVerdict": ("Threat Detection", "threat-detection",
                       "threat-detections"),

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

#: The FilterInput field that holds the alert id. Discovery prints the list
#: FilterInput accepts; "id" is the usual name.
ALERT_ID_FILTER_FIELD = "id"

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
    # This tenant's AnalystVerdict enum has twenty members and every one
    # of them names a reason: TRUE_POSITIVE_MALWARE, FALSE_POSITIVE_
    # UNDEFINED, TRUE_POSITIVE_BENIGN and so on. Only the five bare
    # names were listed here, so a real verdict matched nothing, fell
    # through to the dropdown, matched nothing there either, and the
    # column stayed empty - which is exactly what the console showing
    # True Positive and Swimlane showing blank looks like.
    #
    # verdict_word() below folds the reason off the end, so a member
    # added to the console next month still lands. The three spelt out
    # here are the ones whose suffix changes the answer.
    # Threat Detection offers exactly four: True Positive, False
    # Positive, Benign Positive, Duplicate. There is no Suspicious, so
    # TRUE_POSITIVE_SUSPICIOUS folds to True Positive by prefix like
    # any other reason; benign is the one suffix that changes the
    # answer, and Duplicate is a Swimlane decision the console cannot
    # make.
    "analystVerdict": {
        "undefined": None,
        "true_positive_benign": "Benign Positive",
        "benign": "Benign Positive",
        "true_positive": "True Positive",
        "false_positive": "False Positive",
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
CLEAR_WHEN_EMPTY = {"assigneeEmail", "assigneeName", "assigneeId"}

#: Dropdown options that belong to the analyst, not to SentinelOne. A record
#: already showing one of these keeps it: the console knows nothing about On
#: Hold and would otherwise push the record back to New on the next sync,
#: undoing the triage every ten minutes. Keyed by alert key -> options.
ANALYST_OWNED = {
    # Only the states SentinelOne cannot express at all. On Hold is a
    # Swimlane-only decision: the console has no such status, so a sync
    # that wrote over it would undo the triage every time.
    #
    # Investigate, Re-Investigate, Auto Closed and Bulk Closed used to be
    # here too, and that was wrong for this script. Investigate IS the
    # mapping of the console's IN_PROGRESS and Closed is RESOLVED, so
    # protecting them meant a case sitting on Investigate could never be
    # moved to Closed by a pull - somebody asks for this alert's current
    # state and gets told, silently, that it already has one.
    "status": {"on hold", "auto on hold"},
}

#: What keep_analyst_values held back, for the report. Held back is a
#: decision; held back without saying so is a bug that looks like a
#: working sync.
HELD_BACK = {}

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
        out("... {} took {:.1f}s".format(NOW_DOING[0], now - since))
    NOW_DOING[0] = label
    if label:
        out("... {} ({:.1f}s of {}s used)".format(
            label, now - RUN_STARTED, TASK_DEADLINE))
    return now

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
    # No fallback from the address to the name: Assignee Name has a
    # column of its own now, so a console user with no address fills
    # that one and leaves this one honestly empty.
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
    # From the alert's own process block, which the wider selection
    # now asks for. The rest of the Threat Info group needs the OCSF
    # record and stays empty here - AlertUpdate fills those.
    "threatSha1": "processSha1",
    "threatSha256": "processSha256",
    "threatFilePath": "processFilePath",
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

def blocks_text(blocks):
    """The selection these blocks add, as one string."""
    return "\n" + "\n".join(text for _, text in blocks) + "\n"

def refused_names(error_text):
    """The field names a GraphQL validation error complains about."""
    names = set()
    for pattern in (r"[Cc]annot query field [\"']([A-Za-z0-9_]+)[\"']",
                    r"[Uu]ndefined field [\"']?([A-Za-z0-9_]+)",
                    r"[Ff]ield [\"']([A-Za-z0-9_]+)[\"'] is not defined",
                    # The wording this console actually uses:
                    #   Validation error of type FieldUndefined: Field 'uid'
                    #   in type 'UnifiedAlert' is undefined @ '...'
                    # Without this pattern the loop recognised the error as
                    # a missing field, found no name to drop, and fell all
                    # the way back to the base selection - losing every
                    # wide column to one bad name.
                    r"[Ff]ield [\"']([A-Za-z0-9_]+)[\"']"
                    r"(?: in type [\"'][A-Za-z0-9_!\[\]]+[\"'])?"
                    r" is undefined",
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
    if attempts is not None:
        max_attempts = max(1, attempts)
    else:
        # Four attempts of call_timeout each outlast a 12s run on their
        # own, so the number of retries is whatever still fits in the
        # time left. A retry the platform kills mid-flight is worse
        # than no retry: it costs the report as well as the call.
        max_attempts = max(1, min(MAX_ATTEMPTS,
                                  int(seconds_left() // max(1, call_timeout))))

    for attempt in range(1, max_attempts + 1):
        try:
            import requests
            response = requests.post(API_URL, headers=HEADERS,
                                     data=json.dumps(body),
                                     timeout=call_timeout)
        except Exception as error:
            # requests.RequestException, caught by its base class because
            # requests is imported inside the try above rather than at
            # module level.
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

#: What a console says when the query names a field it does not have.
UNDEFINED_FIELD = ("cannot query field", "undefined field", "fieldundefined",
                   "is undefined", "unknown field", "did you mean")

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
    # Before the aliases and the fallbacks, so fileName, filePath and
    # fileHash can draw on it the same way they draw on the alert's own
    # process block. Without this the raw record was read, charged for
    # and then thrown away.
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

#: Field -> values that no option matches, by table or by spelling. The field
#: is left alone rather than being sent a value the dropdown would refuse, and
#: these are named at the end of the run beside the options that do exist -
#: the fix is either an entry in SELECTION_VALUES or a new option on the field.
BAD_OPTIONS = {}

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

def verdict_word(value):
    """A console verdict reduced to the part the dropdown has.

    This tenant's AnalystVerdict has twenty members and every one names
    a reason: TRUE_POSITIVE_MALWARE, FALSE_POSITIVE_INCONCLUSIVE and so
    on. The verdict is the prefix; the reason is already in
    Classification.

    Matched by prefix rather than against a list of known reasons,
    because the list is the part that goes stale - a reason added to
    the console next month would otherwise be title-cased into "True
    Positive Somethingnew" and stored by nothing.

    The exact table is consulted first, so TRUE_POSITIVE_BENIGN keeps
    its own answer: that is the one case where the suffix decides.
    """
    text = str(value or "").strip().lower()
    table = SELECTION_VALUES.get("analystVerdict") or {}
    if not text or text in table:
        return value
    # Longest first: true_positive_benign has to beat true_positive.
    for known in sorted(table, key=len, reverse=True):
        if text.startswith(known + "_"):
            out("  analyst verdict {!r} read as {!r}".format(value, known))
            return known
    return value


def for_selection(key, value, field=None):
    """A selection field's option for this value, or the value unchanged.

    Translating at write time rather than in flatten keeps the console's own
    wording in the details field and the discovery listing, where it is the
    evidence, while the record gets the option its dropdown will accept.
    """
    if key == "analystVerdict":
        value = verdict_word(value)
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
            wanted = kept.pop(field)
            HELD_BACK[field] = ("{!r} kept; SentinelOne says {!r}, but that "
                                "state is set here and the console has no "
                                "equivalent".format(current, wanted))
            out("  keeping {} as {!r} rather than {!r} - that state is set "
                "in Swimlane, not on the console".format(field, current,
                                                         wanted))
    return kept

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

# ======================================================================
# Carried over for the mapping: option matching, the duration columns
# and the MITRE labels
# ======================================================================

DROP_MICROSECONDS = True
UNMAPPED_SELECTIONS = {}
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
REPORT_MITRE_PATHS = True
MITRE_PATHS = {}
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
MITRE_UID_KEYS = ("uid", "id", "externalId", "techniqueId", "tacticId")
MITRE_LABEL = "uid name"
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
DETAILS_FORMAT = "json"
DETAILS_MAX_CHARS = 20000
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
SLA_MINUTES = {
    "critical": {"respond": 15, "resolve": 240},
    "high": {"respond": 30, "resolve": 480},
    "medium": {"respond": 120, "resolve": 1440},
    "low": {"respond": 480, "resolve": 4320},
    "info": {"respond": None, "resolve": None},
}
SEVERITY_TAGS = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info",
}
SEVERITY_WEIGHTS = {
    "critical": 100,
    "high": 70,
    "medium": 40,
    "low": 10,
    "info": 0,
    "informational": 0,
}
TI_TAGS = {
    "benign": "Benign",
    "false_positive": "Benign",
    "suspicious": "Suspicious",
    "true_positive": "Malicious",
    "malicious": "Malicious",
    "undefined": None,
}
TI_TYPE = "SentinelOne SIEM"
DURATION_UNIT = "minutes"
TIME_TO_DETECT_FROM = ("firstSeenAt", "detectedAt")
TIME_TO_RESPOND_FROM = None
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
OPTION_MATCHED = {}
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
PREFIX_MATCHED = {}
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
TITLE_CASE_UNKNOWN_OPTIONS = True
RETITLED = {}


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
SELECTION_FALLBACK = {
    "severityDropdown": "Unknown",
}
FELL_BACK = {}


# ======================================================================
# Inputs
# ======================================================================

#: Every input this script reads. A name not on this list is reported,
#: because a misspelt input is the quietest failure there is: Swimlane
#: accepts it, the script asks for the name it expects, gets nothing,
#: and falls back to a default - so the run works perfectly and does
#: the wrong thing.
KNOWN_INPUTS = {
    "swimlane_user", "swimlane_pwd", "sentinelone_api_token",
    "s1_console_url", "alert_id", "app_name",
    "update_existing", "with_process", "task_seconds", "stage",
}


def check_inputs():
    """Name any input the task passes that this script does not read."""
    try:
        passed = set(sw_context.inputs or {})
    except Exception:
        return
    unread = sorted(passed - KNOWN_INPUTS)
    if not unread:
        return
    import difflib
    out("these inputs are bound on the task but nothing reads them:")
    for name in unread:
        near = difflib.get_close_matches(name, sorted(KNOWN_INPUTS), 1, 0.7)
        out("  {}{}".format(
            name, "   did you mean {}?".format(near[0]) if near else ""))


swimlane_user = _input("swimlane_user", required=True)
swimlane_pwd = _input("swimlane_pwd", required=True)
api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")
ALERT_ID = str(_input("alert_id", required=True)).strip()
app_name = _input("app_name", APP_NAME)

TASK_DEADLINE = whole("task_seconds", TASK_DEADLINE)
if TASK_DEADLINE >= PLATFORM_LIMIT:
    # Raising this does not buy time, it buys silence: past the
    # platform's limit the task is killed and none of the output is
    # kept, so a run that would have told you what was slow tells you
    # nothing at all.
    print("task_seconds of {} is at or above the {}s even a real task run "
          "gets here. Using {}s instead."
          .format(TASK_DEADLINE, PLATFORM_LIMIT, PLATFORM_LIMIT - 15))
    TASK_DEADLINE = PLATFORM_LIMIT - 15

if TASK_DEADLINE > DEBUGGER_SAFE:
    # Said rather than enforced: a real run genuinely wants the longer
    # budget, and only the person running it knows which this is. But a
    # debugger run that outlives its window reports nothing at all, and
    # that silence has been read as "the script is broken" more than
    # once today.
    print("task_seconds is {}. That is right for a real task run, which "
          "gets about {}s. In 'Run Task for Debugging' the window is much "
          "shorter, and a run that outlives it shows only \"Timeout "
          "Error\" with every line of output discarded - set task_seconds "
          "to {} there and this script will report instead."
          .format(TASK_DEADLINE, PLATFORM_LIMIT, DEBUGGER_SAFE))

#: No single call may take a third of the whole run. One slow call
#: could otherwise sit for longer than the task is allowed, which is
#: how a run reaches its limit having done nothing and reported
#: nothing.
SWIMLANE_TIMEOUT = max(3, min(SWIMLANE_TIMEOUT, TASK_DEADLINE // 3))
S1_TIMEOUT = max(3, min(S1_TIMEOUT, TASK_DEADLINE // 3))

#: An existing case is brought up to date unless this says otherwise.
#: Analyst-owned fields are left as they are either way.
#:
#: True without being asked, because that is the whole point of naming
#: one alert: somebody is looking at that case and waiting for it to be
#: right. The poll cannot afford this - a search returning the whole
#: record and a save, per alert, is what times a window run out - but
#: one alert costs one search and one save.
UPDATE_EXISTING = not str(
    _input("update_existing", "") or "").strip().lower().startswith(
        ("n", "f", "0"))

if UPDATE_EXISTING:
    print("pulling {} and updating its case if it already has one. "
          "Analyst-owned fields are left as they are.".format(ALERT_ID))
else:
    print("update_existing is off, so an existing case is left alone. "
          "Remove that input to have it brought up to date.")

#: The OCSF record is a second SentinelOne call, and the largest
#: document this integration moves. It is where the process block, the
#: Threat Info columns and MITRE come from - none of them is on the
#: unified alert.
#:
#: On by default again. It was turned off when this script thought it
#: had five seconds to work in; with the buttons' budget there is room
#: for a second call, and the gate below still skips it - and says so -
#: if the alert fetch has already spent the time.
WITH_PROCESS = not str(
    _input("with_process", "") or "").strip().lower().startswith(
        ("n", "f", "0"))
if WITH_PROCESS:
    print("reading the OCSF record too. That is a second call: if the run "
          "times out, drop with_process and the alert still syncs.")
else:
    print("not reading the OCSF record, so no process block, Threat Info "
          "or MITRE. Pass with_process=yes to include it.")

#: Do part of the work and stop. 0 or unset is the real run.
try:
    PROBE_STAGE = int(str(_input("stage", 0) or 0).strip())
except (TypeError, ValueError):
    PROBE_STAGE = 0
if PROBE_STAGE:
    # Each stage has to add exactly one thing to the one before it, or
    # it narrows nothing. The OCSF read is a second console call, so it
    # stays out of a staged run whatever with_process says.
    WITH_PROCESS = False
    print("STAGED RUN: stage {}. Nothing will be written and the OCSF "
          "read is off. Leave `stage` unbound for the real thing."
          .format(PROBE_STAGE))

check_inputs()

if DETAILS_FIELD:
    # Keyed on a name no SentinelOne field uses, so it cannot collide
    # with one. Without this the whole raw-data field - the alert as
    # text, with the OCSF process block appended, which is what the
    # Evidence widget reads - is computed and never written.
    FIELD_MAP["_details"] = DETAILS_FIELD

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json",
           "Accept": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}

say("POST {}".format(API_URL))
if API_URL.count("/web/api/") > 1:
    raise ValueError(
        "The API path appears twice in {!r}. s1_console_url takes the "
        "console's base address only, e.g. https://your-tenant"
        ".sentinelone.net - the path is appended for you.".format(API_URL))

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
#: Both are a share of the budget rather than fixed seconds. Fixed at
#: 8 and 6 they were tuned for a 30s deadline that this platform never
#: allowed: inside a 12s run the gate never opened, and every single
#: pull quietly came back without its process block.
RAW_MIN_SECONDS_LEFT = max(4, TASK_DEADLINE // 2)

RAW_MAX_SECONDS = max(3, TASK_DEADLINE // 3)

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
        out("not reading the raw record: {}".format(RAW_SKIPPED[0]))
        out("the alert still syncs, without the process block, Threat "
              "Info or MITRE. To get them, set task_seconds to {} - the "
              "fetch has to finish with {}s still unspent, and anything "
              "above {} is clamped because the platform kills the task "
              "there.".format(PLATFORM_LIMIT - 1, RAW_MIN_SECONDS_LEFT,
                              PLATFORM_LIMIT - 1))
        return None
    try:
        body = post_graphql(RAW_PROCESS_QUERY, {"id": alert_id},
                            timeout=min(S1_TIMEOUT, RAW_MAX_SECONDS),
                            attempts=1)
    except Exception as error:
        out("could not read the raw record for {} ({}); the rest of the "
              "sync is unaffected.".format(alert_id, str(error)[:160]))
        return None
    raw = ((body or {}).get("data") or {}).get("alert") or {}
    raw = raw.get("rawData")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            out("the raw record for {} is text that is not JSON."
                  .format(alert_id))
            return None
    if not isinstance(raw, dict):
        out("this console returned no raw record for {}.".format(alert_id))
        return None

    blocks = [read_process(block) for block in processes_in(raw)]
    blocks = [values for values in blocks if values]
    if not blocks:
        out("the raw record for {} carries no process block."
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

    out("{}: read {} process block(s) from the raw record"
          .format(alert_id, len(blocks)))
    return {"flat": {k: v for k, v in flat.items() if v not in (None, "")},
            "text": process_text(blocks), "count": len(blocks)}

# ======================================================================
# Fetching the one alert
# ======================================================================

SINGLE_QUERY = """
query oneAlert($filters: [FilterInput!], $sortBy: String!,
               $sortOrder: SortOrderType!, $first: Int) {
  alerts(filters: $filters, sort: {by: $sortBy, order: $sortOrder},
         first: $first) {
    edges { node { %s } }
  }
}
"""


def fetch_alert(selection):
    """The alert, by id. One call, no window and no paging."""
    variables = {"filters": [{"fieldId": ALERT_ID_FILTER_FIELD,
                              "stringEqual": {"value": ALERT_ID}}],
                 "sortBy": "createdAt", "sortOrder": "DESC", "first": 1}
    body = post_graphql(SINGLE_QUERY % selection, variables)
    edges = (((body.get("data") or {}).get("alerts") or {}).get("edges")
             or [])
    return (edges[0].get("node") if edges else None)


def fetch_with_pruning():
    """The alert, narrowing the selection until the console takes it.

    A field name this console does not have fails the whole query and
    the error names it, so the refused field is dropped and the rest
    asked for again - rather than falling back to the bare minimum
    because one name was wrong.
    """
    blocks = list(EXTRA_QUERY_BLOCKS)
    for round_number in range(MAX_QUERY_PRUNES):
        # Each round is a whole call. Fourteen of them is fine against a
        # console that takes the query first time and ruinous against one
        # that refuses a field per round, so after the first round the
        # loop stops while there is still time to ask for the base
        # fields and write the record.
        #
        # The first round is never skipped. Checked before it, with a
        # five-second budget and a three-second call timeout, the test
        # was true on entry and the narrowing never ran at all.
        if round_number and seconds_left() < S1_TIMEOUT + 1:
            out("out of time to keep narrowing the query; asking for the "
                  "base fields so the alert still syncs")
            DROPPED_BLOCKS.extend(label for label, _ in EXTRA_QUERY_BLOCKS)
            return fetch_alert(STATIC_QUERY_FIELDS)
        try:
            return fetch_alert(STATIC_QUERY_FIELDS + blocks_text(blocks))
        except RuntimeError as error:
            if not any(word in str(error).lower()
                       for word in UNDEFINED_FIELD):
                raise
            blocks, dropped = prune_blocks(blocks, str(error))
            if not dropped:
                break
            DROPPED_BLOCKS.extend(dropped)
            out("this console does not have: {}; asking without it"
                  .format(", ".join(dropped)))
    out("narrowing did not help; asking for the base fields only")
    DROPPED_BLOCKS.extend(label for label, _ in EXTRA_QUERY_BLOCKS)
    return fetch_alert(STATIC_QUERY_FIELDS)


# ======================================================================
# Placing it
# ======================================================================

#: Every spelling the alert id might be stored under. The first one
#: the application answers to is the one used.
#:
#: Searching on "alert-id" alone found nothing on a case that existed,
#: so the run went on to CREATE one - which is how "pull and update"
#: turned into a failed insert. ClaimCase has tried all four from the
#: start, which is why the buttons find cases this did not.
ALERT_ID_FIELDS = ("alert-id", "Alert-ID", "Alert ID", "alert_id")


def find_record(app):
    """The case for this alert, or None if there is genuinely none.

    A search that cannot run raises rather than answering None. The
    poll can afford to treat "I could not look" as "there is nothing
    there", because it runs again in two minutes. Here it would create
    a second case for an alert that already has one, by hand, with
    nothing to undo it.

    Not found under any spelling is different from not being able to
    look, and only the first means there is no case.
    """
    refusals = []
    for field in ALERT_ID_FIELDS:
        try:
            found = list(app.records.search((field, "equals", ALERT_ID),
                                            limit=1))
        except Exception as error:
            refusals.append("{}: {}".format(field, str(error)[:90]))
            continue
        if found:
            out("  found the case by {!r}".format(field))
            FOUND_BY.append(field)
            return found[0]
        say("  {!r}: no match".format(field))
    if len(refusals) == len(ALERT_ID_FIELDS):
        raise RuntimeError(
            "could not search on any of {}. The alert id field is "
            "spelled differently on this application; add its name to "
            "ALERT_ID_FIELDS. Refusals: {}"
            .format(", ".join(ALERT_ID_FIELDS), "; ".join(refusals)))
    return None


#: Fields the application raised on, with its reason. Distinct from
#: SILENT_FIELDS, which it accepted and then stored nothing in.
REFUSED_FIELDS = {}

#: Which spelling of the alert id the case was found under.
FOUND_BY = []


def same_value(current, wanted):
    """True when writing this would change nothing."""
    if current in (None, "") and wanted in (None, ""):
        return True
    return str(current).strip() == str(wanted).strip()


def refresh(record, flat, values, field_names):
    """Bring an existing case up to date.

    What an analyst owns stays theirs: keep_analyst_values drops a
    status that would push a case back from On Hold, and only fields
    that would actually change are written.
    """
    wanted = keep_analyst_values(record, values)
    wanted = clear_emptied(record, flat, wanted, field_names)
    changed = {}
    for field, value in wanted.items():
        if field in UNKNOWN_FIELDS or field == resolve_field(KEY_FIELD):
            continue
        try:
            current = record[field]
        except Exception:
            continue
        if same_value(current, value):
            continue
        changed[field] = value
    if not changed:
        return "already current", {}
    refused = {}
    for field, value in list(changed.items()):
        try:
            record[field] = value
        except Exception as error:
            out("  {!r} refused {!r} ({})".format(field, value,
                                                    str(error)[:100]))
            refused[field] = str(error)[:100]
            changed.pop(field, None)
    if not changed:
        # Not "already current": the case is out of date and the
        # application would not take the values that would fix it.
        # Saying "already current" here is how a broken field mapping
        # looks exactly like a working one.
        REFUSED_FIELDS.update(refused)
        return "nothing accepted", {}
    REFUSED_FIELDS.update(refused)
    record.save()
    verify_written(record, changed, ALERT_ID)
    out("updated {} field(s): {}".format(
        len(changed), ", ".join(sorted(changed))[:300]))
    return "updated", changed


def main():
    """One alert, fetched and placed."""
    global KEY_NAMES, KNOWN_NAMES, SELECTION_OPTIONS
    global BARE_KEYS, LOOSE_NAMES, NUMERIC_FIELDS, CALCULATED_FIELDS
    global DATE_FIELDS

    if PROBE_STAGE >= 2:
        mark = step("importing requests and the Swimlane SDK")
        import requests                                   # noqa: F401
        from swimlane import Swimlane                     # noqa: F401
        step("", mark)
        if PROBE_STAGE == 2:
            return staged(2, "both imports are affordable in this task")

    mark = step("fetching the alert from SentinelOne")
    node = fetch_with_pruning()
    if node is None:
        message = ("no alert with id {!r} on this console. The id is the "
                   "unified alert's own uuid.".format(ALERT_ID))
        out(message)
        return {"ok": False, "build": SCRIPT_VERSION,
                "alert_id": ALERT_ID, "message": message}

    if PROBE_STAGE == 3:
        step("", mark)
        return staged(3, "the console answered", alert={
            key: node.get(key) for key in ("id", "name", "status", "severity")
        })

    if WITH_PROCESS:
        mark = step("reading its OCSF record", mark)
        detail = process_detail(ALERT_ID)
        if detail:
            RAW_PROCESS[str(ALERT_ID)] = detail

    mark = step("connecting to Swimlane", mark)
    from swimlane import Swimlane
    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        swimlane_user, swimlane_pwd, verify_ssl=False,
                        default_timeout=SWIMLANE_TIMEOUT,
                        verify_server_version=False, retry=False)
    app = swimlane.apps.get(name=app_name)

    if PROBE_STAGE == 4:
        step("", mark)
        return staged(4, "the SDK connection and the app fetch both fit",
                      app=getattr(app, "name", None))

    mark = step("reading the field definitions", mark)
    KEY_NAMES = key_to_name(app)
    field_names = app_field_names(app)
    KNOWN_NAMES = set(field_names)
    SELECTION_OPTIONS = selection_options(app)
    BARE_KEYS = bare_keys(app)
    LOOSE_NAMES = loose_names(app)
    NUMERIC_FIELDS = numeric_fields(app)
    CALCULATED_FIELDS = calculated_fields(app)
    DATE_FIELDS = date_fields(app)

    if PROBE_STAGE == 5:
        mark = step("searching for the case", mark)
        record = find_record(app)
        step("", mark)
        return staged(5, "the search answered",
                      case_found=record is not None)

    mark = step("mapping the alert", mark)
    flat = flatten(node)
    values = payload_for(flat, field_names)
    if not values:
        message = ("nothing to write: none of the mapped fields matched a "
                   "field on {!r}.".format(app_name))
        out(message)
        return {"ok": False, "build": SCRIPT_VERSION,
                "alert_id": ALERT_ID, "message": message,
                "unresolved_fields": sorted(UNRESOLVED_FIELDS)}

    mark = step("placing it", mark)
    record = find_record(app)
    if record is None:
        try:
            created = app.records.create(**values)
        except Exception as error:
            raise RuntimeError(create_refused(app, error))
        verify_written(created, values, ALERT_ID)
        outcome, changed = "created", values
        out("created the case for {}".format(ALERT_ID))
    elif not UPDATE_EXISTING:
        outcome, changed = "already stored", {}
        out("a case already exists and update_existing is off")
    else:
        outcome, changed = refresh(record, flat, values, field_names)

    step("", mark)
    out("where the time went: {}".format(", ".join(
        "{} {:.1f}s".format(label, secs) for label, secs in STAGES)))
    # Every path that reaches here placed the alert: created, updated,
    # found already current, or deliberately left alone. A failure
    # returns above, or through run_with_deadline.
    return {"ok": outcome != "nothing accepted",
            "build": SCRIPT_VERSION,
            "alert_id": ALERT_ID,
            "outcome": outcome,
            "fields_written": sorted(changed),
            "process_blocks": sum(d.get("count", 0)
                                  for d in RAW_PROCESS.values()),
            "raw_record_skipped": RAW_SKIPPED[0] if RAW_SKIPPED else None,
            "query_blocks_dropped": sorted(set(DROPPED_BLOCKS)),
            "unresolved_fields": sorted(UNRESOLVED_FIELDS),
            "unknown_fields": sorted(UNKNOWN_FIELDS),
            "silent_fields": sorted(SILENT_FIELDS),
            "refused_fields": REFUSED_FIELDS,
            "held_back": HELD_BACK,
            "found_by": FOUND_BY[0] if FOUND_BY else None,
            "bad_options": {f: sorted(v) for f, v in BAD_OPTIONS.items()},
            "stages": {label: round(secs, 1) for label, secs in STAGES},
            "message": "{} the case for {}".format(outcome, ALERT_ID)}


def field_named(app, key):
    """The display name of the field with this key, or the key itself.

    Swimlane reports a required field by its KEY - "Text field av8be
    cannot be empty" - and a key means nothing to the person reading
    the error. The definitions are already in hand, so the name is
    one lookup away.
    """
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        items = (list(value.items()) if isinstance(value, dict)
                 else [(None, body) for body in value]
                 if isinstance(value, (list, tuple)) else [])
        for name, body in items:
            if isinstance(body, dict):
                if body.get("key") == key or body.get("id") == key:
                    return body.get("name") or name or key
            elif getattr(body, "key", None) == key:
                return getattr(body, "name", None) or name or key
    return key


def create_refused(app, error):
    """Why the application would not take a new record, in words."""
    text = str(error)
    found = re.search(r"field ([A-Za-z0-9_-]+) cannot be empty", text)
    if not found:
        return "{} while creating the case".format(text[:300])
    key = found.group(1)
    name = field_named(app, key)
    return (
        "the application will not create a case without {!r} (field key "
        "{}), and nothing on the alert fills it. Either give that field "
        "a default on the application, or add it to CONSTANT_FIELDS in "
        "this script with the value every pulled case should carry. "
        "Nothing was written. Original error: {}"
        .format(name, key, text[:200]))


def staged(number, what, **extra):
    """The result of a staged run that got this far and stopped."""
    out("stage {} done: {}".format(number, what))
    report = {"ok": True, "build": SCRIPT_VERSION, "staged_run": True,
              "stage_reached": number, "stage_asked": PROBE_STAGE,
              "alert_id": ALERT_ID,
              "stages": {label: round(secs, 1) for label, secs in STAGES},
              "message": "stage {} of {}: {}. Nothing was written. Raise "
                         "`stage`, or unbind it for the real run."
                         .format(number, PROBE_STAGE, what)}
    report.update(extra)
    return report


def stage_one():
    """Print and return. No import, no call, and no thread.

    Deliberately outside run_with_deadline: a run that reports nothing
    even from here has not been stopped by anything this script does,
    and the thread is one of the few things left that could.
    """
    out("stage 1: this task runs a script and returns its output")
    try:
        bound = ", ".join(sorted(sw_context.inputs or {})) or "none"
    except Exception as error:
        bound = "could not be read ({})".format(str(error)[:80])
    out("inputs bound on this task: {}".format(bound))
    return {"ok": True, "build": SCRIPT_VERSION, "staged_run": True,
            "stage_reached": 1, "stage_asked": 1, "inputs_bound": bound,
            "message": ("The task runner is fine and this is the code it "
                        "holds. If nothing printed before today, the "
                        "script's budget was never the problem - check "
                        "the task's own Timeout in SETTINGS, and that the "
                        "task holds this build, since a task keeps its "
                        "own copy of the code.")}


def run_with_deadline():
    """main(), but it always comes back."""
    import threading
    box = {}

    def work():
        try:
            box["result"] = main()
        except Exception as error:
            import traceback
            traceback.print_exc()
            box["result"] = {"ok": False, "build": SCRIPT_VERSION,
                             "alert_id": ALERT_ID,
                             "failed_at": NOW_DOING[0],
                             "message": "{} while {}".format(
                                 str(error)[:200], NOW_DOING[0])}

    worker = threading.Thread(target=work)
    worker.daemon = True
    worker.start()
    worker.join(TASK_DEADLINE)
    if worker.is_alive():
        message = "gave up after {}s while {}".format(TASK_DEADLINE,
                                                      NOW_DOING[0])
        out(message)
        out("stages that did finish: {}".format(", ".join(
            "{} {:.1f}s".format(label, secs) for label, secs in STAGES)
            or "none"))
        if WITH_PROCESS:
            out("with_process is on, which is a second SentinelOne call. "
                  "Drop it and the alert still syncs, without the process "
                  "block or MITRE.")
        return {"ok": False, "timed_out": True, "build": SCRIPT_VERSION,
                "stuck_at": NOW_DOING[0], "with_process": WITH_PROCESS,
                "stages": {label: round(secs, 1) for label, secs in STAGES},
                "message": message}
    return box.get("result") or {"ok": False, "message": "no result"}


outputs = publish(stage_one() if PROBE_STAGE == 1
                  else run_with_deadline())
