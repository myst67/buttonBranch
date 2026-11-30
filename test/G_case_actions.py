"""Case actions - one record-button task for the SentinelOne case application.

Claim Case, Close Case, Hold Case and Re-Investigate are one script. Each
button's task passes its own `action`; everything around it - resolving the
application's field names, the SLA arithmetic, pushing to the console, the
dry run - is identical, and keeping four copies of that in step is how three
of them quietly fall behind. A fifth button is an entry in ACTIONS.

An analyst presses Claim Case on an alert record. Three things have to happen
together, and the point of doing them in one task is that they cannot drift
apart afterwards:

  1. the record is claimed in Swimlane - assignee, status, and the moment it
     happened;
  2. time to respond is measured, properly this time. The sync could only say
     "somewhere between the last run and this one", because SentinelOne
     records that an analyst acted and never when. A button press IS the
     moment, so the figure written here is exact rather than accurate to the
     cron interval;
  3. SentinelOne is told, so the console and the case agree about who owns the
     alert and that it is being worked.

Any of the three can fail without taking the others down. A claim that
reaches Swimlane but not the console is still a claim, and the task says so
rather than rolling back a thing the analyst can see has happened.

----------------------------------------------------------------------
Inputs (bind these on the task)

  swimlane_user          required   service account with write on the app
  swimlane_pwd           required
  sentinelone_api_token  required   needs WRITE on alerts, not just read
  s1_console_url         required   https://your-tenant.sentinelone.net

  action                 required   claim | close | hold | reinvestigate
  record_id              required   bind to the record's Tracking Id / Id
  alert_id               required   bind to the Alert ID field
  claimed_by             optional   who is claiming; see CLAIMER below
  s1_user_id             optional   the console's own id for that analyst
  claim_status           optional   overrides the action's status for one press
  verdict                optional   required by close; the Threat Detection choice
  notes                  optional   free text stored with the action

Outputs: claimed, record_updated, console_updated, time_to_respond, message.
----------------------------------------------------------------------
"""

import json
import sys
import time
from datetime import datetime, timezone


def flush():
    """Push stdout out now.

    A killed task takes its buffer with it, so a line that was printed but
    not flushed was never going to be read - which is why the timing lines
    added to chase this timeout have never once been seen.
    """
    try:
        sys.stdout.flush()
    except Exception:
        pass

import requests

#: Seconds any single HTTP call may take, including the Swimlane SDK's own.
#:
#: This is the one that matters. requests has NO default timeout, and the
#: swimlane SDK does not set one - so a connect, an application fetch, a
#: record fetch or a save against a server that does not answer blocks
#: forever. No deadline in this script can help with that: the checks run
#: BETWEEN calls, and a call that never returns never reaches the next
#: check. That is a task that runs until something outside kills it.
#:
#: So a default is installed on requests itself, before the SDK is imported,
#: which covers every call the SDK makes without needing a hook into it.
HTTP_TIMEOUT = 25

_requests_request = requests.Session.request


def _request_with_timeout(self, method, url, **kwargs):
    if kwargs.get("timeout") is None:
        kwargs["timeout"] = HTTP_TIMEOUT
    return _requests_request(self, method, url, **kwargs)


requests.Session.request = _request_with_timeout

from swimlane import Swimlane
from swimlane.core.search import EQ


# ======================================================================
# Settings
# ======================================================================

#: Go through every step and write nothing, printing what each would have
#: done. ON by default, deliberately: this task writes to two systems, and
#: the mutation names it uses for the second are matched against a schema
#: that has not been seen yet. One dry press shows which mutations your
#: console actually has, which fields resolve, and what the response time
#: would be, at no risk to either system.
#:
#: ARMED. A press now writes to the record and calls SentinelOne for real.
#: Set back to True to go through every step and write nothing.
DRY_RUN = False

#: The application the record lives in.
APP_NAME = "Test | SentinelOne Case Management Application"

#: The field holding SentinelOne's alert id, used to find the record when
#: record_id is not supplied and to name the alert to the console.
KEY_FIELD = "Alert ID"

#: Record fields this task may touch. Each value is a display name, a field
#: key, or a tuple of candidates tried in order - the first the application
#: has wins, because a field addressed by the wrong name is written silently
#: and stays empty.
CLAIM_FIELDS = {
    # Two assignee fields, both on the record: one Users/Groups, one text.
    # The first takes the Swimlane user record, the second the email.
    "assignedTo": ("assigned_to", "Assigned To - User/Groups",
                   "assigned-to-user-groups", "Assigned To", "assigned-to"),
    "assignee": ("na.offense-assigned-to", "Offense Assigned To",
                 "offense-assigned-to"),
    "assigneeName": ("Assignee Name", "assignee-name"),
    "status": ("alert-status", "Alert Status"),
    "claimedAt": ("claimed_at", "Claimed Time", "claimed-time", "Responded Time",
                  "responded-time", "Claimed At", "claimed-at",
                  "Response Time", "response-time", "Acknowledged Time",
                  "acknowledged-time", "Time Claimed", "time-claimed"),
    "heldAt": ("Held Time", "held-time", "On Hold Time", "on-hold-time"),
    "closedAt": ("Closed Time", "closed-time", "Resolved Time",
                 "resolved-time"),
    "reopenedAt": ("Reopened Time", "reopened-time", "Reinvestigated Time",
                   "reinvestigated-time"),
    "timeToRespond": ("time_to_respond", "Time To Respond", "time-to-respond"),
    "timeToResolve": ("Time To Resolve", "time-to-resolve"),
    "verdict": ("analyst-verdict", "Analyst Verdict", "Ti Tag", "ti-tag"),
    "notes": ("Case Notes", "case-notes", "Notes", "notes"),
    # The multi-line field the sync fills with the whole alert. The read-back
    # is appended here, so what SentinelOne holds can be read in Swimlane
    # without opening the console.
    "rawData": ("ssa.sentinelone-siem-alert-details",
                "SentinelOne SIEM Alert Details",
                "sentinelone-siem-alert-details", "raw-data", "Raw Data",
                "raw_data"),
}

#: What each button does. One script serves all four: the task behind each
#: button passes its own `action`, and everything else - resolving fields,
#: the SLA, pushing to the console, the dry run - is shared, so a fifth
#: button is an entry here rather than a fifth script to keep in step.
#:
#:   status            the Swimlane dropdown option to move to
#:   console_status    what SentinelOne's status becomes; None leaves it
#:   assign            claim the case for the pressing user
#:   stamp             which timestamp field records the press
#:   measure           "respond" or "resolve" - which duration to compute
#:   needs_unclaimed   refuse when somebody else holds it
#:   needs_verdict     refuse without a verdict, so a case cannot be closed
#:                     without saying what it was
#:   clears            fields emptied by this action
ACTIONS = {
    "claim": {
        "status": "In Progress", "console_status": "IN_PROGRESS",
        "assign": True, "stamp": "claimedAt", "measure": "respond",
        "needs_unclaimed": True,
    },
    "close": {
        "status": "Closed", "console_status": "CLOSED",
        "stamp": "closedAt", "measure": "resolve", "needs_verdict": True,
    },
    "hold": {
        # SentinelOne has no On Hold, so the console is deliberately left as
        # it is rather than being pushed to something that is not true.
        "status": "On Hold", "console_status": None, "stamp": "heldAt",
    },
    "reinvestigate": {
        "status": "In Progress", "console_status": "IN_PROGRESS",
        "assign": True, "stamp": "reopenedAt",
        "clears": ("closedAt", "timeToResolve"),
    },
}

#: Which action this press is. Bind the `action` input on each button's task
#: to one of the keys above; this is only the default for a task that does
#: not set it.
DEFAULT_ACTION = "claim"

#: Where the claiming analyst's identity comes from, in order. "context" reads
#: whichever of these Swimlane exposes for the user who pressed the button;
#: "input" is the claimed_by input, which a playbook can set explicitly.
CLAIMER = ("context", "input", "record")

#: Record fields that may name the person who pressed the button, tried in
#: order when CLAIMER reaches "record".
#:
#: This exists because Swimlane does not promise the acting user to a Python
#: task and there is no record-field token for "whoever is clicking". What a
#: record does carry is who last touched it, which a button press makes the
#: presser - so where sw_context exposes nothing and the input cannot be
#: bound to anything dynamic, this is the remaining honest source.
#:
#: It is last for a reason: on some builds the record is read before the
#: press is written, so this names the PREVIOUS editor. The run prints which
#: source it used, and a claim attributed to the wrong analyst is worse than
#: one that stops - so check the dry run before relying on it.
CLAIMER_RECORD_FIELDS = ("Last Updated By", "last-updated-by",
                         "Modified By", "modified-by",
                         "Last Modified By", "last-modified-by")

#: Where on sw_context the acting user has been found, in order. The shape
#: differs between builds, and some expose nothing at all - which is why the
#: claimed_by input exists as the fallback rather than the other way round.
CONTEXT_USER_PATHS = ("user", "current_user", "currentUser", "actor",
                      "requesting_user", "requestingUser", "triggered_by",
                      "triggeredBy", "initiator", "run_by")

#: Keys inside that object that hold a display name, an email and an id.
USER_NAME_KEYS = ("displayName", "display_name", "name", "userName",
                  "user_name", "fullName", "full_name", "login", "userId")
USER_EMAIL_KEYS = ("email", "emailAddress", "email_address", "upn",
                   "userPrincipalName")
USER_ID_KEYS = ("id", "userId", "user_id", "_id")

#: Look the claimer up in Swimlane's own user directory. A Users/Groups field
#: will not take a string - it wants the user record - so this is what makes
#: the difference between the assignee field filling and staying empty when
#: it is that type rather than text. Costs one lookup per press.
RESOLVE_SWIMLANE_USER = True

#: Refuse to re-claim a case somebody else already holds. The press then
#: reports who has it instead of quietly taking it, which is the behaviour an
#: analyst expects from a claim button. Set False to allow taking over.
RESPECT_EXISTING_CLAIM = True

#: Measure time to respond from this field, falling back in order. These are
#: when the alert arrived; the claim is now.
OPENED_FROM = ("Opened Time", "opened-time", "Created At", "created-at",
               "Detection Time", "detection-time", "Detected At",
               "detected-at", "First Seen At", "first-seen-at",
               "Created Date", "created-date", "Alert Created",
               "alert-created", "Date Created", "date-created")

#: severity -> the minutes allowed to respond and to resolve. Must match the
#: sync script's table, or the two will disagree about the same case.
SLA_MINUTES = {
    "critical": {"respond": 15, "resolve": 240},
    "high": {"respond": 30, "resolve": 480},
    "medium": {"respond": 120, "resolve": 1440},
    "low": {"respond": 480, "resolve": 4320},
    "info": {"respond": None, "resolve": None},
}

#: Fields holding the SLA outcome of this claim. The response time alone does
#: not say whether it was late; the target it is measured against is what
#: makes the number mean something on a report.
SLA_FIELDS = {
    "slaRespondMinutes": ("sla-time-respond", "SLA Time Respond",
                          "Sla Time Respond"),
    "slaRespondMet": ("sla-respond-met", "SLA Respond Met",
                      "Sla Respond Met", "Responded Within SLA"),
    "slaRespondOverBy": ("sla-respond-over-by", "SLA Respond Over By",
                         "Sla Respond Over By"),
}

#: Where the severity is read from, to pick the SLA row.
SEVERITY_FROM = ("Alert Severity", "alert-severity", "Severity", "severity")

#: What a met and a missed SLA are written as. Strings, because the field is
#: as likely to be a dropdown as a checkbox; an option that does not exist is
#: reported rather than written, as everywhere else.
SLA_MET_VALUES = {True: "Yes", False: "No"}

#: minutes | hours | seconds - the unit time to respond is written in. Match
#: the sync script, or the two will disagree on the same field.
DURATION_UNIT = "minutes"

#: Never overwrite a response time already measured. The first response is the
#: one the SLA is about; a second press is not a slower first one.
KEEP_FIRST_RESPONSE = True

#: Mutation names to look for when telling the console. Discovered from the
#: schema rather than assumed, because these differ between versions - and a
#: guessed mutation name is a write that silently does nothing.
ASSIGN_MUTATIONS = ("assignAlert", "assignAlerts", "updateAlertAssignee",
                    "setAlertAssignee", "alertAssign")
STATUS_MUTATIONS = ("updateAlertStatus", "setAlertStatus", "changeAlertStatus",
                    "updateAlerts", "updateAlert", "alertUpdate")

#: The generic one. This console exposes no assignAlert and no
#: updateAlertStatus - its only way to change an alert is
#: alertTriggerActions(filter:, actions: [TriggerActionInput!]), which takes
#: a list of actions to apply. The shape of TriggerActionInput is not
#: published and differs between versions, so it is introspected and printed,
#: and the action is built from the fields it actually declares.
TRIGGER_MUTATIONS = ("alertTriggerActions", "triggerAlertActions",
                     "alertActions")

#: TriggerActionInput on this console is {id: ID!, payload: ...} - the action
#: is NAMED BY AN ID, not by a field per action, and the payload carries its
#: arguments. The valid ids are not in the schema: they are on each alert, in
#: availableActions, which the sync already showed carrying
#: 'S1/aiInvestigation/run'. So they are read per alert rather than guessed.
#:
#: Words that identify the action wanted, matched against those ids
#: case-insensitively. The first id containing any of them wins.
TRIGGER_ASSIGN = ("assign", "owner", "assignee")
TRIGGER_STATUS = {
    "IN_PROGRESS": ("inprogress", "in_progress", "progress", "investigate",
                    "acknowledge", "status"),
    "CLOSED": ("close", "closed", "resolve", "resolved", "status"),
}

#: Action ids carrying any of these are NEVER triggered, however well they
#: match.
#:
#: The ids are matched on substrings, which is what makes them findable
#: without knowing this console's naming - and is exactly why this list
#: exists: "close" matches closeAndQuarantine, "status" matches
#: statusKillProcess. These are endpoint actions on a live EDR, and the cost
#: of one wrong guess is a machine isolated or a process killed, against a
#: saving of nothing at all. A blocked id is reported, so an action genuinely
#: wanted can be allowed deliberately by taking its word out of this list.
NEVER_TRIGGER = ("quarantine", "kill", "disconnect", "remediate", "rollback",
                 "delete", "remove", "isolate", "shutdown", "reboot",
                 "uninstall", "decommission", "network", "mitigate",
                 "terminate", "block", "scan", "fetch", "upload", "execute",
                 "run", "script")

#: Print every action id the alert offers, with whether it is enabled. This
#: is the list to pick from, and it is short.
LIST_ALERT_ACTIONS = False

#: The alert field holding them, and the keys inside each entry.
#: One query for everything this task needs off the alert. It was two - the
#: available actions and the timestamps - and each round trip to the console
#: counts against the task's own timeout, which is what a button has instead
#: of patience.
ACTIONS_QUERY = """
query AlertFacts($filters: [FilterInput!]) {
  alerts(filters: $filters, first: 1) {
    edges {
      node {
        id createdAt detectedAt firstSeenAt
        availableActions { id disabledReason }
      }
    }
  }
}
"""

#: Write a note on the alert recording the action. This console does expose
#: addAlertNote, with a signature that is known - so where the status and the
#: assignee cannot be pushed, at least the console carries a record of who
#: did what and when, which is most of what the push was for.
NOTE_MUTATIONS = ("addAlertNote", "createAlertNote", "alertNoteAdd")
WRITE_CONSOLE_NOTE = True

#: The note's text. {action}, {user}, {status} and {verdict} are filled in.
#: {action} {user} {status} {verdict} {claimed_at} {time_to_respond} {sla}
#: are filled in. The values go in the note because this console takes a note
#: and little else - so the figures the case is judged on exist on the alert
#: too, rather than only in Swimlane where the console cannot see them.
NOTE_TEMPLATE = (
    "Swimlane {action} by {user}\n"
    "Case status: {status}{verdict}\n"
    "Claimed at: {claimed_at}\n"
    "Time to respond: {time_to_respond}\n"
    "{sla}"
)

#: Print the full declaration of these input types, so an action can be built
#: from what the console actually accepts rather than from a guess. Only the
#: one an action is built from: ContentType was being fetched for a note
#: whose PLAIN_TEXT is already known to work, at the cost of a round trip.
#: payload is a TriggerPayloadInput, not JSON, and the filter is an
#: OrFilterSelectionInput - so both halves of the call have a declared shape
#: that has to be matched. All three are printed, and the call is built from
#: the fields they declare.
DUMP_INPUT_TYPES = ("TriggerActionInput", "TriggerPayloadInput",
                    "OrFilterSelectionInput", "ScopeSelectorInput")

#: Print the mutation list on every run. OFF now: it is four round trips of
#: introspection for a list that has already been read, and the probe task
#: prints it whenever it is wanted again.
LIST_MUTATIONS_DEFAULT = False

#: Action ids to try when the alert's own availableActions offers none that
#: fit.
#:
#: availableActions turned out to list only RESPONSE actions - on this alert,
#: S1/aiInvestigation/run and nothing else - while the console's own UI
#: plainly changes status and assignee. So the ids for those are not
#: advertised per alert and have to be named. These are the shapes seen in
#: SentinelOne's own action ids; the run prints which were tried and what
#: each said, so the right one can be kept and the rest deleted.
FALLBACK_ACTION_IDS = {
    "assign": ("S1/alert/assign", "S1/alerts/assign", "assign",
               "S1/alert/updateAssignee", "S1/alert/setAssignee"),
    "IN_PROGRESS": ("S1/alert/status/inProgress", "S1/alert/updateStatus",
                    "S1/alerts/updateStatus", "updateStatus",
                    "S1/alert/setStatus"),
    "CLOSED": ("S1/alert/status/closed", "S1/alert/updateStatus",
               "S1/alerts/updateStatus", "updateStatus",
               "S1/alert/setStatus"),
}

#: Try every fallback id until one is accepted. OFF: ten rejected ids is ten
#: round trips, and that is what turned a slow button into a timed-out one.
#: Finding the id belongs in the probe task, not in the button.
TRY_ALL_FALLBACK_IDS = False

#: How much of the action to push to SentinelOne.
#:
#:   "note"  a note only. It carries who did what, when, how long it took
#:           and whether that met the SLA - which is what the status push
#:           was for. One call, and the console accepts it reliably.
#:   "full"  also try to set the status and the assignee.
#:
#: This stays on "note", and the reason is settled rather than cautious.
#: SimpleS1 tested the status write against this console from every angle:
#:
#:   - alertTriggerActions takes the call, answers ActionsTriggered and
#:     writes nothing. Not the status, not the raw record's state or
#:     state_id, not even updatedAt.
#:   - The same reply comes back for an alert id of all zeros, so it is not
#:     evidence of anything.
#:   - The filter is not the problem: sent to the alerts query it returns
#:     this alert and nothing for an impossible one.
#:   - S1/alert/updateStatus is the right action and takes a status payload
#:     built from the console's own AlertUpdate_StatusInput.
#:   - Every viewType behaves the same.
#:   - The v2.1 REST API allows the token to write (400 on the identifier,
#:     never 403) but holds no record for any of this alert's ids: unified
#:     alerts live behind the GraphQL endpoint alone. No alert on this
#:     console can be changed through REST.
#:
#: So there is no working status write to make, and attempting one costs a
#: round trip on a button that has a timeout. Set this to "full" if that
#: ever changes - the code for it is intact below.
CONSOLE_PUSH = "note"

#: Stop calling the console after this many seconds and report what is left
#: undone.
#:
#: A record button runs inside a task timeout, and a timeout thrown part way
#: through leaves nobody any wiser about which half happened. The record is
#: written before any of this, so the budget only ever costs console calls -
#: and a claim that reached Swimlane and not the console is a known state,
#: where a timeout is not.
CONSOLE_BUDGET_SECONDS = 25

#: After acting, ask SentinelOne what it NOW holds and write that into the
#: raw-data field.
#:
#: This is the answer to "did the console actually take it". The note proves
#: the connection works and proves nothing about the status, because a
#: mutation can be accepted and applied to nothing. Reading the alert back
#: and putting its own words on the record means the question is settled in
#: Swimlane, next to the claim, rather than by opening the console and
#: comparing by eye.
#:
#: Costs one console call, skipped when the task is out of time.
#: OFF. Adding it lengthened the press and the record stopped updating at
#: all, which is the wrong trade for a check. Turn it on deliberately once a
#: press completes reliably.
READ_BACK_AFTER = False

#: What to read back. Each is a field on the alert.
READ_BACK_FIELDS = ("status", "analystVerdict", "assignee", "updatedAt")

#: Keep this many previous read-backs in the field, newest first. The point
#: is to compare a press against the one before it.
READ_BACK_KEEP = 5

#: Seconds from the START of the script after which no console call is made.
#:
#: CONSOLE_BUDGET_SECONDS only started counting once the console work began,
#: which is no help when the time went on the Swimlane SDK before that - and
#: the SDK is not fast: a connect, an application fetch, a user-directory
#: lookup and a record fetch, before a single thing is written. This is the
#: whole-task clock, so the console is skipped when there is no time left
#: rather than when it has used its own share.
TASK_DEADLINE_SECONDS = 18

#: When the script started, for that deadline.
STARTED_AT = time.time()

#: Hard cap on how many times this press may save the record.
#:
#: A save fires the application's own update triggers, so saving repeatedly
#: is a press that goes round whatever those do, once per save - which is how
#: one came to look like it was running forever and left a note each time.
#: One press, one save. The cap is not a tidiness rule: it is the thing that
#: stops a future change quietly reintroducing that.
MAX_SAVES = 1

_saves = [0]


def save_record(record, why=""):
    """Save, once. A second attempt is refused and said out loud."""
    if _saves[0] >= MAX_SAVES:
        print("  REFUSING a second save ({}): one press saves once, because "
              "each save re-fires this application's update triggers."
              .format(why or "unnamed"))
        return False
    _saves[0] += 1
    record.save()
    print("  saved{}".format(" ({})".format(why) if why else ""))
    flush()
    return True

#: Look the acting user up in the directory. Each lookup is a round trip and
#: a miss costs up to three; turn it off if the Users/Groups assignee is not
#: wanted, and the text assignee field still gets the email.
LOOKUP_USER = True

#: Retries per call. Low on purpose: a button cannot afford three backoffs.
MAX_ATTEMPTS = 2
BACKOFF_SECONDS = 1

#: Print the console's mutation list on every run. It is a dozen lines and it
#: is the only way to see what this token may actually do; set False once the
#: assign and status mutations are confirmed working.
LIST_MUTATIONS = False

#: Per-request timeout. Shorter than the task's own, so a hung console
#: surfaces as a named failure rather than as the task being killed.
TIMEOUT = 20


# ======================================================================
# Inputs
# ======================================================================

def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if value in (None, "", []):
        if required:
            raise ValueError(
                "Input '{}' is required but was empty. Add it to the task's "
                "inputs and bind it.".format(name))
        return default
    return value


swimlane_user = _input("swimlane_user", required=True)
swimlane_pwd = _input("swimlane_pwd", required=True)
api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")

app_name = _input("app_name", APP_NAME)
#: record_id, under any of the spellings a binding has been seen to carry.
#: A task input named redord_id is not a typo worth losing a run to: without
#: it the record is found by SEARCHING the application, which is the slow
#: path and the likeliest cause of a press that times out.
record_id = (_input("record_id") or _input("redord_id")
             or _input("recordId") or _input("record") or _input("id"))
alert_id = _input("alert_id")
claimed_by_input = _input("claimed_by")
s1_user_id = _input("s1_user_id")
action = str(_input("action", DEFAULT_ACTION) or "").strip().lower()
if action not in ACTIONS:
    raise ValueError(
        "action {!r} is not one of {}. Bind the action input on this "
        "button's task.".format(action, ", ".join(sorted(ACTIONS))))
PLAN = ACTIONS[action]

claim_status = _input("claim_status", PLAN.get("status"))
verdict = _input("verdict")
notes = _input("notes")

if not record_id and not alert_id:
    raise ValueError(
        "Bind either record_id or alert_id so the task knows which case is "
        "being claimed. On a record button, record_id is the reliable one: "
        "an alert id can be missing from a record that was created by hand.")

# Printed first, before anything slow, so a truncated log still shows what
# the task was actually given. An input the script never reads is a binding
# that is doing nothing, and a missing record_id is a press that will search.
_known = {"swimlane_user", "swimlane_pwd", "sentinelone_api_token",
          "s1_console_url", "app_name", "record_id", "redord_id", "recordId",
          "record", "id", "alert_id", "claimed_by", "s1_user_id", "action",
          "claim_status", "verdict", "notes", "assign_to", "user"}
_given = sorted(k for k in (getattr(sw_context, "inputs", None) or {}))
print("inputs given: {}".format(", ".join(_given) or "none"))
flush()
_unused = [k for k in _given if k not in _known]
if _unused:
    print("inputs this script never reads (check the spelling): {}"
          .format(", ".join(_unused)))
if not record_id:
    print("NO record_id. The record will be found by searching the "
          "application on {}, which is far slower than fetching it by id and "
          "is the usual reason a press times out. Bind record_id to the "
          "record's Id.".format(KEY_FIELD))

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
print("POST {}".format(API_URL))
flush()
if API_URL.count("/web/api/") > 1:
    raise ValueError(
        "The API path appears twice in {!r}. s1_console_url takes the "
        "console's base address only.".format(API_URL))

HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Authorization": "ApiToken {}".format(api_token),
}


# ======================================================================
# Who is claiming
# ======================================================================

def read_attr(holder, keys):
    """The first of these keys the object carries, however it exposes them."""
    for key in keys:
        value = (holder.get(key) if isinstance(holder, dict)
                 else getattr(holder, key, None))
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, (int, float)):
            return str(value)
    return None


def context_user():
    """The user who pressed the button, if this build exposes one.

    Swimlane does not promise this to a Python task and the shape varies, so
    every likely place is tried and what is found is reported - a claim
    recorded against the wrong person is worse than one that stops and asks.
    """
    containers = [sw_context]
    inputs = getattr(sw_context, "inputs", None)
    if isinstance(inputs, dict):
        containers.append(inputs)
    config = getattr(sw_context, "config", None)
    if isinstance(config, dict):
        containers.append(config)

    for container in containers:
        for path in CONTEXT_USER_PATHS:
            holder = (container.get(path) if isinstance(container, dict)
                      else getattr(container, path, None))
            if holder is None:
                continue
            if isinstance(holder, str) and holder.strip():
                text = holder.strip()
                print("acting user from sw_context.{}: {!r}".format(path, text))
                return {"name": text,
                        "email": text if "@" in text else None, "id": None}
            name = read_attr(holder, USER_NAME_KEYS)
            email = read_attr(holder, USER_EMAIL_KEYS)
            identifier = read_attr(holder, USER_ID_KEYS)
            if name or email:
                print("acting user from sw_context.{}: {} <{}>"
                      .format(path, name, email))
                return {"name": name or email, "email": email,
                        "id": identifier}
    return None


def directory_user(swimlane, who):
    """Look the claimer up in Swimlane's user directory.

    A Users/Groups field will not take a string. Where the assignee field is
    that type, this record is what fills it; where it is text, the lookup
    costs one call and the email is written as before.
    """
    if not (RESOLVE_SWIMLANE_USER and LOOKUP_USER):
        return None
    if out_of_time():
        print("skipping the user-directory lookup: {:.1f}s already gone"
              .format(elapsed_total()))
        return None
    users = getattr(swimlane, "users", None)
    if users is None:
        return None
    for key, value in (("email", who.get("email")),
                       ("display_name", who.get("name")),
                       ("username", who.get("name"))):
        if not value:
            continue
        try:
            found = users.get(**{key: value})
        except Exception:
            continue
        if found is not None:
            print("matched Swimlane user by {}: {!r}".format(key, value))
            return found
    print("NO Swimlane user matched {!r} / {!r}. The Users/Groups field is "
          "left empty rather than being sent a string, which it would accept "
          "and store nothing for; the text assignee field still gets the "
          "email. Check the directory spelling of this user."
          .format(who.get("email"), who.get("name")))
    return None


def record_user(record):
    """The person a record says last touched it."""
    if record is None:
        return None
    for candidate in CLAIMER_RECORD_FIELDS:
        field = resolve(candidate)
        if not field:
            continue
        value = stored(record, field)
        if value in (None, ""):
            continue
        name = read_attr(value, USER_NAME_KEYS) if not isinstance(value, str) else None
        email = read_attr(value, USER_EMAIL_KEYS) if not isinstance(value, str) else None
        if isinstance(value, str):
            name, email = value.strip(), (value.strip() if "@" in value else None)
        if name or email:
            print("acting user from the record's {!r}: {} <{}>"
                  .format(field, name, email))
            return {"name": name or email, "email": email, "id": None}
    return None


def claimer(record=None):
    """Who is claiming this case, from the sources named in CLAIMER.

    Every source is tried in order and the one used is printed, because an
    action recorded against the wrong analyst is worse than one that stops
    and says it could not tell.
    """
    for source in CLAIMER:
        found = None
        if source == "input" and claimed_by_input:
            text = str(claimed_by_input).strip()
            print("acting user from the claimed_by input: {!r}".format(text))
            found = {"name": text, "email": text if "@" in text else None,
                     "id": s1_user_id}
        elif source == "context":
            found = context_user()
        elif source == "record":
            found = record_user(record)
        if found:
            found["id"] = found.get("id") or s1_user_id
            return found
    return None


# ======================================================================
# Application fields
# ======================================================================

KEY_NAMES, KNOWN_NAMES, LOOSE_NAMES, OPTIONS = {}, set(), {}, {}


def normalised(text):
    plain = str(text).strip().lower()
    for character in ("_", "-", "/", "."):
        plain = plain.replace(character, " ")
    return " ".join(plain.split())


def field_pairs(app):
    """(display name, key) for every field, however this SDK exposes them."""
    for attribute in ("field_definitions", "_fields_by_name", "fields"):
        value = getattr(app, attribute, None)
        pairs = []
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, d) for d in value]
        else:
            continue
        for name, definition in items:
            if isinstance(definition, dict):
                name = name or definition.get("name")
                key = definition.get("key") or definition.get("id")
                raw = next((definition[h] for h in
                            ("values", "options", "selectionValues",
                             "valuesList", "items", "choices")
                            if isinstance(definition.get(h), (list, tuple))
                            and definition[h]), None)
            else:
                name = name or getattr(definition, "name", None)
                key = (getattr(definition, "key", None)
                       or getattr(definition, "id", None))
                raw = getattr(definition, "values", None)
            if not name:
                continue
            pairs.append((name, key))
            if isinstance(raw, (list, tuple)) and raw:
                chosen = []
                for option in raw:
                    if isinstance(option, dict):
                        text = (option.get("name") or option.get("value")
                                or option.get("label"))
                    elif isinstance(option, str):
                        text = option
                    else:
                        text = getattr(option, "name", None)
                    if text:
                        chosen.append(str(text))
                if chosen:
                    OPTIONS[str(name)] = chosen
        if pairs:
            return sorted(pairs)
    return []


def learn_fields(app):
    """Fill the name lookups once, from the application itself."""
    global KEY_NAMES, KNOWN_NAMES, LOOSE_NAMES
    pairs = field_pairs(app)
    KEY_NAMES = {}
    loose = {}
    for name, key in pairs:
        if key:
            KEY_NAMES[str(key)] = name
            KEY_NAMES[str(key).lower()] = name
        for spelling in (name, key):
            if spelling:
                bare = normalised(str(spelling).rsplit(".", 1)[-1])
                if bare:
                    loose.setdefault(bare, set()).add(name)
    KNOWN_NAMES = {name for name, _ in pairs}
    # An ambiguous reduction is dropped rather than guessed at.
    LOOSE_NAMES = {bare: next(iter(names)) for bare, names in loose.items()
                   if len(names) == 1}


def resolve(field):
    """The display name to write under, from a name, a key, or candidates."""
    candidates = field if isinstance(field, (tuple, list)) else (field,)
    for candidate in candidates:
        if candidate in KNOWN_NAMES:
            return candidate
        for probe in (candidate, str(candidate).lower()):
            if probe in KEY_NAMES:
                return KEY_NAMES[probe]
        bare = normalised(str(candidate).rsplit(".", 1)[-1])
        for probe in (bare, bare.rstrip("s"), bare + "s"):
            if probe and probe in LOOSE_NAMES:
                return LOOSE_NAMES[probe]
    return None


def suggest(candidates, limit=6):
    """App fields that look like what was being searched for.

    A skipped field currently says what it looked for and nothing about
    what is actually there, which leaves the reader to go and compare the
    two by hand. Naming the near misses turns that into a glance.
    """
    words = set()
    for candidate in (candidates if isinstance(candidates, (tuple, list))
                      else (candidates,)):
        for part in normalised(str(candidate)).replace("-", " ").split():
            if len(part) > 2:
                words.add(part)
    if not words:
        return ""
    hits = []
    for name in sorted(KNOWN_NAMES):
        low = normalised(name).replace("-", " ")
        if any(word in low for word in words):
            hits.append(name)
    if not hits:
        return ""
    shown = ", ".join(repr(h) for h in hits[:limit])
    return " The application has {}{}.".format(
        shown, " and others" if len(hits) > limit else "")


def for_option(field, value):
    """The option this value means, or None when the field will not take it."""
    options = OPTIONS.get(field)
    if not options or value is None:
        return value
    if str(value) in options:
        return value
    wanted = normalised(value)
    for option in options:
        if normalised(option) == wanted:
            return option
    print("  {!r} has no option matching {!r}; it accepts: {}"
          .format(field, value, ", ".join(options)))
    return None


def stored(record, field):
    try:
        return record[field]
    except Exception:
        return None


# ======================================================================
# SentinelOne
# ======================================================================

def post_graphql(query, variables):
    """One GraphQL call, retrying the transient failures."""
    body = {"query": query, "variables": variables}
    last_error = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = requests.post(API_URL, headers=HEADERS,
                                     data=json.dumps(body), timeout=TIMEOUT)
        except requests.RequestException as error:
            last_error, status = "transport: {}".format(error), 0
        else:
            status = response.status_code
            if 200 <= status < 300:
                try:
                    payload = response.json()
                except ValueError:
                    raise RuntimeError(
                        "{} but the body was not JSON: {}"
                        .format(status, response.text[:300]))
                if payload.get("errors"):
                    raise RuntimeError("GraphQL errors: {}".format(
                        "; ".join(str(e.get("message")) for e in
                                  payload["errors"])[:400]))
                return payload
            if status in (401, 403):
                raise RuntimeError(
                    "{} from the console. A claim WRITES to SentinelOne, so "
                    "the token needs write access to alerts - read access is "
                    "enough for the sync and not for this.".format(status))
            if status not in (429, 500, 502, 503, 504):
                raise RuntimeError("{}: {}".format(status, response.text[:300]))
            last_error = "{}: {}".format(status, response.text[:200])
        if attempt < MAX_ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise RuntimeError("giving up after {} attempts: {}"
                       .format(MAX_ATTEMPTS, last_error))


INTROSPECT_MUTATION = """
query IntrospectMutation {
  __schema {
    mutationType {
      name
      fields {
        name
        args { name type { kind name ofType { kind name ofType { kind name } } } }
      }
    }
  }
}
"""


_mutations = None


def mutations():
    """Every mutation this console exposes, by name."""
    global _mutations
    if _mutations is not None:
        return _mutations
    _mutations = {}
    try:
        payload = post_graphql(INTROSPECT_MUTATION, {})
    except Exception as error:
        print("could not read the mutation list ({}); the console will not be "
              "updated.".format(str(error)[:200]))
        return _mutations
    root = ((payload.get("data") or {}).get("__schema") or {}).get("mutationType")
    for field in (root or {}).get("fields") or []:
        if field.get("name"):
            _mutations[field["name"]] = field
    if LIST_MUTATIONS and _mutations:
        print("\nmutations this console exposes:")
        for name in sorted(_mutations):
            args = ", ".join("{}: {}".format(a.get("name"),
                                             arg_type(a.get("type")))
                             for a in _mutations[name].get("args") or [])
            print("  {:<34} ({})".format(name, args or "no arguments"))
    elif not _mutations:
        print("this console exposes no mutations to this token, so the claim "
              "cannot be pushed to SentinelOne. The record is still claimed.")
    return _mutations


def arg_type(node):
    """A GraphQL argument's type rendered as it must be declared."""
    if not isinstance(node, dict):
        return "String"
    kind, name = node.get("kind"), node.get("name")
    if kind == "NON_NULL":
        return "{}!".format(arg_type(node.get("ofType")))
    if kind == "LIST":
        return "[{}]".format(arg_type(node.get("ofType")))
    return name or "String"


def pick_mutation(candidates):
    """The first of these the console actually has."""
    available = mutations()
    for name in candidates:
        if name in available:
            return available[name]
    return None


def call_mutation(field, values, must_supply=None):
    """Run a mutation, supplying only the arguments it declares.

    Argument names differ between versions - alertId, ids, id - so each is
    matched to a value by name rather than by position, and an argument the
    console wants that nothing here can fill stops the call before it is sent
    rather than after it has half-worked.
    """
    declared = {a.get("name"): a for a in field.get("args") or []}
    supplied, declarations, arguments = {}, [], []
    for name, spec in declared.items():
        value = values.get(name)
        required = (spec.get("type") or {}).get("kind") == "NON_NULL"
        if value is None:
            if required:
                return None, ("{} needs {!r} and nothing here provides it"
                              .format(field["name"], name))
            continue
        supplied[name] = value
        declarations.append("${}: {}".format(name, arg_type(spec.get("type"))))
        arguments.append("{}: ${}".format(name, name))
    # An optional argument dropped for want of a value is usually harmless.
    # The one carrying the assignee is not: assignAlert(alertIds:) with no
    # assignee is a valid call that assigns the alert to nobody, and it
    # reports success. If none of the arguments that could carry it was
    # filled, the call is refused rather than sent.
    if must_supply and not any(name in supplied for name in must_supply):
        offered = [n for n in declared if n in must_supply]
        return None, (
            "{} takes {} and none could be filled - supply the s1_user_id "
            "input with the console's own id for this analyst, or map their "
            "email if the console accepts one"
            .format(field["name"], ", ".join(offered) or "no assignee argument"))

    query = "mutation Claim({}) {{ {}({}) }}".format(
        ", ".join(declarations), field["name"], ", ".join(arguments))
    if DRY_RUN:
        print("  WOULD SEND: {}".format(query))
        print("         with: {}".format(json.dumps(supplied, default=str)))
        return field["name"], None
    try:
        post_graphql(query, supplied)
    except RuntimeError as error:
        text = str(error)
        if "must have a selection" in text or "subselection" in text.lower():
            # The mutation returns an object, so it needs a selection set.
            query = ("mutation Claim({}) {{ {}({}) {{ __typename }} }}"
                     .format(", ".join(declarations), field["name"],
                             ", ".join(arguments)))
            try:
                post_graphql(query, supplied)
            except RuntimeError as retry_error:
                return None, str(retry_error)[:200]
        else:
            return None, text[:200]
    return field["name"], None


INTROSPECT_INPUT = """
query IntrospectInput($name: String!) {
  __type(name: $name) {
    name
    kind
    enumValues { name }
    inputFields {
      name
      type { kind name ofType { kind name ofType { kind name } } }
    }
  }
}
"""


def input_type(name):
    """An input or enum type's declaration, printed and returned."""
    try:
        payload = post_graphql(INTROSPECT_INPUT, {"name": name})
    except Exception as error:
        print("  could not read {} ({})".format(name, str(error)[:140]))
        return {}
    info = (payload.get("data") or {}).get("__type") or {}
    if not info:
        print("  {} is not a type on this console".format(name))
        return {}
    print("  {} ({})".format(name, info.get("kind")))
    for value in info.get("enumValues") or []:
        print("      = {}".format(value.get("name")))
    for field in info.get("inputFields") or []:
        print("      {:<26} {}".format(field.get("name"),
                                       arg_type(field.get("type"))))
    return info


_input_types = {}


def describe_inputs():
    """Print the input types an action has to be built from, once."""
    if _input_types or not DUMP_INPUT_TYPES:
        return _input_types
    print("\ninput types this console declares:")
    for name in DUMP_INPUT_TYPES:
        _input_types[name] = input_type(name)
    return _input_types


_alert_facts = None


#: Record fields that already hold what alert_facts goes to SentinelOne
#: for. The sync script writes these on every alert, so the timestamp the
#: SLA is measured from is usually sitting on the record already - and a
#: field read is free where a GraphQL round trip is not.
FACTS_FROM_RECORD = {
    "detectedAt": ("Detected At", "detected-at", "detectedAt"),
    "createdAt": ("Created At", "created-at", "createdAt"),
    "firstSeenAt": ("First Seen At", "first-seen-at", "firstSeenAt"),
}

#: Set by main once the record is in hand, so alert_facts can look there
#: before it reaches for the network.
_record_for_facts = [None]


def facts_from_record():
    """detectedAt and friends, off the Swimlane record."""
    record = _record_for_facts[0]
    if record is None:
        return {}
    found = {}
    for key, names in FACTS_FROM_RECORD.items():
        for name in names:
            try:
                value = record[name]
            except Exception:
                continue
            if value not in (None, ""):
                found[key] = value
                break
    return found


def alert_facts():
    """The alert's actions and timestamps, fetched once."""
    global _alert_facts
    if _alert_facts is not None:
        return _alert_facts

    # The record first. It costs nothing and usually has the answer.
    off_record = facts_from_record()
    if off_record:
        print("  alert timestamps off the record: {}".format(
            ", ".join(sorted(off_record))))
        _alert_facts = off_record
        return _alert_facts

    _alert_facts = {}
    if not alert_id:
        return _alert_facts
    try:
        payload = post_graphql(
            ACTIONS_QUERY,
            {"filters": [{"fieldId": "id",
                          "stringEqual": {"value": alert_id}}]})
    except Exception as error:
        print("could not read the alert ({})".format(str(error)[:160]))
        return _alert_facts
    edges = (((payload.get("data") or {}).get("alerts") or {})
             .get("edges") or [])
    _alert_facts = (edges[0].get("node") or {}) if edges else {}
    return _alert_facts


_alert_actions = None


def alert_actions():
    """The action ids this alert offers, read from the alert itself.

    TriggerActionInput names an action by id, and the ids are per alert - the
    console decides which apply to this one and disables the rest. Guessing
    them is pointless; they are right there on availableActions.
    """
    global _alert_actions
    if _alert_actions is not None:
        return _alert_actions
    _alert_actions = [e for e in (alert_facts().get("availableActions") or [])
                      if isinstance(e, dict) and e.get("id")]
    if LIST_ALERT_ACTIONS:
        print("\nactions this alert offers:")
        for entry in _alert_actions:
            print("  {:<40} {}".format(
                entry["id"],
                "disabled: {}".format(entry["disabledReason"])
                if entry.get("disabledReason") else "enabled"))
        if not _alert_actions:
            print("  none - the console offers no action on this alert, so "
                  "its status and assignee cannot be changed from here.")
    return _alert_actions


def payload_for_action(plan_key, who, declared):
    """The payload, built from TriggerPayloadInput's own fields.

    payload is a TriggerPayloadInput and not free JSON, so a key it does not
    declare is rejected outright. Only the declared ones are sent.
    """
    fields = {f.get("name") for f in (declared or {}).get("inputFields") or []}
    wanted = (
        {"assignee": who.get("id") or who.get("email"),
         "assigneeId": who.get("id"), "userId": who.get("id"),
         "user": who.get("email"), "email": who.get("email"),
         "assignedTo": who.get("email")}
        if plan_key == "assign" else
        {"status": plan_key, "newStatus": plan_key, "alertStatus": plan_key,
         "value": plan_key}
    )
    if not fields:
        # Nothing could be read, so send the likeliest single key rather than
        # everything - a payload full of undeclared keys fails outright.
        return {"assignee": who.get("id") or who.get("email")} \
            if plan_key == "assign" else {"status": plan_key}
    built = {k: v for k, v in wanted.items() if k in fields and v is not None}
    return built or None


def attempt_ids(field, candidates, plan_key, who, names):
    """Try each action id until the console accepts one."""
    declared = describe_inputs().get("TriggerPayloadInput")
    problems = []
    for action_id in candidates:
        entry = {"id": action_id}
        if "payload" in names:
            built = payload_for_action(plan_key, who, declared)
            if built:
                entry["payload"] = built
        values = {"filter": {"ids": [alert_id]},
                  "scope": {"ids": [alert_id]},
                  "ids": [alert_id], "alertIds": [alert_id],
                  "actions": [entry]}
        name, problem = call_mutation(field, values)
        if name:
            return "{} via {}".format(action_id, name), None
        problems.append("{}: {}".format(action_id, (problem or "")[:90]))
        if not TRY_ALL_FALLBACK_IDS or over_budget():
            break
    return None, "; ".join(problems)


def trigger_action(plan_key, who):
    """Push the change through alertTriggerActions, the only route here.

    The action is named by an id from the alert's own availableActions, and
    the payload carries its arguments - so both halves come from the console
    rather than from a guess, and a console offering no matching action says
    which ids it did offer.
    """
    field = pick_mutation(TRIGGER_MUTATIONS)
    if not field:
        return None, "no trigger-action mutation either"
    declared = describe_inputs().get("TriggerActionInput") or {}
    names = {f.get("name") for f in declared.get("inputFields") or []}
    if "id" not in names:
        return None, ("TriggerActionInput declares {} - no id, so an action "
                      "cannot be named".format(sorted(names) or "nothing"))

    offered = alert_actions()
    words = (TRIGGER_ASSIGN if plan_key == "assign"
             else TRIGGER_STATUS.get(plan_key) or ())
    usable, refused = [], []
    for entry in offered:
        if entry.get("disabledReason"):
            continue
        hit = next((w for w in NEVER_TRIGGER if w in entry["id"].lower()), None)
        (refused.append((entry["id"], hit)) if hit else usable.append(entry))
    if refused:
        print("  not triggering (NEVER_TRIGGER): {}".format(
            ", ".join("{} [{}]".format(i, w) for i, w in refused)))
    chosen = next((e["id"] for e in usable
                   if any(w in e["id"].lower() for w in words)), None)
    if not chosen:
        # availableActions lists response actions only - on a live alert just
        # S1/aiInvestigation/run - while the console's own UI changes status
        # and assignee all the same. So those ids are not advertised and are
        # tried from the list instead.
        candidates = [i for i in FALLBACK_ACTION_IDS.get(plan_key, ())
                      if not any(w in i.lower() for w in NEVER_TRIGGER)]
        if not candidates:
            blocked = [e["id"] for e in offered if e.get("disabledReason")]
            return None, (
                "no action matches {} - the alert offers {}{}; and no "
                "fallback id is configured"
                .format(plan_key, [e["id"] for e in usable] or "nothing",
                        "; disabled: {}".format(blocked) if blocked else ""))
        print("  the alert advertises no {} action; trying {} known id(s)"
              .format(plan_key, len(candidates)))
        return attempt_ids(field, candidates, plan_key, who, names)

    return attempt_ids(field, [chosen], plan_key, who, names)


#: addAlertNote, written out rather than discovered.
#:
#: pick_mutation reads the whole mutation type to find a field - every
#: mutation the console has, with every argument - and that is a round trip
#: on a button that has a timeout, to learn something this console has
#: already told us a dozen times. Its signature is known and stable, so the
#: note is sent straight and the introspection happens only if that fails.
KNOWN_NOTE = {
    "name": "addAlertNote",
    "args": [
        {"name": "alertId", "type": {"kind": "NON_NULL", "ofType":
            {"kind": "SCALAR", "name": "ID"}}},
        {"name": "text", "type": {"kind": "NON_NULL", "ofType":
            {"kind": "SCALAR", "name": "String"}}},
        {"name": "plainText", "type": {"kind": "SCALAR", "name": "String"}},
    ],
    "selection": "__typename",
}


def console_note(who, facts=None):
    """Record the action on the alert as a note.

    Where the status and the assignee cannot be pushed, a note still means
    the console carries who did what and when - which is most of what the
    push was for, and this console does expose addAlertNote.
    """
    if not WRITE_CONSOLE_NOTE:
        return None, None
    field = KNOWN_NOTE
    facts = facts or {}
    sla = facts.get("sla") or {}
    if sla:
        sla_line = "SLA: {} min target, {}{}".format(
            sla.get("target_minutes"),
            "met" if sla.get("met") else "MISSED",
            "" if sla.get("met")
            else " by {} min".format(sla.get("over_by_minutes")))
    else:
        sla_line = "SLA: not calculated"
    text = NOTE_TEMPLATE.format(
        action=action, user=who.get("email") or who.get("name"),
        status=PLAN.get("status"),
        verdict="\nVerdict: {}".format(verdict) if verdict else "",
        claimed_at=facts.get("claimed_at") or "not recorded",
        time_to_respond=(
            "{} {}".format(facts["measured"], DURATION_UNIT)
            if facts.get("measured") is not None else "not measured"),
        sla=sla_line)
    values = {"alertId": alert_id, "text": text, "plainText": text,
              "type": "PLAIN_TEXT", "contentType": "PLAIN_TEXT"}
    name, problem = call_mutation(field, values)
    if not name:
        # Only now is it worth asking the console what it has.
        field = pick_mutation(NOTE_MUTATIONS)
        if not field:
            return None, "no note mutation on this console ({})".format(problem)
        name, problem = call_mutation(field, values)
    return ("noted via {}".format(name) if name else None), problem


_console_started = None


def elapsed_total():
    return time.time() - STARTED_AT


_last_step = [None]
STEPS = []


def step(label):
    """Print how long the previous phase took, and start timing this one.

    A Timeout Error says nothing about where the time went, and every guess
    made from one so far has been wrong. These lines say it outright, so the
    thing to cut is the thing that is actually slow.
    """
    now = time.time()
    if _last_step[0] is not None:
        name, began = _last_step[0]
        taken = now - began
        STEPS.append((name, round(taken, 2)))
        print("  [{:>6.2f}s] {}".format(taken, name))
    if label:
        print("  ...      {}".format(label))
    _last_step[0] = (label, now) if label else None
    if not label:
        print("  [{:>6.2f}s] TOTAL".format(elapsed_total()))
    flush()


def out_of_time():
    """True once the whole task has used the time it can afford."""
    return bool(TASK_DEADLINE_SECONDS) and elapsed_total() > TASK_DEADLINE_SECONDS


def over_budget():
    """True once there is no time left, by either clock."""
    if out_of_time():
        return True
    if _console_started is None or not CONSOLE_BUDGET_SECONDS:
        return False
    return (time.time() - _console_started) > CONSOLE_BUDGET_SECONDS


READ_BACK_QUERY = """
query AlertNow($filters: [FilterInput!]) {
  alerts(filters: $filters, first: 1) {
    edges { node { id status analystVerdict updatedAt
                   assignee { userId fullName email } } }
  }
}
"""


def read_back(record, done, problems):
    """Ask the console what it holds now, and put that on the record.

    Written whatever the answer. A read-back showing the status unchanged is
    the useful result, not a failure to report - it is the difference between
    "the mutation was accepted" and "the alert changed", which is the whole
    question.
    """
    if not (READ_BACK_AFTER and alert_id):
        return None
    field = resolve(CLAIM_FIELDS["rawData"])
    if not field:
        print("  no raw-data field on this application, so nothing was "
              "read back into it")
        return None
    if out_of_time():
        print("  skipping the read-back: out of time")
        return None

    try:
        payload = post_graphql(READ_BACK_QUERY, {
            "filters": [{"fieldId": "id",
                         "stringEqual": {"value": alert_id}}]})
    except Exception as error:
        node, failure = {}, str(error)[:200]
    else:
        edges = (((payload.get("data") or {}).get("alerts") or {})
                 .get("edges") or [])
        node, failure = ((edges[0].get("node") or {}) if edges else {}), None

    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines = ["=" * 58,
             "{}  SentinelOne after '{}'".format(stamp, action)]
    if failure:
        lines.append("  could not read the alert back: {}".format(failure))
    elif not node:
        lines.append("  the console returned no alert for id {}".format(alert_id))
    else:
        assignee = node.get("assignee") or {}
        shown = {
            "status": node.get("status"),
            "analystVerdict": node.get("analystVerdict"),
            "assignee": (assignee.get("email") or assignee.get("fullName")
                         or assignee.get("userId")) if assignee else None,
            "updatedAt": node.get("updatedAt"),
        }
        for key in READ_BACK_FIELDS:
            lines.append("  {:<16} {!r}".format(key, shown.get(key)))
        # The comparison that matters, stated rather than left to the reader.
        wanted = PLAN.get("console_status")
        if wanted:
            got = str(shown.get("status") or "")
            lines.append("  wanted status {!r} -> console says {!r}: {}"
                         .format(wanted, got,
                                 "APPLIED" if got.upper() == wanted.upper()
                                 else "NOT APPLIED"))
    lines.append("  Swimlane did: {}".format("; ".join(done) or "nothing"))
    for line in problems:
        lines.append("  not done: {}".format(line[:160]))

    block = "\n".join(lines)
    previous = stored(record, field) or ""
    kept = [b for b in str(previous).split("=" * 58) if b.strip()]
    text = block + ("\n" + ("=" * 58).join(kept[:READ_BACK_KEEP - 1])
                    if kept else "")
    for line in lines:
        print(line)
    if DRY_RUN:
        print("  (dry run: the raw-data field was not written)")
        return None
    try:
        record[field] = text
        if not save_record(record, "read-back"):
            return None
    except Exception as error:
        print("  could not write the raw-data field: {}".format(str(error)[:160]))
        return None
    return field


def tell_console(who, record=None, facts=None):
    """Assign the alert in SentinelOne and move its status. Never fatal."""
    global _console_started
    _console_started = time.time()
    done, problems = [], []
    if not alert_id:
        return done, ["no alert_id, so the console was not told"]

    ids = {"alertId": alert_id, "alertIds": [alert_id], "id": alert_id,
           "ids": [alert_id], "alertIdList": [alert_id]}

    if out_of_time():
        return done, [
            "the console was not called: {:.1f}s had already gone on Swimlane "
            "and the task's {}s was spent. The record is written; raise "
            "TASK_DEADLINE_SECONDS if the task itself allows longer."
            .format(elapsed_total(), TASK_DEADLINE_SECONDS)]

    if CONSOLE_PUSH != "full":
        # Straight to the note: it is the one write this console reliably
        # accepts, and it carries what the other two were for.
        noted, problem = console_note(who, facts)
        if noted:
            done.append(noted)
        elif problem:
            problems.append("note: {}".format(problem))
        if PLAN.get("assign") or PLAN.get("console_status"):
            # Not a failure, so not a problem: this console has no status
            # write that works, and the note carries the same facts. Saying
            # it on every press as if something had gone wrong would be
            # wrong, and would bury the pushes that did happen.
            done.append(
                "console status not pushed (this console has no working "
                "status write; the note carries the record)")
        # No read-back here: main does it for every path, and doing it in
        # both ran it twice - two blocks on the record and one console round
        # trip spent for nothing, on the one call that has a timeout.
        print("console calls took {:.1f}s".format(time.time() - _console_started))
        flush()
        return done, problems

    assign = (pick_mutation(ASSIGN_MUTATIONS)
              if PLAN.get("assign") and not over_budget() else None)
    if not PLAN.get("assign"):
        pass
    elif assign:
        values = dict(ids)
        values.update({
            "assignee": who.get("id") or who.get("email") or who.get("name"),
            "assigneeId": who.get("id"), "userId": who.get("id"),
            "assigneeEmail": who.get("email"), "email": who.get("email"),
            "assigneeName": who.get("name"), "user": who.get("id"),
        })
        name, problem = call_mutation(
            assign, values,
            must_supply={"assignee", "assigneeId", "userId", "assigneeEmail",
                         "email", "assigneeName", "user"})
        (done.append("assigned to {} via {}".format(
            values.get("assignee"), name)) if name
         else problems.append("assign: {}".format(problem)))
    else:
        done_by, problem = trigger_action("assign", who)
        (done.append("assigned: {}".format(done_by)) if done_by
         else problems.append(
             "assign: no assignAlert on this console, and {}".format(problem)))

    console_status = PLAN.get("console_status")
    if console_status and over_budget():
        problems.append("status: skipped, the console had used its {}s"
                        .format(CONSOLE_BUDGET_SECONDS))
    elif console_status:
        status = pick_mutation(STATUS_MUTATIONS)
        if status:
            values = dict(ids)
            values.update({"status": console_status,
                           "alertStatus": console_status,
                           "newStatus": console_status})
            if verdict:
                values.update({"analystVerdict": verdict,
                               "verdict": verdict})
            name, problem = call_mutation(status, values)
            (done.append("status set via {}".format(name)) if name
             else problems.append("status: {}".format(problem)))
        else:
            done_by, problem = trigger_action(console_status, who)
            (done.append("status: {}".format(done_by)) if done_by
             else problems.append(
                 "status: no updateAlertStatus on this console, and {}"
                 .format(problem)))

    # The note goes last and is never skipped for time: it is the one write
    # this console reliably accepts, and it carries what the other two were
    # for. A claim with a note and no status beats a claim with neither.
    noted, problem = console_note(who, facts)
    if noted:
        done.append(noted)
    elif problem:
        problems.append("note: {}".format(problem))
    return done, problems


# ======================================================================
# Time
# ======================================================================

def to_datetime(value):
    """A timestamp from whatever the field holds, or None."""
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    for pattern in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                    "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, pattern)
        except ValueError:
            continue
    return None


def aware(value):
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def elapsed(start, end):
    """end - start in DURATION_UNIT, or None when either is missing."""
    start, end = aware(to_datetime(start)), aware(to_datetime(end))
    if not start or not end:
        return None
    seconds = (end - start).total_seconds()
    if seconds < 0:
        return None
    divisor = {"seconds": 1, "minutes": 60, "hours": 3600}.get(DURATION_UNIT, 60)
    return round(seconds / divisor, 2)


#: Ask SentinelOne when the alert arrived, if the record does not say.
#:
#: Time to respond is the gap between the alert arriving and someone picking
#: it up, so without the first half there is no figure and no SLA. Depending
#: on a Swimlane field for it means one missing field silently costs the
#: whole measurement - and the console knows the answer, for the price of one
#: query. The record is still preferred: it is free, and it is what the rest
#: of the reporting is built on.
OPENED_FROM_CONSOLE = True

#: Which of the alert's timestamps counts as "arrived", in order.
CONSOLE_OPENED_FIELDS = ("createdAt", "detectedAt", "firstSeenAt")

def console_opened_at():
    """When SentinelOne says the alert arrived, from the one alert fetch."""
    if not (OPENED_FROM_CONSOLE and alert_id):
        return None
    if out_of_time():
        print("  not asking the console for the opened time: out of time")
        return None
    node = alert_facts()
    for key in CONSOLE_OPENED_FIELDS:
        if node.get(key):
            print("opened time from the console's {}: {}"
                  .format(key, node[key]))
            return node[key]
    return None


def opened_at(record, ask_console=True):
    """When the alert arrived - from the record, else from the console.

    ask_console is False while the record is being written. The console call
    is a round trip, and putting one inside the write means a slow console
    delays the save - which is how a press came to leave nothing behind at
    all. The figure is filled in afterwards instead.
    """
    looked = []
    for candidate in OPENED_FROM:
        field = resolve(candidate)
        if not field:
            continue
        value = stored(record, field)
        looked.append("{}={!r}".format(field, value))
        if value:
            print("  measuring from {} = {!r}".format(field, value))
            return value
    if looked:
        print("  every arrival field on this record is empty: {}"
              .format(", ".join(looked)))
    if not ask_console:
        return None
    tried = ", ".join(repr(c) for c in OPENED_FROM[:4])
    print("no opened time on the record (tried {} and others); asking the "
          "console instead.".format(tried))
    return console_opened_at()


# ======================================================================
# The claim
# ======================================================================

def find_record(app):
    """The record being claimed, by id or by alert id."""
    if record_id:
        try:
            return app.records.get(id=record_id)
        except Exception as error:
            print("could not load record {!r} ({}); trying the alert id."
                  .format(record_id, str(error)[:160]))
    if alert_id:
        print("  searching the application for {} == {!r} - bind record_id to "
              "avoid this".format(KEY_FIELD, alert_id))
        results = app.records.search((KEY_FIELD, EQ, alert_id))
        # Take the first and stop. list() pulls every match and every page of
        # them, which on an application this size is most of the time a
        # press has.
        for found in results:
            return found
    return None


def already_claimed(record, who):
    """Who holds this case, if anyone other than the person claiming it."""
    field = resolve(CLAIM_FIELDS["assignee"])
    if not field:
        return None
    current = stored(record, field)
    if not current:
        return None
    mine = {str(who.get(k) or "").strip().lower()
            for k in ("email", "name") if who.get(k)}
    return None if str(current).strip().lower() in mine else current


def severity_of(record):
    """The record's severity, lowercased, for picking the SLA row."""
    for candidate in SEVERITY_FROM:
        field = resolve(candidate)
        if field:
            value = stored(record, field)
            if value:
                return str(value).strip().lower()
    return ""


def sla_outcome(record, measured, values, skipped):
    """Write what the response time means against the SLA for this severity.

    A duration on its own does not say whether it was late. The target it was
    measured against is what makes it readable on a report, and storing that
    target with the outcome means a later change to SLA_MINUTES does not
    silently rewrite the history of cases already closed.
    """
    if measured is None:
        return None
    severity = severity_of(record)
    target = (SLA_MINUTES.get(severity) or {}).get("respond")
    if target is None:
        if severity:
            print("no respond SLA for severity {!r}; outcome not written."
                  .format(severity))
        return None

    # measured is in DURATION_UNIT; the table is in minutes.
    per_minute = {"seconds": 1 / 60.0, "minutes": 1.0, "hours": 60.0}
    in_minutes = measured * per_minute.get(DURATION_UNIT, 1.0)
    met = in_minutes <= target
    over = 0 if met else round(in_minutes - target, 2)

    def put_sla(key, value, as_option=False):
        field = resolve(SLA_FIELDS[key])
        if not field:
            skipped.append("{} (no field matches {!r})"
                           .format(key, SLA_FIELDS[key]))
            return
        if as_option:
            value = for_option(field, value)
            if value is None:
                skipped.append("{} (not one of the field's options)".format(key))
                return
        values[field] = value

    put_sla("slaRespondMinutes", target)
    put_sla("slaRespondMet", SLA_MET_VALUES[met], as_option=True)
    put_sla("slaRespondOverBy", over)
    print("SLA: responded in {:.2f} min against a {} min target for {} - {}"
          .format(in_minutes, target, severity or "unknown severity",
                  "met" if met else "MISSED by {:.2f} min".format(over)))
    return {"target_minutes": target, "met": met, "over_by_minutes": over}


def claim(app, record, who):
    """Set the record's fields. Returns what was written and what was not."""
    now = datetime.now(timezone.utc)
    values, skipped = {}, []

    def put(key, value, as_option=False):
        field = resolve(CLAIM_FIELDS[key])
        if not field:
            skipped.append("{} (no field matches {!r}.{})"
                           .format(key, CLAIM_FIELDS[key],
                                   suggest(CLAIM_FIELDS[key])))
            return
        if as_option:
            value = for_option(field, value)
            if value is None:
                skipped.append("{} (not one of the field's options)".format(key))
                return
        values[field] = value

    # The directory record where one was found, so a Users/Groups field takes
    # it; the email otherwise, which is what a text field wants.
    if PLAN.get("assign"):
        # The Users/Groups field wants the directory record; the text field
        # wants the email. Both exist on this application.
        if who.get("record") is not None:
            put("assignedTo", who["record"])
        elif resolve(CLAIM_FIELDS["assignedTo"]):
            # The field exists and there is no user record to put in it.
            # Saying so beats leaving it quietly empty: it is the field the
            # console and every report read to know who owns the case.
            skipped.append(
                "assignedTo (no Swimlane user matched {!r}; a Users/Groups "
                "field stores nothing for a plain string, so it was not sent "
                "one)".format(who.get("email") or who.get("name")))
        put("assignee", who.get("email") or who.get("name"))
        if who.get("name"):
            put("assigneeName", who["name"])
    put("status", claim_status, as_option=True)
    if PLAN.get("stamp"):
        put(PLAN["stamp"], now)
    if verdict:
        put("verdict", verdict, as_option=True)
    if notes:
        put("notes", notes)
    for key in PLAN.get("clears") or ():
        field = resolve(CLAIM_FIELDS[key])
        if field:
            values[field] = None

    # The duration this press establishes. A press is the moment, so unlike
    # the sync - which could only bound it by its own interval - the figure
    # here is exact. Which duration depends on the button: claiming sets the
    # response, closing sets the resolution.
    measured = None
    measure = PLAN.get("measure")
    if measure:
        key = "timeToRespond" if measure == "respond" else "timeToResolve"
        field = resolve(CLAIM_FIELDS[key])
        if not field:
            skipped.append("{} (no field matches {!r})"
                           .format(key, CLAIM_FIELDS[key]))
        else:
            existing = stored(record, field)
            if existing in (0, 0.0):
                # A numeric field reading zero is empty, not measured. Left
                # as "already recorded" it would block the real figure for
                # the life of the case.
                existing = None
            # Only the response is kept at its first value: re-closing a case
            # that was reopened should record the new resolution time.
            keep = KEEP_FIRST_RESPONSE and measure == "respond"
            if existing not in (None, "") and keep:
                print("time to respond already recorded as {!r}; left alone."
                      .format(existing))
            else:
                # The console is asked here, before the one write, and only
                # while there is time for it.
                measured = elapsed(
                    opened_at(record, ask_console=not out_of_time()), now)
                if measured is None:
                    skipped.append(
                        "{} (nothing on the record says when the alert "
                        "arrived, and the console was not asked or did not "
                        "say. Looked for {}.{})".format(
                            key, ", ".join(repr(c) for c in OPENED_FROM[:6]),
                            suggest(OPENED_FROM[:8])))
                else:
                    print("  {} = {} {} (into {!r})".format(
                        key, measured, DURATION_UNIT, field))
                    values[field] = measured

    sla = (sla_outcome(record, measured, values, skipped)
           if measure == "respond" else None)

    if DRY_RUN:
        return values, skipped, measured, sla
    for field, value in values.items():
        try:
            record[field] = value
        except Exception as error:
            skipped.append("{} ({})".format(field, str(error)[:120]))
    if values:
        save_record(record, "the {}".format(action))
    return values, skipped, measured, sla


def publish(result):
    """Hand the result back, however this build exposes the sink."""
    try:
        sink = sw_outputs
    except NameError:
        print("\nRESULT: {}".format(json.dumps(result, default=str)))
        return
    if isinstance(sink, dict):
        sink.update(result)
    elif isinstance(sink, list):
        sink.append(result)
    else:
        print("\nRESULT: {}".format(json.dumps(result, default=str)))


def main():
    if DRY_RUN:
        print("=" * 68)
        print("DRY RUN - nothing will be written to Swimlane or SentinelOne.")
        print("Everything below is what a real press WOULD do. Set "
              "DRY_RUN = False to arm it.")
        print("=" * 68)
    who = claimer()
    print("action: {} - {}".format(action, PLAN))

    print("timing:")
    step("connect to Swimlane")
    try:
        swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                            swimlane_user, swimlane_pwd, verify_ssl=False)
    except requests.RequestException as error:
        raise RuntimeError(
            "could not reach Swimlane at {!r} within {}s: {}. Every call the "
            "SDK makes now has that timeout, so this is a real connectivity "
            "problem rather than a task left running."
            .format(sw_context.config.get("InternalSwimlaneUrl"),
                    HTTP_TIMEOUT, str(error)[:200]))
    step("fetch the application {!r}".format(app_name))
    app = swimlane.apps.get(name=app_name)
    learn_fields(app)

    step("fetch the record")
    record = find_record(app)
    if record is None:
        raise ValueError(
            "No record found for record_id={!r} / {}={!r}. On a record button "
            "record_id should always be bound."
            .format(record_id, KEY_FIELD, alert_id))

    # The record is loaded now, so the last source can be consulted.
    if not who:
        who = claimer(record)
    if not who or not (who.get("email") or who.get("name")):
        raise ValueError(
            "Could not tell who is acting. This build exposes no user on "
            "sw_context and no record field named one, so bind the "
            "claimed_by input - a static service account is better than an "
            "action attributed to nobody, and a per-user value is better "
            "still if your button can supply one.")
    print("acting as {} <{}>".format(who.get("name"), who.get("email")))
    flush()

    if PLAN.get("needs_verdict") and not verdict:
        message = ("{} needs a verdict. Bind the verdict input to the Threat "
                   "Detection choice, so a case cannot be closed without "
                   "saying what it was.".format(action))
        print(message)
        return {"action": action, "claimed": False, "record_updated": False,
                "console_updated": False, "time_to_respond": None,
                "sla": None, "dry_run": DRY_RUN, "message": message}

    held_by = (already_claimed(record, who)
               if RESPECT_EXISTING_CLAIM and PLAN.get("needs_unclaimed")
               else None)
    if held_by:
        message = ("already claimed by {} - not taking it over. Set "
                   "RESPECT_EXISTING_CLAIM = False to allow that."
                   .format(held_by))
        print(message)
        return {"claimed": False, "record_updated": False,
                "console_updated": False, "held_by": str(held_by),
                "time_to_respond": None, "dry_run": DRY_RUN,
                "message": message}

    # Everything that needs a round trip happens BEFORE the write, and the
    # write happens ONCE.
    #
    # Saving three times to be resilient was a bad trade: a save fires this
    # application's own update triggers, so three saves is three times round
    # whatever those do - which is how a press came to look like it was
    # running forever and leaving a note each time. One save, and the
    # lookups that feed it are each skipped when the time has gone.
    if PLAN.get("assign") and not out_of_time():
        step("look the user up in the directory")
        found_user = directory_user(swimlane, who)
        if found_user is not None:
            who["record"] = found_user
    elif PLAN.get("assign"):
        print("  skipping the directory lookup: out of time")

    _record_for_facts[0] = record

    step("write the record")
    values, skipped, measured, sla = claim(app, record, who)
    print("record saved once, with {} field(s)".format(len(values)))
    flush()

    print("record: {} {}".format("WOULD write" if DRY_RUN else "wrote",
                                 ", ".join(sorted(values)) or "nothing"))
    for field in sorted(values):
        print("    {:<26} {!r}".format(field, values[field]))
    for line in skipped:
        print("  not written: {}".format(line))
    if measured is not None:
        print("time to respond: {} {}".format(measured, DURATION_UNIT))

    # The console last, and never fatally: the analyst can see the claim has
    # happened in Swimlane, so failing the task here would be a lie.
    step("call SentinelOne")
    stamp_field = resolve(CLAIM_FIELDS[PLAN["stamp"]]) if PLAN.get("stamp") else None
    done, problems = tell_console(who, record, {
        "measured": measured, "sla": sla,
        "claimed_at": values.get(stamp_field) if stamp_field else None,
    })
    for line in done:
        print("console: {}".format(line))
    for line in problems:
        print("console NOT updated: {}".format(line))

    written_to = read_back(record, done, problems)
    if written_to:
        print("read-back written to {!r}".format(written_to))

    if _console_started:
        print("console calls took {:.1f}s".format(time.time() - _console_started))

    step(None)
    return {
        "action": action,
        "seconds": round(elapsed_total(), 1),
        "timing": dict(STEPS),
        "saves": _saves[0],
        "claimed": bool(values) and not DRY_RUN,
        "record_updated": bool(values) and not DRY_RUN,
        "console_updated": bool(done) and not problems,
        "fields_written": sorted(values),
        "fields_skipped": skipped,
        "console_actions": done,
        "console_problems": problems,
        "time_to_respond": measured,
        "sla": sla,
        "claimed_by": who.get("email") or who.get("name"),
        "dry_run": DRY_RUN,
        "message": (
            "DRY RUN - nothing written; set DRY_RUN = False to arm it"
            if DRY_RUN else
            "{} done".format(action) if not problems else
            "{} done in Swimlane; console not fully updated".format(action)),
    }


publish(main())
