"""Close a case.

One press: record the verdict, stamp it, measure it, and tell SentinelOne.

  Threat Detection      the verdict - required, a case cannot be closed
                        without saying what it was
  Closed Time           now
  Alert Status          Closed
  Claim Status          Closed
  Time To Resolve       now - when the alert arrived, end to end
  SLA Time Resolve      the target for this severity
  SLA Resolve Met       Yes / No
  SLA Resolve Over By   minutes past the target, when missed

Then a note on the alert in SentinelOne saying who closed it, with what
verdict, and how long the case took.

Built like the claim, and for the same reasons: every HTTP call carries a
deadline because the SDK sets none; the whole press is run on a thread with
a deadline of its own, because Swimlane only shows the log of a task that
returns, so a press that hangs shows nothing at all; every field is read
back after the save, because a selection field given a value it does not
have keeps nothing and says nothing; and a case that is already closed is
left alone, because a save fires the application's update triggers and a
task wired to those re-enters itself.

----------------------------------------------------------------------
Inputs

  swimlane_user          required   credentials
  swimlane_pwd           required   credentials
  tracking_id            preferred  record : Tracking ID - TSCM-1234
  record_id              optional   record : Record ID, if you prefer it
  verdict                required   record : Threat Detection
  closed_by              optional   record : Assigned To - User/Groups
  alert_id               optional   record : Alert ID - for the note, and
                                    enough on its own to find the case
  sentinelone_api_token  optional   credentials - for the note
  s1_console_url         optional   credentials - for the note
  app_name               optional   overrides APP_NAME
  reclose                optional   yes, to close an already closed case
----------------------------------------------------------------------
"""

import json
import sys
import time
from datetime import datetime, timezone

import requests

#: Every HTTP call gets a deadline, and this happens before the SDK is
#: imported so that the SDK's own calls are covered too.
#:
#: requests has no default timeout and the swimlane SDK sets none, so a call
#: that never answers blocks for ever: the fields get written, the note gets
#: sent, and then the task sits there because a later call - a lazy field
#: read, a directory lookup - is waiting on a socket with no deadline on it.
#: A press that does all its work and never finishes is exactly that.
HTTP_TIMEOUT = 20

_send = requests.Session.request


def _with_deadline(self, method, url, **kwargs):
    """A cap on every request, not a default.

    This used to be a setdefault, which did nothing for the calls that
    matter. The Swimlane SDK sets a timeout on every request of its own -
    Swimlane.request does kwargs.setdefault('timeout', self._default_timeout)
    and default_timeout is 60 - so the keyword was always already there and
    one slow call could sit for the whole of this task's deadline.
    """
    given = kwargs.get("timeout")
    if given is None or (isinstance(given, (int, float))
                         and given > HTTP_TIMEOUT):
        kwargs["timeout"] = HTTP_TIMEOUT
    return _send(self, method, url, **kwargs)


requests.Session.request = _with_deadline

from swimlane import Swimlane

STARTED = time.time()

#: Raise when the press is refused, instead of returning quietly.
#:
#: Swimlane marks a task failed only when it raises. A refusal returned as
#: a result is a task that succeeded and happened to say no, so the analyst
#: gets the green "finished" toast and never reads the reason. Raising puts
#: the message in front of them.
#:
#: The outputs are published first either way, so the result is on the
#: record's task history whichever path it takes.
#: False, now that s1-action-error carries the reason.
#:
#: Raising was the only way to put a refusal in front of the analyst
#: before this field existed. It has a cost that was never obvious: the
#: task ends as failed, and a failed task is not reliably trusted to
#: keep the record change the script made just before it threw - which
#: is the write that says why. The toast would be red and the field
#: would be empty, and that is exactly what kept happening.
#:
#: So the field is the channel. A refused press finishes as a task that
#: succeeded, wrote nothing to the case except the reason, and says so
#: on the case where the analyst is already looking.
RAISE_ON_REFUSAL = False

#: Give up after this many seconds and report, rather than hanging.
#:
#: Printing which step is running does not help when the task never
#: finishes: Swimlane shows stdOutput once a task returns, so a press that
#: hangs shows an empty Output panel and the log never arrives. The work is
#: run on a thread instead and waited on for this long. If it is still going
#: the thread is abandoned - it is a daemon, so it cannot hold the task open
#: - and the press returns saying which step it was on.
#:
#: So the task always comes back, and a hang becomes a message naming where
#: it hung instead of a spinner.
DEADLINE = 60

#: The step currently running, for the report if the deadline is reached.
HERE = ["starting"]


def step(label):
    """Say what is about to happen, and remember it."""
    HERE[0] = label
    print("[{:>6.1f}s] {}".format(time.time() - STARTED, label))
    try:
        sys.stdout.flush()
    except Exception:
        pass

APP_NAME = "Olin Case Management"

#: Each of these is tried in turn; the first spelling the application has
#: is the one written to. A field addressed by a name it does not have
#: takes the value silently and keeps nothing, which is why every one of
#: these carries both the key and the display name.
FIELDS = {
    # Put on the SentinelOne note so an analyst reading the alert in the
    # console can find the case it belongs to. The tracking id is the
    # case's own; the reference record id is the case it was filed
    # against when this one is a duplicate, and is the one an analyst
    # would actually open.
    "reference":    ("reference-record-id", "Reference Record ID",
                     "reference_record_id", "Reference Record Id"),
    "claimed_at":   ("claimed-at", "Claimed At", "claimed_at",
                     "Claimed Time", "claimed-time"),
    "closed_at":    ("closed_at", "Closed Time", "closed-time",
                     "Resolved Time", "resolved-time"),
    "verdict":      ("threat-detections", "Threat Detection",
                     "threat_detection", "threat-detection"),
    # Two different fields holding two different things: the Users/Groups
    # field takes the user, the text field takes their email address.
    # The key first, then the spellings its display name might take.
    #
    # What is NOT here any more: "assigned-to", "assigned_to" and
    # "Assigned To". field() returns the first candidate that EXISTS, and
    # on this application those three name the TEXT field that holds the
    # address - a different field holding a different thing. Handed a
    # Swimlane user, a text field keeps nothing and says nothing, which
    # is the same failure Claim Status caused by answering for
    # s1-claim-status.
    "assigned_user": ("assigned-to--usergroups",
                      "Assigned To - User/Groups", "User/Groups",
                      "Usergroups", "User Groups"),
    "assigned_to":  ("na.offense-assigned-to", "Offense Assigned To"),
    # The s1- fields only, and deliberately no fallbacks.
    #
    # Olin already runs a mail-and-manual workflow with its own status
    # fields, and read() returns the first candidate that HOLDS A VALUE,
    # not the first that exists. So "Claim Status" - another workflow's
    # field, carrying Mail_or_Manual_Case_Claimed - answered for ours and
    # the press was refused on a case nobody had claimed. A fallback onto
    # a field some other process writes is not a fallback; it is a wrong
    # answer that looks like a right one.
    # record-status, which is the field the sync writes the console's own
    # status into - FIELD_MAP["status"] on the sync is ("record-status",).
    # The two were pointed at different fields, so a case could read New
    # from one and Closed from the other. Still no fallback onto anything
    # else, for the reason above: these two spellings are the key and the
    # display name of one field, not two fields.
    "status":       ("record-status", "Record Status"),
    "resolve":      ("time-to-resolve", "time_to_resolve", "Time To Resolve"),
    "sla_target":   ("sla-time-resolve", "SLA Time Resolve"),
    "sla_met":      ("sla-response-rate", "SLA Response Rate",
                     "sla-resolve-met", "SLA Resolve Met"),
    "sla_over":     ("sla-resolve-over-by", "SLA Resolve Over By"),
    "severity":     ("alert-severity", "Alert Severity", "sev-tag", "Sev Tag"),
    # What the buttons key off. A task cannot enable or disable a button -
    # that is a condition in the application builder - so it writes the
    # thing the condition reads, and the builder does the rest.
    "claim_status": ("s1-claim-status", "S1 Claim Status"),
    # Why a press did not do what it looks like it should have. Written
    # on every outcome - a refusal, an error, a deadline - and cleared
    # the moment a press succeeds, so what is in it is always about the
    # last press and never about one from last week.
    "action_error": ("s1-action-error", "S1 Action Error"),
}

#: Where the alert id lives on the application, for finding a case when no
#: record id arrives.
ALERT_ID_FIELDS = ("alert-id", "Alert-ID", "Alert ID", "alert_id")

#: Which Claim Status values this button belongs to, and what to say when it
#: is pressed on a case in some other state.
#:
#: Hiding the wrong buttons is a layout condition and does not always hold -
#: a stale form, a case changed in another tab, a button left visible
#: because the condition was not set. So the script says it too, by name,
#: rather than doing something half-right on a case that was not in the
#: state the press assumed.
THIS_BUTTON = "Close Case"
ALLOWED_FROM = ("Claimed", "On Hold")
ELSEWHERE = {
    "": "nobody has claimed it - press Claim Case first",
    "Closed": "it is already closed - use Re - Investigate to reopen it",
}

#: When the alert arrived, in order of preference.
ARRIVED_FROM = ("Detection Time", "detection-time", "Detected At",
                "detected-at", "Opened Time", "opened-time",
                "Created At", "created-at", "First Seen At", "first-seen-at")

CLOSE_STATUS = "Closed"

#: Written to the Claim Status field, for the buttons to key off:
#:
#:   Close Case       show while Claim Status is "Claimed"
#:   Re - Investigate show once it is "Closed"
#:
#: Set to None to leave the field alone.
CLOSED_FLAG = "Closed"

#: Decimal places on the measured duration.
#:
#: The widget shows hours and minutes by dividing by sixty, and in binary
#: floating point 1642.77 - 27*60 is 22.769999999999982. Any value with a
#: fraction does that, so two decimals here still reads badly there.
#:
#: Whole minutes divide exactly and the widget shows 27:22. Set this to 0
#: for that; the figure loses at most half a minute, which is not a
#: distinction an SLA is measured on.
DECIMALS = 2

UNIT = "minutes"

#: Overwrite an SLA target that is already set.
#:
#: False, and that is not the same as never writing it. A blank target is
#: filled whatever this says - the widget needs one to draw a bar against,
#: and a case the sync did not create has none. This only decides what
#: happens to a target that is already there, and leaving it is right: a
#: figure somebody set deliberately is not a press's to revise.
#:
#: The measurement and whether it was met are worked out from the table
#: below and written every time, because those are what the press
#: establishes.
WRITE_SLA_TARGET = False

#: severity -> minutes allowed to resolve. Keep in step with the sync
#: script's table, or the two will disagree about the same case.
SLA_RESOLVE = {"critical": 240, "high": 480, "medium": 1440, "low": 4320,
               "info": None, "informational": None}

#: How long to give the console. The record is saved before this runs, so
#: the only thing a timeout costs is the note.
NOTE_TIMEOUT = 10


def _input(name, default=None):
    value = sw_context.inputs.get(name, default)
    return default if value in (None, "", []) else value


def clean(value):
    """An input nobody filled in arrives as its placeholder, not as empty."""
    text = str(value or "").strip()
    return None if text.lower() in ("text value", "none", "null", "") else text


def to_datetime(value):
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    # A space before the offset as well as a T. That is the shape a
    # datetime takes when Swimlane stores it in a text field -
    # "2026-12-03 22:26:00+00:00" - and it was the one shape missing, so
    # every detection-time read off a text field parsed as nothing and
    # the elapsed times below were never measured.
    for pattern in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                    "%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z",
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


def app_field_names(app):
    """Every name and key this application answers to."""
    names = set()
    for attribute in ("field_definitions", "_fields_by_name", "fields"):
        value = getattr(app, attribute, None)
        items = []
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, body) for body in value]
        for key, body in items:
            if isinstance(key, str):
                names.add(key)
            if isinstance(body, dict):
                for which in ("name", "key"):
                    if body.get(which):
                        names.add(body[which])
            elif isinstance(body, str):
                names.add(body)
        if names:
            break
    return names


#: sw_context.user is a dictionary, not an object - Swimlane's own help
#: text beside the debugger says so - and the spelling of its keys varies
#: between versions, so each is tried in turn.
DISPLAY_KEYS = ("displayName", "display_name", "name", "userName",
                "username", "fullName", "full_name")
EMAIL_KEYS = ("email", "emailAddress", "email_address", "mail")


def context_value(container, names):
    """A value out of sw_context.user, whether it is a dict or an object."""
    if container is None:
        return None
    for name in names:
        if isinstance(container, dict):
            value = container.get(name)
        else:
            value = getattr(container, name, None)
        if value not in (None, "", []):
            return value
    return None


def set_user_field(record, name, user):
    """Put a user in a Users/Groups field, whichever shape the field is.

    A single-select field takes the user object itself. A multi-select one
    takes a list: handed the object, the SDK sees a User, decides it does
    not need wrapping, and then tries to iterate it, which raises. Its
    cursor's method is select(), not add().

    The field is asked which it is and the right shape is tried first, but
    all three are tried, because the answer depends on a field definition
    this task does not control.
    """
    shape = None
    try:
        definition = record.get_field(name)
        shape = "multi" if getattr(definition, "multiselect", False) else "single"
        print("  {} is a {}-select {}".format(
            name, shape, type(definition).__name__))
    except Exception as error:
        print("  could not read the definition of {} ({})".format(
            name, str(error)[:80]))

    attempts = [
        ("set to the user itself", lambda: record.__setitem__(name, user)),
        ("set to a list holding the user",
         lambda: record.__setitem__(name, [user])),
        ("added with the field's select()",
         lambda: record[name].select(user)),
    ]
    if shape == "multi":
        attempts = attempts[1:] + attempts[:1]

    last = None
    for how, attempt in attempts:
        try:
            attempt()
            return how
        except Exception as error:
            last = error
            print("  {} refused being {}: {}".format(
                name, how, str(error)[:110]))
    raise last if last is not None else Exception(
        "nothing would set {}".format(name))


def note_text(who, verdict, when, minutes, target, met, over):
    lines = ["Swimlane close by {}".format(who or "unknown"),
             "Verdict: {}".format(verdict or "not given"),
             "Case status: {}".format(CLOSE_STATUS),
             "Closed at: {}".format(when.isoformat())]
    if minutes is None:
        lines.append("Time to resolve: not measured")
    else:
        lines.append("Time to resolve: {} {}".format(minutes, UNIT))
    if target is None:
        lines.append("SLA: no target for this severity")
    elif met is None:
        lines.append("SLA: {} {} target".format(target, UNIT))
    else:
        lines.append("SLA: {} {} target, {}{}".format(
            target, UNIT, "met" if met else "MISSED",
            "" if met else " by {} {}".format(over, UNIT)))
    return "\n".join(lines)


#: Which build of this file the task is actually running.
#:
#: Printed before anything else. A task holds a COPY of this script,
#: and a copy is only as new as the last paste. A press that prints no
#: build line at all is not running this file.
SCRIPT_VERSION = "close 2026-12-11-a"
print("Swimlane Close Case, build {}".format(SCRIPT_VERSION))

#: Why the console was not told, when it was not. A note that never
#: left is otherwise indistinguishable from one that did: the press
#: reports success either way, because the record was saved.
CONSOLE_REASON = []

#: What the status refusal said, so the result carries it and not only
#: the log. A press that moved nothing must say so where it is read.
REFUSAL = []

#: Lines naming the Swimlane case, added to every note this script
#: writes. Filled once the record is in hand; empty if it is not, and
#: then the note simply does not carry them.
NOTE_EXTRA = []


def dropdown_options(app, name):
    """The values a selection field will accept, or an empty list.

    Asked only when a write did not stick. A selection field given a
    value that is not one of its options keeps nothing and raises
    nothing, so the list is the difference between "it did not work"
    and knowing what to put in HOLD_STATUS.
    """
    if not name:
        return []
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        holder = getattr(app, attribute, None)
        if isinstance(holder, dict):
            definitions = list(holder.values())
        elif isinstance(holder, (list, tuple)):
            definitions = list(holder)
        else:
            continue
        for definition in definitions:
            if not isinstance(definition, dict):
                definition = getattr(definition, "__dict__", {}) or {}
            if definition.get("name") != name:
                continue
            values = (definition.get("values") or definition.get("options")
                      or [])
            out = []
            for value in values:
                if isinstance(value, dict):
                    text = value.get("name") or value.get("value")
                else:
                    text = value
                if text:
                    out.append(str(text))
            return out
    return []


# ======================================================================
# Writing the alert back to SentinelOne
# ======================================================================
#
# Proven against this console on 2026-12-11, after a week of it
# looking like a permissions problem. Three things had to be right at
# once and none of them is in SentinelOne's published example:
#
#   - every entry in `actions` needs an `id`. It is ID! on
#     TriggerActionInput, so leaving it out fails validation BEFORE the
#     mutation runs. That is why notes always worked and nothing else
#     did: addAlertNote is its own mutation.
#
#   - this tenant's schema is older than the documentation. It wants
#     OrFilterSelectionInput and ViewType, not UnifiedAlertsFilterInput
#     and UnifiedAlertsViewType, and returns no totalAlertsUpdated.
#
#   - assignUser.value is a Long. The user id is nineteen digits, above
#     2**53, so it goes as a Python int and json writes every digit. An
#     address sent here is refused with "Expected type 'Long' but was
#     'String'"; the address is resolved to an id first.
#
# The full version, with the enum self-correction and the read-back, is
# S1SetFields. This is the settled subset: no discovery, no retries,
# three calls at most.
S1_STATUS_ACTION = "S1/alert/statusUpdate"
S1_VERDICT_ACTION = "S1/alert/analystVerdictUpdate"
S1_ASSIGN_ACTION = "S1/alert/assignUserUpdate"

ACTION_FOR = {"status": "S1/alert/statusUpdate",
              "verdict": "S1/alert/analystVerdictUpdate",
              "assignee": "S1/alert/assignUserUpdate"}

S1_MUTATION = ("mutation Set($actions: [TriggerActionInput!]!, "
               "$filter: OrFilterSelectionInput!, $viewType: ViewType!) "
               "{ alertTriggerActions(actions: $actions, filter: $filter, "
               "viewType: $viewType) { __typename } }")

#: Swimlane's Threat Detection -> this console's AnalystVerdict.
#:
#: Every verdict here names a reason, so a plain TRUE_POSITIVE does not
#: exist; UNDEFINED is the console's own "no further detail". Duplicate
#: is a Swimlane idea with no SentinelOne equivalent, so no verdict is
#: sent for it rather than one being invented.
S1_VERDICTS = {
    "true positive": "TRUE_POSITIVE_UNDEFINED",
    "false positive": "FALSE_POSITIVE_UNDEFINED",
    "benign positive": "TRUE_POSITIVE_BENIGN",
    "benign": "TRUE_POSITIVE_BENIGN",
}


def s1_call(token, console, query, variables):
    """One GraphQL call. Raises with the console's own words.

    A refusal arrives inside a 200, so the status code never says on
    its own whether this worked.
    """
    import requests
    response = requests.post(
        "{}/web/api/v2.1/unifiedalerts/graphql".format(console.rstrip("/")),
        headers={"Content-Type": "application/json",
                 "Authorization": "ApiToken {}".format(token)},
        timeout=NOTE_TIMEOUT,
        data=json.dumps({"query": query, "variables": variables}))
    body = response.json()
    if body.get("errors"):
        raise RuntimeError("; ".join(str(e.get("message"))
                                     for e in body["errors"])[:300])
    return body


def s1_user_id(token, console, who):
    """A user id from an address, or None.

    assignUser.value is a Long, so an address cannot be sent as it
    stands. There is no user query on the GraphQL endpoint; this is
    the classic REST one.
    """
    if not who:
        return None
    if str(who).strip().isdigit():
        return int(str(who).strip())
    if "@" not in str(who):
        return None
    import requests

    def ask(params):
        response = requests.get(
            "{}/web/api/v2.1/users".format(console.rstrip("/")),
            headers={"Authorization": "ApiToken {}".format(token)},
            timeout=NOTE_TIMEOUT, params=params)
        return (response.json() or {}).get("data") or []

    # email= is the exact filter and the right one when it works. query=
    # is the console's own search box and finds a user whose stored
    # address differs in case or domain alias - which the exact filter
    # misses, returning nobody and taking the whole assignee action with
    # it, silently.
    found = []
    for params in ({"email": who, "limit": 10},
                   {"query": who, "limit": 10}):
        try:
            found = ask(params)
        except Exception as error:
            print("console: could not look up {} by {} ({})"
                  .format(who, list(params)[0], str(error)[:120]))
            continue
        if found:
            break

    def as_id(user):
        raw = str(user.get("id", ""))
        # The id is above 2**53, so it goes as a Python int and lets
        # json write every digit. The console asked for a Long and
        # refuses a String.
        return int(raw) if raw.isdigit() else user.get("id")

    for user in found:
        if str(user.get("email", "")).lower() == str(who).lower():
            print("console: {} is user id {}".format(who, user.get("id")))
            return as_id(user)

    if found:
        # S1SetFields takes the first here and that is the version
        # proven against a live alert. Requiring an exact match was
        # stricter than the thing that works: a console whose stored
        # address differs from the one on the case - an alias, a
        # different domain, a display address - came back as a match
        # this dropped, and the assignee action vanished with it.
        print("console: no user has {} exactly; {} came back and the "
              "first is being used - {}"
              .format(who, "{} user(s)".format(len(found)),
                      ", ".join(str(u.get("email")) for u in found[:5])))
        return as_id(found[0])

    print("console: no SentinelOne user has the address {}, so the "
          "alert's assignee was left alone. The address on the case "
          "has to be one the console knows - Settings, Users lists "
          "them.".format(who))
    return None



#: What the alert looks like now, for checking a write actually landed.
S1_READ_QUERY = (
    "query one($filters: [FilterInput!], $first: Int) "
    "{ alerts(filters: $filters, first: $first) { edges { node "
    "{ id status analystVerdict assignee { email fullName } } } } }")


def read_alert(token, console, alert_id):
    """status, analystVerdict and assignee as the console has them now.

    alertTriggerActions answers 200 and an empty result whatever it
    did, including nothing. Accepted is not applied here, and reading
    the alert back is the only thing that tells them apart.
    """
    body = s1_call(token, console, S1_READ_QUERY,
                   {"filters": [{"fieldId": "id",
                                 "stringEqual": {"value": alert_id}}],
                    "first": 1})
    edges = (((body.get("data") or {}).get("alerts") or {})
             .get("edges") or [])
    if not edges:
        # No alert carries this id. The mutation filters on the same id
        # and will have matched nothing either - and said so with a 200
        # and an empty result, exactly like a write it declined. These
        # are completely different problems and have to read that way.
        return None
    node = edges[0].get("node") or {}
    assignee = node.get("assignee") or {}
    return {"status": node.get("status"),
            "verdict": node.get("analystVerdict"),
            "assignee": assignee.get("email") or assignee.get("fullName")}


def landed(now, field, wanted):
    """True when the console is showing what was asked for."""
    if wanted in (None, ""):
        return True
    here = now.get(field)
    if here in (None, ""):
        return False
    if field == "assignee":
        # The write sends a numeric user id and the read gives back an
        # address, so these are never equal. Anything non-empty where
        # the write asked for somebody is the console agreeing.
        return True
    return str(here).strip().upper() == str(wanted).strip().upper()


#: The alert id this press is working with. Bound as an input when
#: there is one, otherwise read off the record itself.
#:
#: tell_s1_fields and tell_console used to read _input("alert_id")
#: directly. Press a button against a specific record without that
#: input bound - which is how a button is normally used - and the
#: console write was skipped for want of an id that was sitting on the
#: record all along, while the press still reported success.
ALERT_ID_NOW = [""]


def alert_id_now():
    """The alert id, from the input or from the record under the press."""
    if ALERT_ID_NOW[0]:
        return ALERT_ID_NOW[0]
    given = clean(_input("alert_id"))
    if given:
        ALERT_ID_NOW[0] = given
        return given
    record = PRESSED[0]
    if record is None:
        return ""
    for name in ALERT_ID_FIELDS:
        try:
            value = clean(record[name])
        except Exception:
            continue
        if value:
            ALERT_ID_NOW[0] = value
            print("alert id {} read off the case (field {!r}) - it was not "
                  "bound as an input".format(value, name))
            return value
    return ""


def console_outcome(alert_set, noted):
    """A few words on what reached SentinelOne, for the press message.

    The console write is best effort and reports itself honestly in
    alert_set - but nobody reads alert_set when the toast is green.
    A press that wrote to Swimlane and never reached the console has
    to say so where it is actually seen.
    """
    alert_set = alert_set or {}
    state = alert_set.get("ok")
    notes = []

    missing = alert_set.get("missing") or []
    if missing:
        # The commonest of all: the button's task never had the console
        # credentials bound, so nothing was sent and nothing could be.
        notes.append("nothing reached SentinelOne - {} not bound on this "
                     "task".format(" and ".join(missing)))
    else:
        # Accumulated, not first-match. The assignee failing to resolve
        # and the console declining a status are different problems with
        # different fixes, and a press can hit both at once; reporting
        # only the first sends somebody after the wrong one.
        if alert_set.get("assignee_not_found"):
            notes.append(
                "SentinelOne has no user with the address {} - the "
                "assignee was not set. Use the address the console knows "
                "them by, under Settings, Users."
                .format(alert_set["assignee_not_found"]))
        if state is False and alert_set.get("console_now") is None:
            notes.append("SentinelOne has no alert with that id")
        elif alert_set.get("not_applied"):
            notes.append("SentinelOne did not apply {}".format(
                ", ".join(sorted(alert_set["not_applied"]))))
        elif state is False and not notes:
            notes.append("the SentinelOne write failed")
        if state is None and alert_set.get("unverified"):
            notes.append("SentinelOne was written to but could not be "
                         "read back")
    if not noted:
        notes.append("no note reached SentinelOne")
    return "".join("; {}".format(note) for note in notes)


def tell_s1_fields(status=None, verdict=None, assignee=None):
    """Set status, verdict and assignee on the alert. Best effort.

    Best effort because the record is already saved by the time this
    runs: a console that will not take the write must not turn a
    completed press into a failed one.
    """
    token = clean(_input("sentinelone_api_token"))
    console = clean(_input("s1_console_url"))
    alert_id = alert_id_now()
    if not (token and console and alert_id):
        missing = [name for name, value in
                   (("sentinelone_api_token", token),
                    ("s1_console_url", console),
                    ("alert_id", alert_id)) if not value]
        reason = ("nothing was sent to the console: {} {} empty. alert_id "
                  "is read off the case when it is not bound, so an empty "
                  "one here means the case carries no alert id under any "
                  "of {}.".format(", ".join(missing),
                                  "is" if len(missing) == 1 else "are",
                                  ", ".join(ALERT_ID_FIELDS))
                  if "alert_id" in missing else
                  "nothing was sent to the console: {} {} empty."
                  .format(", ".join(missing),
                          "is" if len(missing) == 1 else "are"))
        print(reason)
        return {"ok": None, "skipped": reason, "missing": missing}

    actions, asked = [], {}
    if status:
        actions.append({"id": S1_STATUS_ACTION,
                        "payload": {"status": {"value": status}}})
        asked["status"] = status
    if verdict:
        word = S1_VERDICTS.get(str(verdict).strip().lower())
        if word:
            actions.append({"id": S1_VERDICT_ACTION,
                            "payload": {"analystVerdict": {"value": word}}})
            asked["verdict"] = word
        else:
            print("console: no SentinelOne verdict for {!r}; leaving it"
                  .format(verdict))
    user = s1_user_id(token, console, assignee) if assignee else None
    unresolved = None
    if user is not None:
        actions.append({"id": S1_ASSIGN_ACTION,
                        "payload": {"assignUser": {"value": user}}})
        asked["assignee"] = user
    elif assignee:
        # The address did not resolve to a console user, so no assignee
        # action was sent at all. Until now that only appeared on
        # stdout, so a press that set the status and the verdict and
        # quietly dropped the assignee looked like a console that had
        # ignored one of three - which is a different problem with a
        # different fix.
        unresolved = str(assignee)
    if not actions:
        return {"ok": None, "skipped": "nothing to set",
                "assignee_not_found": unresolved}

    variables = {
        "viewType": "ALL",
        "filter": {"or": [{"and": [{"fieldId": "id",
                                    "stringEqual": {"value": alert_id}}]}]},
        "actions": actions,
    }
    try:
        s1_call(token, console, S1_MUTATION, variables)
    except Exception as error:
        print("console: the alert was not updated ({})"
              .format(str(error)[:200]))
        return {"ok": False, "alert_id": alert_id, "asked": asked,
                "assignee_not_found": unresolved,
                "error": str(error)[:200]}

    # Read it back. The mutation returns no count and rejects nothing,
    # so without this a status the console quietly declined to change -
    # Resolved staying Resolved through a Re-Investigate - reads as a
    # successful press.
    try:
        now = read_alert(token, console, alert_id)
    except Exception as error:
        print("console: the write was accepted but it could not be read "
              "back ({}), so whether it applied is unknown"
              .format(str(error)[:160]))
        return {"ok": None, "alert_id": alert_id, "asked": asked,
                "applied": None, "error": None,
                "assignee_not_found": unresolved,
                "unverified": str(error)[:160]}

    if now is None:
        where = ("the alert id came from the case" if not clean(
            _input("alert_id")) else "the alert id was bound as an input")
        message = (
            "no alert on this console has id {!r}, so the write matched "
            "nothing - which the console reports the same way as a write "
            "it applied. {}; it has to be the unified alert's own uuid, "
            "not the threat id and not the asset's alert handle."
            .format(alert_id, where))
        print("console: {}".format(message))
        return {"ok": False, "alert_id": alert_id, "asked": asked,
                "applied": {}, "not_applied": asked, "console_now": None,
                "assignee_not_found": unresolved, "error": message}

    missed = [key for key, wanted in asked.items()
              if not landed(now, key, wanted)]
    if missed and len(actions) > 1:
        # One call carrying three actions can apply some and drop
        # others. Each missing one gets a call of its own before this
        # gives up on it.
        print("console: {} did not take on the first call; sending {} "
              "separately".format(", ".join(sorted(missed)),
                                  "it" if len(missed) == 1 else "them"))
        for key in list(missed):
            one = [a for a in actions if ACTION_FOR.get(key) == a["id"]]
            if not one:
                continue
            try:
                s1_call(token, console, S1_MUTATION,
                        dict(variables, actions=one))
            except Exception as error:
                print("console: {} was refused on its own ({})"
                      .format(key, str(error)[:160]))
        try:
            again = read_alert(token, console, alert_id)
            if again is not None:
                now = again
                missed = [key for key, wanted in asked.items()
                          if not landed(now, key, wanted)]
        except Exception:
            pass

    if missed:
        print("console: the alert still shows {}. Asked for {}. The "
              "console accepted the call and did not apply {} - a status "
              "it will not move to from where the alert is now is the "
              "usual reason."
              .format(", ".join("{}={}".format(k, now.get(k))
                                for k in sorted(missed)),
                      ", ".join("{}={}".format(k, asked[k])
                                for k in sorted(missed)),
                      "it" if len(missed) == 1 else "them"))
        return {"ok": False, "alert_id": alert_id, "asked": asked,
                "applied": {k: v for k, v in asked.items()
                            if k not in missed},
                "not_applied": {k: asked[k] for k in missed},
                "console_now": now,
                "assignee_not_found": unresolved,
                "error": "the console accepted the write and did not "
                         "apply: {}".format(", ".join(sorted(missed)))}
    print("console: alert updated and read back ({})".format(
        ", ".join("{}={}".format(k, v) for k, v in sorted(asked.items()))))
    return {"ok": unresolved is None, "alert_id": alert_id,
            "asked": asked, "applied": asked, "console_now": now,
            "assignee_not_found": unresolved, "error": None}


def tell_console(text):
    """A note on the alert. Best effort - the record is already saved."""
    if NOTE_EXTRA:
        text = "{}\n{}".format(text, "\n".join(NOTE_EXTRA))
    token = clean(_input("sentinelone_api_token"))
    console = clean(_input("s1_console_url"))
    alert_id = alert_id_now()
    if not (token and console and alert_id):
        missing = [name for name, value in
                   (("sentinelone_api_token", token),
                    ("s1_console_url", console),
                    ("alert_id", alert_id)) if not value]
        CONSOLE_REASON.append(
            "no note was written: this task has no {}. Bind {} on the "
            "button's task."
            .format(", ".join(missing),
                    "it" if len(missing) == 1 else "them"))
        print("console: {}".format(CONSOLE_REASON[-1]))
        return None
    import requests
    query = ("mutation N($alertId: ID!, $text: String!, $plainText: String) "
             "{ addAlertNote(alertId: $alertId, text: $text, "
             "plainText: $plainText) { __typename } }")
    try:
        response = requests.post(
            "{}/web/api/v2.1/unifiedalerts/graphql".format(
                console.rstrip("/")),
            headers={"Content-Type": "application/json",
                     "Authorization": "ApiToken {}".format(token)},
            timeout=NOTE_TIMEOUT,
            data=json.dumps({"query": query,
                             "variables": {"alertId": alert_id, "text": text,
                                           "plainText": text}}))
        body = response.json()
    except Exception as error:
        print("console: the note failed ({}) - the close is saved regardless"
              .format(str(error)[:160]))
        return False
    if body.get("errors"):
        print("console: refused the note: {}".format(
            "; ".join(str(e.get("message")) for e in body["errors"])[:200]))
        return False
    print("console: note written")
    return True


def main():
    step("connecting to Swimlane")
    # default_timeout is the SDK's own per-request timeout and it is 60
    # seconds out of the box - the whole of this task's deadline for a
    # single call. verify_server_version costs a GET /settings on every
    # connect and tells a press nothing. retry sleeps retry_interval
    # seconds up to max_retries times on a 5xx, which is time this press
    # does not have; a failure now is better than a slow one.
    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        _input("swimlane_user"), _input("swimlane_pwd"),
                        verify_ssl=False,
                        default_timeout=HTTP_TIMEOUT,
                        verify_server_version=False,
                        retry=False)
    step("fetching the application")
    app = swimlane.apps.get(name=_input("app_name", APP_NAME))

    tracking_id = clean(_input("tracking_id"))
    record_id = clean(_input("record_id"))
    alert_id = clean(_input("alert_id"))
    record = None

    # The tracking id first - TSCM-4652, the one on the case, always
    # populated, and unambiguous in a log.
    if tracking_id:
        try:
            record = app.records.get(tracking_id=tracking_id)
            print("record {} (by tracking id)".format(tracking_id))
        except Exception as error:
            print("no case with tracking id {} ({})"
                  .format(tracking_id, str(error)[:110]))

    # Two different things wear the name "record id", and on this
    # application a third: a field on the layout called Record ID that is
    # blank on every case. An input bound to that arrives empty and nothing
    # says so. So the id is tried every way it might have come, and the
    # alert id - which is on the record and is what the case is really keyed
    # by - stands in when none of them work.
    if record is None and record_id:
        looks_tracking = ("-" in record_id
                          and any(c.isalpha() for c in record_id.split("-")[0]))
        if not looks_tracking:
            try:
                record = app.records.get(id=record_id)
                print("record {} (by internal id)".format(record_id))
            except Exception as error:
                print("not found by internal id ({})".format(str(error)[:110]))
        if record is None:
            try:
                record = app.records.get(tracking_id=record_id)
                print("record {} (by tracking id)".format(record_id))
            except Exception as error:
                print("not found by tracking id ({})".format(str(error)[:110]))

    if record is None and alert_id:
        print("looking for the case with alert id {}".format(alert_id))
        for field_name in ALERT_ID_FIELDS:
            try:
                found = list(app.records.search((field_name, "equals",
                                                 alert_id)))
            except Exception as error:
                print("  {}: {}".format(field_name, str(error)[:110]))
                continue
            if found:
                record = found[0]
                record_id = record_id or alert_id
                print("  found it by {}".format(field_name))
                break
            print("  {}: no match".format(field_name))

    if record is None:
        message = ("no case found. tracking_id came through as {!r}, "
                   "record_id as {!r}, alert_id as {!r}. Any one of the "
                   "three is enough; tracking_id wants the case's own id, "
                   "TSCM-1234.".format(str(_input("tracking_id")),
                                       str(_input("record_id")),
                                       str(_input("alert_id"))))
        print(message)
        return {"ok": False, "message": message}


    # Handed to the error stamp before anything else is attempted: every
    # step from here on can fail, and all of them should say so on the
    # case rather than only in the task's outputs.
    PRESSED[0] = record
    names = app_field_names(app)
    PRESSED[1] = names

    def field(key):
        for candidate in FIELDS[key]:
            if candidate in names:
                return candidate
        return None

    def read(key):
        """The first of a key's candidates that actually holds something.

        Not the first that exists. Alert Severity is a field on this
        application and is empty on alerts whose severity arrives as null;
        Sev Tag holds the word. Reading only the first field that exists
        found the empty one and stopped, so the severity came out blank and
        with it the SLA target.
        """
        for candidate in FIELDS[key]:
            if candidate not in names:
                continue
            try:
                value = record[candidate]
            except Exception:
                continue
            if value not in (None, "", []):
                return value
        return None

    # Name the case on the note, before anything can return early.
    del NOTE_EXTRA[:]
    _tracking = None
    for _attribute in ("tracking_id", "trackingId", "tracking_full"):
        _tracking = getattr(record, _attribute, None)
        if _tracking:
            break
    if _tracking:
        NOTE_EXTRA.append("Swimlane case: {}".format(_tracking))
    _reference = read("reference")
    if _reference:
        NOTE_EXTRA.append("Reference record: {}".format(_reference))

    now = datetime.now(timezone.utc)

    # Is this the right button for the case as it stands?
    state = str(read("claim_status") or "").strip()
    if state not in ALLOWED_FROM:
        message = "{} does not apply to this case: {}.".format(
            THIS_BUTTON,
            ELSEWHERE.get(state)
            or "its status is {!r}, and this button is for {}".format(
                state, " or ".join(repr(a or "unclaimed")
                                   for a in ALLOWED_FROM)))
        print(message)
        return {"ok": False, "closed": False, "record_updated": False,
                "case_status": state or None, "wrong_button": True,
                "message": message}

    # Already closed? Say so and write nothing.
    #
    # A save fires the application's own update triggers, so a task wired to
    # record-update as well as to the button re-enters itself: save, trigger,
    # save, for as long as anything is watching. Nothing here needs to run
    # twice on the same case, so the second pass stops at this line and the
    # loop cannot start.
    # Only the fields this button writes, which is not what read() would
    # give. closed_at's candidate list ends in Resolved Time and
    # resolved-time, and those belong to the sync - FIELD_MAP
    # ["resolvedTime"] fills them from SentinelOne's own resolvedAt. So on
    # any alert the console had already resolved, this guard found a value
    # that no press here had written and refused to close a case nobody
    # had closed.
    #
    # Re-Investigate could not rescue it either. It clears the candidate
    # field() picks - the first one that EXISTS - while this read the
    # first one that HOLDS A VALUE, and on this application those are two
    # different fields.
    OWN_CLOSED_AT = ("closed_at", "Closed Time", "closed-time")
    shut = None
    for candidate in OWN_CLOSED_AT:
        if candidate not in names:
            continue
        try:
            value = record[candidate]
        except Exception:
            continue
        if value not in (None, "", []):
            shut = value
            break
    if shut and not str(_input("reclose", "")).lower().startswith(("y", "t")):
        message = ("already closed at {} - nothing written. Pass "
                   "reclose=yes to close it again.".format(shut))
        print(message)
        return {"ok": False, "closed": False, "record_updated": False,
                "already_closed_at": str(shut), "message": message}

    # A case cannot be closed without saying what it was. The verdict comes
    # from the input, or from the record where the analyst has already
    # chosen one on the form.
    verdict = clean(_input("verdict")) or clean(read("verdict"))
    if not verdict:
        message = ("no verdict. Pick one under Threat Detection - True "
                   "Positive, False Positive, Benign Positive or Duplicate "
                   "- or bind the verdict input to that field. A case is "
                   "not closed without saying what it was.")
        print(message)
        return {"ok": False, "closed": False, "record_updated": False,
                "message": message}
    print("verdict: {!r}".format(verdict))

    # When did the alert arrive?
    arrived, arrived_from = None, None
    for candidate in ARRIVED_FROM:
        if candidate not in names:
            continue
        try:
            value = record[candidate]
        except Exception:
            continue
        print("  {} = {!r}".format(candidate, value))
        if value:
            arrived = aware(to_datetime(value))
            if arrived:
                arrived_from = candidate
                break
            print("    ...not readable as a time")

    minutes = None
    if arrived is None:
        print("no arrival time on this record; time to respond cannot be "
              "calculated. Looked for: {}".format(", ".join(ARRIVED_FROM)))
    else:
        divisor = {"seconds": 1, "minutes": 60, "hours": 3600}[UNIT]
        minutes = round((now - arrived).total_seconds() / divisor, DECIMALS)
        if DECIMALS == 0:
            minutes = int(minutes)
        print("arrived {} ({}), closed {} -> {} {}".format(
            arrived.isoformat(), arrived_from, now.isoformat(), minutes, UNIT))
        if minutes < 0:
            print("  negative, so not written - the arrival time is ahead of "
                  "this server's clock")
            minutes = None

    # The SLA for this severity.
    severity = str(read("severity") or "").strip().lower()
    target = SLA_RESOLVE.get(severity)
    met = over = None
    if target is None:
        print("SLA: no resolve target for severity {!r}".format(
            severity or "unknown"))
    elif minutes is not None:
        met = minutes <= target
        over = 0 if met else round(minutes - target, DECIMALS)
        print("SLA: {} {} target, {}{}".format(
            target, UNIT, "met" if met else "MISSED",
            "" if met else " by {} {}".format(over, UNIT)))

    # Who pressed it, and their email - which are not the same thing.
    #
    # claimed_by is bound to the Users/Groups field, so it arrives as a
    # display name: "Sudip". Offense Assigned To wants the address. The
    # task's own user carries both, and where it does not the directory is
    # asked by name.
    context = getattr(sw_context, "user", None)
    if isinstance(context, dict):
        print("sw_context.user is a dict with keys: {}".format(
            ", ".join(sorted(str(k) for k in context)) or "none"))
    else:
        print("sw_context.user is a {}".format(type(context).__name__))

    # The presser comes first and the input is the fallback.
    #
    # It used to be the other way round, and the presser was read with
    # getattr off a dictionary, which returns None every time. So the
    # context contributed nothing, the input decided on its own, and the
    # fields never followed whoever actually pressed the button.
    who = clean(context_value(context, DISPLAY_KEYS)) or clean(_input("closed_by")) or clean(_input("claimed_by"))
    email = clean(context_value(context, EMAIL_KEYS))
    user_record = None

    if "@" in str(who or ""):
        email = email or who

    # The directory is always asked, because the Users/Groups field will not
    # take a name or an address - it wants the user record itself, and the
    # task's context user is not one.
    #
    # By display name only: the SDK's users.get takes id or display_name and
    # nothing else, so an email keyword raises before a request is made.
    # Where the address is all there is it is tried as a display name, which
    # is what some tenants use, and the search matches on displayName
    # exactly - a near miss finds nothing.
    print("context user: display_name={!r} username={!r} email={!r}".format(
        getattr(context, "display_name", None),
        getattr(context, "username", None),
        getattr(context, "email", None)))

    asked = []
    for wanted in (who, email):
        if not wanted or wanted in asked:
            continue
        asked.append(wanted)
        try:
            found = swimlane.users.get(display_name=wanted)
        except Exception as error:
            print("directory: no user with display name {!r} ({})".format(
                wanted, str(error)[:90]))
            continue
        if found is not None:
            user_record = found
            email = clean(getattr(found, "email", None)) or email
            print("directory: {!r} -> {} (id {})".format(
                wanted, email or "no email on that user",
                getattr(found, "id", "?")))
            break

    if user_record is None:
        print("no user record matched {!r}, so the Users/Groups field is "
              "left alone".format(who))
    if not email:
        print("no address found, so Offense Assigned To gets the name")

    print("closed by {!r}, email {!r}".format(who, email))

    # Write everything, once.
    writing = {"closed_at": now, "status": CLOSE_STATUS, "verdict": verdict}
    if CLOSED_FLAG:
        writing["claim_status"] = CLOSED_FLAG
    # The text field gets the address; the name only if there is no address.
    if email or who:
        writing["assigned_to"] = email or who
    # The Users/Groups field wants the user itself - a string is accepted
    # and kept by nothing.
    if user_record is not None:
        writing["assigned_user"] = user_record
    if minutes is not None:
        writing["resolve"] = minutes
    if target is not None:
        # Filled when it is empty, left alone when it is not.
        #
        # The old rule was never to write it, on the grounds that the
        # application already carries the figure. It carries sla-time-
        # respond and it does not carry sla-time-resolve, so one SLA
        # widget had a target to draw against and the other said "of null
        # Hour" and drew nothing. A case the sync did not create - a
        # Manual Alert - has neither.
        #
        # Never overwriting is still right: a target somebody set
        # deliberately is not this press's to revise. WRITE_SLA_TARGET
        # True forces it anyway.
        current = read("sla_target")
        if WRITE_SLA_TARGET or current in (None, "", []):
            writing["sla_target"] = target
        else:
            print("SLA target is already {!r}; left as it is"
                  .format(current))
        if met is not None:
            writing["sla_met"] = "Yes" if met else "No"
            writing["sla_over"] = over

    written, skipped, lost = {}, [], []
    for key, value in writing.items():
        name = field(key)
        if not name:
            skipped.append("{} (no field matches {})".format(
                key, ", ".join(repr(c) for c in FIELDS[key])))
            continue
        try:
            if key == "assigned_user":
                how = set_user_field(record, name, value)
                print("  {} <- {!r} ({})".format(name, value, how))
            else:
                record[name] = value
                print("  {} <- {!r}".format(name, value))
            written[name] = value
        except Exception as error:
            skipped.append("{} ({})".format(name, str(error)[:140]))
    for line in skipped:
        print("  not written: {}".format(line))

    if written:
        step("saving")
        record.save()
        print("saved")

        step("reading the fields back")
        # Read every field back. A selection field given a value that is not
        # one of its options keeps nothing and says nothing - no error, no
        # exception, the write simply does not happen - and the only way to
        # know is to look afterwards.
        for name, value in written.items():
            try:
                landed = record[name]
            except Exception:
                continue
            if landed in (None, ""):
                lost.append(name)
                options = dropdown_options(app, name)
                if options:
                    print("  {} did not stick: {!r} is not one of its "
                          "options, which are: {}".format(
                              name, value, ", ".join(options)))
                else:
                    print("  {} did not stick. If it is a dropdown, {!r} is "
                          "probably not one of its options."
                          .format(name, value))

    step("telling SentinelOne")
    noted = tell_console(note_text(email or who, verdict, now, minutes,
                                   target, met, over))
    alert_set = tell_s1_fields(status='RESOLVED', verdict=verdict, assignee=email or who)

    # The status is the whole press. A selection field handed a value
    # that is not one of its options keeps nothing and raises nothing,
    # so a press that moved no status used to report success and put a
    # green toast over a case that had not changed.
    status_field = field("status")
    status_moved = bool(status_field) and status_field not in lost
    status_options = (dropdown_options(app, status_field)
                      if status_field else [])
    if not status_moved:
        refusal = ("the case was NOT closed: {} would not take {!r}"
                   .format(status_field or "no status field on this "
                           "application", CLOSE_STATUS))
        if status_options:
            refusal += ". It accepts: {}".format(", ".join(status_options))
        print(refusal)
        REFUSAL.append(refusal)

    step("done")
    return {"ok": status_moved, "closed": status_moved, "record_updated": bool(written),
            "console_reason": CONSOLE_REASON[0] if CONSOLE_REASON else None,
            "status_field": status_field, "status_options": status_options,
            "time_to_resolve": minutes, "unit": UNIT, "verdict": verdict,
            "arrived_from": arrived_from, "closed_at": now.isoformat(),
            "closed_by": who, "closed_by_email": email,
            "severity": severity or None,
            "sla_target": target, "sla_met": met, "sla_over_by": over,
            "console_noted": noted, "alert_set": alert_set, "skipped": skipped, "not_kept": lost,
            "written": sorted(written),
            "message": REFUSAL[0] if REFUSAL else "closed by {} as {}{}".format(
                who or "unknown", verdict,
                "; time to resolve {} {}".format(minutes, UNIT)
                if minutes is not None else
                "; time to resolve not measured") + console_outcome(alert_set, noted)}


#: The record this press is about, and its field names, once main() has
#: resolved them. A list because stamp_action_error() runs outside main().
PRESSED = [None, set()]


def stamp_action_error(result):
    """Put the reason on the record, or clear it if the press worked.

    The analyst sees a red toast saying the task failed and nothing else;
    the reason is in the task's outputs, which is not where anybody
    working a case is looking. This puts it on the case.

    Everything here is guarded. A press that worked must not be reported
    as failed because the stamp could not be written, and a press that
    failed has already said why in the outputs - so the worst this can do
    is nothing.
    """
    record, names = PRESSED
    if record is None:
        print("no error field written: the press never got as far as a "
              "record")
        return
    field = None
    for candidate in FIELDS["action_error"]:
        if candidate in names:
            field = candidate
            break
    if field is None:
        print("no error field written: this application has none of {}"
              .format(", ".join(repr(c) for c in FIELDS["action_error"])))
        return
    if result.get("ok"):
        text = ""                       # cleared: this press worked
    else:
        text = "{}: {}".format(THIS_BUTTON,
                               result.get("message") or "refused")
        where = result.get("failed_at") or result.get("stuck_at")
        if where:
            text = "{} (at the step {!r})".format(text, where)
        text = text[:900]
    try:
        if record[field] == text:
            return                      # already says this; no write needed
        record[field] = text
        record.save()
        print("  {} <- {!r}".format(field, text))
    except Exception as error:
        print("  could not write {}: {}".format(field, str(error)[:140]))


def run_with_deadline():
    """main(), but it always comes back."""
    import threading
    box = {}

    def work():
        try:
            box["result"] = main()
        except Exception as error:          # a failure is a result too
            import traceback
            traceback.print_exc()
            box["result"] = {"ok": False, "failed_at": HERE[0],
                             "message": "{} at the step {!r}".format(
                                 str(error)[:200], HERE[0])}

    worker = threading.Thread(target=work)
    worker.daemon = True                    # cannot hold the task open
    worker.start()
    worker.join(DEADLINE)

    if worker.is_alive():
        message = ("gave up after {}s while {}. Whatever was written before "
                   "that point is saved; this press is not waiting for the "
                   "rest.".format(DEADLINE, HERE[0]))
        print(message)
        try:
            sys.stdout.flush()
        except Exception:
            pass
        return {"ok": False, "timed_out": True, "stuck_at": HERE[0],
                "seconds": DEADLINE, "message": message}
    return box.get("result") or {"ok": False, "message": "no result"}


result = run_with_deadline()
stamp_action_error(result)
try:
    sw_outputs
except NameError:
    print("RESULT: {}".format(json.dumps(result, default=str)))
else:
    if isinstance(sw_outputs, dict):
        sw_outputs.update(result)
    elif isinstance(sw_outputs, list):
        sw_outputs.append(result)

# Published first, then raised: the outputs are on the record either way,
# and the analyst sees the reason rather than a green tick.
if RAISE_ON_REFUSAL and not result.get("ok"):
    raise Exception(result.get("message") or "the press was refused")
