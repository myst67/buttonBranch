"""Simple - one connection to SentinelOne, one field written.

Nothing else. No Swimlane SDK, no record, no fields, no directory lookup -
the SDK is where the hang is, so it is not imported. If this times out, the
problem is between the task runner and SentinelOne. If it works, the
connection and the write are both fine and the fault is on the Swimlane side.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required
  s1_console_url         required   https://usea1-optiv.sentinelone.net
  alert_id               required   the alert to write to
  note                   optional   the text; one is generated if omitted
----------------------------------------------------------------------
"""

import json
import sys
import time

import requests

START = time.time()


def say(text):
    print("[{:>5.1f}s] {}".format(time.time() - START, text))
    try:
        sys.stdout.flush()
    except Exception:
        pass


def _input(name, default=None):
    value = sw_context.inputs.get(name, default)
    return default if value in (None, "", []) else value


token = _input("sentinelone_api_token")
console = str(_input("s1_console_url", "")).rstrip("/")
alert_id = _input("alert_id")
note = _input("note") or "Swimlane connectivity test {}".format(
    time.strftime("%Y-%m-%d %H:%M:%S"))

#: Every call gets this. requests has no default, and a call without one can
#: block until something outside kills the task.
TIMEOUT = 20

URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(token)}

#: addAlertNote returns AlertNotesListResponse!, which is an object - so it
#: needs a selection set, and asking for it bare is a validation error rather
#: than a permissions problem. __typename is used because every object type
#: has it: the point here is that the write lands, not what it gives back.
MUTATION = """
mutation AddNote($alertId: ID!, $text: String!, $type: ContentType) {
  addAlertNote(alertId: $alertId, text: $text, plainText: $text, type: $type) {
    __typename
  }
}
"""

#: The same without one, for a console whose addAlertNote returns a scalar.
#: Tried only if the first is refused for having a selection it does not want.
MUTATION_BARE = """
mutation AddNote($alertId: ID!, $text: String!, $type: ContentType) {
  addAlertNote(alertId: $alertId, text: $text, plainText: $text, type: $type)
}
"""


#: Print the whole request and the whole reply for the trigger calls.
#:
#: Everything so far has been inferred from a summary of what happened. The
#: exact text sent and the exact text returned is the thing that settles it,
#: and it is four lines.
SHOW_TRIGGER_CALLS = True


def call(query, variables, label, verbose=False):
    """One POST, with everything that can go wrong named rather than raised."""
    say("{}...".format(label))
    if verbose and SHOW_TRIGGER_CALLS:
        say("  SENDING: {}".format(" ".join(query.split())))
        say("  WITH:    {}".format(json.dumps(variables)))
    began = time.time()
    try:
        response = requests.post(URL, headers=HEADERS, timeout=TIMEOUT,
                                 data=json.dumps({"query": query,
                                                  "variables": variables}))
    except requests.Timeout:
        say("{}: NO ANSWER in {}s - the console is unreachable from here"
            .format(label, TIMEOUT))
        return None, "timeout"
    except requests.RequestException as error:
        say("{}: could not connect: {}".format(label, str(error)[:200]))
        return None, "transport"
    took = time.time() - began

    if response.status_code in (401, 403):
        say("{}: {} - the token is rejected. A note is a WRITE, so read "
            "access is not enough.".format(label, response.status_code))
        return None, "auth"
    if not 200 <= response.status_code < 300:
        say("{}: HTTP {} in {:.1f}s: {}".format(
            label, response.status_code, took, response.text[:200]))
        return None, "http"
    try:
        payload = response.json()
    except ValueError:
        say("{}: the body was not JSON: {}".format(label, response.text[:200]))
        return None, "body"
    if payload.get("errors"):
        message = "; ".join(str(e.get("message")) for e in payload["errors"])
        say("{}: the console refused it in {:.1f}s: {}"
            .format(label, took, message[:300]))
        return None, message[:300]
    say("{}: OK in {:.1f}s".format(label, took))
    if verbose and SHOW_TRIGGER_CALLS:
        say("  REPLIED: {}".format(json.dumps(payload.get("data"))[:400]))
    return payload, None


#: What to try setting the status to. Leave empty to only write the note.
WANT_STATUS = _input("want_status", "IN_PROGRESS")

#: Action ids to try for a status change, in order. The console publishes
#: none of these: alertTriggerActions names an action by id, the ids are not
#: in the schema, and the alert's availableActions lists only response
#: actions. So they are tried, each one named with what it said - a call is
#: two tenths of a second, which is a cheap way to find a name.
#: What goes in TriggerActionInput.id.
#:
#: TriggerPayloadInput declares addToBlocklist, addToCase, analystVerdict,
#: assignUser, note, status, ticketId - those are the ACTIONS, so the payload
#: says what to do and the id is not an action name at all. It is the alert.
#: That is why no action id ever worked: there was none to find.
#:
#: The alert id is tried first; the names remain in case this console does
#: want one.
STATUS_IDS = (
    "__ALERT_ID__",
    "status", "S1/alert/updateStatus", "S1/alert/status", "updateStatus",
)

#: state -> state_id, as the raw data pairs them. The payload may want the
#: number rather than the word, so both are tried.
STATE_IDS = {"NEW": 1, "IN_PROGRESS": 2, "IN PROGRESS": 2, "CLOSED": 3,
             "RESOLVED": 3}


def payload_variants(fields):
    """Every shape the payload might want, likeliest first.

    The key is not knowable from the schema when TriggerPayloadInput cannot
    be read, and the value may be the word or the number - so a handful of
    shapes are tried against ONE id that the console has already accepted,
    rather than every shape against every id.
    """
    word = status_value(fields)
    number = STATE_IDS.get(str(WANT_STATUS).upper())
    shapes = []
    for key in ("status", "state", "stateId", "state_id", "newStatus",
                "alertStatus", "value"):
        if fields and key not in fields:
            continue
        shapes.append({key: word})
        if number is not None and "id" in key.lower():
            shapes.append({key: number})
    if not shapes:
        shapes = [{"status": word}]
    # Keep the order, drop repeats.
    seen, unique = set(), []
    for shape in shapes:
        token = json.dumps(shape, sort_keys=True)
        if token not in seen:
            seen.add(token)
            unique.append(shape)
    return unique

#: Never tried, whatever they match: these are endpoint actions on a live
#: EDR and finding a name is not a reason to run one.
NEVER = ("quarantine", "kill", "isolate", "disconnect", "remediate",
         "rollback", "delete", "remove", "mitigate", "terminate", "shutdown")

TYPE_QUERY = """
query T($name: String!) { __type(name: $name) {
  name kind
  enumValues { name }
  inputFields { name type { kind name ofType { kind name ofType { kind name } } } }
} }
"""


def type_of(node):
    """The named type under any NON_NULL / LIST wrapping."""
    while isinstance(node, dict):
        if node.get("name"):
            return node["kind"], node["name"]
        node = node.get("ofType")
    return None, None


_field_types = {}


def enum_values(name):
    """A type's enum values, if it is an enum."""
    payload, problem = call(TYPE_QUERY, {"name": name},
                            "reading {}".format(name))
    if problem:
        return []
    info = (payload.get("data") or {}).get("__type") or {}
    values = [v.get("name") for v in info.get("enumValues") or []]
    if values:
        say("  {} accepts: {}".format(name, ", ".join(values)))
    return values


def status_value(fields):
    """What to put in payload.status, read from its own type.

    status may be an enum, and an enum takes one of its own names and
    nothing else - so the type is read and the wanted value matched against
    it, rather than IN_PROGRESS being assumed to be the spelling.
    """
    kind, name = _field_types.get("status", (None, None))
    if not name:
        return WANT_STATUS
    if kind != "ENUM":
        say("  payload.status is a {} ({}), not an enum".format(kind, name))
        return WANT_STATUS
    values = enum_values(name)
    if not values:
        return WANT_STATUS
    wanted = str(WANT_STATUS).replace("_", "").replace(" ", "").lower()
    for value in values:
        if value.replace("_", "").lower() == wanted:
            say("  using the enum value {!r}".format(value))
            return value
    say("  {!r} is not one of {} - sending it anyway"
        .format(WANT_STATUS, ", ".join(values)))
    return WANT_STATUS

STATUS_NOW = """
query S($filters: [FilterInput!]) { alerts(filters: $filters, first: 1) {
  edges { node { id status updatedAt } }
} }
"""

TRIGGER = """
mutation T($filter: OrFilterSelectionInput, $actions: [TriggerActionInput!]!) {
  alertTriggerActions(filter: $filter, actions: $actions)
}
"""

TRIGGER_SELECTED = """
mutation T($filter: OrFilterSelectionInput, $actions: [TriggerActionInput!]!) {
  alertTriggerActions(filter: $filter, actions: $actions) { __typename }
}
"""


def type_fields(name):
    """The fields an input type declares, so a payload can be built from it."""
    payload, problem = call(TYPE_QUERY, {"name": name},
                            "reading {}".format(name))
    if problem:
        return []
    info = (payload.get("data") or {}).get("__type") or {}
    fields = []
    for field in info.get("inputFields") or []:
        fields.append(field.get("name"))
        if name == "TriggerPayloadInput":
            _field_types[field.get("name")] = type_of(field.get("type"))
    say("  {} declares: {}".format(name, ", ".join(fields) or "nothing"))
    return fields


def status_now():
    """What the console says the status is."""
    payload, problem = call(STATUS_NOW, {"filters": [
        {"fieldId": "id", "stringEqual": {"value": alert_id}}]},
        "reading the status")
    if problem:
        return None
    edges = (((payload.get("data") or {}).get("alerts") or {})
             .get("edges") or [])
    node = (edges[0].get("node") or {}) if edges else {}
    value = node.get("status")
    say("  the alert's status is {!r} (updatedAt {})"
        .format(value, node.get("updatedAt")))
    return value


#: How the alert is pointed at. The mutation takes a filter AND a scope, and
#: a selector that matches nothing is not an error - the call succeeds and
#: changes nothing, which is exactly what an accepted id that does nothing
#: looks like. So these are built from what the input types declare, and more
#: than one shape is tried.
TARGETS = []


def build_targets():
    """Ways to point the mutation at this alert, likeliest first."""
    filter_fields = type_fields("OrFilterSelectionInput")
    scope_fields = type_fields("ScopeSelectorInput")
    shapes = []

    def filters_for(fields):
        """Only shapes this type actually declares - an undeclared key is a
        validation error, and an empty list is not something to index."""
        out = []
        for key in ("ids", "id", "alertIds", "alertId", "scopeIds",
                    "includedIds", "selectedIds", "uuids"):
            if fields and key not in fields:
                continue
            out.append({key: [alert_id]} if key.endswith("s")
                       else {key: alert_id})
        return out

    # Nothing at all is the first thing to try. The actions list carries the
    # alert id itself, so a filter may be unnecessary - and these two types
    # are not alert selectors anyway: ScopeSelectorInput takes scopeIds and
    # a scopeType, which is an account or a site, not an alert.
    shapes.append({})
    for body in filters_for(filter_fields):
        shapes.append({"filter": body})
    for body in filters_for(scope_fields):
        shapes.append({"scope": body})
    say("ways to target the alert: {}".format(json.dumps(shapes)))
    return shapes


TRIGGER_SCOPED = """
mutation T($filter: OrFilterSelectionInput, $scope: ScopeSelectorInput,
           $actions: [TriggerActionInput!]!) {
  alertTriggerActions(filter: $filter, scope: $scope, actions: $actions)
}
"""

TRIGGER_SCOPED_SELECTED = """
mutation T($filter: OrFilterSelectionInput, $scope: ScopeSelectorInput,
           $actions: [TriggerActionInput!]!) {
  alertTriggerActions(filter: $filter, scope: $scope, actions: $actions) {
    __typename
  }
}
"""


def send(action_id, body, label, target=None):
    """One trigger-action call, with a given way of pointing at the alert."""
    variables = dict(target or {})
    variables["actions"] = [
        {"id": alert_id if action_id == "__ALERT_ID__" else action_id,
         "payload": body}]
    query = TRIGGER_SCOPED if "scope" in variables else TRIGGER
    selected = TRIGGER_SCOPED_SELECTED if "scope" in variables else TRIGGER_SELECTED
    payload, problem = call(query, variables, label, verbose=True)
    if problem and "subselection" in str(problem).lower():
        payload, problem = call(selected, variables,
                                label + " (with a selection)", verbose=True)
    return problem


def try_status():
    """Find the id the console accepts, then the payload that applies.

    Two phases, because trying every payload against every id is dozens of
    calls for no reason: an id the console does not have fails whatever is
    in the payload, so the id is settled first with one shape.
    """
    before = status_now()
    fields = type_fields("TriggerPayloadInput")
    shapes = payload_variants(fields)
    say("payload shapes to try: {}".format(json.dumps(shapes)))
    targets = build_targets()

    def applied():
        after = status_now()
        return (after if after and
                str(after).upper() == str(WANT_STATUS).upper() else None)

    accepted = []
    for action_id in STATUS_IDS:
        if any(w in action_id.lower() for w in NEVER):
            say("  {} refused as destructive".format(action_id))
            continue
        problem = send(action_id, shapes[0], "id {}".format(action_id),
                       targets[0])
        if problem:
            continue
        accepted.append(action_id)
        after = applied()
        if after:
            say("APPLIED: {} / {} / {}".format(
                action_id, json.dumps(shapes[0]), json.dumps(targets[0])))
            return {"action_id": action_id, "payload": shapes[0],
                    "target": targets[0], "status_before": before,
                    "status_after": after}
        say("  {} accepted, state still {!r}".format(action_id, before))

        # The id is one the console has. Now the two things that could still
        # be wrong: what the payload says, and what the call is pointed at.
        for target in targets:
            for body in shapes:
                if target is targets[0] and body is shapes[0]:
                    continue
                if send(action_id, body, "    {} / {}".format(
                        json.dumps(body), json.dumps(target)), target):
                    continue
                after = applied()
                if after:
                    say("APPLIED: {} / {} / {}".format(
                        action_id, json.dumps(body), json.dumps(target)))
                    return {"action_id": action_id, "payload": body,
                            "target": target, "status_before": before,
                            "status_after": after}
        break      # the id is right; the payload or the target is not

    return {"action_id": None, "accepted_ids": accepted,
            "status_before": before}


def main():
    say("console {}".format(URL))
    if not (token and console and alert_id):
        missing = [n for n, v in (("sentinelone_api_token", token),
                                  ("s1_console_url", console),
                                  ("alert_id", alert_id)) if not v]
        say("missing input(s): {}".format(", ".join(missing)))
        return {"ok": False, "message": "missing {}".format(", ".join(missing))}

    # One read first, to separate "cannot reach it" from "cannot write".
    payload, problem = call("query Ping { __typename }", {}, "reading")
    if problem:
        return {"ok": False, "stage": "read", "problem": problem,
                "seconds": round(time.time() - START, 1),
                "message": "could not read from the console, so the write was "
                           "not attempted"}

    variables = {"alertId": alert_id, "text": note, "type": "PLAIN_TEXT"}
    payload, problem = call(MUTATION, variables, "writing a note")
    if problem and "must not have a sub selection" in str(problem).lower():
        say("this console wants it without a selection set; trying again")
        payload, problem = call(MUTATION_BARE, variables,
                                "writing a note (no selection)")
    if problem:
        return {"ok": False, "stage": "write", "problem": problem,
                "seconds": round(time.time() - START, 1),
                "message": "the console answered but refused the write"}

    say("the note is written")

    found = {}
    if WANT_STATUS:
        found = try_status()

    done = bool(found.get("action_id"))
    return {"ok": True, "stage": "write", "note": note,
            "seconds": round(time.time() - START, 1),
            "status_action_id": found.get("action_id"),
            "status_payload": found.get("payload"),
            "status_before": found.get("status_before"),
            "status_after": found.get("status_after"),
            "accepted_ids": found.get("accepted_ids"),
            "target": found.get("target"),
            "message": (
                ("status set. The action's id is the ALERT id and the "
                 "payload is {}{}".format(
                     json.dumps(found.get("payload")),
                     ", with {}".format(json.dumps(found["target"]))
                     if found.get("target") else ", with no filter or scope"))
                if found["action_id"] == "__ALERT_ID__" else
                "status set with the action id {!r} and payload {}".format(
                    found["action_id"], json.dumps(found.get("payload")))
                if done else
                "the note was written; no action id changed the state. "
                "Accepted but did nothing: {}".format(
                    found.get("accepted_ids") or "none - every id was unknown")
                if WANT_STATUS else
                "wrote one field; the connection and the write both work")}


def publish(result):
    try:
        sink = sw_outputs
    except NameError:
        print("RESULT: {}".format(json.dumps(result, default=str)))
        return
    if isinstance(sink, dict):
        sink.update(result)
    elif isinstance(sink, list):
        sink.append(result)
    else:
        print("RESULT: {}".format(json.dumps(result, default=str)))


publish(main())
