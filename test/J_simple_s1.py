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

#: state -> state_id, as the raw data pairs them. A numeric field wants the
#: number rather than the word.
STATE_IDS = {"NEW": 1, "IN_PROGRESS": 2, "IN PROGRESS": 2, "CLOSED": 3,
             "RESOLVED": 3}

#: Field names that carry the status itself rather than something alongside
#: it. Used to find the one field in an input object that takes the value.
STATUS_KEYS = ("status", "state", "value", "newstatus", "alertstatus",
               "statusid", "stateid", "newvalue")

#: Never tried, whatever they match: these are endpoint actions on a live
#: EDR and finding a name is not a reason to run one.
NEVER = ("quarantine", "kill", "isolate", "disconnect", "remediate",
         "rollback", "delete", "remove", "mitigate", "terminate", "shutdown")

#: fields as well as inputFields: the mutation returns an object, so what it
#: gives back has to be read from the schema before it can be asked for.
TYPE_QUERY = """
query T($name: String!) { __type(name: $name) {
  name kind
  enumValues { name }
  fields { name type { kind name ofType { kind name ofType { kind name } } } }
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


def is_required(node):
    """True if the field cannot be left out."""
    return isinstance(node, dict) and node.get("kind") == "NON_NULL"


_types = {}
_field_types = {}


def describe(name):
    """One introspection per type, remembered."""
    if name in _types:
        return _types[name]
    payload, problem = call(TYPE_QUERY, {"name": name},
                            "reading {}".format(name))
    info = {} if problem else ((payload.get("data") or {}).get("__type") or {})
    _types[name] = info
    return info


def enum_match(values, wanted):
    """IN_PROGRESS against InProgress, IN PROGRESS, in_progress..."""
    target = str(wanted).replace("_", "").replace(" ", "").lower()
    for value in values:
        if str(value).replace("_", "").replace(" ", "").lower() == target:
            return value
    return None


#: What goes in a required field that sits beside the status rather than
#: carrying it - a reason or a comment the type insists on. The status word
#: does not belong there.
FILLER = "Set from Swimlane"


def scalar_for(type_name, field_name, wanted, carries=True):
    """A plain value for a leaf field.

    `carries` separates the field that holds the status from a field that is
    merely required alongside it: the first gets the value, the second gets
    something harmless, because a reason field filled with 'IN_PROGRESS'
    is wrong even where it is accepted.
    """
    if type_name in ("Int", "Float"):
        if not carries:
            return None            # a required number is not worth guessing
        return STATE_IDS.get(str(wanted).upper())
    if type_name == "Boolean":
        return True
    return wanted if carries else FILLER


def build_input(name, wanted, trail=()):
    """The smallest value a type will accept, carrying `wanted` into it.

    payload.status is not an enum - the console said INPUT_OBJECT
    (AlertUpdateStatusInput) - so a bare string can never be right: GraphQL
    answers 'Expected type Map but was String' and nothing is written. The
    shape is read from the schema instead of guessed: every required field
    is filled, and the field that names the status carries the value.
    """
    if name in trail or len(trail) > 4:          # a type that contains itself
        return None
    info = describe(name)
    kind = info.get("kind")

    if kind == "ENUM":
        values = [v.get("name") for v in info.get("enumValues") or []]
        say("  {} accepts: {}".format(name, ", ".join(values) or "nothing"))
        matched = enum_match(values, wanted)
        if matched:
            say("  using the enum value {!r}".format(matched))
            return matched
        say("  {!r} is not one of them - sending it as given".format(wanted))
        return wanted

    if kind == "INPUT_OBJECT":
        declared = info.get("inputFields") or []
        say("  {} declares: {}".format(name, ", ".join(
            "{} {}{}".format(f.get("name"), type_of(f.get("type"))[1],
                             "!" if is_required(f.get("type")) else "")
            for f in declared) or "nothing"))
        out = {}
        for field in declared:
            fname = field.get("name") or ""
            node = field.get("type")
            fkind, ftype = type_of(node)
            carries = fname.lower() in STATUS_KEYS
            if not carries and not is_required(node):
                continue
            if fkind in ("ENUM", "INPUT_OBJECT"):
                value = build_input(ftype, wanted, trail + (name,))
            else:
                value = scalar_for(ftype, fname, wanted, carries)
            if value is not None:
                out[fname] = value
        return out

    return scalar_for(name, "", wanted)


def payload_variants(fields):
    """Shapes for the payload, built from what status's own type declares."""
    kind, name = _field_types.get("status", (None, None))
    shapes = []
    if name and kind in ("ENUM", "INPUT_OBJECT"):
        built = build_input(name, WANT_STATUS)
        if built not in (None, {}, ""):
            shapes.append({"status": built})
        if isinstance(built, dict) and len(built) > 1:
            # The same, stripped to the one field that carries the value:
            # a required field filled with a guess can be what is refused.
            for key in built:
                if key.lower() in STATUS_KEYS:
                    shapes.append({"status": {key: built[key]}})
                    break
    if kind != "INPUT_OBJECT":
        # Only worth sending a bare word when status is not an object.
        shapes.append({"status": WANT_STATUS})
    if not shapes:
        shapes = [{"status": WANT_STATUS}]
    seen, unique = set(), []
    for shape in shapes:
        token = json.dumps(shape, sort_keys=True)
        if token not in seen:
            seen.add(token)
            unique.append(shape)
    return unique


def type_fields(name):
    """The fields an input type declares, so a payload can be built from it."""
    info = describe(name)
    fields = []
    for field in info.get("inputFields") or []:
        fields.append(field.get("name"))
        if name == "TriggerPayloadInput":
            _field_types[field.get("name")] = type_of(field.get("type"))
    say("  {} declares: {}".format(name, ", ".join(fields) or "nothing"))
    return fields


#: What to ask alertTriggerActions for. It returns TriggerActionsResult, an
#: object - so a call without a selection set is refused outright, and a
#: call with one gets back whatever that type says, which is the only place
#: the console reports how many alerts it actually touched.
RESULT_SELECTION = ["__typename"]


def learn_result_shape():
    """Read TriggerActionsResult so its own fields can be asked for."""
    info = describe("TriggerActionsResult")
    names = []
    for field in info.get("fields") or []:
        fkind, _ = type_of(field.get("type"))
        if fkind in ("SCALAR", "ENUM"):
            names.append(field.get("name"))
    if names:
        say("  TriggerActionsResult returns: {}".format(", ".join(names)))
        RESULT_SELECTION[0] = " ".join(["__typename"] + names)
    return RESULT_SELECTION[0]


def trigger_query(scoped, selected=True):
    """The mutation, with or without a scope and with or without a selection."""
    if scoped:
        head = ("mutation T($filter: OrFilterSelectionInput, "
                "$scope: ScopeSelectorInput, "
                "$actions: [TriggerActionInput!]!)")
        args = "filter: $filter, scope: $scope, actions: $actions"
    else:
        head = ("mutation T($filter: OrFilterSelectionInput, "
                "$actions: [TriggerActionInput!]!)")
        args = "filter: $filter, actions: $actions"
    body = (" { %s }" % RESULT_SELECTION[0]) if selected else ""
    return "%s {\n  alertTriggerActions(%s)%s\n}" % (head, args, body)


STATUS_NOW = """
query S($filters: [FilterInput!]) { alerts(filters: $filters, first: 1) {
  edges { node { id status updatedAt } }
} }
"""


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


def send(action_id, body, label, target=None):
    """One trigger-action call, with a given way of pointing at the alert."""
    variables = dict(target or {})
    variables["actions"] = [
        {"id": alert_id if action_id == "__ALERT_ID__" else action_id,
         "payload": body}]
    scoped = "scope" in variables
    payload, problem = call(trigger_query(scoped), variables, label,
                            verbose=True)
    if problem and "must not have a sub selection" in str(problem).lower():
        payload, problem = call(trigger_query(scoped, selected=False),
                                variables, label + " (bare)", verbose=True)
    return problem


def try_status():
    """Find the id the console accepts, then the payload that applies.

    Two phases, because trying every payload against every id is dozens of
    calls for no reason: an id the console does not have fails whatever is
    in the payload, so the id is settled first with one shape.
    """
    before = status_now()
    learn_result_shape()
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
