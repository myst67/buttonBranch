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
#: The console settled this: an id it does not know fails to deserialise -
#:
#:   Value: [{id=01a2256f-..., payload={status={value=IN_PROGRESS}}}] could
#:   not be parsed into an instance of java.util.List<...TriggerAction>
#:
#: - which is Jackson refusing to pick a subclass, so the id selects the
#: action class. The alert id and the bare word 'status' both failed that
#: way. 'S1/alert/updateStatus' parsed and ran, so it is a real action and
#: goes first.
STATUS_IDS = (
    "S1/alert/updateStatus",
    "S1/alert/status", "S1/alert/setStatus", "updateStatus",
)

#: The members of TriggerActionsResult that mean the console took it.
#: ActionsTriggered is what a working call returns; TriggerActionsScheduled
#: carries a bulkActionTriggerId and an executionId, which is the console
#: saying it has queued the work rather than done it.
TRIGGERED = ("ActionsTriggered", "TriggerActionsScheduled",
             "TriggerActionsSuccess")

#: How long to keep reading the status after the console accepts the action.
#:
#: These are bulk actions and they are asynchronous. The run that finally
#: got ActionsTriggered read the status back a tenth of a second later and
#: saw NEW - which is not the action failing, it is the action not having
#: happened yet.
APPLY_WAIT = float(_input("apply_wait", 10))
APPLY_POLL = 1.5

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
         "rollback", "delete", "remove", "mitigate", "terminate", "shutdown",
         "blocklist", "exclusion", "network")

#: possibleTypes as well as fields: alertTriggerActions returns a union, so
#: a plain selection reaches none of its members and __typename is all that
#: comes back - which is how a run ends knowing only 'TriggerActionsError'
#: and not what the error said.
TYPE_QUERY = """
query T($name: String!) { __type(name: $name) {
  name kind
  enumValues { name }
  possibleTypes { name }
  fields { name type { kind name ofType { kind name ofType { kind name } } } }
  inputFields { name type { kind name ofType { kind name ofType { kind name } } } }
} }
"""

#: What alertTriggerActions itself takes. An argument the console declares
#: NonNull and the call leaves out is refused, and the refusal names the
#: argument rather than the problem - so they are read instead of assumed.
MUTATION_ARGS = """
query M { __schema { mutationType { fields { name args {
  name type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
} } } } }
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


def gql_type(node):
    """The type as it is written in a query: [TriggerActionInput!]!"""
    if not isinstance(node, dict):
        return "String"
    kind = node.get("kind")
    if kind == "NON_NULL":
        return gql_type(node.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + gql_type(node.get("ofType")) + "]"
    return node.get("name") or "String"


_types = {}
_field_types = {}

#: argument name -> (type node, required)
ARGS = {}


def describe(name):
    """One introspection per type, remembered."""
    if name in _types:
        return _types[name]
    payload, problem = call(TYPE_QUERY, {"name": name},
                            "reading {}".format(name))
    info = {} if problem else ((payload.get("data") or {}).get("__type") or {})
    _types[name] = info
    return info


def enum_values(name):
    """A type's own spellings."""
    return [v.get("name") for v in describe(name).get("enumValues") or []]


def enum_match(values, wanted):
    """IN_PROGRESS against InProgress, IN PROGRESS, in_progress..."""
    target = str(wanted).replace("_", "").replace(" ", "").lower()
    for value in values:
        if str(value).replace("_", "").replace(" ", "").lower() == target:
            return value
    return None


def enum_default(name, prefer=()):
    """Something valid for an enum argument nobody asked about."""
    values = enum_values(name)
    if not values:
        return None
    for want in prefer:
        for value in values:
            if want in str(value).lower():
                return value
    return values[0]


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

    payload.status is not an enum but an input object - this console calls
    it AlertUpdate_StatusInput and it declares `value Status!` - so a bare
    string is refused before anything is written. The shape is read from the
    schema instead of guessed.
    """
    if name in trail or len(trail) > 4:          # a type that contains itself
        return None
    info = describe(name)
    kind = info.get("kind")

    if kind == "ENUM":
        values = enum_values(name)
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


#: What to ask alertTriggerActions for.
RESULT_SELECTION = ["__typename"]


def scalars_of(name):
    """A type's own scalar fields, for a selection set."""
    out = []
    for field in describe(name).get("fields") or []:
        kind, _ = type_of(field.get("type"))
        if kind in ("SCALAR", "ENUM"):
            out.append(field.get("name"))
    return out


def learn_result_shape():
    """Read TriggerActionsResult, members and all.

    It is a union: the run that returned 'TriggerActionsError' said only
    that, because __typename is the whole of what a selection without
    fragments can reach. The members carry the message.
    """
    info = describe("TriggerActionsResult")
    parts = ["__typename"] + scalars_of("TriggerActionsResult")
    for member in info.get("possibleTypes") or []:
        name = member.get("name")
        inner = []
        for field in describe(name).get("fields") or []:
            kind, ftype = type_of(field.get("type"))
            if kind in ("SCALAR", "ENUM"):
                inner.append(field.get("name"))
            elif kind in ("OBJECT", "INTERFACE"):
                nested = scalars_of(ftype)
                if nested:
                    inner.append("{} {{ {} }}".format(field.get("name"),
                                                      " ".join(nested)))
        if inner:
            say("  {} carries: {}".format(name, ", ".join(inner)))
            parts.append("... on {} {{ {} }}".format(name, " ".join(inner)))
    RESULT_SELECTION[0] = " ".join(parts)
    return RESULT_SELECTION[0]


def learn_mutation_args():
    """What alertTriggerActions declares, so the call can satisfy it."""
    payload, problem = call(MUTATION_ARGS, {}, "reading alertTriggerActions")
    if problem:
        return
    fields = ((((payload.get("data") or {}).get("__schema") or {})
               .get("mutationType") or {}).get("fields") or [])
    for field in fields:
        if field.get("name") != "alertTriggerActions":
            continue
        for arg in field.get("args") or []:
            ARGS[arg.get("name")] = (arg.get("type"),
                                     is_required(arg.get("type")))
        say("  alertTriggerActions takes: {}".format(", ".join(
            "{}: {}".format(n, gql_type(t[0])) for n, t in ARGS.items())))
        return


def trigger_query(names, selected=True):
    """The mutation, written from the arguments actually being sent."""
    decls, args = [], []
    for name in names:
        node = ARGS.get(name, (None, False))[0]
        decls.append("${}: {}".format(name, gql_type(node) if node else
                                      ("[TriggerActionInput!]!"
                                       if name == "actions" else "String")))
        args.append("{}: ${}".format(name, name))
    body = (" { %s }" % RESULT_SELECTION[0]) if selected else ""
    return "mutation T({}) {{\n  alertTriggerActions({}){}\n}}".format(
        ", ".join(decls), ", ".join(args), body)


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


# ----------------------------------------------------------------------
# The raw record
#
# The console's Raw data tab is a different document from the unified
# alert: an OCSF record, snake_case, with state and state_id where the
# alert has status. Which of the two moves when an action runs is the
# question, so both are read, before and after, and neither is taken on
# trust.
# ----------------------------------------------------------------------

#: Field names that hold the raw record, likeliest first.
RAW_FIELDS = ("rawData", "rawJson", "raw", "ocsf", "ocsfEvidence", "evidence")

#: Root queries shaped like "one alert by id", tried before anything else.
SINGLE_ALERT_QUERIES = ("alert", "unifiedAlert", "alertById", "getAlert")

#: Keys worth reporting wherever they appear in that record.
STATE_KEYS = ("state", "state_id", "status", "status_id", "status_detail",
              "analyst_verdict", "verdict")

ROOT_QUERY = """
query Q { __type(name: "Query") { fields {
  name
  args { name type { kind name ofType { kind name ofType { kind name } } } }
  type { kind name ofType { kind name ofType { kind name } } }
} } }
"""

_RAW_PLAN = [None]           # None = not looked, False = none to be had


def raw_selection(type_name, depth=3, trail=()):
    """A selection for an object-shaped raw field, scalars first."""
    if depth <= 0 or not type_name or type_name in trail:
        return ""
    parts = []
    for field in describe(type_name).get("fields") or []:
        kind, ftype = type_of(field.get("type"))
        if kind in ("SCALAR", "ENUM"):
            parts.append(field.get("name"))
        elif kind in ("OBJECT", "INTERFACE") and depth > 1:
            inner = raw_selection(ftype, depth - 1, trail + (type_name,))
            if inner:
                parts.append("{} {{ {} }}".format(field.get("name"), inner))
        if len(parts) > 60:
            break
    return " ".join(parts)


def raw_plan():
    """How this console serves the raw record, read from the schema."""
    if _RAW_PLAN[0] is not None:
        return _RAW_PLAN[0] or None
    _RAW_PLAN[0] = False
    payload, problem = call(ROOT_QUERY, {}, "reading the root queries")
    if problem:
        return None
    roots = ((payload.get("data") or {}).get("__type") or {}).get("fields") or []

    def id_argument(field):
        """The one required id-shaped argument, if that is all it takes."""
        needed = [a for a in field.get("args") or []
                  if (a.get("type") or {}).get("kind") == "NON_NULL"]
        if len(needed) != 1:
            return None
        arg = needed[0]
        kind, name = type_of(arg.get("type"))
        if kind != "SCALAR" or "id" not in (arg.get("name") or "").lower():
            return None
        return arg.get("name"), name or "String"

    ordered = sorted(roots, key=lambda f: (
        SINGLE_ALERT_QUERIES.index(f.get("name"))
        if f.get("name") in SINGLE_ALERT_QUERIES else len(SINGLE_ALERT_QUERIES)))
    for field in ordered:
        argument = id_argument(field)
        if not argument:
            continue
        kind, type_name = type_of(field.get("type"))
        if kind not in ("OBJECT", "INTERFACE") or not type_name:
            continue
        carried = {f.get("name"): f for f in describe(type_name).get("fields") or []}
        for wanted in RAW_FIELDS:
            if wanted not in carried:
                continue
            raw_kind, raw_type = type_of(carried[wanted].get("type"))
            if raw_kind in ("SCALAR", "ENUM"):
                body = wanted
            else:
                inner = raw_selection(raw_type)
                if not inner:
                    continue
                body = "{} {{ {} }}".format(wanted, inner)
            _RAW_PLAN[0] = {"query": field["name"], "arg": argument[0],
                            "argType": argument[1], "field": wanted,
                            "body": body}
            say("raw record: {}({}: ...) {{ {} }}".format(
                field["name"], argument[0], wanted))
            return _RAW_PLAN[0]
    say("raw record: no root query on this console takes an alert id and "
        "returns a raw field, so the Raw data tab cannot be read here")
    return None


def harvest(document, keys, found=None, depth=0):
    """Every value under one of `keys`, wherever it sits in the record."""
    if found is None:
        found = {}
    if depth > 12:
        return found
    if isinstance(document, dict):
        for key, value in document.items():
            if key in keys and not isinstance(value, (dict, list)):
                found.setdefault(key, value)
            harvest(value, keys, found, depth + 1)
    elif isinstance(document, list):
        for item in document:
            harvest(item, keys, found, depth + 1)
    return found


#: The last raw record fetched, kept so the ids in it can be mined without
#: asking the console for it twice.
RAW_DOCUMENT = [None]


def raw_state(label="raw data"):
    """state / state_id and their neighbours, as the Raw data tab has them."""
    plan = raw_plan()
    if not plan:
        return None
    query = ("query R(${arg}: {argType}!) {{ {query}({arg}: ${arg}) "
             "{{ {body} }} }}").format(**plan)
    payload, problem = call(query, {plan["arg"]: alert_id}, "reading " + label)
    if problem:
        return None
    holder = (payload.get("data") or {}).get(plan["query"]) or {}
    record = holder.get(plan["field"]) if isinstance(holder, dict) else None
    if isinstance(record, str):
        try:
            record = json.loads(record)
        except ValueError:
            pass
    RAW_DOCUMENT[0] = record
    found = harvest(record, STATE_KEYS)
    if found:
        say("  {}: {}".format(label, ", ".join(
            "{}={!r}".format(k, v) for k, v in sorted(found.items()))))
    else:
        say("  {}: none of {} appear in the record"
            .format(label, ", ".join(STATE_KEYS)))
    return found


def build_filter():
    """A filter that names this one alert, built from the schema.

    OrFilterSelectionInput declares only `or`, so the alert is named further
    down - and the mutation acting on nothing is indistinguishable from the
    mutation failing, which is what a call with no filter at all looked
    like. The same fieldId / stringEqual shape the alerts query already
    answers to is used, found by walking the type rather than assumed.
    """
    def walk(name, trail=()):
        if not name or name in trail or len(trail) > 4:
            return None
        info = describe(name)
        if info.get("kind") != "INPUT_OBJECT":
            return None
        declared = {f.get("name"): f for f in info.get("inputFields") or []}

        if "fieldId" in declared:
            leaf = {"fieldId": "id"}
            for key in ("stringEqual", "stringIn", "equal", "in"):
                if key not in declared:
                    continue
                kind, ftype = type_of(declared[key].get("type"))
                if kind == "INPUT_OBJECT":
                    inner = [f.get("name") for f in
                             describe(ftype).get("inputFields") or []]
                    if "value" in inner:
                        leaf[key] = {"value": alert_id}
                    elif "values" in inner:
                        leaf[key] = {"values": [alert_id]}
                    else:
                        continue
                else:
                    leaf[key] = alert_id
                return leaf
            return None

        for key in ("or", "and"):
            if key not in declared:
                continue
            _, ftype = type_of(declared[key].get("type"))
            inner = walk(ftype, trail + (name,))
            if inner is not None:
                return {key: [inner]}
        return None

    built = walk("OrFilterSelectionInput")
    if built:
        say("filter for this alert: {}".format(json.dumps(built)))
    else:
        say("no filter shape could be built from OrFilterSelectionInput")
    return built


def build_targets():
    """Ways to point the mutation at this alert, likeliest first."""
    shapes = []
    built = build_filter()
    if built:
        shapes.append({"filter": built})
    # No scope variant. ScopeSelectorInput declares scopeIds and scopeType,
    # but the console refuses both together -
    #   Value: {scopeIds=[...], scopeType=ACCOUNT} could not be parsed into
    #   an instance of ...common.filter.ScopeSelector
    # - and a scope is an account or a site in any case, not an alert. The
    # filter is what names the alert.
    shapes.append({})
    say("ways to target the alert: {}".format(json.dumps(shapes)))
    return shapes


#: What the last trigger call answered. It goes into the task's outputs so
#: that a run can be read from the result alone, without the console log.
LAST_REPLY = [None]


def send(action_id, body, label, target=None):
    """One trigger-action call, with a given way of pointing at the alert."""
    variables = dict(target or {})
    variables["actions"] = [
        {"id": alert_id if action_id == "__ALERT_ID__" else action_id,
         "payload": body}]

    # Anything the console insists on that nobody asked for - viewType and
    # the like. Left out, it refuses the call for the missing argument and
    # says nothing about the action.
    for name, (node, needed) in ARGS.items():
        if not needed or name in variables:
            continue
        kind, tname = type_of(node)
        value = enum_default(tname, ("alert",)) if kind == "ENUM" else None
        if value is not None:
            say("  filling the required {}: {!r}".format(name, value))
            variables[name] = value

    names = [n for n in variables if n in ARGS] or list(variables)
    payload, problem = call(trigger_query(names), variables, label,
                            verbose=True)
    if problem and "must not have a sub selection" in str(problem).lower():
        payload, problem = call(trigger_query(names, selected=False),
                                variables, label + " (bare)", verbose=True)
    if payload:
        LAST_REPLY[0] = (payload.get("data") or {}).get("alertTriggerActions")
    elif problem:
        LAST_REPLY[0] = {"refused": str(problem)[:300]}
    return problem


# ----------------------------------------------------------------------
# Diagnosis
#
# The console answered ActionsTriggered and then wrote nothing: not the
# status, not the raw record, not even updatedAt. So ActionsTriggered does
# not mean the alert was found, and possibly does not mean anything at all.
# These three checks say what it is worth, and none of them can touch a
# real alert.
# ----------------------------------------------------------------------

#: An alert id that cannot exist. Every probe is pointed here, so a call
#: that does turn out to work changes nothing.
NOWHERE = "00000000-0000-0000-0000-000000000000"

#: How long diagnosis may take. It runs only after the action has already
#: failed to do anything, and a probe is about a tenth of a second.
DIAGNOSE_BUDGET = float(_input("diagnose_budget", 15))


def filter_for(some_id):
    """The working filter shape, pointed at a given id."""
    built = build_filter()
    if not built:
        return None
    text = json.dumps(built).replace(alert_id, some_id)
    return json.loads(text)


def reply_type(problem):
    """What the last call answered, as one short word."""
    if problem:
        return "refused"
    return (LAST_REPLY[0] or {}).get("__typename") or "nothing"


# ----------------------------------------------------------------------
# The REST API
#
# The GraphQL layer answers ActionsTriggered whatever happens: for a real
# alert, for an alert id of all zeros, for every viewType. It reports no
# count and no error, so it cannot say whether the write was refused or
# simply dropped.
#
# The v2.1 REST API answers neither way. It returns {"data": {"affected":
# N}} - an actual number - and a permissions failure comes back as a 401 or
# 403 naming itself. One call there settles what a dozen here could not.
# ----------------------------------------------------------------------

#: A SentinelOne id as the v2.1 REST API spells it: a long run of digits.
#: The unified alert's own id is a UUID, and the REST API answered
#:
#:   filter: ids: 0: Not a valid Identifier.
#:
#: which is a 400, not a 403 - the endpoint is there and the token may call
#: it. It is the identifier that is wrong, so the alert is searched for one
#: of the other shape.
def looks_numeric(value):
    text = str(value).strip()
    return text.isdigit() and 8 <= len(text) <= 24


def harvest_ids(document):
    """Every id-shaped value in the record, with where it was found."""
    out = {}

    def walk(node, path="", depth=0):
        if depth > 12:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                here = "{}.{}".format(path, key)
                if isinstance(value, (dict, list)):
                    walk(value, here, depth + 1)
                elif (key.lower().endswith(("id", "uid"))
                      and value not in (None, "", 0)):
                    out.setdefault(here, value)
        elif isinstance(node, list):
            for index, item in enumerate(node[:20]):
                walk(item, "{}[{}]".format(path, index), depth + 1)

    walk(document)
    return out


def id_candidates():
    """Numeric ids this alert carries, likeliest first."""
    if RAW_DOCUMENT[0] is None:
        raw_state("raw data for ids")
    everything = harvest_ids(RAW_DOCUMENT[0])
    numeric = {path: value for path, value in everything.items()
               if looks_numeric(value)}
    if numeric:
        say("numeric ids on this alert: {}".format(", ".join(
            "{}={}".format(p.lstrip("."), v) for p, v in sorted(numeric.items()))))
    else:
        say("the raw record carries no numeric id; only {}".format(
            ", ".join(sorted(p.lstrip(".") for p in everything)) or "none"))

    # An id named for the alert or the detection comes first.
    def rank(item):
        path = item[0].lower()
        for position, word in enumerate(("alert", "detection", "event",
                                         "finding", "threat")):
            if word in path:
                return position
        return 9

    return [str(value) for _, value in sorted(numeric.items(), key=rank)]


#: Swimlane's wording -> the incidentStatus the REST API takes.
INCIDENT_STATUS = {"NEW": "unresolved", "IN_PROGRESS": "in_progress",
                   "IN PROGRESS": "in_progress", "RESOLVED": "resolved",
                   "CLOSED": "resolved"}

#: The v2.1 collections an alert might live in: where to look one up, and
#: where to set its incident status.
#:
#: cloud-detection accepted every 19-digit id and answered affected 0, so
#: the ids are the right shape and this alert is not one of its records.
#: An EDR detection is a threat, which is a different collection with the
#: same id shape - so the id is resolved with a read before anything is
#: written, rather than firing writes at endpoints and hoping.
REST_COLLECTIONS = (
    ("threats", "/web/api/v2.1/threats",
     "/web/api/v2.1/threats/incident"),
    ("cloud-detection alerts", "/web/api/v2.1/cloud-detection/alerts",
     "/web/api/v2.1/cloud-detection/alerts/incident"),
)

#: Fields worth printing off whatever is found, to confirm it is this alert.
REST_SHOW = ("id", "incidentStatus", "analystVerdict", "createdAt",
             "threatInfo", "alertInfo", "name")


def rest_get(path, params):
    """One read from a v2.1 collection."""
    try:
        response = requests.get(console + path, headers=HEADERS,
                                timeout=TIMEOUT, params=params)
    except requests.RequestException as error:
        return None, str(error)[:160]
    if response.status_code != 200:
        return None, "HTTP {}: {}".format(response.status_code,
                                          (response.text or "")[:160])
    try:
        return (response.json().get("data") or []), None
    except ValueError:
        return None, (response.text or "")[:160]


def rest_once(path, some_id, wanted):
    """One write, with everything it answered."""
    body = {"filter": {"ids": [some_id]},
            "data": {"incidentStatus": wanted}}
    try:
        response = requests.post(console + path, headers=HEADERS,
                                 timeout=TIMEOUT, data=json.dumps(body))
    except requests.RequestException as error:
        say("  could not connect: {}".format(str(error)[:160]))
        return {"path": path, "id": some_id, "error": str(error)[:160]}
    text = (response.text or "")[:300]
    entry = {"path": path, "id": some_id, "http": response.status_code,
             "body": text}
    try:
        entry["affected"] = (response.json().get("data") or {}).get("affected")
    except ValueError:
        pass
    say("  HTTP {} for id {}: {}".format(response.status_code, some_id, text))
    return entry


# ----------------------------------------------------------------------
# Finding the threat
#
# /web/api/v2.1/threats/incident takes a filter, and the filter is not
# limited to ids: it also accepts storylines, content hashes, the computer
# name and date ranges. So the threat can be found by something the alert
# already tells us, which is the way round that works - the alert's own
# UUID is not a threat id and never will be.
# ----------------------------------------------------------------------

#: A /threats filter parameter, and the key names on the alert that feed it.
THREAT_FILTERS = (
    ("storylines", ("storyline",)),
    ("contentHashes", ("sha1", "sha256", "md5", "hash")),
    ("computerName", ("hostname", "computername", "computer_name")),
)

#: How many distinct values to try per filter. The alert repeats a hostname
#: in a dozen places and they are all the same hostname.
PER_FILTER = 3


def values_like(document, words):
    """Values whose key name mentions one of `words`, with where they were."""
    out = []

    def walk(node, path="", depth=0):
        if depth > 12:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                here = "{}.{}".format(path, key)
                if isinstance(value, (dict, list)):
                    walk(value, here, depth + 1)
                elif isinstance(value, (str, int)) and str(value).strip():
                    if any(word in key.lower() for word in words):
                        out.append((here, str(value)))
        elif isinstance(node, list):
            for index, item in enumerate(node[:20]):
                walk(item, "{}[{}]".format(path, index), depth + 1)

    walk(document)
    return out


def threat_lookup():
    """Find this alert's threat by what the alert says about it."""
    if RAW_DOCUMENT[0] is None:
        raw_state("raw data for the lookup")
    document = RAW_DOCUMENT[0]
    if not document:
        return []

    hits = []
    for param, words in THREAT_FILTERS:
        seen = set()
        for where, value in values_like(document, words):
            if value in seen or len(seen) >= PER_FILTER:
                continue
            if time.time() - START > DIAGNOSE_BUDGET + 30:
                return hits
            seen.add(value)
            records, problem = rest_get("/web/api/v2.1/threats",
                                        {param: value, "limit": 5})
            if problem:
                say("  threats?{}={}: {}".format(param, value, problem))
                continue
            if not records:
                say("  threats?{}={} ({}): nothing".format(
                    param, value, where.lstrip(".")))
                continue
            for record in records[:5]:
                info = record.get("threatInfo") or {}
                summary = {
                    "id": record.get("id"),
                    "threatName": info.get("threatName"),
                    "incidentStatus": info.get("incidentStatus"),
                    "createdAt": info.get("createdAt"),
                    "computerName": (record.get("agentRealtimeInfo") or {})
                                    .get("agentComputerName"),
                }
                say("  THREAT via {}={} -> {}".format(
                    param, value, json.dumps(summary, default=str)[:260]))
                hits.append({"found_by": param, "value": value,
                             "from": where.lstrip("."), "threat": summary})
    if not hits:
        say("no threat matches this alert's storyline, hashes or hostname")
    return hits


def rest_resolve():
    """Which collection holds this alert, and under which id.

    A read settles it and changes nothing. affected 0 from a write says the
    same thing but only after the write has been attempted, and it cannot
    tell 'wrong id' from 'wrong collection'.
    """
    found = []
    for candidate in id_candidates()[:8]:
        for label, list_path, write_path in REST_COLLECTIONS:
            if time.time() - START > DIAGNOSE_BUDGET + 25:
                return found
            records, problem = rest_get(list_path, {"ids": candidate})
            if problem:
                say("  {} / {}: {}".format(label, candidate, problem))
                continue
            if not records:
                say("  {} / {}: nothing".format(label, candidate))
                continue
            record = records[0] if isinstance(records, list) else records
            summary = {k: record.get(k) for k in REST_SHOW
                       if isinstance(record, dict) and k in record}
            say("  FOUND in {} as {}: {}".format(
                label, candidate, json.dumps(summary, default=str)[:300]))
            found.append({"collection": label, "id": candidate,
                          "write_path": write_path, "record": summary})
    return found


def rest_attempt():
    """Set the status through REST, against whatever actually holds it."""
    wanted = INCIDENT_STATUS.get(str(WANT_STATUS).upper())
    if not wanted:
        return None
    say("looking this alert up in the v2.1 collections")
    resolved = rest_resolve()
    threats = threat_lookup()
    tried = [{"resolved": resolved, "threats": threats}]

    # A threat found by storyline, hash or hostname is the real target: the
    # alert's UUID is not a threat id, so looking one up by it was never
    # going to work however many collections it was tried against.
    for hit in threats:
        threat_id = (hit.get("threat") or {}).get("id")
        if not threat_id:
            continue
        say("REST /web/api/v2.1/threats/incident -> {!r} for threat {} "
            "(matched by {})".format(wanted, threat_id, hit["found_by"]))
        entry = rest_once("/web/api/v2.1/threats/incident", threat_id, wanted)
        entry["collection"] = "threats"
        entry["matched_by"] = hit["found_by"]
        tried.append(entry)
        if entry.get("affected"):
            say("  the threat's incident status is set.")
            return tried
        if entry.get("http") in (401, 403):
            say("  the token may not set incident status. The role needs "
                "Endpoint Threats View and Update Incident Status.")
            return tried

    if not resolved:
        say("no v2.1 collection holds any of this alert's ids")
        return tried

    for hit in resolved:
        say("REST {} -> incidentStatus {!r} for {}".format(
            hit["write_path"], wanted, hit["id"]))
        entry = rest_once(hit["write_path"], hit["id"], wanted)
        entry["collection"] = hit["collection"]
        tried.append(entry)
        if entry.get("affected"):
            say("  REST changed it, in {} as {}".format(
                hit["collection"], hit["id"]))
            return tried
        if entry.get("http") in (401, 403):
            say("  the token is not allowed to write to {}"
                .format(hit["collection"]))
            return tried
    return tried


def count_selection(type_name):
    """A selection that says how many things a query returned."""
    fields = {f.get("name"): f for f in describe(type_name).get("fields") or []}
    parts = []
    for key in ("totalCount", "total", "count"):
        if key in fields and type_of(fields[key].get("type"))[0] == "SCALAR":
            parts.append(key)
            break
    if "edges" in fields:
        _, edge_type = type_of(fields["edges"].get("type"))
        edge = {f.get("name"): f for f in describe(edge_type).get("fields") or []}
        if "node" in edge:
            _, node_type = type_of(edge["node"].get("type"))
            names = [f.get("name") for f in describe(node_type).get("fields") or []]
            if "id" in names:
                parts.append("edges { node { id } }")
    return " ".join(parts)


def count_in(data):
    """How many records a reply carries, and their ids."""
    ids, totals = [], []

    def walk(node, depth=0):
        if depth > 8:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
        elif isinstance(node, dict):
            for key, value in node.items():
                if key == "id" and isinstance(value, str):
                    ids.append(value)
                elif (key in ("totalCount", "total", "count")
                      and isinstance(value, int)):
                    totals.append(value)
                walk(value, depth + 1)

    walk(data)
    return (totals[0] if totals else None), ids


def filter_probe():
    """Send the mutation's own filter to a query, and count the answer.

    The control showed ActionsTriggered comes back for an alert that cannot
    exist, so nothing so far shows the filter matches anything. Any root
    query taking the same OrFilterSelectionInput can be counted, and a count
    is not an opinion: if our filter returns the alert there, the filter is
    right and the fault is elsewhere; if it returns nothing, the mutation has
    been acting on an empty selection all along.
    """
    payload, problem = call(ROOT_QUERY, {}, "reading the root queries")
    if problem:
        return None
    roots = ((payload.get("data") or {}).get("__type") or {}).get("fields") or []
    results = []

    for field in roots:
        if time.time() - START > DIAGNOSE_BUDGET + 10:
            break
        wanted = None
        for argument in field.get("args") or []:
            if type_of(argument.get("type"))[1] == "OrFilterSelectionInput":
                wanted = argument
                break
        if not wanted:
            continue
        kind, type_name = type_of(field.get("type"))
        if kind not in ("OBJECT", "INTERFACE") or not type_name:
            continue
        inner = count_selection(type_name)
        if not inner:
            continue

        declared = ["$filter: OrFilterSelectionInput"]
        passed = ["{}: $filter".format(wanted.get("name"))]
        variables = {}
        skip = False
        for argument in field.get("args") or []:
            if argument is wanted or not is_required(argument.get("type")):
                continue
            kind, tname = type_of(argument.get("type"))
            value = enum_default(tname, ("alert",)) if kind == "ENUM" else None
            if value is None:
                skip = True                 # a required argument we cannot fill
                break
            variables[argument["name"]] = value
            declared.append("${}: {}".format(argument["name"],
                                             gql_type(argument.get("type"))))
            passed.append("{}: ${}".format(argument["name"], argument["name"]))
        if skip:
            continue

        query = "query F({}) {{ {}({}) {{ {} }} }}".format(
            ", ".join(declared), field["name"], ", ".join(passed), inner)

        for label, some_id in (("our alert", alert_id),
                               ("an impossible alert", NOWHERE)):
            variables["filter"] = filter_for(some_id)
            answer, refused = call(query, variables,
                                   "{} through {}".format(label, field["name"]))
            if refused:
                results.append({"query": field["name"], "for": label,
                                "refused": str(refused)[:200]})
                break
            total, ids = count_in(answer.get("data"))
            matched = alert_id in ids
            say("  {} through {}: total={} ids={} {}".format(
                label, field["name"], total, len(ids),
                "- OURS IS THERE" if matched else ""))
            results.append({"query": field["name"], "for": label,
                            "total": total, "returned": len(ids),
                            "matched_our_alert": matched})
    if not results:
        say("no root query takes OrFilterSelectionInput, so the filter "
            "cannot be checked against a count on this console")
    return results


def control_test(action_id, body):
    """Does the console answer differently for an alert that cannot exist?

    If a filter naming nothing gets the same ActionsTriggered, then the
    reply is not evidence that our alert was found - and the filter has
    never been verified, only accepted.
    """
    nowhere = filter_for(NOWHERE)
    if not nowhere:
        return None
    problem = send(action_id, body, "control: an alert that cannot exist",
                   {"filter": nowhere})
    answer = reply_type(problem)
    say("  control answered {!r}".format(answer))
    return answer


def view_types(action_id, body):
    """Try the viewType the mutation offers but nobody has been sending.

    alertTriggerActions declares viewType: ViewType. It is not required, so
    the call is accepted without it - but what the filter is evaluated
    against may well depend on it, and a filter evaluated against the wrong
    view matches nothing while still being valid.
    """
    if "viewType" not in ARGS:
        return []
    tried = []
    real = filter_for(alert_id)
    for value in enum_values("ViewType"):
        if time.time() - START > DIAGNOSE_BUDGET + 20:
            break
        problem = send(action_id, body, "viewType {}".format(value),
                       {"filter": real, "viewType": value})
        tried.append({"viewType": value, "answered": reply_type(problem)})
    return tried


def known_action_ids(body):
    """Which action names accept a status payload.

    The first version of this probed with an empty payload and reported that
    every name exists, which is wrong and worth saying plainly: an empty
    payload validates against every action, so the probe tested nothing. The
    parse error only appears when the payload carries a field the named
    action does not take - which is why the alert id failed earlier and
    S1/alert/updateStatus did not.

    So the real payload is sent, and the question it answers is the useful
    one: which names accept a status. Every probe is pointed at NOWHERE, so
    a name that turns out to be real cannot touch a real alert.
    """
    nowhere = filter_for(NOWHERE)
    if not nowhere:
        return []
    candidates = []
    ordered = sorted(_field_types or {"status": None},
                     key=lambda f: 0 if f == "status" else 1)
    for field in ordered:
        if any(w in field.lower() for w in NEVER):
            continue
        capital = field[:1].upper() + field[1:]
        for name in ("S1/alert/" + field,
                     "S1/alert/update" + capital,
                     "S1/alert/set" + capital,
                     "S1/alerts/update" + capital):
            if name not in candidates:
                candidates.append(name)

    found = []
    for name in candidates:
        if time.time() - START > DIAGNOSE_BUDGET:
            say("  stopped probing at {} names (diagnose_budget)"
                .format(len(found)))
            break
        if any(w in name.lower() for w in NEVER):
            continue
        problem = send(name, body, "  does {} take a status".format(name),
                       {"filter": nowhere})
        if problem and "could not be parsed" in str(problem):
            continue                       # the console has no such action
        found.append({"id": name, "answered": reply_type(problem)})
        say("  {} EXISTS ({})".format(name, found[-1]["answered"]))
    return found


def diagnose(action_id, body):
    """Everything worth knowing once the action has done nothing."""
    say("the action did nothing. Finding out what the reply was worth.")
    rest = rest_attempt()
    if any((entry.get("affected") or 0) > 0 for entry in rest or []):
        say("re-reading after the REST call")
        report_after = {"status": status_now(),
                        "raw": raw_state("raw data after REST")}
    else:
        report_after = None
    report = {"rest": rest, "after_rest": report_after,
              "filter_counts": filter_probe(),
              "control": control_test(action_id, body),
              "view_types": view_types(action_id, body),
              "status_actions": known_action_ids(body)}
    if report["control"] == "ActionsTriggered":
        say("ActionsTriggered comes back for an alert that cannot exist, so "
            "it does not mean the alert was found.")
    elif report["control"]:
        say("an impossible alert answers {!r} and ours answers "
            "ActionsTriggered, so the filter IS matching our alert."
            .format(report["control"]))
    return report


def try_status():
    """Find the id the console accepts, then the payload that applies."""
    before = status_now()
    raw_before = raw_state("raw data before")
    learn_mutation_args()
    learn_result_shape()
    fields = type_fields("TriggerPayloadInput")
    shapes = payload_variants(fields)
    say("payload shapes to try: {}".format(json.dumps(shapes)))
    targets = build_targets()

    wanted = str(WANT_STATUS).upper()

    def moved(raw):
        """True if the raw record's own state has become what was asked for."""
        for key in ("state", "status"):
            value = (raw or {}).get(key)
            if value and str(value).replace(" ", "_").upper() == wanted:
                return True
        number = STATE_IDS.get(wanted)
        for key in ("state_id", "status_id"):
            if number is not None and (raw or {}).get(key) == number:
                return True
        return False

    def applied(patient=False):
        """Read it all back, giving an accepted action time to run.

        Both documents are read: the unified alert's status and the Raw data
        tab's state. Either one moving is the action having worked - and if
        they disagree, that is worth seeing rather than guessing at.
        """
        deadline = time.time() + (APPLY_WAIT if patient else 0)
        while True:
            after = status_now()
            raw_after[0] = raw_state("raw data now")
            if after and str(after).upper() == wanted:
                return after
            if moved(raw_after[0]):
                say("  the raw record moved but the alert's status did not")
                return (raw_after[0] or {}).get("state") or wanted
            if time.time() >= deadline:
                return None
            say("  not yet - reading again in {:.0f}s".format(APPLY_POLL))
            time.sleep(APPLY_POLL)

    raw_after = [raw_before]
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
        reply = LAST_REPLY[0] or {}
        took_it = reply.get("__typename") in TRIGGERED
        if took_it:
            say("  the console took it: {} - waiting up to {:.0f}s for it "
                "to run".format(reply.get("__typename"), APPLY_WAIT))
        after = applied(patient=took_it)
        if after:
            say("APPLIED: {} / {} / {}".format(
                action_id, json.dumps(shapes[0]), json.dumps(targets[0])))
            return {"action_id": action_id, "payload": shapes[0],
                    "target": targets[0], "status_before": before,
                    "status_after": after, "raw_before": raw_before,
                    "raw_after": raw_after[0]}
        say("  {} accepted, state still {!r}".format(action_id, before))

        if took_it:
            # The console named the alert, took the action and said so.
            # Nothing is learned by pointing the same action somewhere else:
            # either it is still queued, or something on the alert itself is
            # refusing it, and both are answered by looking at the console
            # rather than by sending the call again.
            return {"action_id": None, "accepted_ids": accepted,
                    "status_before": before, "last_reply": reply,
                    "target": targets[0], "payload": shapes[0],
                    "raw_before": raw_before, "raw_after": raw_after[0],
                    "diagnosis": diagnose(action_id, shapes[0])}

        # The id is one the console has. Now the two things that could still
        # be wrong: what the payload says, and what the call is pointed at.
        for target in targets:
            for body in shapes:
                if target is targets[0] and body is shapes[0]:
                    continue
                if send(action_id, body, "    {} / {}".format(
                        json.dumps(body), json.dumps(target)), target):
                    continue
                after = applied(
                    patient=(LAST_REPLY[0] or {}).get("__typename") in TRIGGERED)
                if after:
                    say("APPLIED: {} / {} / {}".format(
                        action_id, json.dumps(body), json.dumps(target)))
                    return {"action_id": action_id, "payload": body,
                            "target": target, "status_before": before,
                            "status_after": after, "raw_before": raw_before,
                            "raw_after": raw_after[0]}
        break      # the id is right; the payload or the target is not

    return {"action_id": None, "accepted_ids": accepted,
            "status_before": before, "last_reply": LAST_REPLY[0],
            "raw_before": raw_before, "raw_after": raw_after[0]}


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
            "last_reply": found.get("last_reply") or LAST_REPLY[0],
            "raw_before": found.get("raw_before"),
            "raw_after": found.get("raw_after"),
            "diagnosis": found.get("diagnosis"),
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
                "the console took the action ({}) but the status still "
                "read {!r} after {:.0f}s - it is queued, or something on the "
                "alert is refusing it".format(
                    (found.get("last_reply") or {}).get("__typename"),
                    found.get("status_before"), APPLY_WAIT)
                if (found.get("last_reply") or {}).get("__typename") in TRIGGERED
                else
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
