"""
Which SentinelOne mutations actually change an alert, and what they say.

A Swimlane Python task. It asks the console's schema what mutations
exist for an alert, prints each one's signature, and then - only if
asked - attempts them against one named alert and prints the request
and the complete response for each.

The point is evidence. Notes and the timeline update; status, severity
and assignee do not, through both the connector and the REST API. This
produces the raw exchange for each, which is what a vendor ticket
needs.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   credentials
  s1_console_url         required   e.g. https://your-tenant.sentinelone.net
  alert_id               required   the alert to probe

  apply                  optional   "yes" to actually attempt the writes.
                                    Default is to list the schema only -
                                    every attempt below changes a real
                                    alert, so nothing is sent unasked.

  status_value           optional   value for a status mutation
  verdict_value          optional   value for an analyst-verdict mutation
  assignee_value         optional   user id for an assignee mutation
  note_text              optional   text for the note control

  only                   optional   comma-separated mutation names, to
                                    attempt just those
  task_seconds           optional   default 60
----------------------------------------------------------------------
"""

import json
import sys
import threading
import time

import requests

SCRIPT_VERSION = "probe 2026-12-09-f allowed-values"
print("SentinelOne write probe, build {}".format(SCRIPT_VERSION))

#: Seconds the whole run may take, and one call's share of it. The
#: platform kills a task at a limit of its own and keeps the output when
#: it does, so this has to fire first or the evidence never arrives.
TASK_DEADLINE = 60
HTTP_TIMEOUT = 15

#: How much of a response body to print. Enough to hold an errors block
#: with its extensions, which is where the reason usually is.
BODY_CHARS = 4000

#: Print every request and response in full. Off, because the report
#: below is the thing worth reading and the raw exchange buried it.
VERBOSE = False

#: The most recent call, for the tables below:
#: [http code, message, http reason, api error code, milliseconds]
LAST = [None, None, None, None, None]

#: Every call this run made, in order. The HTTP code alone never
#: answers the question - a GraphQL refusal arrives inside a 200 - so
#: both the transport status and the API's own code are kept.
CALLS = []

#: Reason phrases, for when the HTTP library does not hand one over.
REASONS = {200: "OK", 201: "Created", 204: "No Content",
           400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
           404: "Not Found", 405: "Method Not Allowed",
           408: "Request Timeout", 422: "Unprocessable Entity",
           429: "Too Many Requests", 500: "Internal Server Error",
           502: "Bad Gateway", 503: "Service Unavailable",
           504: "Gateway Timeout"}


def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if value in (None, "", []):
        if required:
            raise ValueError(
                "Input '{}' is required but was empty.".format(name))
        return default
    text = str(value).strip()
    # A record-bound input with no record arrives as the control's own
    # placeholder rather than empty.
    if text.lower() in ("text value", "none", "null", ""):
        return default
    return value


api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")
alert_id = str(_input("alert_id", required=True)).strip()
TASK_DEADLINE = int(_input("task_seconds", TASK_DEADLINE))
HTTP_TIMEOUT = max(3, TASK_DEADLINE // 4)

APPLY = str(_input("apply", "") or "").strip().lower().startswith(
    ("y", "t", "1"))
VERBOSE = str(_input("verbose", "") or "").strip().lower().startswith(
    ("y", "t", "1"))
ONLY = {n.strip().lower() for n in
        str(_input("only", "") or "").split(",") if n.strip()}

STATUS_VALUE = _input("status_value", "IN_PROGRESS")
VERDICT_VALUE = _input("verdict_value", "TRUE_POSITIVE")
ASSIGNEE_VALUE = _input("assignee_value")
NOTE_TEXT = _input("note_text", "Swimlane write probe")
TICKET_VALUE = _input("ticket_value")

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}


def shorten(text, limit=BODY_CHARS):
    text = str(text)
    return text if len(text) <= limit else text[:limit] + "  ...(truncated)"


def reason_of(response):
    """The HTTP reason phrase - from the library, or by code."""
    text = str(getattr(response, "reason", "") or "").strip()
    if text:
        return text
    return REASONS.get(getattr(response, "status_code", None), "")


def error_code(errors):
    """The API's own code for a refusal, which is the useful one.

    A GraphQL error carries its machine-readable code under
    extensions.code; some consoles put it under extensions.errorCode or
    name it in the exception. Whichever is there is reported verbatim.
    """
    for error in errors:
        extensions = error.get("extensions") or {}
        for key in ("code", "errorCode", "status", "statusCode"):
            if extensions.get(key):
                return str(extensions[key])[:40]
        exception = extensions.get("exception") or {}
        if isinstance(exception, dict) and exception.get("code"):
            return str(exception["code"])[:40]
        if error.get("errorType"):
            return str(error["errorType"])[:40]
    return "no code given"


def status_line():
    """The last call's status as one readable string, code included."""
    code = LAST[0]
    if code is None:
        return "no reply"
    return "{} {}".format(code, LAST[2] or "").strip()


def finish(label, ok, body):
    """Record the call, then hand post()'s answer back unchanged."""
    CALLS.append([label,
                  LAST[0] if LAST[0] is not None else "-",
                  LAST[2] or "-",
                  LAST[3] or "-",
                  LAST[4] if LAST[4] is not None else "-",
                  "OK" if ok else (LAST[1] or "failed")])
    return ok, body


def post(query, variables, label, show_body=True):
    """One call, with the request and the whole answer printed.

    Returns (ok, body). ok is True only when the console both answered
    200 and returned no errors block - a GraphQL error comes back inside
    a 200, which is exactly how "it looked like it worked" happens.
    """
    if VERBOSE:
        print("")
        print("-" * 68)
        print("  {}".format(label))
        print("-" * 68)
        print("  query     : {}".format(" ".join(query.split())))
        print("  variables : {}".format(json.dumps(variables)))
    LAST[:] = [None, None, None, None, None]
    started = time.time()
    try:
        response = requests.post(
            API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
            data=json.dumps({"query": query, "variables": variables}))
    except Exception as error:
        LAST[1] = "transport failed: {}".format(error)[:200]
        LAST[2] = "no reply"
        LAST[3] = "transport"
        LAST[4] = int((time.time() - started) * 1000)
        if VERBOSE:
            print("  TRANSPORT FAILED: {}".format(error))
        return finish(label, False, {"transport_error": str(error)})

    LAST[0] = response.status_code
    LAST[2] = reason_of(response)
    LAST[4] = int((time.time() - started) * 1000)
    try:
        body = response.json()
    except ValueError:
        LAST[1] = shorten(getattr(response, "text", ""), 300)
        LAST[3] = "not JSON"
        return finish(label, False,
                      {"non_json": str(getattr(response, "text", ""))[:500]})

    if VERBOSE and show_body:
        print("  response  :")
        for line in shorten(json.dumps(body, indent=2)).splitlines():
            print("    " + line)

    errors = body.get("errors") or []
    if errors:
        LAST[1] = "; ".join(str(e.get("message")) for e in errors)[:200]
        LAST[3] = error_code(errors)
        return finish(label, False, body)
    if response.status_code >= 300:
        LAST[1] = "HTTP {} {}".format(response.status_code, LAST[2])
        LAST[3] = str(response.status_code)
        return finish(label, False, body)
    LAST[3] = "none"
    return finish(label, True, body)


def alert_mutations():
    """Every mutation on this schema whose name mentions an alert.

    Asked rather than guessed. A mutation this console does not have is
    the most likely reason a write does nothing, and the names differ
    between versions.
    """
    query = """
    query {
      __schema {
        mutationType {
          fields {
            name
            description
            args {
              name
              type { kind name ofType { kind name ofType { kind name } } }
            }
          }
        }
      }
    }
    """
    ok, body = post(query, {}, "asking the schema what mutations exist",
                    show_body=False)
    if not ok:
        return []
    mutation = (((body.get("data") or {}).get("__schema") or {})
                .get("mutationType") or {})
    found = []
    for field in mutation.get("fields") or []:
        if "alert" not in str(field.get("name", "")).lower():
            continue
        found.append(field)
    return found


def input_fields(name):
    """The fields of one input object, or an empty list."""
    query = """
    query D($name: String!) {
      __type(name: $name) {
        inputFields { name description
          type { kind name ofType { kind name } } }
      }
    }
    """
    ok, body = post(query, {"name": name},
                    "reading {}".format(name), show_body=False)
    if not ok:
        return []
    info = (body.get("data") or {}).get("__type") or {}
    return info.get("inputFields") or []


def enum_values(name):
    """The values an enum accepts, or an empty list."""
    query = """
    query E($name: String!) {
      __type(name: $name) { kind enumValues { name } }
    }
    """
    ok, body = post(query, {"name": name},
                    "reading {}".format(name), show_body=False)
    if not ok:
        return []
    info = (body.get("data") or {}).get("__type") or {}
    if info.get("kind") != "ENUM":
        return []
    return [str(v.get("name")) for v in info.get("enumValues") or []]


def allowed_values(input_name):
    """What the 'value' of one payload input may be set to.

    status is not a string - it is an input object holding an enum, and
    the enum's spelling is the console's, not ours. Asking saves a
    round trip spent being told the word was wrong.
    """
    for field in input_fields(input_name):
        if str(field.get("name")) != "value":
            continue
        inner = type_name(field.get("type"))
        return inner, enum_values(inner)
    return None, []


def describe_type(name, seen, depth=0):
    """What an argument type actually accepts.

    The reason this exists: the console has no updateAlertStatus. It has
    alertTriggerActions(actions: TriggerActionInput), and whatever that
    input holds is the only route to changing anything but a note. A
    list of mutation names stops one step short of the answer.

    Input objects are followed one level into their own fields, because
    the useful part is usually nested - the action is an enum inside an
    input inside the argument.
    """
    if not name or name in seen or depth > 2:
        return
    seen.add(name)
    query = """
    query D($name: String!) {
      __type(name: $name) {
        kind name description
        enumValues { name description }
        inputFields {
          name description
          type { kind name ofType { kind name ofType { kind name } } }
        }
      }
    }
    """
    try:
        response = requests.post(
            API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
            data=json.dumps({"query": query, "variables": {"name": name}}))
        body = response.json()
    except Exception as error:
        print("  {}: could not be read ({})".format(name, str(error)[:100]))
        return
    info = (body.get("data") or {}).get("__type")
    if not info:
        return
    pad = "  " + "    " * depth
    kind = info.get("kind")
    if kind == "ENUM":
        values = [v.get("name") for v in info.get("enumValues") or []]
        print("{}{} (enum): {}".format(pad, name, ", ".join(values) or "none"))
        return
    fields = info.get("inputFields") or []
    if not fields:
        return
    print("{}{} accepts:".format(pad, name))
    nested = []
    for field in fields:
        inner = type_name(field.get("type"))
        print("{}    {}: {}{}".format(
            pad, field.get("name"), inner,
            "   {}".format(str(field["description"])[:90])
            if field.get("description") else ""))
        nested.append(inner)
    for inner in nested:
        describe_type(inner, seen, depth + 1)


def type_name(node):
    """A readable name for a possibly-wrapped GraphQL type."""
    while isinstance(node, dict):
        if node.get("name"):
            return node["name"]
        node = node.get("ofType")
    return "?"


def full_type(node):
    """The type exactly as the schema declares it, wrappers and all.

    TriggerActionInput, [TriggerActionInput!]!, and so on. The wrappers
    are the whole point: this console wants a LIST of actions, and a
    single object is refused with a type mismatch that reads like a
    permissions problem if the declaration is assumed rather than read.
    """
    if not isinstance(node, dict):
        return "?"
    kind = node.get("kind")
    if kind == "NON_NULL":
        return full_type(node.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + full_type(node.get("ofType")) + "]"
    return node.get("name") or "?"


def is_list(node):
    """True when the argument wants a list rather than one object."""
    while isinstance(node, dict):
        kind = node.get("kind")
        if kind == "LIST":
            return True
        if kind == "NON_NULL":
            node = node.get("ofType")
            continue
        return False
    return False


def trigger_parts(field):
    """The alertTriggerActions call, built from this console's schema.

    Returns (query, wants_a_list, arguments_we_are_not_sending). The
    argument names and their types are read, never assumed, so a
    console that renames or re-wraps one is followed rather than
    guessed at.
    """
    args = {str(a.get("name")): a for a in (field.get("args") or [])}
    sending = ("filter", "viewType", "actions")
    decls, passes = [], []
    for name in sending:
        if name not in args:
            continue
        decls.append("${}: {}".format(name, full_type(args[name].get("type"))))
        passes.append("{}: ${}".format(name, name))
    query = ("mutation A({}) {{ alertTriggerActions({}) "
             "{{ __typename }} }}".format(", ".join(decls),
                                          ", ".join(passes)))
    skipped = sorted(n for n in args if n not in sending)
    return query, is_list(args.get("actions", {}).get("type")), skipped


#: The writes worth attempting, as (name, query, variables).
#:
#: Names vary between console versions, so the schema listing above is
#: the authority - these are the shapes seen on this one. A mutation the
#: schema does not have is reported as absent rather than attempted,
#: which is itself the answer.
#: What a case action wants to set, and the key under
#: TriggerPayloadInput that sets it. Nothing here is guessed - the keys
#: come from the schema, and a key the console does not have is
#: reported as unsupported rather than attempted.
WANTED = [
    ("note", "addAlertNote", None),
    ("status", "alertTriggerActions", "status"),
    ("analyst verdict", "alertTriggerActions", "analystVerdict"),
    ("assignee", "alertTriggerActions", "assignUser"),
    ("ticket id", "alertTriggerActions", "ticketId"),
    ("severity", "alertTriggerActions", "severity"),
]

#: The alertTriggerActions call, as the schema declares it. Filled in
#: at run time by trigger_parts(); this is only the fallback for a
#: console that will not describe its own mutation.
TRIGGER = ("mutation A($filter: OrFilterSelectionInput, "
           "$viewType: ViewType, $actions: [TriggerActionInput!]!) "
           "{ alertTriggerActions(filter: $filter, viewType: $viewType, "
           "actions: $actions) { __typename } }")
TRIGGER_WANTS_LIST = [True]

#: field key -> (enum type name, the values it accepts). Empty when the
#: console would not say, in which case the value is sent as given.
ALLOWED = {}


def one_alert_filter():
    """A filter that selects exactly this alert."""
    return {"or": [{"and": [{"fieldId": "id",
                             "stringEqual": {"value": alert_id}}]}]}


def payload_for_field(key):
    """The payload this action wants, or None if nothing to send."""
    if key == "status" and STATUS_VALUE:
        return {"status": {"value": STATUS_VALUE}}
    if key == "analystVerdict" and VERDICT_VALUE:
        return {"analystVerdict": {"value": VERDICT_VALUE}}
    if key == "assignUser" and ASSIGNEE_VALUE:
        return {"assignUser": {"id": ASSIGNEE_VALUE}}
    if key == "ticketId" and TICKET_VALUE:
        return {"ticketId": {"value": TICKET_VALUE}}
    return None


def table(rows, headings):
    widths = [max(len(headings[i]), max((len(str(r[i])) for r in rows),
                                        default=0))
              for i in range(len(headings))]
    line = "  " + "  ".join(h.ljust(widths[i]) for i, h in enumerate(headings))
    print(line)
    print("  " + "  ".join("-" * w for w in widths))
    for row in rows:
        print("  " + "  ".join(str(c).ljust(widths[i])
                               for i, c in enumerate(row)))


def main():
    print("")
    print("alert   : {}".format(alert_id))
    print("mode    : {}".format(
        "ATTEMPTING WRITES - this changes a real alert" if APPLY
        else "reporting only; pass apply=yes to attempt the writes"))

    found = alert_mutations()
    available = {str(f.get("name")) for f in found}
    by_name = {str(f.get("name")): f for f in found}

    # How this console declares the call we are about to make.
    trigger_query, skipped_args = TRIGGER, []
    if "alertTriggerActions" in by_name:
        trigger_query, wants_list, skipped_args = trigger_parts(
            by_name["alertTriggerActions"])
        TRIGGER_WANTS_LIST[0] = wants_list

    # What alertTriggerActions can carry. This is the list that answers
    # the question, and it is read from the console rather than assumed.
    payload_keys, payload_doc, payload_doc_type = set(), {}, {}
    if "alertTriggerActions" in available:
        info = input_fields("TriggerPayloadInput")
        for field in info:
            name = str(field.get("name"))
            payload_keys.add(name)
            payload_doc[name] = str(field.get("description") or "")[:48]
            payload_doc_type[name] = type_name(field.get("type"))

    # The two we send a word for. Their spelling belongs to the
    # console, so it is read rather than assumed.
    for key in ("status", "analystVerdict"):
        if key in payload_keys:
            inner = payload_doc_type.get(key)
            if inner:
                ALLOWED[key] = allowed_values(inner)

    print("")
    print("=" * 70)
    print("  WHAT THIS CONSOLE CAN CHANGE ON AN ALERT")
    print("=" * 70)
    rows, doable = [], {}
    for label, mutation, key in WANTED:
        if mutation not in available:
            rows.append([label, mutation, "NO", "no such mutation"])
            continue
        if key is None:
            rows.append([label, mutation, "yes", payload_doc.get(key, "")])
            doable[label] = (mutation, key)
            continue
        if key in payload_keys:
            rows.append([label, "{}.{}".format(mutation, key), "yes",
                         payload_doc.get(key, "")])
            doable[label] = (mutation, key)
        else:
            rows.append([label, "{}.{}".format(mutation, key), "NO",
                         "not in TriggerPayloadInput"])
    table(rows, ["field", "how", "supported", "note"])
    if ALLOWED:
        print("")
        print("  the values this console accepts:")
        for key in sorted(ALLOWED):
            inner, values = ALLOWED[key]
            print("    {:<16} {}".format(
                key, ", ".join(values) if values
                else "{} - console would not list them".format(inner)))

    if payload_keys:
        print("")
        print("  everything TriggerPayloadInput accepts:")
        for key in sorted(payload_keys):
            print("    {:<22} {}".format(key, payload_doc.get(key, "")))

    # ---- the attempts ------------------------------------------------
    results, statuses, rows, sent = {}, {}, [], {}
    print("")
    print("=" * 70)
    print("  ATTEMPTS")
    print("=" * 70)
    if "alertTriggerActions" in available:
        print("  the call, as this console declares it:")
        print("    {}".format(trigger_query))
        print("    actions takes {}".format(
            "a LIST of actions" if TRIGGER_WANTS_LIST[0]
            else "one action object"))
        if skipped_args:
            print("    arguments not being sent: {}".format(
                ", ".join(skipped_args)))
        print("")
    for label, mutation, key in WANTED:
        if label not in doable:
            results[label] = "unsupported"
            rows.append([label, "-", "-", "-", "-",
                         "not supported by this console"])
            continue
        if ONLY and label.lower() not in ONLY:
            continue
        if key is None:
            query = ("mutation P($alertId: ID!, $text: String!, "
                     "$plainText: String) { addAlertNote(alertId: $alertId, "
                     "text: $text, plainText: $plainText) { __typename } }")
            variables = {"alertId": alert_id, "text": NOTE_TEXT,
                         "plainText": NOTE_TEXT}
        else:
            inner, values = ALLOWED.get(key, (None, []))
            given = {"status": STATUS_VALUE,
                     "analystVerdict": VERDICT_VALUE}.get(key)
            if values and given and str(given) not in values:
                results[label] = "not an allowed value"
                rows.append([label, mutation, "-", "-", "-",
                             "{!r} is not one of: {}".format(
                                 str(given), ", ".join(values))])
                continue
            payload = payload_for_field(key)
            if payload is None:
                results[label] = "no value given"
                rows.append([label, mutation, "-", "-", "-",
                             "supported; give it a value to try"])
                continue
            query = trigger_query
            action = {"payload": payload}
            variables = {"filter": one_alert_filter(), "viewType": "ALL",
                         "actions": [action] if TRIGGER_WANTS_LIST[0]
                         else action}
        if not APPLY:
            results[label] = "not attempted"
            rows.append([label, mutation, "-", "-", "-",
                         "apply=yes to send"])
            continue
        sent[label] = variables
        ok, _ = post(query, variables, "{} via {}".format(label, mutation))
        results[label] = "accepted" if ok else "refused"
        statuses[label] = {"http_status": LAST[0],
                           "http_reason": LAST[2],
                           "api_code": LAST[3],
                           "ms": LAST[4],
                           "message": LAST[1]}
        rows.append([label, mutation, LAST[0] if LAST[0] is not None else "-",
                     LAST[2] or "-", LAST[3] or "-",
                     "ACCEPTED" if ok else "REFUSED: {}".format(LAST[1])])
    table(rows, ["field", "mutation", "HTTP", "http status", "api code",
                 "result"])

    if sent:
        print("")
        print("  exactly what was sent, per field:")
        for label in sorted(sent):
            print("    {}:".format(label))
            print("      {}".format(json.dumps(sent[label], sort_keys=True)))

    # ---- every call, with its status -------------------------------
    if CALLS:
        print("")
        print("=" * 70)
        print("  API RESPONSE STATUS - EVERY CALL THIS RUN MADE")
        print("=" * 70)
        table(CALLS, ["call", "HTTP", "http status", "api code", "ms",
                      "outcome"])
        print("")
        print("  HTTP is the transport code; api code is what the console "
              "itself called the outcome.")
        print("  A refusal arrives inside a 200, so 200 with an api code "
              "that is not 'none' is a refusal.")

    if APPLY:
        print("")
        print("  'accepted' means HTTP 2xx and no errors block. Open the "
              "alert and confirm which of these actually changed - a 200")
        print("  with no errors block is not the same as a field that moved.")
    else:
        print("")
        print("  nothing was sent. Pass apply=yes to attempt them.")

    return {"alert_id": alert_id,
            "applied": APPLY,
            "supported": sorted(doable),
            "unsupported": sorted(k for k, v in results.items()
                                  if v == "unsupported"),
            "trigger_payload_accepts": sorted(payload_keys),
            "results": results,
            "response_status": statuses,
            "sent": sent,
            "trigger_query": trigger_query,
            "allowed_values": {k: v[1] for k, v in ALLOWED.items()},
            "calls": [{"call": c[0], "http_status": c[1],
                       "http_reason": c[2], "api_code": c[3],
                       "ms": c[4], "outcome": c[5]} for c in CALLS],
            "message": "{} of {} field(s) can be changed through this API"
                       .format(len(doable), len(WANTED))}


def run_with_deadline():
    """main(), but it always comes back."""
    box = {}

    def work():
        try:
            box["result"] = main()
        except Exception as error:
            import traceback
            traceback.print_exc()
            box["result"] = {"ok": False, "message": str(error)[:300]}

    worker = threading.Thread(target=work)
    worker.daemon = True
    worker.start()
    worker.join(TASK_DEADLINE)
    if worker.is_alive():
        message = "gave up after {}s".format(TASK_DEADLINE)
        print(message)
        try:
            sys.stdout.flush()
        except Exception:
            pass
        return {"ok": False, "timed_out": True, "message": message}
    return box.get("result") or {"ok": False, "message": "no result"}


result = run_with_deadline()
try:
    sw_outputs
except NameError:
    print("RESULT: {}".format(json.dumps(result, default=str)))
else:
    if isinstance(sw_outputs, dict):
        sw_outputs.update(result)
    elif isinstance(sw_outputs, list):
        sw_outputs.append(result)
