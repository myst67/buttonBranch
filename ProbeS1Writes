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

SCRIPT_VERSION = "probe 2026-12-09-b argument-types"
print("SentinelOne write probe, build {}".format(SCRIPT_VERSION))

#: Seconds the whole run may take, and one call's share of it. The
#: platform kills a task at a limit of its own and keeps the output when
#: it does, so this has to fire first or the evidence never arrives.
TASK_DEADLINE = 60
HTTP_TIMEOUT = 15

#: How much of a response body to print. Enough to hold an errors block
#: with its extensions, which is where the reason usually is.
BODY_CHARS = 4000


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
ONLY = {n.strip().lower() for n in
        str(_input("only", "") or "").split(",") if n.strip()}

STATUS_VALUE = _input("status_value", "IN_PROGRESS")
VERDICT_VALUE = _input("verdict_value", "TRUE_POSITIVE")
ASSIGNEE_VALUE = _input("assignee_value")
NOTE_TEXT = _input("note_text", "Swimlane write probe")

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}


def shorten(text, limit=BODY_CHARS):
    text = str(text)
    return text if len(text) <= limit else text[:limit] + "  ...(truncated)"


def post(query, variables, label, show_body=True):
    """One call, with the request and the whole answer printed.

    Returns (ok, body). ok is True only when the console both answered
    200 and returned no errors block - a GraphQL error comes back inside
    a 200, which is exactly how "it looked like it worked" happens.
    """
    print("")
    print("-" * 68)
    print("  {}".format(label))
    print("-" * 68)
    print("  query     : {}".format(" ".join(query.split())))
    print("  variables : {}".format(json.dumps(variables)))
    try:
        response = requests.post(
            API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
            data=json.dumps({"query": query, "variables": variables}))
    except Exception as error:
        print("  TRANSPORT FAILED: {}".format(error))
        return False, {"transport_error": str(error)}

    print("  HTTP      : {}".format(response.status_code))
    try:
        body = response.json()
    except ValueError:
        print("  body (not JSON):")
        print("    " + shorten(response.text))
        return False, {"non_json": response.text[:500]}

    if show_body:
        print("  response  :")
        for line in shorten(json.dumps(body, indent=2)).splitlines():
            print("    " + line)
    else:
        # The schema's own answer is thousands of lines of every
        # mutation on the console. The listing below is the readable
        # form of the part that matters.
        print("  response  : (schema, summarised below)")

    errors = body.get("errors")
    if errors:
        print("  VERDICT   : REFUSED - {}".format(
            "; ".join(str(e.get("message")) for e in errors)[:300]))
        return False, body
    if response.status_code >= 300:
        print("  VERDICT   : REFUSED - HTTP {}".format(response.status_code))
        return False, body
    print("  VERDICT   : ACCEPTED by the API")
    return True, body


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


#: The writes worth attempting, as (name, query, variables).
#:
#: Names vary between console versions, so the schema listing above is
#: the authority - these are the shapes seen on this one. A mutation the
#: schema does not have is reported as absent rather than attempted,
#: which is itself the answer.
def attempts():
    out = [
        ("addAlertNote",
         "mutation P($alertId: ID!, $text: String!, $plainText: String) "
         "{ addAlertNote(alertId: $alertId, text: $text, "
         "plainText: $plainText) { __typename } }",
         {"alertId": alert_id, "text": NOTE_TEXT, "plainText": NOTE_TEXT}),
    ]
    if STATUS_VALUE:
        out.append((
            "updateAlertStatus",
            "mutation P($alertIds: [ID!]!, $status: AlertStatus!) "
            "{ updateAlertStatus(alertIds: $alertIds, status: $status) "
            "{ __typename } }",
            {"alertIds": [alert_id], "status": STATUS_VALUE}))
    if VERDICT_VALUE:
        out.append((
            "updateAlertAnalystVerdict",
            "mutation P($alertIds: [ID!]!, $analystVerdict: AnalystVerdict!) "
            "{ updateAlertAnalystVerdict(alertIds: $alertIds, "
            "analystVerdict: $analystVerdict) { __typename } }",
            {"alertIds": [alert_id], "analystVerdict": VERDICT_VALUE}))
    if ASSIGNEE_VALUE:
        out.append((
            "assignAlert",
            "mutation P($alertIds: [ID!]!, $userId: ID!) "
            "{ assignAlert(alertIds: $alertIds, userId: $userId) "
            "{ __typename } }",
            {"alertIds": [alert_id], "userId": ASSIGNEE_VALUE}))
    return out


def main():
    print("")
    print("alert    : {}".format(alert_id))
    print("console  : {}".format(API_URL))
    print("mode     : {}".format(
        "ATTEMPTING WRITES - this changes a real alert" if APPLY
        else "listing the schema only; pass apply=yes to attempt the writes"))

    found = alert_mutations()
    available = {str(f.get("name")) for f in found}
    print("")
    print("=" * 68)
    print("  MUTATIONS THIS CONSOLE HAS FOR AN ALERT")
    print("=" * 68)
    if not found:
        print("  none found, or the schema would not answer. If the console "
              "has no mutation for a field, nothing can update it and that "
              "is the whole answer.")
    for field in sorted(found, key=lambda f: str(f.get("name"))):
        args = ", ".join("{}: {}".format(a.get("name"), type_name(a.get("type")))
                         for a in field.get("args") or [])
        print("  {}({})".format(field.get("name"), args))
        if field.get("description"):
            print("      {}".format(str(field["description"])[:160]))

    # And what those arguments accept. A mutation name on its own does
    # not say how to use it, and alertTriggerActions is the only thing
    # here that could change anything but a note.
    if found:
        print("")
        print("=" * 68)
        print("  WHAT THOSE ARGUMENTS ACCEPT")
        print("=" * 68)
        seen = set()
        for field in sorted(found, key=lambda f: str(f.get("name"))):
            for arg in field.get("args") or []:
                describe_type(type_name(arg.get("type")), seen)

    planned = [a for a in attempts()
               if not ONLY or a[0].lower() in ONLY]
    results = {}

    print("")
    print("=" * 68)
    print("  WRITES")
    print("=" * 68)
    for name, query, variables in planned:
        if available and name not in available:
            print("")
            print("  {}: this console has no such mutation. Nothing can be "
                  "sent, so the field it would set cannot be updated this "
                  "way.".format(name))
            results[name] = "absent from the schema"
            continue
        if not APPLY:
            print("")
            print("  {}: would be attempted. Pass apply=yes to send it."
                  .format(name))
            results[name] = "not attempted"
            continue
        ok, body = post(query, variables, name)
        results[name] = "accepted" if ok else "refused"

    print("")
    print("=" * 68)
    print("  SUMMARY")
    print("=" * 68)
    for name in sorted(results):
        print("  {:<28} {}".format(name, results[name]))
    if APPLY:
        print("")
        print("  'accepted' means the API returned no error. It does NOT "
              "mean the alert changed - check the console and say which "
              "of these actually took effect.")

    return {"alert_id": alert_id,
            "applied": APPLY,
            "mutations_available": sorted(available),
            "results": results,
            "message": "probed {} mutation(s)".format(len(results))}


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
