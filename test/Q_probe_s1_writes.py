# -*- coding: utf-8 -*-
"""
Set status, assignee, analyst verdict and a note on one SentinelOne alert.

A Swimlane Python task. It sends one call per field and reports, for
each, exactly what was sent and what the console said back.

A field with no value is skipped, so the same task serves a claim, a
close and a note-only update. Nothing else is read or listed: the
schema questions this script used to ask have been answered and the
answers are below.

What was learned, and why the shapes are what they are:

  - There is no updateAlertStatus on this console. Everything but the
    note goes through alertTriggerActions.
  - Its 'actions' argument is a LIST - [TriggerActionInput!]! - and a
    single object is refused at validation with VariableTypeMismatch,
    which reads like a permissions problem but is not one.
  - status and analystVerdict are enums. The console's own spelling is
    the only one it takes: IN_PROGRESS, not "In Progress".
  - Severity cannot be set through this API at all. It is not in
    TriggerPayloadInput, and no shape makes it appear.
  - A refusal arrives inside an HTTP 200, so the HTTP code alone never
    says whether a write landed. Both halves are reported.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   credentials
  s1_console_url         required   e.g. https://your-tenant.sentinelone.net
  alert_id               required   the alert to update

  status_value           optional   e.g. IN_PROGRESS, RESOLVED
  assignee_value         optional   the user id to assign to
  verdict_value          optional   e.g. TRUE_POSITIVE, FALSE_POSITIVE
  note_text              optional   text for the note

  verbose                optional   "yes" to print each raw exchange
  task_seconds           optional   default 30
----------------------------------------------------------------------
"""

import json
import sys
import threading
import time

import requests

SCRIPT_VERSION = "update 2026-12-10-b show-payload"
print("SentinelOne alert update, build {}".format(SCRIPT_VERSION))

#: Seconds the whole run may take. The platform kills a task at a limit
#: of its own and keeps nothing when it does, so this has to fire first
#: or the report never arrives.
TASK_DEADLINE = 30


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
HTTP_TIMEOUT = max(3, TASK_DEADLINE // 3)

VERBOSE = str(_input("verbose", "") or "").strip().lower().startswith(
    ("y", "t", "1"))

STATUS_VALUE = _input("status_value")
ASSIGNEE_VALUE = _input("assignee_value")
VERDICT_VALUE = _input("verdict_value")
NOTE_TEXT = _input("note_text")

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}

TRIGGER = ("mutation A($filter: OrFilterSelectionInput, $viewType: ViewType, "
           "$actions: [TriggerActionInput!]!) "
           "{ alertTriggerActions(filter: $filter, viewType: $viewType, "
           "actions: $actions) { __typename } }")

ADD_NOTE = ("mutation N($alertId: ID!, $text: String!, $plainText: String) "
            "{ addAlertNote(alertId: $alertId, text: $text, "
            "plainText: $plainText) { __typename } }")


def call(query, variables):
    """One call. Returns (ok, http code, api code, message).

    ok is True only on a 2xx with no errors block - this console
    returns its refusals inside a 200, which is how a write that
    changed nothing came to look as though it had worked.
    """
    if VERBOSE:
        print("  -> {}".format(json.dumps(variables, sort_keys=True)))
    try:
        response = requests.post(
            API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
            data=json.dumps({"query": query, "variables": variables}))
    except Exception as error:
        return False, "-", "no reply", str(error)[:160]

    code = response.status_code
    try:
        body = response.json()
    except ValueError:
        return False, code, "not JSON", str(response.text)[:160]
    if VERBOSE:
        print("  <- {} {}".format(code, json.dumps(body)[:400]))

    errors = body.get("errors") or []
    if errors:
        message = "; ".join(str(e.get("message")) for e in errors)[:160]
        return False, code, error_code(errors), message
    if code >= 300:
        return False, code, str(code), "HTTP {}".format(code)
    return True, code, "-", ""


def error_code(errors):
    """The console's own code for a refusal, where it gives one."""
    for error in errors:
        extensions = error.get("extensions") or {}
        for key in ("code", "errorCode", "status", "statusCode"):
            if extensions.get(key):
                return str(extensions[key])[:32]
    return "error"


#: The shape of assignUser is read once, and only when an assignee is
#: actually being set - the key differs between console versions and a
#: wrong guess costs a round trip.
ASSIGN_KEY = []


def assign_key():
    query = ("query T { __type(name: \"AssignUserInput\") "
             "{ inputFields { name } } }")
    try:
        response = requests.post(
            API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
            data=json.dumps({"query": query, "variables": {}}))
        info = ((response.json().get("data") or {}).get("__type") or {})
        names = {str(f.get("name")) for f in info.get("inputFields") or []}
    except Exception:
        names = set()
    for key in ("id", "userId", "value", "email", "username"):
        if key in names:
            return key
    return "id"


def payload_for(key, value):
    """The payload that sets one field."""
    if key == "assignUser":
        if not ASSIGN_KEY:
            ASSIGN_KEY.append(assign_key())
        return {"assignUser": {ASSIGN_KEY[0]: value}}
    return {key: {"value": value}}


#: field label -> (payload key, the value given). In the order a case
#: action takes them, so the note lands after the change it describes.
FIELDS = [
    ("status", "status", STATUS_VALUE),
    ("assignee", "assignUser", ASSIGNEE_VALUE),
    ("analyst verdict", "analystVerdict", VERDICT_VALUE),
    ("note", None, NOTE_TEXT),
]


def table(rows, headings):
    widths = [max(len(headings[i]), max((len(str(r[i])) for r in rows),
                                        default=0))
              for i in range(len(headings))]
    print("  " + "  ".join(h.ljust(widths[i])
                           for i, h in enumerate(headings)))
    print("  " + "  ".join("-" * w for w in widths))
    for row in rows:
        print("  " + "  ".join(str(c).ljust(widths[i])
                               for i, c in enumerate(row)))


def main():
    print("")
    print("alert : {}".format(alert_id))
    print("")

    rows, results, updated, failed, skipped = [], {}, [], {}, []
    bodies = []
    for label, key, value in FIELDS:
        if value in (None, ""):
            skipped.append(label)
            continue
        value = str(value)
        if key is None:
            query = ADD_NOTE
            variables = {"alertId": alert_id, "text": value,
                         "plainText": value}
        else:
            query = TRIGGER
            variables = {
                "filter": {"or": [{"and": [{"fieldId": "id",
                                            "stringEqual": {
                                                "value": alert_id}}]}]},
                "viewType": "ALL",
                "actions": [{"payload": payload_for(key, value)}]}

        bodies.append([label, {"query": " ".join(query.split()),
                               "variables": variables}])
        ok, code, api_code, message = call(query, variables)
        results[label] = {"sent": value, "payload": bodies[-1][1],
                          "http_status": code,
                          "api_code": api_code, "ok": ok,
                          "message": message}
        if ok:
            updated.append(label)
        else:
            failed[label] = message
        rows.append([label, value[:28], code, api_code,
                     "UPDATED" if ok else "FAILED: {}".format(message)])

    if not rows:
        print("  nothing to do - no value was given for any field.")
        return {"ok": False, "alert_id": alert_id, "updated": [],
                "failed": {}, "skipped": skipped,
                "message": "no values given"}

    table(rows, ["field", "sent", "HTTP", "code", "result"])
    if skipped:
        print("")
        print("  not sent (no value given): {}".format(", ".join(skipped)))

    # The exact body of each request, as it went over the wire. This is
    # what a vendor ticket needs, and what settles an argument about
    # whether a field was ever actually asked for.
    print("")
    print("  REQUEST PAYLOAD SENT")
    for label, body in bodies:
        print("    {}:".format(label))
        print("      {}".format(json.dumps(body, sort_keys=True)))
    print("")
    print("  UPDATED means the console accepted the write. Severity "
          "cannot be set through this API.")

    return {"ok": not failed,
            "alert_id": alert_id,
            "updated": updated,
            "failed": failed,
            "skipped": skipped,
            "results": results,
            "payloads": {label: body for label, body in bodies},
            "message": "{} of {} field(s) updated".format(
                len(updated), len(rows))}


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
