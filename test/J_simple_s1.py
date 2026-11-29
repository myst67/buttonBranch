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


def call(query, variables, label):
    """One POST, with everything that can go wrong named rather than raised."""
    say("{}...".format(label))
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
    return payload, None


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

    say("done - look at the alert's Notes tab for: {!r}".format(note))
    return {"ok": True, "stage": "write", "note": note,
            "seconds": round(time.time() - START, 1),
            "response": payload.get("data"),
            "message": "wrote one field; the connection and the write both work"}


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
