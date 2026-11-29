"""Update one SentinelOne alert's incident status.

This alert is a STAR cloud detection - Detection Product STAR, attack
surface IDENTITY, data source Microsoft 365 - not an EDR threat. That is
why /threats/incident answered affected 0 with no error: the call was
right and the record is not in that collection. Cloud detections have
their own:

  POST <console>/web/api/v2.1/cloud-detection/alerts/incident
  Authorization: ApiToken <token>
  {"filter": {"ids": ["<uid>"]},
   "data": {"incidentStatus": "in_progress"}}

The id is the alert's uid - the numeric one, 2623080953075730618, not the
unified alert's UUID. Sending the UUID earlier got "Not a valid
Identifier", which was the endpoint being right and the id being wrong.

Nothing here needs the Ingest URL, a Bearer token or a gzipped document.
It is the console, the token already bound, and one POST.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   the console token
  s1_console_url         required   https://usea1-optiv.sentinelone.net
  uid                    preferred  the record's UID field
  alert_id               optional   used to look the uid up if uid is blank
  want_status            optional   in_progress | unresolved | resolved
  analyst_verdict        optional   true_positive | false_positive |
                                    suspicious | undefined
----------------------------------------------------------------------
"""

import json
import sys
import time

import requests

START = time.time()
TIMEOUT = 20


def say(text):
    print("[{:>5.1f}s] {}".format(time.time() - START, text))
    try:
        sys.stdout.flush()
    except Exception:
        pass


def _input(name, default=None):
    value = sw_context.inputs.get(name, default)
    return default if value in (None, "", []) else value


def clean(value):
    """An input Swimlane never filled in arrives as its placeholder."""
    text = str(value or "").strip()
    if text.lower() in ("text value", "first item, second item", "none",
                        "null", ""):
        return None
    return text


token = _input("sentinelone_api_token")
console = str(_input("s1_console_url", "")).rstrip("/")
uid = clean(_input("uid"))
alert_id = clean(_input("alert_id"))
verdict = clean(_input("analyst_verdict"))

#: unresolved, in_progress, resolved - the words, never the numbers. The
#: console answered '"2" is not a valid choice' to the number.
STATUSES = {"NEW": "unresolved", "UNRESOLVED": "unresolved",
            "IN PROGRESS": "in_progress", "IN_PROGRESS": "in_progress",
            "CLOSED": "resolved", "RESOLVED": "resolved"}
wanted = clean(_input("want_status") or _input("want_state")) or "in_progress"
wanted = STATUSES.get(wanted.upper(), wanted)

ALERTS = "/web/api/v2.1/cloud-detection/alerts"
GRAPHQL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(token)}

RAW = "query R($id: ID!) { alert(id: $id) { rawData } }"


def uid_from_alert():
    """The uid, if only the UUID was passed."""
    if not alert_id:
        return None
    say("looking the uid up from alert {}".format(alert_id))
    try:
        response = requests.post(
            GRAPHQL, headers=HEADERS, timeout=TIMEOUT,
            data=json.dumps({"query": RAW, "variables": {"id": alert_id}}))
        body = response.json()
    except (requests.RequestException, ValueError) as error:
        say("  could not read it: {}".format(str(error)[:160]))
        return None
    if body.get("errors"):
        say("  {}".format("; ".join(str(e.get("message"))
                                    for e in body["errors"])[:200]))
        return None
    record = ((body.get("data") or {}).get("alert") or {}).get("rawData")
    if isinstance(record, str):
        try:
            record = json.loads(record)
        except ValueError:
            return None
    found = ((record or {}).get("finding_info") or {}).get("uid")
    say("  uid is {!r}".format(found))
    return found


def call(path, data, label):
    """One POST to the alerts collection."""
    url = console + path
    body = {"filter": {"ids": [uid]}, "data": data}
    say("{}: POST {}".format(label, url))
    say("  {}".format(json.dumps(body)))
    try:
        response = requests.post(url, headers=HEADERS, timeout=TIMEOUT,
                                 data=json.dumps(body))
    except requests.RequestException as error:
        say("  could not reach it: {}".format(str(error)[:200]))
        return {"error": str(error)[:200]}
    text = (response.text or "")[:300]
    say("  HTTP {} {}".format(response.status_code, text))
    out = {"http": response.status_code, "body": text}
    try:
        out["affected"] = (response.json().get("data") or {}).get("affected")
    except ValueError:
        pass
    return out


def current():
    """What the alert's incident status is now."""
    try:
        response = requests.get(console + ALERTS, headers=HEADERS,
                                timeout=TIMEOUT, params={"ids": uid})
        records = (response.json().get("data") or [])
    except (requests.RequestException, ValueError) as error:
        say("reading it back: {}".format(str(error)[:160]))
        return None
    if not records:
        say("reading it back: the alerts collection has no {}".format(uid))
        return None
    record = records[0]
    info = record.get("alertInfo") or record
    state = {"incidentStatus": info.get("incidentStatus"),
             "analystVerdict": info.get("analystVerdict"),
             "name": info.get("alertName") or info.get("name")}
    say("  it is {!r} / {!r}".format(state["incidentStatus"],
                                     state["analystVerdict"]))
    return state


def main():
    global uid
    if not token or not console:
        return {"ok": False, "message": "missing sentinelone_api_token or "
                                        "s1_console_url"}
    if not uid:
        uid = uid_from_alert()
    if not uid:
        return {"ok": False,
                "message": "no uid. Bind the record's UID field to the uid "
                           "input - it is the numeric id the alerts API "
                           "takes, not the unified alert's UUID."}

    before = current()
    result = {"uid": uid, "before": before, "wanted": wanted}

    status = call("{}/incident".format(ALERTS),
                  {"incidentStatus": wanted}, "incident status")
    result["incident"] = status

    if verdict:
        result["verdict"] = call("{}/analyst-verdict".format(ALERTS),
                                 {"analystVerdict": verdict}, "analyst verdict")

    after = current()
    result["after"] = after
    result["changed"] = bool(before and after and before != after)
    result["ok"] = bool(status.get("affected"))
    result["seconds"] = round(time.time() - START, 1)
    result["message"] = (
        "incident status set to {!r}".format(wanted)
        if status.get("affected") else
        "affected 0 - the alerts collection has no record under this uid"
        if status.get("http") == 200 else
        "the console refused it: {}".format(status.get("body")
                                            or status.get("error")))
    say(result["message"])
    return result


result = main()
try:
    sw_outputs
except NameError:
    print("RESULT: {}".format(json.dumps(result, default=str)))
else:
    if isinstance(sw_outputs, dict):
        sw_outputs.update(result)
    elif isinstance(sw_outputs, list):
        sw_outputs.append(result)
    else:
        print("RESULT: {}".format(json.dumps(result, default=str)))
