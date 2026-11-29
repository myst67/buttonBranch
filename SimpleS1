"""Update one SentinelOne alert - both documented ways, in one run.

Nothing this tenant exposes has moved an alert yet, and the two remaining
candidates fail differently, so both are tried and both are reported.

  1. cloud-detection
     POST <console>/web/api/v2.1/cloud-detection/alerts/incident
     Authorization: ApiToken <token>
     {"filter": {"ids": ["<uid>"]}, "data": {"incidentStatus": "in_progress"}}

     Answers with a count. The id is the alert's uid, the numeric one -
     the UUID earned "Not a valid Identifier" from this endpoint.

  2. the Alert Ingestion API
     POST <ingest url>/v1/alerts
     Authorization: Bearer <token>      not ApiToken
     S1-Scope: <accountId>:<siteId>
     Content-Encoding: gzip
     <gzipped OCSF document>

     activity_id 2 is Update and finding_info.uid says which finding. The
     gateway answers 202 as soon as it takes the request, before Unified
     Alert Management has seen it, and UAM drops a document it dislikes in
     silence - so 202 is not success and the alert is read back.

The alert's state is read before and after, so whichever one works is
visible rather than argued about.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   the console token
  s1_console_url         required   https://usea1-optiv.sentinelone.net
  uid                    preferred  the record's UID field
  alert_id               optional   used to look up the uid and the record
  want_status            optional   in_progress | unresolved | resolved
  analyst_verdict        optional   true_positive | false_positive | ...
  ingest_url             optional   the Ingest URL; the console host is
                                    tried when this is blank
  ingest_token           optional   Bearer token; the console token if left
  s1_scope               optional   accountId:siteId; read off the record
----------------------------------------------------------------------
"""

import gzip
import io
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
    """An input nobody filled in arrives as its placeholder, not as empty."""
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
ingest_token = clean(_input("ingest_token")) or token
ingest_url = (clean(_input("ingest_url")) or console).rstrip("/")

STATUSES = {"NEW": "unresolved", "UNRESOLVED": "unresolved",
            "IN PROGRESS": "in_progress", "IN_PROGRESS": "in_progress",
            "CLOSED": "resolved", "RESOLVED": "resolved"}
STATES = {"unresolved": ("New", 1), "in_progress": ("In Progress", 2),
          "resolved": ("Resolved", 3)}

wanted = clean(_input("want_status") or _input("want_state")) or "in_progress"
wanted = STATUSES.get(wanted.upper(), wanted)

ALERTS = "/web/api/v2.1/cloud-detection/alerts"
GRAPHQL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(token)}

ALERT_Q = """
query A($f: [FilterInput!]) { alerts(filters: $f, first: 1) { edges { node {
  id name status updatedAt
} } } }
"""
RAW_Q = "query R($id: ID!) { alert(id: $id) { rawData } }"


def ask(query, variables, label):
    try:
        response = requests.post(GRAPHQL, headers=HEADERS, timeout=TIMEOUT,
                                 data=json.dumps({"query": query,
                                                  "variables": variables}))
        body = response.json()
    except (requests.RequestException, ValueError) as error:
        say("{}: {}".format(label, str(error)[:160]))
        return None
    if body.get("errors"):
        say("{}: {}".format(label, "; ".join(
            str(e.get("message")) for e in body["errors"])[:200]))
        return None
    return body.get("data")


def look():
    """The alert and its raw record."""
    node, record = {}, {}
    if alert_id:
        data = ask(ALERT_Q, {"f": [{"fieldId": "id",
                                    "stringEqual": {"value": alert_id}}]},
                   "reading the alert") or {}
        edges = ((data.get("alerts") or {}).get("edges") or [])
        node = (edges[0].get("node") or {}) if edges else {}

        data = ask(RAW_Q, {"id": alert_id}, "reading the raw record") or {}
        record = (data.get("alert") or {}).get("rawData")
        if isinstance(record, str):
            try:
                record = json.loads(record)
            except ValueError:
                record = {}
    return node, (record if isinstance(record, dict) else {})


def state_of(node, record):
    return {"state": record.get("state"), "state_id": record.get("state_id"),
            "status": node.get("status"), "updatedAt": node.get("updatedAt")}


# ----------------------------------------------------------------------
# 1. cloud-detection
# ----------------------------------------------------------------------

def cloud_detection():
    """The REST call that answers with a count."""
    url = "{}{}/incident".format(console, ALERTS)
    body = {"filter": {"ids": [uid]}, "data": {"incidentStatus": wanted}}
    say("cloud-detection: POST {}".format(url))
    say("  {}".format(json.dumps(body)))
    try:
        response = requests.post(url, headers=HEADERS, timeout=TIMEOUT,
                                 data=json.dumps(body))
    except requests.RequestException as error:
        say("  could not reach it: {}".format(str(error)[:160]))
        return {"error": str(error)[:160]}
    text = (response.text or "")[:250]
    say("  HTTP {} {}".format(response.status_code, text))
    out = {"http": response.status_code, "body": text}
    try:
        out["affected"] = (response.json().get("data") or {}).get("affected")
    except ValueError:
        pass
    return out


# ----------------------------------------------------------------------
# 2. the Alert Ingestion API
# ----------------------------------------------------------------------

def find_id(document, word):
    """The first id-shaped value whose path mentions `word`."""
    out = []

    def walk(node, path="", depth=0):
        if depth > 10 or out:
            return
        if isinstance(node, list):
            for item in node[:20]:
                walk(item, path, depth + 1)
        elif isinstance(node, dict):
            for key, value in node.items():
                here = "{}.{}".format(path, key).lower()
                if isinstance(value, (dict, list)):
                    walk(value, "{}.{}".format(path, key), depth + 1)
                elif str(value).strip() and word in here and "id" in key.lower():
                    out.append(str(value))
                    return

    walk(document)
    return out[0] if out else None


def ocsf_update(record, name):
    """The alert's own record, marked as an update with the new state."""
    state, state_id = STATES.get(wanted, (wanted, None))
    body = json.loads(json.dumps(record)) if record else {}
    body["activity_id"] = 2
    body["type_uid"] = 9960200102
    body["type_name"] = "S1 Security Alert: Update"
    body["state"] = state
    if state_id is not None:
        body["state_id"] = state_id

    finding = body.setdefault("finding_info", {})
    finding["uid"] = uid
    finding.setdefault("title", name or "Alert {}".format(uid))
    body.setdefault("class_uid", 99602001)
    body.setdefault("class_name", "S1 Security Alert")
    body.setdefault("category_uid", 2)
    metadata = body.setdefault("metadata", {})
    metadata.setdefault("version", "1.1.0")
    metadata.setdefault("extension", {"name": "s1", "uid": "998",
                                      "version": "0.1.0"})
    # The documentation is explicit: the current epoch in milliseconds, not
    # the detection time the record came with.
    now = int(time.time() * 1000)
    body["time"] = now
    metadata["logged_time"] = now
    metadata["modified_time"] = now
    return body


def ingest(record, name):
    """POST /v1/alerts, gzipped, exactly as the documentation shows."""
    scope = clean(_input("s1_scope"))
    if not scope:
        account = find_id(record, "account")
        site = find_id(record, "site")
        scope = "{}:{}".format(account, site) if account and site else account

    headers = {"Authorization": "Bearer {}".format(ingest_token),
               "Content-Type": "application/json",
               "Content-Encoding": "gzip"}
    if scope:
        headers["S1-Scope"] = scope

    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb") as zipped:
        zipped.write(json.dumps(ocsf_update(record, name)).encode("utf-8"))

    url = "{}/v1/alerts".format(ingest_url)
    say("ingest: POST {} (scope {}, {} bytes gzipped)".format(
        url, scope or "none", len(buffer.getvalue())))
    try:
        response = requests.post(url, headers=headers, timeout=TIMEOUT,
                                 data=buffer.getvalue())
    except requests.RequestException as error:
        say("  could not reach it: {}".format(str(error)[:160]))
        say("  the console shows the real Ingest URL - pass it as ingest_url")
        return {"url": url, "scope": scope, "error": str(error)[:160]}
    text = (response.text or "")[:250]
    say("  HTTP {} {}".format(response.status_code, text))
    return {"url": url, "scope": scope, "http": response.status_code,
            "body": text}


def main():
    global uid
    if not token or not console:
        return {"ok": False, "message": "missing sentinelone_api_token or "
                                        "s1_console_url"}

    node, record = look()
    if not uid:
        uid = ((record.get("finding_info") or {}).get("uid")
               or record.get("uid"))
    if not uid:
        return {"ok": False,
                "message": "no uid. Bind the record's UID field to the uid "
                           "input, or alert_id so it can be looked up."}

    before = state_of(node, record)
    say("{!r}: state {!r} ({}), uid {!r}, wanted {!r}".format(
        node.get("name"), before["state"], before["state_id"], uid, wanted))

    result = {"uid": uid, "wanted": wanted, "before": before}
    result["cloud_detection"] = cloud_detection()
    if verdict:
        say("analyst verdict is set separately and is not tried here; the "
            "incident status is the question")
    result["ingest"] = ingest(record, node.get("name"))

    say("waiting 10s, then reading the alert back")
    time.sleep(10)
    node, record = look()
    after = state_of(node, record)
    say("now: state {!r} ({}), updatedAt {}".format(
        after["state"], after["state_id"], after["updatedAt"]))

    result["after"] = after
    result["changed"] = after != before
    result["ok"] = bool(result["changed"])
    if result["changed"]:
        which = ("cloud-detection"
                 if result["cloud_detection"].get("affected")
                 else "the ingest API")
        result["message"] = "the alert changed - {} did it".format(which)
    else:
        result["message"] = (
            "neither worked. cloud-detection: {}; ingest: {}".format(
                result["cloud_detection"].get("affected",
                                              result["cloud_detection"]),
                result["ingest"].get("http", result["ingest"].get("error"))))
    result["seconds"] = round(time.time() - START, 1)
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
