"""Update a unified alert through the Alert Ingestion API.

The console's own documentation describes a path we have not tried, and it
is the only documented way to change an alert that this tenant actually
offers:

  POST https://<ingest url>/v1/alerts
  Authorization: Bearer <token>        (Bearer, not ApiToken)
  S1-Scope: <accountId>:<siteId>
  Content-Encoding: gzip
  <gzipped OCSF document>

The document is an OCSF S1 Security Alert, and activity_id says what to do
with it:

  1  Create   a new finding
  2  Update   an existing one
  3  Close    it

An existing finding is named by finding_info.uid, which is why the External
ID field was pointed at uid. Post the same uid again with activity_id 2 and
Unified Alert Management updates that finding rather than making another.

Two things the documentation is explicit about, and both are handled here:

  - The gateway answers 202 as soon as it accepts the request, before the
    document has reached Unified Alert Management. A 202 is not success.
    UAM silently drops a document whose uid is wrong, so the alert is read
    back afterwards and the state compared.
  - A wrong uid does not fail. It creates a second alert, or nothing. So
    the uid is read off the live alert first and never typed in.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   the console token, for reading back
  s1_console_url         required   https://usea1-optiv.sentinelone.net
  alert_id               required   the alert to update
  ingest_url             optional   the tenant's Ingest URL; derived from
                                    the console host when left out
  ingest_token           optional   Bearer token; the console token if left
  s1_scope               optional   accountId:siteId; read off the alert
  want_state             optional   In Progress
  activity               optional   update | close
----------------------------------------------------------------------
"""

import gzip
import io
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
ingest_url = str(_input("ingest_url", "")).rstrip("/")
ingest_token = _input("ingest_token") or token
want_state = str(_input("want_state", "In Progress"))
activity = str(_input("activity", "update")).lower()

TIMEOUT = 20
GRAPHQL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console)


def ingest_candidates():
    """Where the Ingest URL is likely to be, when nobody has said.

    It is a separate host from the console and the documentation does not
    give a formula for it, so these are tried in order and the first that
    answers anything other than a connection failure is used. Pass
    ingest_url to skip the guessing - the console shows the real one.
    """
    if ingest_url:
        return [ingest_url]
    host = console.split("://")[-1].strip("/")
    tenant = host.split(".")[0]              # usea1-optiv
    rest = ".".join(host.split(".")[1:]) or "sentinelone.net"
    return ["https://ingest.{}".format(host),
            "https://{}-ingest.{}".format(tenant, rest),
            "https://ingest.{}".format(rest)]
READ_HEADERS = {"Content-Type": "application/json",
                "Authorization": "ApiToken {}".format(token)}

#: activity_id, and the type_uid that goes with it. type_uid is the class
#: (99602001) followed by the activity, which is how the working example in
#: the documentation is built: create is 9960200101.
ACTIVITY = {"create": (1, 9960200101, "S1 Security Alert: Create"),
            "update": (2, 9960200102, "S1 Security Alert: Update"),
            "close":  (3, 9960200103, "S1 Security Alert: Close")}

#: state -> state_id, as the alert's own raw record pairs them. Only New is
#: confirmed from live data (New is 1); the other two are the obvious
#: continuation and are printed on every run so a wrong one is visible
#: rather than silent.
STATE_IDS = {"NEW": 1, "IN PROGRESS": 2, "IN_PROGRESS": 2, "CLOSED": 3,
             "RESOLVED": 3}


def read(query, variables, label):
    """One GraphQL read."""
    say("{}...".format(label))
    try:
        response = requests.post(GRAPHQL, headers=READ_HEADERS, timeout=TIMEOUT,
                                 data=json.dumps({"query": query,
                                                  "variables": variables}))
    except requests.RequestException as error:
        say("  {}: {}".format(label, str(error)[:200]))
        return None
    if not 200 <= response.status_code < 300:
        say("  {}: HTTP {}: {}".format(label, response.status_code,
                                       response.text[:200]))
        return None
    body = response.json()
    if body.get("errors"):
        say("  {}: {}".format(label, "; ".join(
            str(e.get("message")) for e in body["errors"])[:250]))
        return None
    return body.get("data")


ALERT_QUERY = """
query A($filters: [FilterInput!]) { alerts(filters: $filters, first: 1) {
  edges { node { id name status updatedAt
    detectionTime { scope { accountIds siteIds } }
  } }
} }
"""

RAW_QUERY = """
query R($id: ID!) { alert(id: $id) { rawData } }
"""


def by_id():
    """The alert, as the console has it."""
    data = read(ALERT_QUERY, {"filters": [
        {"fieldId": "id", "stringEqual": {"value": alert_id}}]},
        "reading the alert")
    edges = (((data or {}).get("alerts") or {}).get("edges") or [])
    return (edges[0].get("node") or {}) if edges else {}


def raw_record():
    """The OCSF document behind the alert - the uid lives in it."""
    data = read(RAW_QUERY, {"id": alert_id}, "reading the raw record")
    record = ((data or {}).get("alert") or {}).get("rawData")
    if isinstance(record, str):
        try:
            record = json.loads(record)
        except ValueError:
            return {}
    return record if isinstance(record, dict) else {}


def dig(node, *path):
    """node[a][b][c], or None the moment it is not there."""
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def scope_header(node, record):
    """accountId:siteId, off the alert rather than typed in."""
    given = _input("s1_scope")
    if given:
        return str(given)
    scope = dig(node, "detectionTime", "scope") or {}
    account = (scope.get("accountIds") or [None])[0]
    site = (scope.get("siteIds") or [None])[0]
    if not account:
        account = dig(record, "metadata", "extension", "uid")
    if account and site:
        return "{}:{}".format(account, site)
    if account:
        return str(account)
    return None


def document(record, uid, state, now):
    """The OCSF update, built on the alert's own document.

    Starting from what the console already holds keeps every field it needs
    and changes only the three that say 'this is an update to that finding,
    and its state is now X'. Building one from scratch would mean guessing
    at the required table, and a document UAM dislikes is dropped in
    silence.
    """
    activity_id, type_uid, type_name = ACTIVITY.get(
        activity, ACTIVITY["update"])
    state_id = STATE_IDS.get(state.upper())

    body = json.loads(json.dumps(record)) if record else {}
    body.setdefault("class_uid", 99602001)
    body.setdefault("class_name", "S1 Security Alert")
    body.setdefault("category_uid", 2)
    body.setdefault("category_name", "Findings")
    metadata = body.setdefault("metadata", {})
    metadata.setdefault("version", "1.1.0")
    metadata.setdefault("extension", {"name": "s1", "uid": "998",
                                      "version": "0.1.0"})
    metadata.setdefault("product", {"name": "Swimlane",
                                    "vendor_name": "SentinelOne"})

    finding = body.setdefault("finding_info", {})
    finding["uid"] = uid
    finding.setdefault("title", body.get("name") or "Alert {}".format(alert_id))

    body["activity_id"] = activity_id
    body["type_uid"] = type_uid
    body["type_name"] = type_name
    body["state"] = state
    if state_id is not None:
        body["state_id"] = state_id

    # The documentation is explicit that the time fields are the current
    # epoch in milliseconds, not the detection time carried in the record.
    body["time"] = now
    metadata["logged_time"] = now
    metadata["modified_time"] = now

    # resources[].uid is required, and only one uid may be used at a time.
    resources = body.get("resources")
    if not isinstance(resources, list) or not resources:
        asset_uid = dig(record, "device", "uid") or dig(record, "resources")
        if isinstance(asset_uid, str):
            body["resources"] = [{"uid": asset_uid}]
    return body


def send(body, scope):
    """gzip it and post it, exactly as the documentation shows."""
    headers = {"Authorization": "Bearer {}".format(ingest_token),
               "Content-Type": "application/json",
               "Content-Encoding": "gzip"}
    if scope:
        headers["S1-Scope"] = scope
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb") as zipped:
        zipped.write(json.dumps(body).encode("utf-8"))
    payload = buffer.getvalue()

    tried = []
    for base in ingest_candidates():
        url = "{}/v1/alerts".format(base.rstrip("/"))
        say("POST {} ({} bytes gzipped, scope {})".format(
            url, len(payload), scope or "none"))
        try:
            response = requests.post(url, headers=headers, timeout=TIMEOUT,
                                     data=payload)
        except requests.RequestException as error:
            say("  no such host, or it refused the connection: {}"
                .format(str(error)[:160]))
            tried.append({"url": url, "error": str(error)[:160]})
            continue
        say("  HTTP {}: {}".format(response.status_code,
                                   (response.text or "")[:300]))
        entry = {"url": url, "http": response.status_code,
                 "body": (response.text or "")[:300]}
        tried.append(entry)
        # A host that answers at all is the right one; a 401 or a 400 is
        # the gateway talking, and the next candidate would only be a
        # different hostname for the same problem.
        if response.status_code != 404:
            # The hosts tried before this one. Not `tried` itself: it holds
            # this entry, and an entry containing itself cannot be turned
            # back into JSON for the task's outputs.
            entry["also_tried"] = tried[:-1]
            return entry
    say("none of the candidate ingest hosts answered. The console shows the "
        "real Ingest URL - pass it as ingest_url.")
    return {"tried": tried, "error": "no ingest host answered"}


#: How long to wait for the ingested update to appear. The gateway answers
#: before Unified Alert Management has seen the document, so there is
#: nothing to read back for a moment.
SETTLE = float(_input("settle_seconds", 20))
POLL = 4.0


def main():
    missing = [name for name, value in (
        ("sentinelone_api_token", token), ("s1_console_url", console),
        ("alert_id", alert_id)) if not value]
    if missing:
        say("missing input(s): {}".format(", ".join(missing)))
        return {"ok": False, "message": "missing {}".format(", ".join(missing))}

    node = by_id()
    if not node:
        return {"ok": False, "message": "the alert could not be read"}
    record = raw_record()
    uid = dig(record, "finding_info", "uid") or record.get("uid")
    before = {"status": node.get("status"), "state": record.get("state"),
              "state_id": record.get("state_id"),
              "updatedAt": node.get("updatedAt")}
    say("the alert is {!r}, state {!r} ({}), uid {!r}".format(
        node.get("name"), before["state"], before["state_id"], uid))

    if not uid:
        say("the raw record carries no finding_info.uid, so there is nothing "
            "to address the update to. Posting without it would create a "
            "second alert rather than change this one.")
        return {"ok": False, "before": before,
                "message": "no finding_info.uid on this alert"}

    scope = scope_header(node, record)
    if not scope:
        say("no S1-Scope could be read off the alert; pass s1_scope as "
            "accountId:siteId")
    body = document(record, uid, want_state, int(time.time() * 1000))
    say("sending activity_id {} ({}), state {!r} / state_id {}".format(
        body.get("activity_id"), activity, body.get("state"),
        body.get("state_id")))
    sent = send(body, scope)

    if sent.get("http") not in (200, 201, 202):
        if sent.get("error"):
            return {"ok": False, "before": before, "ingest": sent,
                    "message": "no ingest host answered; pass ingest_url"}
        return {"ok": False, "before": before, "ingest": sent,
                "message": "the ingest endpoint refused the document"}

    say("accepted. 202 only means the gateway took it, so reading the alert "
        "back for up to {:.0f}s".format(SETTLE))
    deadline = time.time() + SETTLE
    after = before
    while True:
        node = by_id()
        record = raw_record()
        after = {"status": node.get("status"), "state": record.get("state"),
                 "state_id": record.get("state_id"),
                 "updatedAt": node.get("updatedAt")}
        say("  state {!r} ({}), status {!r}, updatedAt {}".format(
            after["state"], after["state_id"], after["status"],
            after["updatedAt"]))
        moved = (after["state"] != before["state"]
                 or after["state_id"] != before["state_id"]
                 or after["updatedAt"] != before["updatedAt"])
        if moved:
            say("the alert changed.")
            break
        if time.time() >= deadline:
            say("nothing changed. Either Unified Alert Management dropped "
                "the document, or this alert was not ingested through this "
                "API and cannot be updated through it.")
            break
        time.sleep(POLL)

    return {"ok": True, "uid": uid, "scope": scope, "ingest": sent,
            "activity": activity, "state_sent": body.get("state"),
            "state_id_sent": body.get("state_id"),
            "before": before, "after": after,
            "changed": after != before,
            "seconds": round(time.time() - START, 1),
            "message": ("the alert's state changed to {!r}".format(
                after["state"]) if after != before else
                "the document was accepted but the alert did not change")}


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
