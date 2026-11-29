"""Update one SentinelOne alert.

Reads the alert, posts an OCSF update for it to the Alert Ingestion API,
reads it back. Nothing else.

  POST https://<ingest url>/v1/alerts
  Authorization: Bearer <token>        not ApiToken
  S1-Scope: <accountId>:<siteId>
  Content-Encoding: gzip

activity_id 2 means update, and finding_info.uid says which finding to
update. Two things are worth keeping in so few lines: the uid is read off
the live alert rather than typed, because a wrong one silently creates a
second alert instead of failing; and the gateway's 202 means it took the
request, not that the alert changed, so the alert is read back.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   the console token
  s1_console_url         required   https://usea1-optiv.sentinelone.net
  alert_id               required   the alert to update
  ingest_url             optional   the Ingest URL; ingest.<console host>
  ingest_token           optional   Bearer token; the console token if left
  s1_scope               optional   accountId:siteId; read off the alert
  want_state             optional   In Progress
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


token = _input("sentinelone_api_token")
console = str(_input("s1_console_url", "")).rstrip("/")
alert_id = _input("alert_id")
ingest_token = _input("ingest_token") or token
#: The task was bound when this script called it want_status, so both names
#: are read. A renamed input is not an error anyone sees - the old binding
#: just stops arriving and the default takes over silently.
want_state = str(_input("want_state") or _input("want_status", "In Progress"))

#: Where to post. The Ingest URL is a separate host and the console shows
#: the real one; these are tried when nobody has said which.
#:
#: ingest.<console host> is not among them any more. It resolves, and then
#: the handshake fails: the certificate is *.sentinelone.net, which covers
#: one label, and ingest.usea1-optiv.sentinelone.net is two. So every
#: candidate here is a single label under sentinelone.net, which is the
#: only shape that certificate can serve.
def ingest_hosts():
    given = _input("ingest_url")
    if given:
        return [str(given).rstrip("/")]
    host = console.split("://")[-1].strip("/")
    tenant = host.split(".")[0]
    rest = ".".join(host.split(".")[1:]) or "sentinelone.net"
    return ["https://ingest-{}.{}".format(tenant, rest),
            "https://{}-ingest.{}".format(tenant, rest),
            "https://ingest.{}".format(rest)]

GRAPHQL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console)
READ = {"Content-Type": "application/json",
        "Authorization": "ApiToken {}".format(token)}

STATE_IDS = {"NEW": 1, "IN PROGRESS": 2, "IN_PROGRESS": 2,
             "CLOSED": 3, "RESOLVED": 3}

#: How the raw record spells a state, so IN_PROGRESS from the old binding
#: is sent as the console writes it rather than verbatim.
STATE_NAMES = {"NEW": "New", "IN PROGRESS": "In Progress",
               "IN_PROGRESS": "In Progress", "CLOSED": "Closed",
               "RESOLVED": "Resolved"}
want_state = STATE_NAMES.get(want_state.upper(), want_state)

#: No scope here. accountIds and siteIds were a guess at what
#: SimpleScopeResponse carries, the type does not declare them, and GraphQL
#: rejects the whole query over one undefined field - so a guess at a field
#: nobody needs cost the alert read itself. The scope is harvested from the
#: raw record instead, where it can be looked for by name rather than
#: assumed.
ALERT = """
query A($f: [FilterInput!]) { alerts(filters: $f, first: 1) { edges { node {
  id name status updatedAt
} } } }
"""

RAW = "query R($id: ID!) { alert(id: $id) { rawData } }"


def ask(query, variables, label):
    """One GraphQL read, or None and a line saying why not."""
    try:
        response = requests.post(GRAPHQL, headers=READ, timeout=TIMEOUT,
                                 data=json.dumps({"query": query,
                                                  "variables": variables}))
    except requests.RequestException as error:
        say("{}: {}".format(label, str(error)[:160]))
        return None
    if not 200 <= response.status_code < 300:
        say("{}: HTTP {} {}".format(label, response.status_code,
                                    response.text[:160]))
        return None
    body = response.json()
    if body.get("errors"):
        say("{}: {}".format(label, "; ".join(
            str(e.get("message")) for e in body["errors"])[:200]))
        return None
    return body.get("data")


def look():
    """The alert and its raw record, as the console has them now."""
    data = ask(ALERT, {"f": [{"fieldId": "id",
                              "stringEqual": {"value": alert_id}}]},
               "reading the alert") or {}
    edges = ((data.get("alerts") or {}).get("edges") or [])
    node = (edges[0].get("node") or {}) if edges else {}

    data = ask(RAW, {"id": alert_id}, "reading the raw record") or {}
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


def update_document(record, uid, name):
    """The alert's own record, marked as an update and given a new state."""
    body = json.loads(json.dumps(record))
    body["activity_id"] = 2
    body["type_uid"] = 9960200102
    body["type_name"] = "S1 Security Alert: Update"
    body["state"] = want_state
    if STATE_IDS.get(want_state.upper()) is not None:
        body["state_id"] = STATE_IDS[want_state.upper()]

    finding = body.setdefault("finding_info", {})
    finding["uid"] = uid
    finding.setdefault("title", name or "Alert {}".format(alert_id))
    body.setdefault("class_uid", 99602001)
    body.setdefault("class_name", "S1 Security Alert")
    body.setdefault("category_uid", 2)
    metadata = body.setdefault("metadata", {})
    metadata.setdefault("version", "1.1.0")
    metadata.setdefault("extension", {"name": "s1", "uid": "998",
                                      "version": "0.1.0"})

    # The documentation is explicit that these are the current epoch in
    # milliseconds, not the detection time the record came with.
    now = int(time.time() * 1000)
    body["time"] = now
    metadata["logged_time"] = now
    metadata["modified_time"] = now
    return body


def find_id(document, word):
    """The first id-shaped value whose path mentions `word`.

    The path, not the key: the account id is at cloud.account.uid on this
    record, where the key alone is "uid" and says nothing. Matching the
    whole path finds it, and finds metadata.siteId too.
    """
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
                elif str(value).strip() and word in here:
                    leaf = key.lower()
                    if leaf in ("uid", "id") or "id" in leaf:
                        out.append(str(value))
                        return

    walk(document)
    return out[0] if out else None


def scope_of(record):
    """accountId:siteId, off the raw record, or whatever half of it exists."""
    given = _input("s1_scope")
    if given:
        return str(given)
    account = find_id(record, "account")
    site = find_id(record, "site")
    if account and site:
        return "{}:{}".format(account, site)
    return account or None


def post(body, scope):
    """gzip it and send it."""
    headers = {"Authorization": "Bearer {}".format(ingest_token),
               "Content-Type": "application/json",
               "Content-Encoding": "gzip"}
    if scope:
        headers["S1-Scope"] = scope
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb") as zipped:
        zipped.write(json.dumps(body).encode("utf-8"))
    body_bytes = buffer.getvalue()
    tried = []
    for base in ingest_hosts():
        url = "{}/v1/alerts".format(base)
        say("POST {} (scope {})".format(url, scope or "none"))
        try:
            response = requests.post(url, headers=headers, timeout=TIMEOUT,
                                     data=body_bytes)
        except requests.RequestException as error:
            say("  no: {}".format(str(error)[:160]))
            tried.append({"url": url, "error": str(error)[:160]})
            continue
        say("  HTTP {} {}".format(response.status_code,
                                  (response.text or "")[:200]))
        return {"url": url, "http": response.status_code,
                "body": (response.text or "")[:200], "also_tried": tried}
    say("  none of the candidate hosts answered. The console shows the real "
        "Ingest URL - pass it as ingest_url.")
    return {"tried": tried, "error": "no ingest host answered"}


def main():
    missing = [n for n, v in (("sentinelone_api_token", token),
                              ("s1_console_url", console),
                              ("alert_id", alert_id)) if not v]
    if missing:
        return {"ok": False, "message": "missing " + ", ".join(missing)}

    # An input nobody filled in arrives as the placeholder Swimlane shows in
    # the box, not as empty - so "Text Value" reached the console as an
    # alert id and came back as a UUID parse error from the far end.
    text = str(alert_id).strip()
    if text.lower() in ("text value", "alert id", "none", "null") \
            or " " in text:
        return {"ok": False, "alert_id": text,
                "message": "alert_id is {!r}, which is the placeholder from "
                           "an unfilled input rather than an alert id - bind "
                           "it to the record's Alert ID field".format(text)}

    node, record = look()
    if not node:
        return {"ok": False, "message": "the alert could not be read"}

    uid = ((record.get("finding_info") or {}).get("uid")) or record.get("uid")
    before = state_of(node, record)
    say("{!r}: state {!r} ({}), uid {!r}".format(
        node.get("name"), before["state"], before["state_id"], uid))
    if not uid:
        return {"ok": False, "before": before,
                "message": "no finding_info.uid on this alert, so an update "
                           "would create a second alert rather than change "
                           "this one"}

    say("updating to {!r} (state_id {})".format(
        want_state, STATE_IDS.get(want_state.upper())))
    sent = post(update_document(record, uid, node.get("name")),
                scope_of(record))
    if sent.get("http") not in (200, 201, 202):
        return {"ok": False, "before": before, "ingest": sent,
                "message": "the ingest endpoint did not accept it"}

    say("accepted; waiting 10s, because 202 only means the gateway took it")
    time.sleep(10)
    node, record = look()
    after = state_of(node, record)
    say("now: state {!r} ({}), updatedAt {}".format(
        after["state"], after["state_id"], after["updatedAt"]))

    changed = after != before
    return {"ok": True, "uid": uid, "ingest": sent, "changed": changed,
            "before": before, "after": after,
            "seconds": round(time.time() - START, 1),
            "message": ("the alert is now {!r}".format(after["state"])
                        if changed else
                        "accepted, but the alert did not change - either the "
                        "document was rejected after the gateway took it, or "
                        "this alert cannot be updated this way")}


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
