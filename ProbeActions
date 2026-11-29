"""Probe - find the action id this console wants, once.

The buttons do not guess any more, because ten wrong ids is ten round trips
against a task timeout. This does the guessing instead: run it from the task
debugger against one alert, read what it prints, put the id that worked at
the front of FALLBACK_ACTION_IDS in the four button files, and set
CONSOLE_PUSH = "full".

It is slow on purpose. Nothing is pressing it.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   needs WRITE on alerts
  s1_console_url         required   https://your-tenant.sentinelone.net
  alert_id               required   a test alert you do not mind touching
  probe                  optional   "read" (default) or "write"

"read" asks the console what it has and writes nothing: the mutation list,
the input types, and the alert's advertised actions. Start there.

"write" also TRIES each candidate id for real. Only the ones that change the
alert's status or assignee are tried, never a destructive one, and every
attempt is named with what it said. Use a test alert: a successful id has
done something.
----------------------------------------------------------------------
"""

import json
import time

import requests


def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if value in (None, "", []):
        if required:
            raise ValueError("Input {!r} is required.".format(name))
        return default
    return value


api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")
alert_id = _input("alert_id", required=True)
probe = str(_input("probe", "read")).strip().lower()

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json", "Accept": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}
print("POST {}".format(API_URL))
print("probe mode: {!r}{}".format(
    probe, "  (nothing will be written)" if probe != "write" else
    "  -- THIS WILL CHANGE THE ALERT"))

#: Ids to try, in order. The console publishes none of these, so they are
#: shapes seen in SentinelOne's own action naming. Each is tried once.
CANDIDATES = {
    "assign": [
        "S1/alert/assign", "S1/alerts/assign", "S1/alert/updateAssignee",
        "S1/alert/setAssignee", "S1/alert/assignee", "assign",
        "ASSIGN", "updateAssignee", "setAssignee",
    ],
    "status": [
        "S1/alert/updateStatus", "S1/alerts/updateStatus",
        "S1/alert/status", "S1/alert/setStatus", "S1/alert/changeStatus",
        "updateStatus", "UPDATE_STATUS", "setStatus", "changeStatus",
    ],
}

#: Never tried, whatever they match. These are endpoint actions on a live
#: EDR and a probe is not a reason to run one.
NEVER = ("quarantine", "kill", "disconnect", "remediate", "rollback",
         "delete", "remove", "isolate", "shutdown", "reboot", "uninstall",
         "decommission", "network", "mitigate", "terminate", "block",
         "scan", "fetch", "upload", "execute", "run", "script")

#: The payload sent with each, by what it is meant to do. Narrowed to the
#: keys TriggerPayloadInput actually declares before anything is sent.
PAYLOADS = {
    "assign": {"assignee": None, "assigneeId": None, "userId": None,
               "user": None, "email": None, "assignedTo": None},
    "status": {"status": "IN_PROGRESS", "newStatus": "IN_PROGRESS",
               "alertStatus": "IN_PROGRESS", "value": "IN_PROGRESS"},
}

#: Who to assign to when probing the assign action. Leave empty to probe the
#: status only - an assign with nobody to assign to proves nothing.
ASSIGN_TO = _input("assign_to", "")


def post(query, variables, label=""):
    body = json.dumps({"query": query, "variables": variables})
    try:
        response = requests.post(API_URL, headers=HEADERS, data=body,
                                 timeout=30)
    except requests.RequestException as error:
        return None, "transport: {}".format(error)
    if response.status_code in (401, 403):
        return None, ("{} - the token needs WRITE on alerts"
                      .format(response.status_code))
    if not 200 <= response.status_code < 300:
        return None, "{}: {}".format(response.status_code,
                                     response.text[:200])
    try:
        payload = response.json()
    except ValueError:
        return None, "body was not JSON: {}".format(response.text[:200])
    if payload.get("errors"):
        return None, "; ".join(str(e.get("message"))
                               for e in payload["errors"])[:300]
    return payload, None


MUTATIONS = """
query M { __schema { mutationType { fields {
  name args { name type { kind name ofType { kind name ofType { kind name } } } }
} } } }
"""

TYPE = """
query T($name: String!) { __type(name: $name) {
  name kind enumValues { name }
  inputFields { name type { kind name ofType { kind name ofType { kind name } } } }
} }
"""

FACTS = """
query F($filters: [FilterInput!]) { alerts(filters: $filters, first: 1) {
  edges { node { id status analystVerdict availableActions { id disabledReason } } }
} }
"""

#: availableActions came back holding one response action, while the console
#: plainly changes status from a dropdown - so the list depends on something.
#: viewType is an argument on alertTriggerActions, which makes it the thing
#: most likely to decide which actions are in scope. The enum is read and the
#: alert re-asked under each of its values: schema-driven, not guesswork, and
#: a value that reveals a new action id has answered the whole question.
FACTS_BY_VIEW = """
query FV($filters: [FilterInput!], $viewType: ViewType) {
  alerts(filters: $filters, first: 1, viewType: $viewType) {
    edges { node { id availableActions { id disabledReason } } }
  }
}
"""


def type_name(node):
    if not isinstance(node, dict):
        return "?"
    if node.get("kind") == "NON_NULL":
        return "{}!".format(type_name(node.get("ofType")))
    if node.get("kind") == "LIST":
        return "[{}]".format(type_name(node.get("ofType")))
    return node.get("name") or node.get("kind") or "?"


def main():
    report = {"probe": probe, "alert_id": alert_id}

    print("\n=== mutations ===")
    payload, problem = post(MUTATIONS, {})
    names = []
    if problem:
        print("  could not read them: {}".format(problem))
    else:
        root = (((payload.get("data") or {}).get("__schema") or {})
                .get("mutationType") or {})
        for field in sorted(root.get("fields") or [],
                            key=lambda f: f.get("name") or ""):
            names.append(field["name"])
            args = ", ".join("{}: {}".format(a.get("name"),
                                             type_name(a.get("type")))
                             for a in field.get("args") or [])
            print("  {:<26} ({})".format(field["name"], args or "none"))
    report["mutations"] = names

    print("\n=== input types ===")
    declared = {}
    for name in ("TriggerActionInput", "TriggerPayloadInput",
                 "OrFilterSelectionInput", "ScopeSelectorInput", "ViewType"):
        payload, problem = post(TYPE, {"name": name})
        if problem or not (payload.get("data") or {}).get("__type"):
            print("  {}: not readable ({})".format(name, problem or "absent"))
            continue
        info = payload["data"]["__type"]
        fields = [f.get("name") for f in info.get("inputFields") or []]
        declared[name] = fields
        print("  {} ({})".format(name, info.get("kind")))
        for value in info.get("enumValues") or []:
            print("      = {}".format(value.get("name")))
        for field in info.get("inputFields") or []:
            print("      {:<22} {}".format(field.get("name"),
                                           type_name(field.get("type"))))
    report["input_types"] = declared

    print("\n=== the alert ===")
    payload, problem = post(FACTS, {"filters": [
        {"fieldId": "id", "stringEqual": {"value": alert_id}}]})
    node = {}
    if problem:
        print("  could not read it: {}".format(problem))
    else:
        edges = (((payload.get("data") or {}).get("alerts") or {})
                 .get("edges") or [])
        node = (edges[0].get("node") or {}) if edges else {}
        print("  status: {!r}   verdict: {!r}".format(
            node.get("status"), node.get("analystVerdict")))
        for entry in node.get("availableActions") or []:
            print("  advertises {:<34} {}".format(
                entry.get("id"),
                "disabled: {}".format(entry["disabledReason"])
                if entry.get("disabledReason") else "enabled"))
        if not node.get("availableActions"):
            print("  advertises no actions at all")
    report["status_before"] = node.get("status")

    print("\n=== actions by viewType ===")
    views = []
    payload, problem = post(TYPE, {"name": "ViewType"})
    if not problem and (payload.get("data") or {}).get("__type"):
        views = [v.get("name") for v in
                 payload["data"]["__type"].get("enumValues") or []]
    if not views:
        print("  ViewType has no enum values to try")
    seen_ids = {e.get("id") for e in node.get("availableActions") or []}
    for view in views:
        payload, problem = post(FACTS_BY_VIEW, {
            "filters": [{"fieldId": "id", "stringEqual": {"value": alert_id}}],
            "viewType": view})
        if problem:
            print("  {:<22} {}".format(view, problem[:90]))
            continue
        edges = (((payload.get("data") or {}).get("alerts") or {})
                 .get("edges") or [])
        found = ((edges[0].get("node") or {}).get("availableActions") or []
                 if edges else [])
        ids = [e.get("id") for e in found]
        fresh = [i for i in ids if i not in seen_ids]
        seen_ids.update(ids)
        print("  {:<22} {}{}".format(
            view, ids or "no actions",
            "   <- NEW: {}".format(fresh) if fresh else ""))
    report["action_ids_seen"] = sorted(i for i in seen_ids if i)
    if len(report["action_ids_seen"]) > 1:
        print("  more than one action id exists; the status one may be among "
              "them - add it to CANDIDATES and re-run in write mode.")

    if probe != "write":
        print("\nread-only probe: nothing was tried. Re-run with probe = "
              "'write' against a test alert to find the id.")
        report["message"] = "read-only; nothing tried"
        return report

    if "alertTriggerActions" not in names:
        print("\nthis console has no alertTriggerActions, so there is no "
              "trigger-action id to find.")
        report["message"] = "no alertTriggerActions on this console"
        return report

    payload_fields = set(declared.get("TriggerPayloadInput") or [])
    action_fields = set(declared.get("TriggerActionInput") or [])
    print("\n=== trying ids ===")
    worked, failed = {}, {}
    discovered = [i for i in report.get("action_ids_seen") or []
                  if not any(w in i.lower() for w in NEVER)]
    for kind, ids in CANDIDATES.items():
        # Anything the console advertised, under any viewType, is tried first:
        # an id it named itself beats one this file guessed.
        ids = [i for i in discovered
               if kind[:6] in i.lower() or "status" in i.lower()] + list(ids)
        if kind == "assign" and not ASSIGN_TO:
            print("  skipping assign: no assign_to input, so a success would "
                  "prove nothing")
            continue
        body = dict(PAYLOADS[kind])
        if kind == "assign":
            body = {k: ASSIGN_TO for k in body}
        body = {k: v for k, v in body.items()
                if (not payload_fields or k in payload_fields)
                and v is not None}
        for action_id in ids:
            if any(w in action_id.lower() for w in NEVER):
                print("  {:<34} refused as destructive".format(action_id))
                continue
            entry = {"id": action_id}
            if "payload" in action_fields or not action_fields:
                entry["payload"] = body
            query = ("mutation P($filter: OrFilterSelectionInput, "
                     "$actions: [TriggerActionInput!]!) "
                     "{ alertTriggerActions(filter: $filter, actions: $actions) }")
            _, problem = post(query, {"filter": {"ids": [alert_id]},
                                      "actions": [entry]})
            if problem is None:
                print("  {:<34} ACCEPTED   payload {}".format(action_id, body))
                worked[kind] = {"id": action_id, "payload": body}
                break
            print("  {:<34} {}".format(action_id, problem[:110]))
            failed.setdefault(kind, []).append(action_id)
            time.sleep(0.2)

    print("\n=== after ===")
    payload, problem = post(FACTS, {"filters": [
        {"fieldId": "id", "stringEqual": {"value": alert_id}}]})
    if not problem:
        edges = (((payload.get("data") or {}).get("alerts") or {})
                 .get("edges") or [])
        after = (edges[0].get("node") or {}) if edges else {}
        print("  status: {!r} (was {!r})".format(
            after.get("status"), report.get("status_before")))
        report["status_after"] = after.get("status")
        # Accepted is not the same as applied: a console can take a mutation
        # and do nothing with it, which is the failure this whole exercise
        # has been about.
        if worked and after.get("status") == report.get("status_before"):
            print("  an id was ACCEPTED but the status did not change - so "
                  "that id is not the one, whatever it returned.")

    report["worked"] = worked
    report["failed"] = failed
    report["message"] = (
        "put {} at the front of FALLBACK_ACTION_IDS and set CONSOLE_PUSH = "
        "'full'".format({k: v["id"] for k, v in worked.items()})
        if worked else
        "no id was accepted; the status and assignee cannot be set through "
        "this endpoint, and the note is as far as it goes")
    print("\n{}".format(report["message"]))
    return report


def publish(result):
    try:
        sink = sw_outputs
    except NameError:
        print("\nRESULT: {}".format(json.dumps(result, default=str)))
        return
    if isinstance(sink, dict):
        sink.update(result)
    elif isinstance(sink, list):
        sink.append(result)
    else:
        print("\nRESULT: {}".format(json.dumps(result, default=str)))


publish(main())
