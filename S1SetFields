# -*- coding: utf-8 -*-
"""
Set status, analyst verdict and assignee on one SentinelOne alert.

That is all it does. No Swimlane, no record, no field mapping, no
window - those live in AlertUpdate, which is four thousand lines
because it was forked from the poll and carries the whole sync to do
this at the end of it.

What took so long, and is settled here:

  - Every entry in `actions` needs an `id`. It is ID! on
    TriggerActionInput, so leaving it out fails validation before the
    mutation runs - which is why notes always worked (addAlertNote is
    its own mutation) and nothing else ever did.

  - This tenant's schema is older than SentinelOne's documentation.
    It declares the arguments as OrFilterSelectionInput and ViewType,
    not UnifiedAlertsFilterInput and UnifiedAlertsViewType, and its
    result type carries no totalAlertsUpdated. Both spellings are
    tried, this console's first.

  - Its AnalystVerdict has twenty members and every one names a
    reason: TRUE_POSITIVE_MALWARE, TRUE_POSITIVE_RANSOMWARE,
    FALSE_POSITIVE_USER_ERROR. A plain TRUE_POSITIVE is not one of
    them, so it resolves to TRUE_POSITIVE_UNDEFINED - the same verdict
    with the console's own "no further detail" reason.

  - Nothing is checked against a list written here. The console's enum
    is the authority; when it refuses a value it names the enum, and
    this reads the real list and sends again.

The assignee goes in a call of its own. Its action id is the one
thing the schema will not give up - id is a free string, not an enum -
so candidates are tried until one is accepted, and a wrong guess
cannot cost the status and the verdict, which are proven.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   credentials
  s1_console_url         required   e.g. https://your-tenant.sentinelone.net
  alert_id               required   the alert to set

  s1_status              optional   NEW, IN_PROGRESS, RESOLVED
  s1_verdict             optional   TRUE_POSITIVE_MALWARE, and the rest
                                    of this console's list. A plain
                                    TRUE_POSITIVE becomes
                                    TRUE_POSITIVE_UNDEFINED.
  s1_assignee            optional   the SentinelOne user id, or an
                                    email address - an address is
                                    looked up and the id used

  task_seconds           optional   default 25
----------------------------------------------------------------------
"""

import json
import re
import sys
import threading
import time

import requests

SCRIPT_VERSION = "set-fields 2026-12-11-e long-user-id"
print("SentinelOne set alert fields, build {}".format(SCRIPT_VERSION))

#: Seconds the whole run may take. Swimlane kills a task at a limit of
#: its own and keeps nothing when it does, so this has to fire first.
TASK_DEADLINE = 25

#: action id and payload key, from SentinelOne's own example.
ACTIONS = {
    "status": ("S1/alert/statusUpdate", "status"),
    "verdict": ("S1/alert/analystVerdictUpdate", "analystVerdict"),
}

#: The assignee's action id. Confirmed against this console on
#: 2026-12-11: S1/alert/assignUserUpdate was accepted, with the user
#: under "value". The rest stay as fallbacks for a console that
#: differs, and cost nothing while the first one works.
ASSIGN_IDS = ("S1/alert/assignUserUpdate", "S1/alert/assignUser",
              "S1/alert/assigneeUpdate", "S1/alert/assignedToUpdate")

#: AssignUserInput takes the user under "value" here - not "id", which
#: is what every other input on this schema uses and what this tried
#: first. Confirmed the same day, so it is the default now and the
#: schema is only read if it is missing.
ASSIGN_KEY = "value"
ASSIGN_KEYS = ("value", "id", "userId", "email", "username", "name")

#: (label, filter type, view type, selection). This console first.
SHAPES = [
    ("this console", "OrFilterSelectionInput", "ViewType", "__typename"),
    ("sentinelone's docs", "UnifiedAlertsFilterInput",
     "UnifiedAlertsViewType", "totalAlertsUpdated\n    __typename"),
]


def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if value in (None, "", []):
        if required:
            raise ValueError(
                "Input '{}' is required but was empty.".format(name))
        return default
    text = str(value).strip()
    # A record-bound input with no record arrives as the control's own
    # placeholder, which is a real string and passes every empty check.
    if text.lower() in ("text value", "none", "null", ""):
        return default
    return value


api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")
alert_id = str(_input("alert_id", required=True)).strip()
TASK_DEADLINE = int(_input("task_seconds", TASK_DEADLINE))
HTTP_TIMEOUT = max(3, TASK_DEADLINE // 3)

STATUS = str(_input("s1_status", "") or "").strip()
VERDICT = str(_input("s1_verdict", "") or "").strip()
ASSIGNEE = str(_input("s1_assignee", "") or "").strip()

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}


def post(query, variables):
    """One call. Returns the body, or raises with the console's words.

    A GraphQL refusal arrives inside a 200, so the status code alone
    never says whether this worked.
    """
    response = requests.post(API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
                             data=json.dumps({"query": query,
                                              "variables": variables}))
    try:
        body = response.json()
    except ValueError:
        raise RuntimeError("{} and the body was not JSON: {}".format(
            response.status_code, str(response.text)[:200]))
    if body.get("errors"):
        raise RuntimeError("; ".join(str(e.get("message"))
                                     for e in body["errors"])[:300])
    if response.status_code >= 300:
        raise RuntimeError("HTTP {}".format(response.status_code))
    return body


def mutation(filter_type, view_type, selection):
    return ("mutation Set($actions: [TriggerActionInput!]!, "
            "$filter: {}!, $viewType: {}!) {{ alertTriggerActions("
            "actions: $actions, filter: $filter, viewType: $viewType) "
            "{{ {} }} }}".format(filter_type, view_type, selection))


def one_alert():
    """A filter selecting exactly this alert."""
    return {"or": [{"and": [{"fieldId": "id",
                             "stringEqual": {"value": alert_id}}]}]}


def normalise(value):
    """IN PROGRESS, in-progress and In Progress are all IN_PROGRESS."""
    return str(value).strip().upper().replace(" ", "_").replace("-", "_")


def rejected_enum(text):
    """(enum, the value refused), read from the console's own message."""
    enum = re.search(r"enum '([A-Za-z0-9_]+)'", str(text))
    value = re.search(r"No value found for name '([^']+)'", str(text))
    if not enum:
        return None, None
    return enum.group(1), (value.group(1) if value else None)


def enum_values(name):
    """What this console's enum accepts, or []."""
    try:
        body = post("query E($name: String!) { __type(name: $name) "
                    "{ enumValues { name } } }", {"name": name})
    except Exception as error:
        print("could not read {} ({})".format(name, str(error)[:120]))
        return []
    info = ((body or {}).get("data") or {}).get("__type") or {}
    return [str(v.get("name")) for v in info.get("enumValues") or []]


def closest(wanted, available):
    """This console's spelling of a value, or None.

    Three steps, narrowest first: the same letters ignoring case and
    punctuation; then the value with the console's own UNDEFINED
    suffix, because every verdict here names a reason and UNDEFINED is
    the one that adds no claim; then a prefix, but only if exactly one
    member starts with it. Eighteen members start with TRUE_POSITIVE,
    so that step finds nothing there and is right not to - choosing
    MALWARE over RANSOMWARE is a verdict, not a spelling correction.
    """
    bare = lambda text: re.sub(r"[^a-z0-9]", "", str(text).lower())
    target = bare(wanted)
    for value in available:
        if bare(value) == target:
            return value
    for value in available:
        if bare(value) == target + "undefined":
            return value
    starts = [v for v in available if bare(v).startswith(target)]
    return starts[0] if len(starts) == 1 else None


def unknown_type(text):
    """True when the console refused the query's own type names."""
    low = str(text).lower()
    return ("unknowntype" in low or "unknown type" in low
            or "fieldundefined" in low)


def send(actions):
    """Try the shapes until one is accepted. Returns (body, label).

    An enum refusal is corrected once, from the console's own list,
    before moving on - that is the whole of the TRUE_POSITIVE story.
    """
    last = None
    for label, filter_type, view_type, selection in SHAPES:
        query = mutation(filter_type, view_type, selection)
        for attempt in (1, 2):
            variables = {"viewType": "ALL", "filter": one_alert(),
                         "actions": actions}
            try:
                return post(query, variables), label, last
            except Exception as error:
                last = str(error)[:300]
                enum, refused = rejected_enum(last)
                if not (enum and refused and attempt == 1):
                    break
                better = closest(refused, enum_values(enum))
                if not better:
                    print("{} does not accept {!r}. It accepts: {}".format(
                        enum, refused,
                        ", ".join(enum_values(enum)) or "nothing it would say"))
                    break
                print("{} spells {!r} as {!r} here".format(
                    enum, refused, better))
                for action in actions:
                    for payload in action["payload"].values():
                        if payload.get("value") == refused:
                            payload["value"] = better
        if not unknown_type(last):
            break
        print("not this console's schema ({}); trying the other spelling"
              .format(label))
    raise RuntimeError(last or "no shape was accepted")


def set_fields():
    """Status and verdict, together, in one call."""
    actions, asked = [], {}
    for name, value in (("status", STATUS), ("verdict", VERDICT)):
        if not value:
            continue
        action_id, key = ACTIONS[name]
        word = normalise(value)
        actions.append({"id": action_id, "payload": {key: {"value": word}}})
        asked[name] = word
    if not actions:
        return None
    print("sending: {}".format(json.dumps(actions, sort_keys=True)))
    try:
        body, label, _ = send(actions)
    except Exception as error:
        print("refused: {}".format(str(error)[:300]))
        return {"ok": False, "asked": asked, "error": str(error)[:300]}
    # What was actually sent, after any correction.
    for action in actions:
        for key, payload in action["payload"].items():
            for name, (action_id, payload_key) in ACTIONS.items():
                if payload_key == key:
                    asked[name] = payload.get("value")
    updated = (((body or {}).get("data") or {})
               .get("alertTriggerActions") or {}).get("totalAlertsUpdated")
    if updated == 0:
        print("the console matched no alert - check the alert id")
    else:
        print("the console accepted: {}".format(
            ", ".join("{}={}".format(k, v) for k, v in sorted(asked.items()))))
    return {"ok": updated != 0, "asked": asked, "updated": updated,
            "shape": label, "error": None}


def user_id_for(who):
    """A SentinelOne user id, from an id or an email address.

    AssignUserInput takes an id and nothing else, and an address is
    what anybody actually knows. The users endpoint is the classic
    REST API rather than the GraphQL one - there is no user query on
    the unified alerts schema - so this is its own call to its own
    path.

    An address that cannot be resolved is reported and sent as it
    stands: the console's refusal then says so in its own words,
    which is better than this inventing an id.
    """
    if "@" not in str(who):
        return who, None
    url = "{}/web/api/v2.1/users".format(console_url)
    try:
        response = requests.get(
            url, headers=HEADERS, timeout=HTTP_TIMEOUT,
            params={"email": who, "limit": 10})
        body = response.json()
    except Exception as error:
        return who, "could not look up {}: {}".format(who, str(error)[:160])

    if body.get("errors"):
        return who, "the users endpoint refused: {}".format(
            json.dumps(body["errors"])[:200])
    found = body.get("data") or []
    if not isinstance(found, list) or not found:
        return who, ("no user on this console has the address {}. Settings "
                     "> Users in the console lists them, and the id is in "
                     "the URL when you open one.".format(who))
    for user in found:
        if str(user.get("email", "")).lower() == str(who).lower():
            print("{} is user id {}".format(who, user.get("id")))
            return str(user.get("id")), None
    print("{} matched {} user(s); taking the first"
          .format(who, len(found)))
    return str(found[0].get("id")), None


READ_BACK = """
query listAlerts($filters: [FilterInput!], $sortBy: String!,
                 $sortOrder: SortOrderType!, $first: Int) {
  alerts(filters: $filters, sort: {by: $sortBy, order: $sortOrder},
         first: $first) {
    edges { node { id status analystVerdict
                   assignee { userId fullName email } } }
  }
}
"""


def read_alert():
    """The alert as it stands now, or None.

    This exists because "accepted" is not "applied" on this console.
    alertTriggerActions returns no count and does not refuse an action
    id it has never heard of - it answers 200 with an empty result -
    so a write that changed nothing looks exactly like one that
    worked. The only way to know is to look at the alert.
    """
    variables = {"filters": [{"fieldId": "id",
                              "stringEqual": {"value": alert_id}}],
                 "sortBy": "createdAt", "sortOrder": "DESC", "first": 1}
    try:
        body = post(READ_BACK, variables)
    except Exception as error:
        print("could not read the alert back ({})".format(str(error)[:160]))
        return None
    edges = (((body.get("data") or {}).get("alerts") or {}).get("edges")
             or [])
    if not edges:
        print("reading back found no alert with id {}".format(alert_id))
        return None
    node = edges[0].get("node") or {}
    assignee = node.get("assignee") or {}
    return {"status": node.get("status"),
            "verdict": node.get("analystVerdict"),
            "assignee_id": assignee.get("userId"),
            "assignee_name": assignee.get("fullName"),
            "assignee_email": assignee.get("email")}


def set_assignee():
    """The assignee, in a call of its own.

    Its own because the action id is not in the schema - id is a free
    string - so it is found by trying, and a wrong guess must not cost
    the status and the verdict.
    """
    if not ASSIGNEE:
        return None
    who, lookup_problem = user_id_for(ASSIGNEE)
    if lookup_problem:
        print(lookup_problem)
    key = ASSIGN_KEY

    # The console said what it wants: "Expected type 'Long' but was
    # 'String'". assignUser.value is a number, and every attempt so far
    # has sent it as a JSON string - which the numeric id survives by
    # coercion and an address does not, which is exactly the pattern in
    # the refusals.
    #
    # So the number goes first, as a number. 2619185915263413622 is
    # above 2**53, so it is also the kind of value that would come back
    # wrong from anything that routed it through a float - sending it
    # as a Python int and letting json write it keeps every digit.
    candidates = []
    if str(who).strip().isdigit():
        candidates.append(int(str(who).strip()))
    candidates.append(who)
    if ASSIGNEE != who:
        candidates.append(ASSIGNEE)      # the address, if an id was found

    last, tried = None, []
    for action_id in ASSIGN_IDS:
        for value in candidates:
            action = [{"id": action_id,
                       "payload": {"assignUser": {key: value}}}]
            try:
                send(action)
            except Exception as error:
                last = str(error)[:300]
                tried.append("{} with {!r}: refused".format(action_id,
                                                            value))
                continue
            now = read_alert()
            if now and now.get("assignee_id"):
                print("assigned: {} with the user under {!r} as {!r} - the "
                      "alert now shows {}".format(
                          action_id, key, value,
                          now.get("assignee_name")
                          or now.get("assignee_email")
                          or now.get("assignee_id")))
                return {"ok": True, "action_id": action_id, "key": key,
                        "who": value, "given": ASSIGNEE,
                        "now": now, "tried": tried, "error": None}
            tried.append("{} with {!r} ({}): accepted, alert still "
                         "unassigned".format(action_id, value,
                                             type(value).__name__))
            print(tried[-1])
    return {"ok": False, "action_id": None, "key": key, "who": who,
            "given": ASSIGNEE, "now": read_alert(), "tried": tried,
            "error": last or lookup_problem
            or "every action id was accepted and none of them assigned "
               "anybody. The alert is still unassigned."}


def main():
    print("")
    print("alert: {}".format(alert_id))
    if not (STATUS or VERDICT or ASSIGNEE):
        return {"ok": False, "alert_id": alert_id,
                "message": "nothing to set - give s1_status, s1_verdict "
                           "or s1_assignee"}

    fields = set_fields()
    assignee = set_assignee()
    parts = [p for p in (fields, assignee) if p is not None]

    # What the alert says now, which is the only answer that counts.
    now = read_alert()
    if now:
        print("")
        print("the alert now reads: status={}, verdict={}, assigned to {}"
              .format(now.get("status"), now.get("verdict"),
                      now.get("assignee_name") or now.get("assignee_email")
                      or now.get("assignee_id") or "nobody"))

    ok = bool(parts) and all(p.get("ok") for p in parts)
    return {"ok": ok, "alert_id": alert_id,
            "fields": fields, "assignee": assignee, "alert_now": now,
            "message": "set {}".format(", ".join(filter(None, [
                "status" if STATUS else "", "verdict" if VERDICT else "",
                "assignee" if ASSIGNEE else ""])))}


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
