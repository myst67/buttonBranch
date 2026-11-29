"""Claim Case - a record-button task for the SentinelOne case application.

An analyst presses Claim Case on an alert record. Three things have to happen
together, and the point of doing them in one task is that they cannot drift
apart afterwards:

  1. the record is claimed in Swimlane - assignee, status, and the moment it
     happened;
  2. time to respond is measured, properly this time. The sync could only say
     "somewhere between the last run and this one", because SentinelOne
     records that an analyst acted and never when. A button press IS the
     moment, so the figure written here is exact rather than accurate to the
     cron interval;
  3. SentinelOne is told, so the console and the case agree about who owns the
     alert and that it is being worked.

Any of the three can fail without taking the others down. A claim that
reaches Swimlane but not the console is still a claim, and the task says so
rather than rolling back a thing the analyst can see has happened.

----------------------------------------------------------------------
Inputs (bind these on the task)

  swimlane_user          required   service account with write on the app
  swimlane_pwd           required
  sentinelone_api_token  required   needs WRITE on alerts, not just read
  s1_console_url         required   https://your-tenant.sentinelone.net

  record_id              required   bind to the record's Tracking Id / Id
  alert_id               required   bind to the Alert ID field
  claimed_by             optional   who is claiming; see CLAIMER below
  s1_user_id             optional   the console's own id for that analyst
  claim_status           optional   overrides CLAIM_STATUS for one press

Outputs: claimed, record_updated, console_updated, time_to_respond, message.
----------------------------------------------------------------------
"""

import json
import time
from datetime import datetime, timezone

import requests
from swimlane import Swimlane
from swimlane.core.search import EQ


# ======================================================================
# Settings
# ======================================================================

#: Go through every step and write nothing, printing what each would have
#: done. ON by default, deliberately: this task writes to two systems, and
#: the mutation names it uses for the second are matched against a schema
#: that has not been seen yet. One dry press shows which mutations your
#: console actually has, which fields resolve, and what the response time
#: would be, at no risk to either system.
#:
#: Set False once that press looks right. Until then the button is safe to
#: press as often as you like, and every run says in its first line that it
#: wrote nothing.
DRY_RUN = True

#: The application the record lives in.
APP_NAME = "Test | SentinelOne Case Management Application"

#: The field holding SentinelOne's alert id, used to find the record when
#: record_id is not supplied and to name the alert to the console.
KEY_FIELD = "Alert ID"

#: Record fields to set on a claim. Each value is a display name, a field key,
#: or a tuple of candidates tried in order - the first the application has
#: wins, exactly as in the sync script, because a field addressed by the wrong
#: name is written silently and stays empty.
CLAIM_FIELDS = {
    "assignee": ("na.offense-assigned-to", "Offense Assigned To",
                 "offense-assigned-to"),
    "assigneeName": ("Assignee Name", "assignee-name"),
    "status": ("alert-status", "Alert Status"),
    "claimedAt": ("Claimed Time", "claimed-time", "Responded Time",
                  "responded-time"),
    "timeToRespond": ("Time To Respond", "time-to-respond"),
}

#: The status a claimed case moves to. It must be one of the dropdown's own
#: options - a selection field stores nothing for anything else - and the
#: options are read from the application and checked before the write.
CLAIM_STATUS = "In Progress"

#: What SentinelOne's status should become. Set to None to leave the console's
#: status alone and only assign it.
CONSOLE_STATUS = "IN_PROGRESS"

#: Where the claiming analyst's identity comes from, in order. "context" reads
#: whichever of these Swimlane exposes for the user who pressed the button;
#: "input" is the claimed_by input, which a playbook can set explicitly.
CLAIMER = ("input", "context")

#: Attributes on sw_context that have held the acting user in some builds.
#: Tried in order, and whichever first yields a name or an email is used.
CONTEXT_USER_PATHS = ("user", "current_user", "actor", "requesting_user")

#: Refuse to re-claim a case somebody else already holds. The press then
#: reports who has it instead of quietly taking it, which is the behaviour an
#: analyst expects from a claim button. Set False to allow taking over.
RESPECT_EXISTING_CLAIM = True

#: Measure time to respond from this field, falling back in order. These are
#: when the alert arrived; the claim is now.
OPENED_FROM = ("Opened Time", "opened-time", "Created At", "created-at",
               "Detection Time", "detection-time")

#: minutes | hours | seconds - the unit time to respond is written in. Match
#: the sync script, or the two will disagree on the same field.
DURATION_UNIT = "minutes"

#: Never overwrite a response time already measured. The first response is the
#: one the SLA is about; a second press is not a slower first one.
KEEP_FIRST_RESPONSE = True

#: Mutation names to look for when telling the console. Discovered from the
#: schema rather than assumed, because these differ between versions - and a
#: guessed mutation name is a write that silently does nothing.
ASSIGN_MUTATIONS = ("assignAlert", "assignAlerts", "updateAlertAssignee",
                    "setAlertAssignee", "alertAssign")
STATUS_MUTATIONS = ("updateAlertStatus", "setAlertStatus", "changeAlertStatus",
                    "updateAlerts", "updateAlert", "alertUpdate")

#: Print the console's mutation list on every run. It is a dozen lines and it
#: is the only way to see what this token may actually do; set False once the
#: assign and status mutations are confirmed working.
LIST_MUTATIONS = True

#: HTTP
MAX_ATTEMPTS = 4
BACKOFF_SECONDS = 2
TIMEOUT = 60


# ======================================================================
# Inputs
# ======================================================================

def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if value in (None, "", []):
        if required:
            raise ValueError(
                "Input '{}' is required but was empty. Add it to the task's "
                "inputs and bind it.".format(name))
        return default
    return value


swimlane_user = _input("swimlane_user", required=True)
swimlane_pwd = _input("swimlane_pwd", required=True)
api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")

app_name = _input("app_name", APP_NAME)
record_id = _input("record_id")
alert_id = _input("alert_id")
claimed_by_input = _input("claimed_by")
s1_user_id = _input("s1_user_id")
claim_status = _input("claim_status", CLAIM_STATUS)

if not record_id and not alert_id:
    raise ValueError(
        "Bind either record_id or alert_id so the task knows which case is "
        "being claimed. On a record button, record_id is the reliable one: "
        "an alert id can be missing from a record that was created by hand.")

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
print("POST {}".format(API_URL))
if API_URL.count("/web/api/") > 1:
    raise ValueError(
        "The API path appears twice in {!r}. s1_console_url takes the "
        "console's base address only.".format(API_URL))

HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Authorization": "ApiToken {}".format(api_token),
}


# ======================================================================
# Who is claiming
# ======================================================================

def context_user():
    """The user who pressed the button, if this build exposes one."""
    for path in CONTEXT_USER_PATHS:
        holder = getattr(sw_context, path, None)
        if holder is None and isinstance(getattr(sw_context, "inputs", None), dict):
            holder = sw_context.inputs.get(path)
        if holder is None:
            continue
        if isinstance(holder, str) and holder.strip():
            return {"name": holder.strip(), "email": None, "id": None}
        for attr in ("email", "userName", "user_name", "name", "displayName"):
            value = (holder.get(attr) if isinstance(holder, dict)
                     else getattr(holder, attr, None))
            if isinstance(value, str) and value.strip():
                return {
                    "name": value.strip(),
                    "email": value.strip() if "@" in value else None,
                    "id": (holder.get("id") if isinstance(holder, dict)
                           else getattr(holder, "id", None)),
                }
    return None


def claimer():
    """Who is claiming this case, from the sources named in CLAIMER."""
    for source in CLAIMER:
        if source == "input" and claimed_by_input:
            text = str(claimed_by_input).strip()
            return {"name": text, "email": text if "@" in text else None,
                    "id": s1_user_id}
        if source == "context":
            found = context_user()
            if found:
                found["id"] = found.get("id") or s1_user_id
                return found
    return None


# ======================================================================
# Application fields
# ======================================================================

KEY_NAMES, KNOWN_NAMES, LOOSE_NAMES, OPTIONS = {}, set(), {}, {}


def normalised(text):
    plain = str(text).strip().lower()
    for character in ("_", "-", "/", "."):
        plain = plain.replace(character, " ")
    return " ".join(plain.split())


def field_pairs(app):
    """(display name, key) for every field, however this SDK exposes them."""
    for attribute in ("field_definitions", "_fields_by_name", "fields"):
        value = getattr(app, attribute, None)
        pairs = []
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, d) for d in value]
        else:
            continue
        for name, definition in items:
            if isinstance(definition, dict):
                name = name or definition.get("name")
                key = definition.get("key") or definition.get("id")
                raw = next((definition[h] for h in
                            ("values", "options", "selectionValues",
                             "valuesList", "items", "choices")
                            if isinstance(definition.get(h), (list, tuple))
                            and definition[h]), None)
            else:
                name = name or getattr(definition, "name", None)
                key = (getattr(definition, "key", None)
                       or getattr(definition, "id", None))
                raw = getattr(definition, "values", None)
            if not name:
                continue
            pairs.append((name, key))
            if isinstance(raw, (list, tuple)) and raw:
                chosen = []
                for option in raw:
                    if isinstance(option, dict):
                        text = (option.get("name") or option.get("value")
                                or option.get("label"))
                    elif isinstance(option, str):
                        text = option
                    else:
                        text = getattr(option, "name", None)
                    if text:
                        chosen.append(str(text))
                if chosen:
                    OPTIONS[str(name)] = chosen
        if pairs:
            return sorted(pairs)
    return []


def learn_fields(app):
    """Fill the name lookups once, from the application itself."""
    global KEY_NAMES, KNOWN_NAMES, LOOSE_NAMES
    pairs = field_pairs(app)
    KEY_NAMES = {}
    loose = {}
    for name, key in pairs:
        if key:
            KEY_NAMES[str(key)] = name
            KEY_NAMES[str(key).lower()] = name
        for spelling in (name, key):
            if spelling:
                bare = normalised(str(spelling).rsplit(".", 1)[-1])
                if bare:
                    loose.setdefault(bare, set()).add(name)
    KNOWN_NAMES = {name for name, _ in pairs}
    # An ambiguous reduction is dropped rather than guessed at.
    LOOSE_NAMES = {bare: next(iter(names)) for bare, names in loose.items()
                   if len(names) == 1}


def resolve(field):
    """The display name to write under, from a name, a key, or candidates."""
    candidates = field if isinstance(field, (tuple, list)) else (field,)
    for candidate in candidates:
        if candidate in KNOWN_NAMES:
            return candidate
        for probe in (candidate, str(candidate).lower()):
            if probe in KEY_NAMES:
                return KEY_NAMES[probe]
        bare = normalised(str(candidate).rsplit(".", 1)[-1])
        for probe in (bare, bare.rstrip("s"), bare + "s"):
            if probe and probe in LOOSE_NAMES:
                return LOOSE_NAMES[probe]
    return None


def for_option(field, value):
    """The option this value means, or None when the field will not take it."""
    options = OPTIONS.get(field)
    if not options or value is None:
        return value
    if str(value) in options:
        return value
    wanted = normalised(value)
    for option in options:
        if normalised(option) == wanted:
            return option
    print("  {!r} has no option matching {!r}; it accepts: {}"
          .format(field, value, ", ".join(options)))
    return None


def stored(record, field):
    try:
        return record[field]
    except Exception:
        return None


# ======================================================================
# SentinelOne
# ======================================================================

def post_graphql(query, variables):
    """One GraphQL call, retrying the transient failures."""
    body = {"query": query, "variables": variables}
    last_error = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = requests.post(API_URL, headers=HEADERS,
                                     data=json.dumps(body), timeout=TIMEOUT)
        except requests.RequestException as error:
            last_error, status = "transport: {}".format(error), 0
        else:
            status = response.status_code
            if 200 <= status < 300:
                try:
                    payload = response.json()
                except ValueError:
                    raise RuntimeError(
                        "{} but the body was not JSON: {}"
                        .format(status, response.text[:300]))
                if payload.get("errors"):
                    raise RuntimeError("GraphQL errors: {}".format(
                        "; ".join(str(e.get("message")) for e in
                                  payload["errors"])[:400]))
                return payload
            if status in (401, 403):
                raise RuntimeError(
                    "{} from the console. A claim WRITES to SentinelOne, so "
                    "the token needs write access to alerts - read access is "
                    "enough for the sync and not for this.".format(status))
            if status not in (429, 500, 502, 503, 504):
                raise RuntimeError("{}: {}".format(status, response.text[:300]))
            last_error = "{}: {}".format(status, response.text[:200])
        if attempt < MAX_ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise RuntimeError("giving up after {} attempts: {}"
                       .format(MAX_ATTEMPTS, last_error))


INTROSPECT_MUTATION = """
query IntrospectMutation {
  __schema {
    mutationType {
      name
      fields {
        name
        args { name type { kind name ofType { kind name ofType { kind name } } } }
      }
    }
  }
}
"""


_mutations = None


def mutations():
    """Every mutation this console exposes, by name."""
    global _mutations
    if _mutations is not None:
        return _mutations
    _mutations = {}
    try:
        payload = post_graphql(INTROSPECT_MUTATION, {})
    except Exception as error:
        print("could not read the mutation list ({}); the console will not be "
              "updated.".format(str(error)[:200]))
        return _mutations
    root = ((payload.get("data") or {}).get("__schema") or {}).get("mutationType")
    for field in (root or {}).get("fields") or []:
        if field.get("name"):
            _mutations[field["name"]] = field
    if LIST_MUTATIONS and _mutations:
        print("\nmutations this console exposes:")
        for name in sorted(_mutations):
            args = ", ".join("{}: {}".format(a.get("name"),
                                             arg_type(a.get("type")))
                             for a in _mutations[name].get("args") or [])
            print("  {:<34} ({})".format(name, args or "no arguments"))
    elif not _mutations:
        print("this console exposes no mutations to this token, so the claim "
              "cannot be pushed to SentinelOne. The record is still claimed.")
    return _mutations


def arg_type(node):
    """A GraphQL argument's type rendered as it must be declared."""
    if not isinstance(node, dict):
        return "String"
    kind, name = node.get("kind"), node.get("name")
    if kind == "NON_NULL":
        return "{}!".format(arg_type(node.get("ofType")))
    if kind == "LIST":
        return "[{}]".format(arg_type(node.get("ofType")))
    return name or "String"


def pick_mutation(candidates):
    """The first of these the console actually has."""
    available = mutations()
    for name in candidates:
        if name in available:
            return available[name]
    return None


def call_mutation(field, values, must_supply=None):
    """Run a mutation, supplying only the arguments it declares.

    Argument names differ between versions - alertId, ids, id - so each is
    matched to a value by name rather than by position, and an argument the
    console wants that nothing here can fill stops the call before it is sent
    rather than after it has half-worked.
    """
    declared = {a.get("name"): a for a in field.get("args") or []}
    supplied, declarations, arguments = {}, [], []
    for name, spec in declared.items():
        value = values.get(name)
        required = (spec.get("type") or {}).get("kind") == "NON_NULL"
        if value is None:
            if required:
                return None, ("{} needs {!r} and nothing here provides it"
                              .format(field["name"], name))
            continue
        supplied[name] = value
        declarations.append("${}: {}".format(name, arg_type(spec.get("type"))))
        arguments.append("{}: ${}".format(name, name))
    # An optional argument dropped for want of a value is usually harmless.
    # The one carrying the assignee is not: assignAlert(alertIds:) with no
    # assignee is a valid call that assigns the alert to nobody, and it
    # reports success. If none of the arguments that could carry it was
    # filled, the call is refused rather than sent.
    if must_supply and not any(name in supplied for name in must_supply):
        offered = [n for n in declared if n in must_supply]
        return None, (
            "{} takes {} and none could be filled - supply the s1_user_id "
            "input with the console's own id for this analyst, or map their "
            "email if the console accepts one"
            .format(field["name"], ", ".join(offered) or "no assignee argument"))

    query = "mutation Claim({}) {{ {}({}) }}".format(
        ", ".join(declarations), field["name"], ", ".join(arguments))
    if DRY_RUN:
        print("  WOULD SEND: {}".format(query))
        print("         with: {}".format(json.dumps(supplied, default=str)))
        return field["name"], None
    try:
        post_graphql(query, supplied)
    except RuntimeError as error:
        text = str(error)
        if "must have a selection" in text or "subselection" in text.lower():
            # The mutation returns an object, so it needs a selection set.
            query = ("mutation Claim({}) {{ {}({}) {{ __typename }} }}"
                     .format(", ".join(declarations), field["name"],
                             ", ".join(arguments)))
            try:
                post_graphql(query, supplied)
            except RuntimeError as retry_error:
                return None, str(retry_error)[:200]
        else:
            return None, text[:200]
    return field["name"], None


def tell_console(who):
    """Assign the alert in SentinelOne and move its status. Never fatal."""
    done, problems = [], []
    if not alert_id:
        return done, ["no alert_id, so the console was not told"]

    ids = {"alertId": alert_id, "alertIds": [alert_id], "id": alert_id,
           "ids": [alert_id], "alertIdList": [alert_id]}

    assign = pick_mutation(ASSIGN_MUTATIONS)
    if assign:
        values = dict(ids)
        values.update({
            "assignee": who.get("id") or who.get("email") or who.get("name"),
            "assigneeId": who.get("id"), "userId": who.get("id"),
            "assigneeEmail": who.get("email"), "email": who.get("email"),
            "assigneeName": who.get("name"), "user": who.get("id"),
        })
        name, problem = call_mutation(
            assign, values,
            must_supply={"assignee", "assigneeId", "userId", "assigneeEmail",
                         "email", "assigneeName", "user"})
        (done.append("assigned to {} via {}".format(
            values.get("assignee"), name)) if name
         else problems.append("assign: {}".format(problem)))
    else:
        problems.append("no assign mutation on this console (looked for {})"
                        .format(", ".join(ASSIGN_MUTATIONS)))

    if CONSOLE_STATUS:
        status = pick_mutation(STATUS_MUTATIONS)
        if status:
            values = dict(ids)
            values.update({"status": CONSOLE_STATUS,
                           "alertStatus": CONSOLE_STATUS,
                           "newStatus": CONSOLE_STATUS})
            name, problem = call_mutation(status, values)
            (done.append("status set via {}".format(name)) if name
             else problems.append("status: {}".format(problem)))
        else:
            problems.append("no status mutation on this console (looked for "
                            "{})".format(", ".join(STATUS_MUTATIONS)))
    return done, problems


# ======================================================================
# Time
# ======================================================================

def to_datetime(value):
    """A timestamp from whatever the field holds, or None."""
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    for pattern in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                    "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, pattern)
        except ValueError:
            continue
    return None


def aware(value):
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def elapsed(start, end):
    """end - start in DURATION_UNIT, or None when either is missing."""
    start, end = aware(to_datetime(start)), aware(to_datetime(end))
    if not start or not end:
        return None
    seconds = (end - start).total_seconds()
    if seconds < 0:
        return None
    divisor = {"seconds": 1, "minutes": 60, "hours": 3600}.get(DURATION_UNIT, 60)
    return round(seconds / divisor, 2)


def opened_at(record):
    """When the alert arrived, from the first of OPENED_FROM that is set."""
    for candidate in OPENED_FROM:
        field = resolve(candidate)
        if not field:
            continue
        value = stored(record, field)
        if value:
            return value
    return None


# ======================================================================
# The claim
# ======================================================================

def find_record(app):
    """The record being claimed, by id or by alert id."""
    if record_id:
        try:
            return app.records.get(id=record_id)
        except Exception as error:
            print("could not load record {!r} ({}); trying the alert id."
                  .format(record_id, str(error)[:160]))
    if alert_id:
        found = list(app.records.search((KEY_FIELD, EQ, alert_id)))
        if found:
            return found[0]
    return None


def already_claimed(record, who):
    """Who holds this case, if anyone other than the person claiming it."""
    field = resolve(CLAIM_FIELDS["assignee"])
    if not field:
        return None
    current = stored(record, field)
    if not current:
        return None
    mine = {str(who.get(k) or "").strip().lower()
            for k in ("email", "name") if who.get(k)}
    return None if str(current).strip().lower() in mine else current


def claim(app, record, who):
    """Set the record's fields. Returns what was written and what was not."""
    now = datetime.now(timezone.utc)
    values, skipped = {}, []

    def put(key, value, as_option=False):
        field = resolve(CLAIM_FIELDS[key])
        if not field:
            skipped.append("{} (no field matches {!r})"
                           .format(key, CLAIM_FIELDS[key]))
            return
        if as_option:
            value = for_option(field, value)
            if value is None:
                skipped.append("{} (not one of the field's options)".format(key))
                return
        values[field] = value

    put("assignee", who.get("email") or who.get("name"))
    if who.get("name"):
        put("assigneeName", who["name"])
    put("status", claim_status, as_option=True)
    put("claimedAt", now)

    # The response time. This press is the response, so unlike the sync - which
    # could only bound it by its own interval - the figure here is exact.
    respond_field = resolve(CLAIM_FIELDS["timeToRespond"])
    measured = None
    if respond_field:
        existing = stored(record, respond_field)
        if existing not in (None, "") and KEEP_FIRST_RESPONSE:
            print("time to respond already recorded as {!r}; left alone."
                  .format(existing))
        else:
            measured = elapsed(opened_at(record), now)
            if measured is None:
                skipped.append("timeToRespond (no opened time on the record)")
            else:
                values[respond_field] = measured

    if DRY_RUN:
        return values, skipped, measured
    for field, value in values.items():
        try:
            record[field] = value
        except Exception as error:
            skipped.append("{} ({})".format(field, str(error)[:120]))
    if values:
        record.save()
    return values, skipped, measured


def publish(result):
    """Hand the result back, however this build exposes the sink."""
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


def main():
    if DRY_RUN:
        print("=" * 68)
        print("DRY RUN - nothing will be written to Swimlane or SentinelOne.")
        print("Everything below is what a real press WOULD do. Set "
              "DRY_RUN = False to arm it.")
        print("=" * 68)
    who = claimer()
    if not who or not (who.get("email") or who.get("name")):
        raise ValueError(
            "Could not tell who is claiming. Bind the claimed_by input to the "
            "acting user, or to a field holding their email - this build does "
            "not expose the pressing user on sw_context.")
    print("claiming for {} <{}>".format(who.get("name"), who.get("email")))

    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        swimlane_user, swimlane_pwd, verify_ssl=False)
    app = swimlane.apps.get(name=app_name)
    learn_fields(app)

    record = find_record(app)
    if record is None:
        raise ValueError(
            "No record found for record_id={!r} / {}={!r}. On a record button "
            "record_id should always be bound."
            .format(record_id, KEY_FIELD, alert_id))

    held_by = already_claimed(record, who) if RESPECT_EXISTING_CLAIM else None
    if held_by:
        message = ("already claimed by {} - not taking it over. Set "
                   "RESPECT_EXISTING_CLAIM = False to allow that."
                   .format(held_by))
        print(message)
        return {"claimed": False, "record_updated": False,
                "console_updated": False, "held_by": str(held_by),
                "time_to_respond": None, "dry_run": DRY_RUN,
                "message": message}

    values, skipped, measured = claim(app, record, who)
    print("record: {} {}".format("WOULD write" if DRY_RUN else "wrote",
                                 ", ".join(sorted(values)) or "nothing"))
    for field in sorted(values):
        print("    {:<26} {!r}".format(field, values[field]))
    for line in skipped:
        print("  not written: {}".format(line))
    if measured is not None:
        print("time to respond: {} {}".format(measured, DURATION_UNIT))

    # The console last, and never fatally: the analyst can see the claim has
    # happened in Swimlane, so failing the task here would be a lie.
    done, problems = tell_console(who)
    for line in done:
        print("console: {}".format(line))
    for line in problems:
        print("console NOT updated: {}".format(line))

    return {
        "claimed": bool(values) and not DRY_RUN,
        "record_updated": bool(values) and not DRY_RUN,
        "console_updated": bool(done) and not problems,
        "fields_written": sorted(values),
        "fields_skipped": skipped,
        "console_actions": done,
        "console_problems": problems,
        "time_to_respond": measured,
        "claimed_by": who.get("email") or who.get("name"),
        "dry_run": DRY_RUN,
        "message": (
            "DRY RUN - nothing written; set DRY_RUN = False to arm it"
            if DRY_RUN else
            "claimed" if not problems else
            "claimed in Swimlane; console not fully updated"),
    }


publish(main())
