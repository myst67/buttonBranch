"""SentinelOne alerts, grouped and counted. Nothing is written anywhere.

A Swimlane Python task. It asks SentinelOne for the alerts in a window,
groups them by the fields you name, and prints a table of counts - so the
same window and the same filter can be put in front of a Swimlane report
and the two numbers compared.

----------------------------------------------------------------------
Inputs

  sentinelone_api_token  required   credentials
  s1_console_url         required   e.g. https://your-tenant.sentinelone.net

  start_time             optional   "2026-12-02 00:00" or ISO 8601
  end_time               optional   "2026-12-04 23:59" or ISO 8601
                                    Give both, or neither and use the
                                    window below.
  lookback_minutes       optional   default 1440, used when start_time
                                    and end_time are not given

  group_by               optional   default "severity". One field or
                                    several, comma separated, e.g.
                                    "severity,product" or "day,severity".
                                    GROUPABLE below lists them all.

  exclude_severities     optional   default "info,informational".
                                    Pass "" to count everything.
  top                    optional   default 0, every row. Set e.g. 25 to
                                    print only the largest.
  page_size              optional   default 1000, max 1000
  max_pages              optional   default 30

----------------------------------------------------------------------
Reading the result beside the console

The console's own list filters on Reported Time; this windows on
createdAt, because that is the field its filter accepts. For most alerts
they are the same moment. For an alert the console raises later than the
activity it describes - impossible travel is the one that bit us - they
are not, and the alert falls inside one window and outside the other.

So compare counts, not identities, and expect a handful of difference on
the boundary. A large difference is a filter that does not match, and the
header printed above the table says exactly which filters were applied.
"""

import json
import sys
import time
from datetime import datetime, timedelta, timezone

import requests

# ======================================================================
# Settings
# ======================================================================

#: Seconds any one call to SentinelOne may take.
S1_TIMEOUT = 15

#: Seconds the whole task may take before it reports what it has.
#:
#: Swimlane kills a task that overruns and a killed task returns nothing -
#: no table, no counts, no reason. Stopping first means a partial answer
#: and a line saying it is partial, which beats silence.
TASK_DEADLINE = 30

#: A read that could not finish must not be counted as if it had.
#:
#: This is a counting script, and a count read halfway is not a smaller
#: count - it is a wrong one. Every number here comes out of the two
#: reads below, so if either is cut short the difference it produces is
#: fiction. INCOMPLETE records that, and the report says so instead of
#: showing a gap that is really a truncation.
INCOMPLETE = []

#: Alert fields that can be grouped on, and where each is read from.
#:
#: The left side is what you pass as group_by. The right side is a path
#: into the alert, dotted for a nested one; a list means the first of
#: those paths that holds something.
GROUPABLE = {
    "severity":        "severity",
    "status":          "status",
    "verdict":         "analystVerdict",
    "classification":  "classification",
    "confidence":      "confidenceLevel",
    "name":            "name",
    "alert_name":      "name",
    "result":          "result",
    "product":         ["detectionSource.product", "detectionProduct"],
    "vendor":          ["detectionSource.vendor", "detectionVendor"],
    "engine":          ["detectionSource.engine"],
    "asset":           ["assets.0.name", "assets.0.asset.name"],
    "asset_os":        ["assets.0.osType", "assets.0.asset.osType"],
    "asset_type":      ["assets.0.type", "assets.0.asset.type"],
    "attack_surface":  "attackSurfaces",
    "data_source":     "dataSources",
    "assignee":        ["assignee.fullName", "assignee.email"],
    #: Not a field on the alert - the date part of createdAt, for a
    #: count per day, which is the shape most of these questions take.
    "day":             "_day",
    "hour":            "_hour",
}

#: What the query asks for. Only what the groupings above can read, which
#: is the point: a lean query is a fast one, and this task is counting
#: rather than storing.
QUERY_FIELDS = """
  id name severity status analystVerdict classification confidenceLevel
  result createdAt detectedAt attackSurfaces dataSources
  detectionSource { engine product vendor }
  assets { name osType type }
  assignee { fullName email }
"""

QUERY = """
query listAlerts($filters: [FilterInput!], $sortBy: String!,
                 $sortOrder: SortOrderType!, $first: Int, $after: String) {
  alerts(filters: $filters, sort: {by: $sortBy, order: $sortOrder},
         first: $first, after: $after) {
    totalCount
    pageInfo { hasNextPage endCursor }
    edges { cursor node { %s } }
  }
}
""" % QUERY_FIELDS

#: Count the Swimlane side too, and print it beside the console's.
#:
#: Needs swimlane_user and swimlane_pwd, and app_name. False prints the
#: SentinelOne section only.
SWIMLANE = True

#: Which field on the application holds each grouping, so both sides are
#: grouped on the same thing. The first candidate the application has wins.
SWIMLANE_FIELDS = {
    "severity":       ("Sev Tag", "sev-tag", "alert-severity",
                       "Alert Severity", "offense-severity-tag"),
    "status":         ("record-status", "Record Status", "s1-alert-status",
                       "alert-status", "Alert Status"),
    "verdict":        ("threat-detections", "analyst_verdict",
                       "Analyst Verdict"),
    "classification": ("alert-classification", "Alert Classification"),
    "confidence":     ("confidence-level", "Confidence Level"),
    "name":           ("description", "Alert_Name", "Alert Name"),
    "alert_name":     ("description", "Alert_Name", "Alert Name"),
    "result":         ("Result", "result"),
    "product":        ("Detection Product", "detection-product"),
    "vendor":         ("Detection Vendor", "detection-vendor"),
    "engine":         ("Detection Engine", "detection-engine"),
    "asset":          ("Asset Name", "asset-name"),
    "asset_os":       ("Asset Os Type", "Asset OS Type", "asset-os-type"),
    "asset_type":     ("Asset Type", "asset-type"),
    "attack_surface": ("Attack Surfaces", "attack-surfaces"),
    "data_source":    ("Data Sources", "data-sources"),
    "assignee":       ("na.offense-assigned-to", "Offense Assigned To"),
}

#: The field holding the alert's creation time. The window is compared
#: against this and nothing else, because it is where the sync puts the
#: console's createdAt - which is the field the console side windows on.
#: Comparing against Detection Time or Opened Time would be two different
#: questions with one answer.
SWIMLANE_CREATED = ("Created At", "created-at", "createdAt",
                    "opened-time", "Opened Time")

#: The field holding the SentinelOne alert id, so the two sides can be
#: compared alert by alert and not just counted. Without it the report can
#: say three alerts disagree; with it, which three.
SWIMLANE_ALERT_ID = ("alert-id", "Alert-ID", "Alert ID", "alert_id")

#: How many ids to name under each heading. 0 names them all.
NAME_AT_MOST = 25

#: Stop reading the application above this many records.
SWIMLANE_MAX_RECORDS = 50000

#: Every severity the console uses, so an exclusion can be turned into
#: the allow-list above. A severity added to the console later and not
#: added here would be dropped by that shape - which is why it is the
#: last one tried, not the first.
ALL_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

#: Status codes worth calling again.
RETRY_ON = {429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3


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


def parse_when(text, what):
    """A date and time typed by a person, as a UTC datetime.

    Deliberately forgiving about the shapes a person types, and deliberately
    unforgiving about the result: an unparseable time is an error rather
    than a silent fall back to the default window, because a report counting
    the wrong days looks exactly like one counting the right ones.
    """
    if text in (None, "", []):
        return None
    text = str(text).strip().replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        when = None
        for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
                        "%d/%m/%Y %H:%M", "%d/%m/%Y", "%m/%d/%Y %H:%M",
                        "%m/%d/%Y"):
            try:
                when = datetime.strptime(text, pattern)
                break
            except ValueError:
                continue
    if when is None:
        raise ValueError(
            "{} was {!r}, which is not a date and time this understands. "
            "Try 2026-12-02 00:00, or 2026-12-02T00:00:00Z."
            .format(what, text))
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc)


#: Every input this script reads. Anything else bound on the task is
#: named by check_inputs() below rather than ignored.
KNOWN_INPUTS = {
    "swimlane_user", "swimlane_pwd", "sentinelone_api_token",
    "s1_console_url", "app_name",
    "start_time", "end_time", "lookback_minutes", "lookback_hours",
    "group_by", "exclude_severities", "top", "page_size", "max_pages",
    "task_seconds", "created_field", "record_margin_hours",
    "exclude_groups",
}


def check_inputs():
    """Name any input the task passes that this script does not read.

    A misspelt input is the quietest failure there is: Swimlane accepts
    it, the script asks for the name it expects, gets nothing, and falls
    back to a default - so the run works perfectly and answers a
    different question. A count script that silently counts the wrong
    window is worse than one that fails, because its number gets
    believed.
    """
    try:
        passed = set(sw_context.inputs or {})
    except Exception:
        return
    unread = sorted(passed - KNOWN_INPUTS)
    if not unread:
        return
    import difflib
    print("these inputs are bound on the task but nothing reads them:")
    for name in unread:
        near = difflib.get_close_matches(name, sorted(KNOWN_INPUTS), 1, 0.7)
        print("  {}{}".format(
            name, "   did you mean {}?".format(near[0]) if near else ""))
    print("  (a name that does not match is ignored silently, and the run "
          "then uses the default - so the count would be of some other "
          "window than the one you asked for)")
    print("")


check_inputs()

api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")

start_time = parse_when(_input("start_time"), "start_time")
end_time = parse_when(_input("end_time"), "end_time")

if start_time and not end_time:
    end_time = datetime.now(timezone.utc)
if end_time and not start_time:
    raise ValueError("end_time was given without start_time. Give both, or "
                     "neither and use lookback_hours or lookback_minutes.")
if not start_time:
    # lookback_hours is the unit the backfill is driven in, so the same
    # number can be typed into both tasks and mean the same window.
    # lookback_minutes wins where both are given, being the finer of the
    # two.
    hours = _input("lookback_hours")
    minutes = _input("lookback_minutes")
    if minutes in (None, "", []) and hours not in (None, "", []):
        minutes = int(hours) * 60
    else:
        minutes = int(minutes if minutes not in (None, "", []) else 1440)
    if minutes < 1:
        raise ValueError("the lookback must be at least 1 minute; got {!r}"
                         .format(minutes))
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(minutes=minutes)
if start_time >= end_time:
    raise ValueError("start_time {} is not before end_time {}."
                     .format(start_time.isoformat(), end_time.isoformat()))

# A time typed into a task input carries no zone, and this script reads it
# as UTC - the same as the sync, so the two agree. The SentinelOne console
# shows its timestamps in the zone of whoever is looking, so a window
# copied off that screen is in local time and the two differ by the
# offset. Said out loud, because a window ahead of the clock here is
# simply empty and an empty count looks like an answer.
_now_utc = datetime.now(timezone.utc)
print("window: {} UTC to {} UTC   (it is {} UTC now)"
      .format(start_time.strftime("%Y-%m-%d %H:%M"),
              end_time.strftime("%Y-%m-%d %H:%M"),
              _now_utc.strftime("%Y-%m-%d %H:%M")))
if start_time > _now_utc:
    print("  start_time is in the future here, so nothing can match it. "
          "Your console's clock is ahead of UTC; take the difference off "
          "the times you typed.")
print("")

group_by = [piece.strip().lower()
            for piece in str(_input("group_by", "severity")).split(",")
            if piece.strip()]
unknown = [g for g in group_by if g not in GROUPABLE]
if unknown:
    raise ValueError(
        "group_by named {} , which cannot be grouped on. Choose from: {}."
        .format(", ".join(repr(u) for u in unknown),
                ", ".join(sorted(GROUPABLE))))
if not group_by:
    group_by = ["severity"]

#: The same two rules the poll applies, because a count of what the
#: console has is only comparable with Swimlane if it counts the alerts
#: that were meant to get there.
#:
#: Without these, every SafeBreach alert and every CRITICAL one would
#: show up as a record Swimlane is missing - a difference that is really
#: the filter working.
EXCLUDE_GROUPS = {g.strip().lower() for g in
                  str(_input("exclude_groups", "safebreach") or "").split(",")
                  if g.strip()}
SEVERITY_AS = {"critical": "high"}
NO_GROUP_NAME = [0]

excluded = {piece.strip().lower()
            for piece in str(_input("exclude_severities",
                                    "info,informational")).split(",")
            if piece.strip()}
top = int(_input("top", 0))
#: Seconds this run may take, from the task. The platform kills a task
#: at a limit of its own and keeps the output when it does, so a
#: deadline above that limit reports nothing at all - which is how the
#: sync spent a day saying only "Timeout Error".
TASK_DEADLINE = int(_input("task_seconds", TASK_DEADLINE) or TASK_DEADLINE)

#: Which field on the application holds the alert's own creation time.
#:
#: Named from the task when it matters, because the default cannot be
#: told apart from here. An application can carry a field called
#: "Created At" that the sync fills with the console's createdAt, and
#: Swimlane has a built-in field of its own with that name holding when
#: the RECORD was written. Those are different instants - minutes apart
#: for a poll, days apart for a backfill - and a comparison against the
#: wrong one reports a gap that is really a clock difference.
#:
#: opened-time is the unambiguous one: FIELD_MAP["openedTime"] in the
#: sync fills it from the console's createdAt and nothing else writes it.
CREATED_FIELD = str(_input("created_field", "") or "").strip()

#: How long after its alert a record may have been written.
#:
#: The server-side cut is made on the record's own creation time, which
#: runs behind the alert's by however long the sync took to get to it -
#: minutes for a poll, longer for a backfill. The cut is widened by this
#: so nothing in the window is missed, and the exact comparison happens
#: afterwards on created_field.
#:
#: Raise it if records were backfilled long after the alerts they are
#: for; the only cost is a larger read.
RECORD_MARGIN_HOURS = int(_input("record_margin_hours", 24) or 24)

#: One call gets a third of it, so two can fail and the run still has
#: time to come back and say which.
S1_TIMEOUT = max(2, min(S1_TIMEOUT, TASK_DEADLINE // 3))

#: And all the reading together gets half, because a page count is not a
#: time bound: fifty pages at the call cap is longer than the task is
#: allowed, and nothing inside a page walk stops it.
READ_BUDGET_SECONDS = max(2, TASK_DEADLINE // 2)

page_size = min(int(_input("page_size", 1000)), 1000)
max_pages = int(_input("max_pages", 30))

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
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
# Fetching
# ======================================================================

#: The shapes a console might accept for "severity is not one of these".
#:
#: Which one works differs between versions, and a rejected filter takes
#: the whole query with it - so they are tried in turn. stringNotEqual is
#: the one this console is known to take; stringNotIn was tried first and
#: refused, which left 116 INFO alerts in the console's own total and the
#: two numbers looking like a fault when they were a filter.
#:
#: stringNotEqual carries one value, so it is only offered when there is
#: one severity to exclude.
def severity_filter_shapes(values):
    shapes = []
    if len(values) == 1:
        shapes.append({"fieldId": "severity",
                       "stringNotEqual": {"value": values[0]}})
    shapes.append({"fieldId": "severity", "stringNotIn": {"values": values}})
    # An allow-list, last. The console refused both exclusions above, and
    # the positive form is the one its filters are built around - the sync
    # has always used stringEqual. Naming what to keep says the same thing
    # as naming what to drop, and makes the console's own totalCount count
    # the same set this table does.
    keep = [s for s in ALL_SEVERITIES if s not in values]
    if keep:
        shapes.append({"fieldId": "severity", "stringIn": {"values": keep}})
    return shapes


#: Which shape to use, settled on the first call. None means the console
#: refused them all and the exclusion happens on this side.
_severity_shape = 0


def build_filters():
    """The window, and the severity exclusion if the console will take it."""
    filters = [{
        "fieldId": "createdAt",
        "dateTimeRange": {
            "start": int(start_time.timestamp() * 1000),
            "end": int(end_time.timestamp() * 1000),
            "startInclusive": True, "endInclusive": True,
        },
    }]
    if _severity_shape is not None and excluded:
        # Asking the console not to send them at all beats counting them
        # and throwing them away: a page of bandwidth per thousand, and the
        # console's own totalCount then counts the same set the table does.
        shapes = severity_filter_shapes([s.upper() for s in sorted(excluded)])
        if _severity_shape < len(shapes):
            filters.append(shapes[_severity_shape])
    return filters


def post_graphql(variables):
    """One call, retried on the codes that are worth retrying."""
    body = {"query": QUERY, "variables": variables}
    last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = requests.post(API_URL, headers=HEADERS,
                                     data=json.dumps(body),
                                     timeout=S1_TIMEOUT)
        except requests.RequestException as error:
            last = str(error)
            if attempt == MAX_ATTEMPTS:
                raise
            time.sleep(attempt)
            continue
        if response.status_code in RETRY_ON and attempt < MAX_ATTEMPTS:
            last = "HTTP {}".format(response.status_code)
            time.sleep(attempt)
            continue
        if response.status_code >= 400:
            raise RuntimeError("HTTP {} from the console: {}".format(
                response.status_code, response.text[:400]))
        parsed = response.json()
        if parsed.get("errors"):
            raise RuntimeError("the console refused the query: {}".format(
                json.dumps(parsed["errors"])[:400]))
        return parsed
    raise RuntimeError("gave up after {} attempts ({})".format(
        MAX_ATTEMPTS, last))


def fetch_alerts():
    """Every alert in the window, following the cursor. (nodes, reported)."""
    global _severity_shape
    nodes, after, reported, pages = [], None, None, 0

    while pages < max_pages:
        variables = {"filters": build_filters(), "sortBy": "createdAt",
                     "sortOrder": "DESC", "first": page_size}
        if after:
            variables["after"] = after
        try:
            parsed = post_graphql(variables)
        except RuntimeError as error:
            text = str(error)
            refused = ("severity" in text or "FilterInput" in text
                       or "stringNotIn" in text or "stringNotEqual" in text)
            if _severity_shape is not None and excluded and refused:
                shapes = severity_filter_shapes(
                    [s.upper() for s in sorted(excluded)])
                _severity_shape += 1
                if _severity_shape < len(shapes):
                    print("the console would not take that severity filter; "
                          "trying another shape")
                else:
                    print("the console would not take any severity filter; "
                          "excluding on this side instead, so its own total "
                          "counts alerts this table does not")
                    _severity_shape = None
                continue
            raise
        block = (parsed.get("data") or {}).get("alerts") or {}
        if reported is None:
            reported = block.get("totalCount")
        nodes.extend(edge.get("node") or {}
                     for edge in (block.get("edges") or []))
        pages += 1
        info = block.get("pageInfo") or {}
        if not info.get("hasNextPage"):
            break
        after = info.get("endCursor")
        if not after:
            break
    else:
        print("stopped at max_pages ({}). Raise it, or narrow the window - "
              "the count below is short.".format(max_pages))
    return nodes, reported, pages


# ======================================================================
# Grouping
# ======================================================================

def dig(node, path):
    """A dotted path into the alert, with numbers indexing a list."""
    value = node
    for piece in path.split("."):
        if value is None:
            return None
        if piece.isdigit():
            if not isinstance(value, (list, tuple)) or len(value) <= int(piece):
                return None
            value = value[int(piece)]
        elif isinstance(value, dict):
            value = value.get(piece)
        else:
            return None
    return value


def value_for(node, wanted):
    """What this alert's value is for one grouping, as text."""
    if wanted == "day" or wanted == "hour":
        raw = node.get("createdAt")
        if not raw:
            return "(none)"
        text = str(raw).strip().replace("Z", "+00:00")
        try:
            when = datetime.fromisoformat(text).astimezone(timezone.utc)
        except ValueError:
            return "(unparseable)"
        return when.strftime("%Y-%m-%d" if wanted == "day"
                             else "%Y-%m-%d %H:00")

    paths = GROUPABLE[wanted]
    paths = paths if isinstance(paths, list) else [paths]
    for path in paths:
        value = dig(node, path)
        if value in (None, "", []):
            continue
        if isinstance(value, (list, tuple)):
            # An alert can carry several. Joined rather than split into
            # rows, so the rows still add up to the total.
            return ", ".join(str(v) for v in value if v is not None) or "(none)"
        return str(value)
    return "(none)"


def group_name_of(node):
    """The alert's scope group, wherever this console keeps it."""
    for block in (node.get("detectionTime"), node.get("realTime")):
        if not isinstance(block, dict):
            continue
        scope = block.get("scope")
        if isinstance(scope, dict):
            name = scope.get("groupName")
            if not name and isinstance(scope.get("group"), dict):
                name = scope["group"].get("name")
            if name:
                return str(name)
    meta = node.get("s1_detection_metadata")
    if isinstance(meta, dict) and meta.get("group_name"):
        return str(meta["group_name"])
    return ""


def excluded_reason(node):
    severity = str(node.get("severity") or "").strip().lower()
    if severity in excluded:
        return "severity {}".format(node.get("severity"))
    # The same exclusion the poll applies, or this side counts alerts
    # that were never meant to reach Swimlane and reports the difference
    # as missing records.
    group = group_name_of(node).strip().lower()
    if group:
        if any(bad in group for bad in EXCLUDE_GROUPS):
            return "group {}".format(group_name_of(node))
    elif EXCLUDE_GROUPS:
        NO_GROUP_NAME[0] += 1
    return None


def table(rows, headings):
    """The counts as a plain table, widest column first."""
    widths = [max(len(headings[i]),
                  max((len(str(r[0][i])) for r in rows), default=0))
              for i in range(len(headings))]
    count_width = max(len("count"),
                      max((len(str(r[1])) for r in rows), default=1))

    def line(cells, count):
        return "  ".join(
            str(cells[i]).ljust(widths[i]) for i in range(len(widths))
        ) + "  " + str(count).rjust(count_width)

    out = [line(headings, "count"),
           "  ".join("-" * w for w in widths) + "  " + "-" * count_width]
    for key, count in rows:
        out.append(line(key, count))
    out.append("  ".join("-" * w for w in widths) + "  " + "-" * count_width)
    out.append(line(["total"] + [""] * (len(widths) - 1),
                    sum(c for _, c in rows)))
    return "\n".join(out)


def field_names(app):
    """Every name and key the application answers to."""
    names = set()
    for attribute in ("_fields_by_name", "field_definitions", "fields"):
        value = getattr(app, attribute, None)
        items = []
        if isinstance(value, dict):
            items = list(value.items())
        elif isinstance(value, (list, tuple)):
            items = [(None, body) for body in value]
        for key, body in items:
            if isinstance(key, str):
                names.add(key)
            if isinstance(body, dict):
                for which in ("name", "key"):
                    if body.get(which):
                        names.add(body[which])
        if names:
            break
    return names


def pick(candidates, names):
    """The first candidate the application actually has."""
    for candidate in candidates:
        if candidate in names:
            return candidate
    return None


def swimlane_counts():
    """The same window and the same groupings, counted on the application.

    Read-only. Records are filtered on the created field server-side where
    the application allows it, and on this side where it does not.
    """
    from swimlane import Swimlane
    from swimlane.core.search import GTE, LTE

    user = _input("swimlane_user", required=True)
    password = _input("swimlane_pwd", required=True)
    app_name = _input("app_name", required=True)

    client = Swimlane(sw_context.config["InternalSwimlaneUrl"], user,
                      password, verify_ssl=False,
                      default_timeout=S1_TIMEOUT,
                      verify_server_version=False, retry=False)
    app = client.apps.get(name=app_name)
    names = field_names(app)

    created = pick(SWIMLANE_CREATED, names)
    if not created:
        return None, ("the application has no {} field, so its records "
                      "cannot be put in the same window."
                      .format(" or ".join(repr(c) for c in SWIMLANE_CREATED)))

    wanted = {}
    for group in group_by:
        if group in ("day", "hour"):
            wanted[group] = created
            continue
        field = pick(SWIMLANE_FIELDS.get(group, ()), names)
        if not field:
            return None, ("the application has no field for {!r}. Tried {}."
                          .format(group, ", ".join(
                              repr(c) for c in SWIMLANE_FIELDS.get(group, ()))))
        wanted[group] = field

    if CREATED_FIELD:
        if CREATED_FIELD not in names:
            raise ValueError(
                "created_field {!r} is not a field on {!r}. The window is "
                "compared against it, so a name that does not exist would "
                "silently compare against nothing."
                .format(CREATED_FIELD, app_name))
        created = CREATED_FIELD
    print("  windowing Swimlane on {!r}. If that is the record's own "
          "creation time rather than the alert's, the comparison is "
          "against the wrong clock - pass created_field=opened-time."
          .format(created))

    alert_id = pick(SWIMLANE_ALERT_ID, names)
    columns = sorted({created} | set(wanted.values())
                     | ({alert_id} if alert_id else set()))
    def read_bounded(search):
        """Pages, until the budget runs out - and it says if it did."""
        got, began = [], time.time()
        for record in search:
            if time.time() - began > READ_BUDGET_SECONDS:
                INCOMPLETE.append(
                    "the Swimlane read stopped after {}s with {} record(s); "
                    "there are more. Narrow the window."
                    .format(READ_BUDGET_SECONDS, len(got)))
                print("  " + INCOMPLETE[-1])
                break
            got.append(record)
        return got

    # Two fields, two jobs, and conflating them was the mistake.
    #
    # The window has to be narrowed BY SWIMLANE, or the read is the whole
    # application and never finishes. Only an indexed date field can do
    # that, and on this application that is the record's own Created At.
    #
    # But Created At is when the ROW was written, not when the alert
    # happened - days apart for anything backfilled - so it cannot be
    # what the counts are compared on. opened-time can, and it is TEXT
    # here: a date range filter on it is refused, which is what sent this
    # into reading every record.
    #
    # So Created At does the coarse server-side cut, widened by a margin
    # because a row is always written at or after its alert, and
    # created_field does the exact comparison in memory afterwards.
    coarse = pick(("Created At", "created-at"), names) or created
    margin = timedelta(hours=RECORD_MARGIN_HOURS)
    filtered_here = True
    try:
        if coarse == created:
            raise RuntimeError("no separate record-created field")
        print("  narrowing on {!r} from {} UTC (the window less {}h, because "
              "a record is written at or after its alert), then comparing "
              "on {!r}".format(coarse,
                               (start_time - margin).strftime("%Y-%m-%d %H:%M"),
                               RECORD_MARGIN_HOURS, created))
        records = read_bounded(app.records.search(
            (coarse, GTE, start_time - margin), (coarse, LTE, end_time + margin),
            limit=SWIMLANE_MAX_RECORDS, page_size=1000,
            columns=sorted(set(columns) | {coarse})))
    except Exception as error:
        print("  ({} could not narrow the read - {}; reading what there is "
              "and comparing here)".format(coarse, str(error)[:90]))
        records = read_bounded(app.records.search(
            limit=SWIMLANE_MAX_RECORDS, page_size=1000, columns=columns))

    def when_of(record):
        try:
            value = record[created]
        except Exception:
            return None
        if value is None:
            return None
        if isinstance(value, str):
            text = value.strip().replace("Z", "+00:00")
            try:
                value = datetime.fromisoformat(text)
            except ValueError:
                return None
        try:
            return (value.replace(tzinfo=timezone.utc)
                    if value.tzinfo is None else value.astimezone(timezone.utc))
        except AttributeError:
            return None

    tally, inside, undated = {}, 0, 0
    by_id = {}
    for record in records:
        when = when_of(record)
        if filtered_here:
            if when is None:
                undated += 1
                continue
            if not (start_time <= when <= end_time):
                continue
        inside += 1
        key = []
        for group in group_by:
            if group in ("day", "hour"):
                key.append("(none)" if when is None else when.strftime(
                    "%Y-%m-%d" if group == "day" else "%Y-%m-%d %H:00"))
                continue
            try:
                value = record[wanted[group]]
            except Exception:
                value = None
            if value in (None, "", []):
                key.append("(none)")
            elif isinstance(value, (list, tuple)):
                key.append(", ".join(str(v) for v in value) or "(none)")
            else:
                key.append(str(value))
        key = tuple(key)
        tally[key] = tally.get(key, 0) + 1
        if alert_id:
            try:
                value = record[alert_id]
            except Exception:
                value = None
            if value not in (None, ""):
                by_id[str(value)] = key

    note = None
    if len(records) >= SWIMLANE_MAX_RECORDS:
        note = ("stopped at {} records, so this count is short. Raise "
                "SWIMLANE_MAX_RECORDS.".format(SWIMLANE_MAX_RECORDS))
    return {"app": app_name, "created_field": created,
            "fields": wanted, "in_window": inside,
            "read": len(records), "undated": undated,
            "filtered_here": filtered_here, "tally": tally,
            "by_id": by_id, "alert_id_field": alert_id,
            "note": note}, None


def main():
    nodes, reported, pages = fetch_alerts()

    counted, skipped = [], {}
    for node in nodes:
        why = excluded_reason(node)
        if why:
            skipped[why] = skipped.get(why, 0) + 1
            continue
        counted.append(node)

    tally, console_by_id = {}, {}
    for node in counted:
        key = tuple(value_for(node, g) for g in group_by)
        tally[key] = tally.get(key, 0) + 1
        if node.get("id"):
            console_by_id[str(node["id"])] = key
    rows = sorted(tally.items(), key=lambda item: (-item[1], item[0]))
    shown = rows[:top] if top else rows

    def rule(title):
        print("")
        print("=" * 64)
        print("  {}".format(title))
        print("=" * 64)

    # ---- 1. SentinelOne ------------------------------------------------
    rule("1. SENTINELONE")
    print("window      {} to {}  (UTC)".format(
        start_time.strftime("%Y-%m-%d %H:%M"),
        end_time.strftime("%Y-%m-%d %H:%M")))
    print("windowed on createdAt")
    print("severity    {}".format(
        "all" if not excluded
        else "excluding {}{}".format(
            ", ".join(sorted(excluded)),
            "" if _severity_shape is not None
            else "  (on this side - the console refused the filter, so the "
                 "console's own total counts them and this table does not)")))
    print("grouped by  {}".format(", ".join(group_by)))
    print("")
    if reported is not None:
        print("the console reports {} alert(s) matching; {} fetched over {} "
              "page(s)".format(reported, len(nodes), pages))
    for why, count in sorted(skipped.items(), key=lambda i: -i[1]):
        print("  not counted {:<6} {}".format(count, why))
    print("counted     {}".format(len(counted)))
    print("")
    if rows:
        print(table(shown, list(group_by)))
        if top and len(rows) > top:
            print("({} of {} rows shown; the total above is of those {})"
                  .format(len(shown), len(rows), len(shown)))
    else:
        print("nothing to count in this window.")

    result = {
        # Present and non-empty means the numbers below are not a
        # reconciliation. Checked first by anything reading this.
        "incomplete": list(INCOMPLETE),
        "trustworthy": not INCOMPLETE,
        "window_start": start_time.isoformat(timespec="seconds"),
        "window_end": end_time.isoformat(timespec="seconds"),
        "grouped_by": group_by,
        "excluded_severities": sorted(excluded),
        "sentinelone": {
            "reported_by_console": reported,
            "fetched": len(nodes),
            "counted": len(counted),
            "not_counted": skipped,
            "pages": pages,
            "rows": [{"key": dict(zip(group_by, key)), "count": count}
                     for key, count in rows],
        },
    }

    # ---- 2. Swimlane ---------------------------------------------------
    if not SWIMLANE:
        return result

    rule("2. SWIMLANE")
    try:
        side, problem = swimlane_counts()
    except Exception as error:
        side, problem = None, "{}: {}".format(
            type(error).__name__, str(error)[:200])

    if problem or side is None:
        print("not counted: {}".format(problem or "no result"))
        result["swimlane"] = {"ok": False, "message": problem}
        return result

    print("application {}".format(side["app"]))
    print("windowed on {}{}".format(
        side["created_field"],
        "  (compared here - the application would not filter on it)"
        if side["filtered_here"] else ""))
    print("grouped by  {}".format(", ".join(
        "{} -> {}".format(g, side["fields"][g]) for g in group_by)))
    print("")
    print("records in the window  {}".format(side["in_window"]))
    if side["undated"]:
        print("  no {} at all  {}".format(side["created_field"],
                                          side["undated"]))
    if side["note"]:
        print("  {}".format(side["note"]))
    print("")
    srows = sorted(side["tally"].items(), key=lambda i: (-i[1], i[0]))
    if srows:
        print(table(srows[:top] if top else srows, list(group_by)))
    else:
        print("nothing on the application in this window.")

    result["swimlane"] = {
        "ok": True, "app": side["app"],
        "created_field": side["created_field"],
        "fields": side["fields"], "in_window": side["in_window"],
        "rows": [{"key": dict(zip(group_by, key)), "count": count}
                 for key, count in srows],
    }

    # ---- 3. The two side by side ---------------------------------------
    rule("3. THE DIFFERENCE")
    if SEVERITY_AS:
        print("  ({} on the console counts as {} here, because that is what "
              "the sync writes)".format(
                  ", ".join(sorted(SEVERITY_AS)),
                  ", ".join(sorted(set(SEVERITY_AS.values())))))
    if INCOMPLETE:
        # Said before the numbers, not after, because a difference from a
        # truncated read is not a small error - it is a gap that does not
        # exist, and this is the section somebody acts on.
        print("")
        for line in INCOMPLETE:
            print("  !! {}".format(line))
        print("  !! so the rows below are NOT a reconciliation. Every")
        print("     missing-from-Swimlane figure is inflated by whatever")
        print("     was not read. Narrow the window and run it again.")
        print("")
    # Folded, because the two systems spell the same thing differently -
    # the console says LOW and the application says Low. Compared as they
    # came, every row showed a false difference in both directions and the
    # totals agreeing was the only clue that nothing was wrong.
    def fold(key):
        # Lowercased, and renamed the way the sync renames on the way in.
        # Sections 1 and 2 stay literal - the console says CRITICAL and
        # the application says High, and both are true - but comparing
        # them unrenamed would show every critical alert as missing.
        out = []
        for part in key:
            text = str(part).strip().lower()
            out.append(SEVERITY_AS.get(text, text))
        return tuple(out)

    left, right, labels = {}, {}, {}
    for key, count in tally.items():
        left[fold(key)] = left.get(fold(key), 0) + count
        labels.setdefault(fold(key), key)
    for key, count in side["tally"].items():
        right[fold(key)] = right.get(fold(key), 0) + count
        # The console's spelling wins where both have one, so the left
        # column reads as the console does.
        labels.setdefault(fold(key), key)

    compared = []
    for folded in sorted(set(left) | set(right),
                         key=lambda k: (-(left.get(k, 0) + right.get(k, 0)), k)):
        a, b = left.get(folded, 0), right.get(folded, 0)
        compared.append((labels[folded], a, b, b - a))

    widths = [max(len(group_by[i]),
                  max((len(str(k[i])) for k, _, _, _ in compared), default=0))
              for i in range(len(group_by))]

    def row(cells, a, b, d):
        return ("  ".join(str(cells[i]).ljust(widths[i])
                          for i in range(len(widths)))
                + "  " + str(a).rjust(12) + "  " + str(b).rjust(8)
                + "  " + str(d).rjust(10))

    print(row(list(group_by), "sentinelone", "swimlane", "difference"))
    print("  ".join("-" * w for w in widths) + "  " + "-" * 12 + "  "
          + "-" * 8 + "  " + "-" * 10)
    for key, a, b, d in compared:
        print(row(list(key), a, b, "" if d == 0 else "{:+d}".format(d)))
    print("  ".join("-" * w for w in widths) + "  " + "-" * 12 + "  "
          + "-" * 8 + "  " + "-" * 10)
    total_a, total_b = len(counted), side["in_window"]
    print(row(["total"] + [""] * (len(widths) - 1), total_a, total_b,
              "" if total_b == total_a else "{:+d}".format(total_b - total_a)))
    print("")
    if total_a == total_b:
        print("the two agree.")
    else:
        print("{} alert(s) {} in Swimlane than SentinelOne has for this "
              "window.".format(abs(total_b - total_a),
                               "fewer" if total_b < total_a else "more"))
        print("Before reading that as a fault: the console windows on "
              "createdAt and so does this, but an alert whose record was "
              "created by a later sync still carries the console's "
              "createdAt, so the boundary is the usual cause. A larger gap "
              "is alerts never synced - the sync's RECONCILE mode lists "
              "them by id.")

    result["difference"] = {
        "sentinelone_total": total_a, "swimlane_total": total_b,
        "delta": total_b - total_a,
        "rows": [{"key": dict(zip(group_by, k)), "sentinelone": a,
                  "swimlane": b, "delta": d} for k, a, b, d in compared],
    }

    # ---- 4. Which alerts, not how many ---------------------------------
    #
    # A count says three alerts disagree. This says which three, which is
    # the difference between a number to worry about and a thing to fix.
    stored_by_id = side.get("by_id") or {}
    if not side.get("alert_id_field"):
        print("")
        print("(the application has no {} field, so the two sides can only "
              "be counted, not matched alert by alert)"
              .format(" or ".join(repr(c) for c in SWIMLANE_ALERT_ID)))
        return result

    missing = [i for i in console_by_id if i not in stored_by_id]
    extra = [i for i in stored_by_id if i not in console_by_id]
    disagree = []
    for alert_id, key in sorted(console_by_id.items()):
        other = stored_by_id.get(alert_id)
        if other is None:
            continue
        if fold(key) != fold(other):
            disagree.append((alert_id, key, other))

    rule("4. WHICH ALERTS")

    def name_them(ids):
        shown = sorted(ids)[:NAME_AT_MOST] if NAME_AT_MOST else sorted(ids)
        for one in shown:
            print("  {}".format(one))
        if NAME_AT_MOST and len(ids) > NAME_AT_MOST:
            print("  ... and {} more".format(len(ids) - NAME_AT_MOST))

    if not (missing or extra or disagree):
        print("every alert in this window is on the application, with the "
              "same {}.".format(", ".join(group_by)))
        result["by_alert"] = {"missing": [], "extra": [], "disagree": []}
        return result

    if missing:
        print("in SentinelOne, not in Swimlane  ({})".format(len(missing)))
        print("  the sync has not stored these. Run it over this window "
              "and they will be created.")
        name_them(missing)
        print("")
    if disagree:
        print("on both, but holding different values  ({})"
              .format(len(disagree)))
        print("  the record was stored when the console said something "
              "else. A sync over this window with UPDATE_EXISTING True "
              "brings them into line.")
        for alert_id, mine, theirs in (
                disagree[:NAME_AT_MOST] if NAME_AT_MOST else disagree):
            print("  {}   console {}   swimlane {}".format(
                alert_id, ", ".join(mine), ", ".join(theirs)))
        if NAME_AT_MOST and len(disagree) > NAME_AT_MOST:
            print("  ... and {} more".format(len(disagree) - NAME_AT_MOST))
        print("")
    if extra:
        print("in Swimlane, not in this window of SentinelOne  ({})"
              .format(len(extra)))
        print("  not necessarily wrong: an alert the console no longer "
              "returns, or one whose createdAt falls outside the window "
              "while its record was made inside it.")
        name_them(extra)

    result["by_alert"] = {
        "missing": sorted(missing)[:200],
        "extra": sorted(extra)[:200],
        "disagree": [{"alert_id": a, "sentinelone": dict(zip(group_by, m)),
                      "swimlane": dict(zip(group_by, o))}
                     for a, m, o in disagree[:200]],
        "counts": {"missing": len(missing), "extra": len(extra),
                   "disagree": len(disagree)},
    }
    return result


def run_with_deadline():
    """main(), but it always comes back.

    A task Swimlane kills returns nothing - not even the window it was
    counting. A thread with a deadline returns a partial answer and says
    it is partial, which can at least be acted on.
    """
    if not TASK_DEADLINE:
        return main()

    import threading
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
        message = ("gave up after {}s. Narrow the window, lower page_size, "
                   "or raise TASK_DEADLINE if Swimlane allows the task "
                   "longer.".format(TASK_DEADLINE))
        print(message)
        try:
            sys.stdout.flush()
        except Exception:
            pass
        return {"ok": False, "timed_out": True, "seconds": TASK_DEADLINE,
                "message": message}
    return box.get("result") or {"ok": False, "message": "no result"}


def jsonable(value, depth=0):
    """The same value, in types json.dump will take.

    Swimlane serialises the task context after the script returns, with no
    default=, so a value it cannot encode is a traceback in place of the
    result - on a run that has already finished and already printed its
    table.
    """
    if depth > 12:
        return str(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): jsonable(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(str(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [jsonable(v, depth + 1) for v in value]
    return str(value)


result = jsonable(run_with_deadline())
try:
    sw_outputs
except NameError:
    print("\nRESULT: {}".format(json.dumps(result, default=str)))
else:
    if isinstance(sw_outputs, dict):
        sw_outputs.update(result)
    elif isinstance(sw_outputs, list):
        sw_outputs.append(result)
