"""Claim a case: stamp the time, and calculate time to respond.

One job. No console call, no SLA table, no assignment, no guards that can
quietly decide not to. Press it and the two fields are filled.

  time to respond = now - when the alert arrived

"Now" is the moment of the press. "When the alert arrived" is the first of
ARRIVED_FROM that the record actually holds.

Every decision it makes is printed, so if a field comes out empty the line
above says why rather than leaving it to be inferred.

----------------------------------------------------------------------
Inputs

  swimlane_user   required   credentials
  swimlane_pwd    required   credentials
  record_id       required   record : Record ID
  app_name        optional   overrides APP_NAME below
  claimed_by      optional   who pressed it; the task's own user otherwise
----------------------------------------------------------------------
"""

from datetime import datetime, timezone

from swimlane import Swimlane

APP_NAME = "Test | SentinelOne Case Management Application"

#: Where the answer goes. Every spelling is tried; the first the
#: application has wins.
RESPOND_FIELD = ("time-to-respond", "time_to_respond", "Time To Respond")
CLAIMED_FIELD = ("claimed_at", "Claimed Time", "claimed-time")
STATUS_FIELD = ("alert-status", "Alert Status")
WHO_FIELD = ("na.offense-assigned-to", "Offense Assigned To")

#: When the alert arrived, in order of preference.
ARRIVED_FROM = ("Detection Time", "detection-time", "Detected At",
                "detected-at", "Opened Time", "opened-time",
                "Created At", "created-at", "First Seen At", "first-seen-at")

#: What the status becomes on a claim. Set to None to leave it alone.
CLAIM_STATUS = "In Progress"

#: minutes, or "hours" / "seconds"
UNIT = "minutes"


def _input(name, default=None):
    value = sw_context.inputs.get(name, default)
    return default if value in (None, "", []) else value


def clean(value):
    text = str(value or "").strip()
    return None if text.lower() in ("text value", "none", "null", "") else text


def to_datetime(value):
    """A timestamp from whatever the field holds."""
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


def main():
    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        _input("swimlane_user"), _input("swimlane_pwd"),
                        verify_ssl=False)
    app = swimlane.apps.get(name=_input("app_name", APP_NAME))

    record_id = clean(_input("record_id"))
    if not record_id:
        print("record_id is empty - bind it to the record's Record ID")
        return {"ok": False, "message": "no record_id"}
    record = app.records.get(id=record_id)
    print("record {}".format(record_id))

    # Which of the candidate names this application actually has.
    names = set()
    for attribute in ("field_definitions", "_fields_by_name", "fields"):
        value = getattr(app, attribute, None)
        if isinstance(value, dict):
            for key, body in value.items():
                names.add(key)
                if isinstance(body, dict):
                    for which in ("name", "key"):
                        if body.get(which):
                            names.add(body[which])
        elif isinstance(value, (list, tuple)):
            for body in value:
                if isinstance(body, dict):
                    for which in ("name", "key"):
                        if body.get(which):
                            names.add(body[which])
        if names:
            break

    def field(candidates):
        for candidate in candidates:
            if candidate in names:
                return candidate
        return None

    def read(candidates):
        name = field(candidates)
        if not name:
            return None, None
        try:
            return name, record[name]
        except Exception as error:
            print("  cannot read {!r}: {}".format(name, str(error)[:120]))
            return name, None

    now = datetime.now(timezone.utc)

    # When did it arrive?
    arrived, arrived_from = None, None
    for candidate in ARRIVED_FROM:
        name, value = read((candidate,))
        if not name:
            continue
        print("  {} = {!r}".format(name, value))
        if value:
            arrived, arrived_from = aware(to_datetime(value)), name
            if arrived:
                break
            print("    ...could not be read as a time")

    minutes = None
    if arrived is None:
        print("no arrival time on this record, so time to respond cannot be "
              "calculated. Looked for: {}".format(", ".join(ARRIVED_FROM)))
    else:
        seconds = (now - arrived).total_seconds()
        divisor = {"seconds": 1, "minutes": 60, "hours": 3600}[UNIT]
        minutes = round(seconds / divisor, 2)
        print("arrived {} ({}), claimed {} -> {} {}".format(
            arrived.isoformat(), arrived_from, now.isoformat(), minutes, UNIT))
        if minutes < 0:
            print("that is negative, so it is not written - the arrival time "
                  "is in the future relative to this server's clock")
            minutes = None

    # Write.
    written = {}
    target = field(RESPOND_FIELD)
    if not target:
        print("no field matches {} - the application has: {}".format(
            RESPOND_FIELD,
            ", ".join(sorted(n for n in names if "respond" in n.lower()))
            or "nothing with 'respond' in the name"))
    elif minutes is not None:
        written[target] = minutes

    stamp = field(CLAIMED_FIELD)
    if stamp:
        written[stamp] = now

    who = clean(_input("claimed_by")) or getattr(sw_context, "user", None)
    who = getattr(who, "email", None) or getattr(who, "display_name", None) \
        or (who if isinstance(who, str) else None)
    owner = field(WHO_FIELD)
    if owner and who:
        written[owner] = who

    if CLAIM_STATUS:
        status = field(STATUS_FIELD)
        if status:
            written[status] = CLAIM_STATUS

    for name, value in written.items():
        try:
            record[name] = value
            print("  {} <- {!r}".format(name, value))
        except Exception as error:
            print("  {} refused {!r}: {}".format(name, value, str(error)[:150]))
    if written:
        record.save()
        print("saved")

    return {"ok": minutes is not None, "time_to_respond": minutes,
            "unit": UNIT, "arrived_from": arrived_from,
            "claimed_at": now.isoformat(), "claimed_by": who,
            "written": {k: str(v) for k, v in written.items()},
            "message": ("time to respond {} {}".format(minutes, UNIT)
                        if minutes is not None else
                        "claimed, but time to respond could not be "
                        "calculated - see the log above")}


result = main()
try:
    sw_outputs
except NameError:
    print("RESULT: {}".format(result))
else:
    if isinstance(sw_outputs, dict):
        sw_outputs.update(result)
    elif isinstance(sw_outputs, list):
        sw_outputs.append(result)
