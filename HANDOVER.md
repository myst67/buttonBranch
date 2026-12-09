# SentinelOne ↔ Swimlane: what is known

Written to be pasted into a fresh conversation as context. Everything
here was established by running the code against the live tenant, not
inferred — where something is still a guess it says so.

No tenant hostnames, record ids, alert ids or addresses: substitute your
own.


## The scripts, and which question each answers

| task | script | question |
|---|---|---|
| `PollAlerts` | `test/N_poll_alerts.py` | what is new? runs every 2 min |
| `RepairMissing` | `test/R_repair_missing.py` | what is missing? runs every 30 min |
| `Test` | `test/F_sentinelone_alerts.py` | backfills and single-alert lookups |
| `AlertCounts` | `test/S_alert_counts.py` | do the two systems agree? |
| `ClaimCase` `CloseCase` `HoldCase` `ReInvestigate` | `test/M_*.py` | the case buttons |

`PollAlerts` is `Test` with ~1400 lines of machinery removed: no schema
introspection, no raw-record fetching, no bulk id reads, no backfill, no
reconcile. Each of those had its own way of spending a run.

A poll and a repair are different questions. The poll windows on
`createdAt`, so an alert created on Saturday is only ever returned by a
query covering Saturday — every run since asks about the last 15
minutes. An alert that reaches the console late (impossible-travel does
by nature) is missed permanently. Widening the poll is not the fix; the
repair run is.


## The platform, learned the hard way

**Swimlane kills a task at a limit of its own and keeps the output.** A
task that overruns returns the words "Timeout Error" and nothing else —
no stdout, no stage timings. So a script's own deadline must fire
*under* the platform's, or its report never escapes. `TASK_DEADLINE`
is an input (`task_seconds`); 30 works, 45 does not.

Every bound must sit inside the one above it, or the sum overruns while
each part looks fine:

    deadline 30s  >  budget 20s  >  one alert 12s  >  one call 6s

A guard must reserve what the next unit *could* cost, not what the last
ones did. A loop whose items have all been quick will start another with
half a second left, and that one takes a full call.

**`stop_after`** (in `Test`) runs everything up to a named stage and
returns. When the platform eats the output, whether a run came back at
all is still one bit, and one bit is enough to find the slow stage by
halving. This is what finally located the problem after a day of
guessing.

**Bump `SCRIPT_VERSION` on every change.** A Swimlane task holds a
*copy* of the file. The build stamp prints first; four builds reporting
the same name is worse than no stamp, because it reads as confirmation.


## The Swimlane SDK (swimlane-python 10.19.8)

- `sw_context.user` is a **dictionary**, not an object. `getattr` on it
  always returns the default.
- A record-bound input with no record arrives as the control's
  **placeholder** (`"Text Value"`), not empty.
- `App` has no `field_definitions`. Definitions live in
  **`_fields_by_name`** (name → raw dict with `$type`, `fieldType`,
  `key`, `name`).
- `Swimlane.request` does `kwargs.setdefault('timeout', ...)`, which
  defeats a `requests.Session` patch. Pass `default_timeout=`, and
  `verify_server_version=False` (saves a GET /settings) and
  `retry=False` (it sleeps 5s × 5 on a 5xx).
- `UserAdapter.get` is `@one_of_keyword_only('id', 'display_name')` —
  `email=` raises TypeError, and display-name search matches
  `displayName` **exactly**.
- A **Users/Groups** field needs a *list*, not a bare `User`; the cursor
  method is `select()`, not `add()`.
- `validate_type` raises `ValueError: Value must be one of
  <class 'numbers.Number'>` **from `Report.filter()` too** — so a search
  on a numeric field with a text value fails before any write.
- **`records.search(...)` returns whole records**, and only when it
  matches. Always pass `limit=1` and `columns=[...]`. Without them a
  poll works the first time and times out ever after: the first run
  matches nothing and downloads nothing; the second downloads an entire
  record per alert to learn one bit. `columns` may want the key or the
  display name depending on build — try both, fall back.
- An **unfiltered** `records.search` over a large application never
  returns inside a run, and nothing inside the loop can stop it: the
  time guard runs over the *result*, and the result arrives only when
  the call completes. Never read a whole application on an automatic
  path.
- `bulk_create(*records)` is one request and any single validation
  failure aborts the whole batch.
- Swimlane serialises the task context **after** the script returns,
  with `json.dump` and no `default=` — a `set` in the outputs is a
  TypeError the script cannot catch. Convert before returning.
- A selection field **silently keeps nothing** for an option it does not
  have (single-select) or **raises** (multi-select). Check options
  against `_fields_by_name` first.
- Fields with "Automatic Date Difference" / calculated accept writes and
  discard them.
- A duplicate input parameter on a task fails the whole run with
  "An item with the same key has already been added".


## SentinelOne, this console

- Unified alerts: `POST /web/api/v2.1/unifiedalerts/graphql`,
  `Authorization: ApiToken …`
- **It rejects the severity filter**: `stringNotEqual` is not defined on
  `FilterInput`. Every INFO alert comes back and is dropped locally. So
  a raw alert count is much larger than the count that will be stored —
  decide bulk-vs-per-alert on the count *after* exclusion.
- A refused **filter** and a missing **field** produce the same words
  ("unknown field", "did you mean"). Drop the filter first; do not
  introspect the schema over it. Schema introspection was the original
  cause of every early timeout.
- Fetching the raw record is **one extra HTTP call per alert** plus an
  introspection. Off unless a single `alert_id` is named.
- Windows filter on `createdAt`. The console's own list filters on
  **Reported Time** — not the same field, so boundary alerts differ.
- Times typed into a task input carry no zone and are read as **UTC**.
  The console displays local. Getting this wrong produces an empty
  window reported as a clean success.


## Field mapping (Olin Case Management)

| purpose | key |
|---|---|
| alert id (match key) | `alert-id` — text; the numeric `offense-id` cannot hold a UUID |
| status | `record-status` — options: New, Investigate, On Hold, Re-Investigate, Auto Closed, Bulk Closed, Auto On Hold, Closed. **No "In Progress"** |
| claim state machine | `s1-claim-status` — buttons key off this, **never** `Claim Status` |
| users/groups | `assigned-to--usergroups` |
| assignee address | `na.offense-assigned-to` (text, different field) |
| error from a press | `s1-action-error` |
| timestamps | `detection-time`, `opened-time`, `resolved-time` — **text fields** |
| durations | `time-to-detect`, `time-to-respond`, `time-to-resolve` — minutes, numeric |
| SLA targets | `sla-time-respond`, `sla-time-resolve` — minutes |

**Candidate lists are a trap.** `field()` returns the first candidate
that *exists*; `read()` returns the first that *holds a value*. A
fallback onto a field another process writes is not a fallback, it is a
wrong answer that looks right. This caused three separate bugs:
`Claim Status` answering for `s1-claim-status`; `Resolved Time` (written
by the sync) answering for the button's `closed_at`; and `assigned-to`
(a text field) answering for the Users/Groups field.

A text field handed a `datetime` stores `str(datetime)` —
`2026-12-03 22:26:00+00:00`. Write `%Y-%m-%d %H:%M:%S` instead, and make
readers accept both.


## Rules in force

- `UPDATE_EXISTING = False`. The console does not revise an alert after
  raising it, so a refresh can only put original values back over the
  case. On a 2-minute schedule that is 30 chances an hour to undo
  triage, for nothing.
- SafeBreach excluded — `EXCLUDE_GROUPS = {"safebreach"}`, matched as a
  substring of the scope group. Simulated attack traffic.
- Critical arrives as **High** (`SEVERITY_AS`), applied once in
  `flatten` so the tag, dropdown, weight, SLA and exclusions all agree.
  **This also relaxes the SLA** from 15/240 to 30/480 — awaiting written
  confirmation from the customer.
- INFO/informational excluded.

Both the group filter and the severity rename exist in `PollAlerts`,
`RepairMissing` and `AlertCounts`, and **not** in `Test`. A filter in
one script and not another makes a health check report its own filter as
a gap.


## Reconciliation

Comparing counts needs two different fields and conflating them is the
mistake:

- **Narrowing** the Swimlane read must use an indexed date field the
  server can filter on — the record's own `Created At`. Widen it by a
  margin, because a record is written at or after its alert.
- **Comparing** must use the alert's own time — `opened-time` — because
  `Created At` is when the row was written, days apart for anything
  backfilled.

A count read halfway is not a smaller count, it is a wrong one: every
"missing" figure is inflated by exactly what was not read. `AlertCounts`
reports `trustworthy: false` and says so *before* the numbers rather
than after.

Fold case before comparing: the console says `LOW`, the application says
`Low`, and comparing them raw showed a false difference in both
directions with the totals agreeing as the only clue.


## Practices that paid off here

- A misspelled input is accepted by Swimlane, ignored by the script, and
  replaced by a default — so the run works perfectly and answers a
  different question. `check_inputs()` names unread inputs with
  difflib suggestions. `resume_form`, `loopback_minutes` and
  `loopback_hours` each cost a round before this existed.
- Print the failures that look identical to success. A refused
  `bulk_create`, a refused field write, a bulk read that gave up — all
  were going through a `say()` that `VERBOSE = False` swallowed.
- Measure before changing. The window was blamed three times for what
  was schema introspection; raw-record fetching was found by asking why
  a single `alert_id` run finished in 2.8s and an ordinary one never
  did.
