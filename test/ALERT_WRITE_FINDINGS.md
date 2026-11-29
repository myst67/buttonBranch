# Writing to a unified alert: what has been tried

Placeholders throughout: `<console>` is the tenant's console host, `<uuid>`
the unified alert's id, `<uid>` its numeric `finding_info.uid`, `<account>`
and `<site>` the scope ids.

The alert used throughout is a STAR cloud detection — Detection Product
STAR, attack surface IDENTITY, data source Microsoft 365. A high-severity
alert behaved identically.

## What works

| Call | Result |
|---|---|
| `alerts` query on `/web/api/v2.1/unifiedalerts/graphql` | reads fine |
| `alert(id:) { rawData }` | returns the OCSF record |
| `addAlertNote` | **writes** — notes appear on the alert |

So the token can read the alert and can write a note to it.

## What does not

### 1. `alertTriggerActions` (GraphQL)

```
mutation T($filter: OrFilterSelectionInput, $actions: [TriggerActionInput!]!) {
  alertTriggerActions(filter: $filter, actions: $actions) { __typename }
}
filter:  {"or": [{"and": [{"fieldId": "id", "stringEqual": {"value": "<uuid>"}}]}]}
actions: [{"id": "S1/alert/updateStatus",
           "payload": {"status": {"value": "IN_PROGRESS"}}}]
```

Answers `ActionsTriggered`. Nothing changes — not `status`, not the raw
record's `state`/`state_id`, not `updatedAt`, over twelve seconds of
polling.

Established along the way:

- `TriggerPayloadInput.status` is `AlertUpdate_StatusInput`, which declares
  `value: Status!`; `Status` accepts `IN_PROGRESS`, `NEW`, `RESOLVED`. The
  payload above is built from that schema, not guessed.
- The action id matters: an unknown one fails to deserialise
  (`could not be parsed into an instance of ...TriggerAction`).
  `S1/alert/updateStatus` parses.
- The filter is correct. Sent to the `alerts` **query** it returns exactly
  this alert (`total 1`), and nothing for an id of all zeros.
- `ActionsTriggered` is returned for an alert id of all zeros too, so the
  reply carries no information.
- Every `ViewType` value behaves identically.
- `scope` cannot be supplied: `ScopeSelectorInput` declares `scopeIds` and
  `scopeType`, and the console refuses them together
  (`could not be parsed into an instance of ...filter.ScopeSelector`).

### 2. `/web/api/v2.1/threats/incident`

```
{"filter": {"ids": ["<uid>"]}, "data": {"incidentStatus": "in_progress"}}
```

`HTTP 200`, `affected: 0`, `details: []`. The value is accepted — `"2"` is
rejected with `is not a valid choice`, the word is not — so the call is
well formed and the record is not in the threats collection. Expected: a
STAR cloud detection is not an EDR threat.

### 3. `/web/api/v2.1/cloud-detection/alerts/incident`

Same body. `HTTP 200`, `affected: 0`.

With `<uuid>` instead of `<uid>`: `HTTP 400`,
`filter: ids: 0: Not a valid Identifier.` — so the endpoint is live and the
token may call it (a permissions failure is 401/403, never 400). It simply
holds no record under either id.

A 10-digit id is rejected with `Must be greater than or equal to
100000000000000000`, which fixes the id shape at 18–19 digits. `<uid>` is
19 digits.

### 4. `GET /web/api/v2.1/threats` and `GET /web/api/v2.1/cloud-detection/alerts`

Looked up by every numeric id on the alert, and by storyline, content
hashes and computer name. Nothing is returned. No v2.1 collection holds
this record under any identifier it carries.

### 5. The Alert Ingestion API

```
POST <ingest url>/v1/alerts
Authorization: Bearer <token>
S1-Scope: <account>:<site>
Content-Encoding: gzip
<gzipped OCSF, activity_id 2, finding_info.uid = <uid>>
```

The document is built from the alert's own raw record with `activity_id`
2 (Update), `type_uid` 9960200102 and fresh epoch-millisecond timestamps.

No reachable host. `ingest.<console host>` fails TLS — the certificate is
`*.sentinelone.net`, which covers one label, and that name is two deep.
`ingest-<tenant>`, `<tenant>-ingest`, `ingest.sentinelone.net` and the
console host itself all answer `Exceeded 30 redirects`, i.e. a login page.

The tenant's real Ingest URL is shown in the console and has not been
supplied, so this route is untested rather than ruled out.

### 6. The Swimlane SentinelOne connector (v3.0.2)

Every action it offers is a Threat or an Agent action — Update Threat
Incident, Update Threat Note, Update Threat External Ticket ID, Get Threat
*, Get Agents, Initiate Scan, blocklist and firewall actions. There is no
alert-side action, so the plugin cannot address a cloud detection at all.
`Update Threat Incident` with `<uid>` returns `affected: 0`, matching §2.

## What is left

1. **The real Ingest URL**, from the console. §5 is the only documented
   route for changing a finding and it has never actually been reached.
2. **A browser capture** of the console changing the status by hand
   (F12 → Network → filter `graphql` → change the Status dropdown → copy
   the request). The console does it, so a supported call exists; this is
   that call rather than a reconstruction of it.
3. **SentinelOne support**: what is the supported API for setting the
   status of a unified alert that is neither a threat nor a cloud-detection
   record?

## Meanwhile

The four case buttons are complete on the Swimlane side — status, assignee,
timestamps and the SLA fields — and post a note to the alert recording who
did what, when, how long it took and whether that met the SLA. Only the
console-side status field is outstanding.
