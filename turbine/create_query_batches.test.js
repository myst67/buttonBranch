'use strict';

// Tests for the create_query_batches transformation in the API Query Handler
// playbook. The expression lives in create_query_batches.jsonata, exactly as it
// is pasted into Turbine, so what is tested here is what runs there.
//
//   cd turbine && npm install && npm test

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const jsonata = require('jsonata');

const source = fs.readFileSync(
  path.join(__dirname, 'create_query_batches.jsonata'), 'utf8');

// JSON round trip drops JSONata's internal sequence markers so results compare
// as the plain JSON Turbine hands to the next step.
async function run(input) {
  const result = await jsonata(source).evaluate(input);
  return JSON.parse(JSON.stringify(result));
}

test('compiles - no S0202 from a range inside a filter', () => {
  assert.doesNotThrow(() => jsonata(source));
});

test('the old form is the one Turbine rejected', () => {
  // queries[a..b] is a filter, not an array constructor, so ".." is a syntax
  // error there. Kept as a guard against the slice being "simplified" back.
  assert.throws(
    () => jsonata('queries[$start..($start + batch_size - 1)]'),
    (error) => error.code === 'S0202');
});

test('splits 5 queries into batches of 2, the last one short', async () => {
  const out = await run({ queries: ['q1', 'q2', 'q3', 'q4', 'q5'], batch_size: 2 });
  assert.deepEqual(out, {
    batches: [
      { batch_number: 1, queries: ['q1', 'q2'], query_count: 2 },
      { batch_number: 2, queries: ['q3', 'q4'], query_count: 2 },
      { batch_number: 3, queries: ['q5'], query_count: 1 },
    ],
    total_batches: 3,
    total_queries: 5,
    batch_size: 2,
  });
});

test('an exact multiple fills every batch', async () => {
  const out = await run({ queries: ['a', 'b', 'c', 'd', 'e', 'f'], batch_size: 3 });
  assert.equal(out.total_batches, 2);
  assert.deepEqual(out.batches.map((b) => b.query_count), [3, 3]);
});

test('one query still comes back as lists, not a bare value', async () => {
  const out = await run({ queries: ['only'], batch_size: 2 });
  assert.ok(Array.isArray(out.batches), 'batches is a list');
  assert.ok(Array.isArray(out.batches[0].queries), 'queries is a list');
  assert.deepEqual(out.batches, [
    { batch_number: 1, queries: ['only'], query_count: 1 },
  ]);
});

test('no queries gives an empty batch list', async () => {
  const out = await run({ queries: [], batch_size: 2 });
  assert.deepEqual(out, {
    batches: [], total_batches: 0, total_queries: 0, batch_size: 2,
  });
});

test('batch_size 0 or missing gives no batches instead of an error', async () => {
  const zero = await run({ queries: ['a', 'b'], batch_size: 0 });
  assert.deepEqual(zero.batches, []);
  assert.equal(zero.total_batches, 0);
  assert.equal(zero.total_queries, 2);

  const missing = await run({ queries: ['a', 'b'] });
  assert.deepEqual(missing.batches, []);
  assert.equal(missing.total_batches, 0);
});

test('every query lands in exactly one batch, in order, objects intact', async () => {
  const queries = Array.from({ length: 23 }, (_, n) => ({ id: n + 1, q: `select ${n + 1}` }));
  const out = await run({ queries, batch_size: 5 });

  assert.equal(out.total_batches, 5);
  assert.deepEqual(out.batches.map((b) => b.batch_number), [1, 2, 3, 4, 5]);
  assert.deepEqual(out.batches.map((b) => b.query_count), [5, 5, 5, 5, 3]);
  assert.deepEqual(out.batches.flatMap((b) => b.queries), queries);
});
