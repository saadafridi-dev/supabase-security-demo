// Every attack must WORK on the vulnerable version and FAIL on the fixed one.
// Every normal action must work on both, so a fix cannot "pass" by breaking the app.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import * as vulnerable from '../payments/vulnerable.js';
import * as fixed from '../payments/fixed.js';

const ALICE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const BOB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const SECRET = 'demo-signing-value';
const DENIED = '42501'; // Postgres "insufficient privilege", also raised by RLS

const sql = (name) => readFile(new URL(`../db/${name}`, import.meta.url), 'utf8');

async function openDb(files) {
  const db = new PGlite();
  for (const file of files) await db.exec(await sql(file));
  return db;
}

// Runs one query the way the Supabase API would for this visitor, then undoes it.
async function as(db, userId, query, params = []) {
  await db.exec('begin');
  try {
    await db.query("select set_config('request.jwt.claims', $1, true)", [
      JSON.stringify(userId ? { sub: userId } : {}),
    ]);
    await db.exec(`set local role ${userId ? 'authenticated' : 'anon'}`);
    return (await db.query(query, params)).rows;
  } finally {
    await db.exec('rollback');
  }
}

async function rowsOrDenied(promise) {
  try {
    return await promise;
  } catch (error) {
    if (error.code === DENIED) return [];
    throw error;
  }
}

const dbAttacks = [
  ['1. stranger reads customer emails', null, 'select email from customers'],
  ["2. Alice reads Bob's invoices", ALICE, 'select * from invoices where owner_id = $1', [BOB]],
  ['3. Alice makes herself admin', ALICE, 'update profiles set is_admin = true where id = $1 returning is_admin', [ALICE]],
  // No RETURNING: the read policy would hide the new row and mask the hole.
  ['4. Alice books in Bob\'s name', ALICE, 'insert into bookings (owner_id, slot) values ($1, $2)', [BOB, '10:00']],
  ['5. stranger exports all customers', null, 'select * from export_customers()'],
];

const signed = (body, secret = SECRET, time = Math.floor(Date.now() / 1000)) =>
  `t=${time},v1=${createHmac('sha256', secret).update(`${time}.${body}`).digest('hex')}`;
const paidEvent = JSON.stringify({
  type: 'checkout.session.completed',
  data: { object: { client_reference_id: 'order-1' } },
});

for (const [label, files, payments, isFixed] of [
  ['vulnerable', ['00_supabase_like.sql', '01_vulnerable.sql'], vulnerable, false],
  ['fixed', ['00_supabase_like.sql', '01_vulnerable.sql', '02_fix.sql'], fixed, true],
]) {
  describe(label, () => {
    let db;
    before(async () => { db = await openDb(files); });
    after(() => db.close());

    for (const [name, user, query, params] of dbAttacks) {
      test(`${name}: ${isFixed ? 'blocked' : 'works'}`, async () => {
        if (query.startsWith('insert')) {
          const attack = as(db, user, query, params);
          if (isFixed) await assert.rejects(attack, { code: DENIED });
          else await attack;
          return;
        }
        const rows = await rowsOrDenied(as(db, user, query, params));
        assert.equal(rows.length > 0, !isFixed);
      });
    }

    test(`6. buyer pays 1 cent: ${isFixed ? 'blocked' : 'works'}`, () => {
      assert.equal(payments.checkoutAmount({ plan: 'pro', priceCents: 1 }), isFixed ? 4900 : 1);
    });

    test(`7. forged "paid" message: ${isFixed ? 'blocked' : 'works'}`, () => {
      const forge = (header) => () => payments.paidOrderFromWebhook(paidEvent, header, SECRET);
      const old = Math.floor(Date.now() / 1000) - 3600;
      for (const header of [undefined, 't=1', signed(paidEvent, 'wrong'), signed(paidEvent, SECRET, old)]) {
        if (isFixed) assert.throws(forge(header), /Bad signature/);
        else assert.equal(forge(header)(), 'order-1');
      }
    });

    test('normal use still works', async () => {
      const own = (query, params) => as(db, ALICE, query, params);
      assert.ok((await own('select * from customers where owner_id = $1', [ALICE])).length === 1);
      assert.ok((await own('select * from invoices where owner_id = $1', [ALICE])).length === 1);
      assert.equal((await own("update profiles set display_name = 'New' where id = $1 returning display_name", [ALICE]))[0].display_name, 'New');
      assert.equal((await own("insert into bookings (owner_id, slot) values ($1, '11:00') returning slot", [ALICE]))[0].slot, '11:00');
      assert.ok((await own('select * from export_customers()')).some((row) => row.owner_id === ALICE));
      assert.equal(payments.checkoutAmount({ plan: 'pro', priceCents: 4900 }), 4900);
      assert.equal(payments.paidOrderFromWebhook(paidEvent, signed(paidEvent), SECRET), 'order-1');
    });

    if (isFixed) {
      test('export returns only your own customers', async () => {
        const rows = await as(db, ALICE, 'select * from export_customers()');
        assert.deepEqual(rows.map((row) => row.owner_id), [ALICE]);
      });
    }
  });
}
