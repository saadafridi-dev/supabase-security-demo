# Seven security holes in a Supabase app, and the proof they are fixed

Bookly is a fictional booking app that is **insecure on purpose**. Never deploy it. All data is made up.

The tests run seven attacks twice. Each one must work on the broken version and fail on the fixed one. Normal actions must work on both, so a fix cannot pass by breaking the app.

```
npm install
npm test
```

You need Node 22 or newer. The database is real Postgres running locally through PGlite, so you don't need a Supabase account.

| Attack | Where the hole is |
|---|---|
| Read customer emails without logging in | Row level security is off |
| Read another business's invoices | Policy is `using (true)` |
| Make yourself an admin | Users can update every profile column |
| Create a booking in someone else's name | Policy is `with check (true)` |
| Export all customers without logging in | `security definer` function open to visitors |
| Pay 1 cent for a $49 plan | Price comes from the browser |
| Fake a "paid" message | Webhook signature is not checked |

The holes are in `db/01_vulnerable.sql` and `payments/vulnerable.js`. The fixes are in `db/02_fix.sql` and `payments/fixed.js`.

Test only apps you own or have written permission to test.

Built with AI assistance.
