import { createHmac, timingSafeEqual } from 'node:crypto';

const PRICES_CENTS = new Map([['starter', 1900], ['pro', 4900]]);
const MAX_AGE_SECONDS = 300;

export function checkoutAmount({ plan }) {
  const price = PRICES_CENTS.get(plan);
  if (price === undefined) throw new Error('Unknown plan');
  return price;
}

// shortcut: checks Stripe's signature format by hand so the demo runs offline;
// in a real app call stripe.webhooks.constructEvent instead.
export function paidOrderFromWebhook(rawBody, signatureHeader, secret) {
  const parts = (signatureHeader ?? '').split(',').map((part) => part.split('='));
  const timestamp = parts.find(([key]) => key === 't')?.[1];
  const age = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (!(age <= MAX_AGE_SECONDS)) throw new Error('Bad signature');

  const expected = createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest();
  const valid = parts.some(([key, value]) => {
    const given = Buffer.from(value ?? '', 'hex');
    return key === 'v1' && given.length === expected.length && timingSafeEqual(given, expected);
  });
  if (!valid) throw new Error('Bad signature');

  const event = JSON.parse(rawBody);
  return event.type === 'checkout.session.completed' ? event.data.object.client_reference_id : null;
}
