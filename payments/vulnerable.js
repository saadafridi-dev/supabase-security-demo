// DELIBERATELY INSECURE.

// Hole 6: the price comes from the browser, so the buyer picks it.
export function checkoutAmount({ priceCents }) {
  return priceCents;
}

// Hole 7: anyone can post "this order is paid"; nobody checks who sent it.
export function paidOrderFromWebhook(rawBody) {
  const event = JSON.parse(rawBody);
  return event.type === 'checkout.session.completed' ? event.data.object.client_reference_id : null;
}
