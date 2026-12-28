"""Commerce flow: create once per order, reconcile with Request Status, receive the signed licence.issued webhook and
acknowledge only after durable storage. Run against the local stub (see examples/README.md)."""
import json
import os
import secrets
import urllib.request
from datetime import datetime, timedelta, timezone

from licenchain import (
    LicenceIssuedDecision, LicenceIssuedExpectation, LicenceIssuedHandler, LicenChainClient, StoredDelivery,
    classify_delivery, idempotency_key_for_order,
)

base_url = os.environ["LICENCHAIN_BASE_URL"]
client = LicenChainClient(base_url=base_url, api_key=os.environ["LICENCHAIN_API_KEY"],
                          allow_insecure_loopback=base_url.startswith("http://127.0.0.1"))

# The order as stored in YOUR database at checkout. Everything sent to LicenChain is derived from it, never from the
# current time, so a retry or a restarted worker sends an identical body under the same Idempotency-Key.
paid_at = datetime.now(timezone.utc).replace(microsecond=0)
order = {"id": f"order-py-{int(paid_at.timestamp())}", "product_ref": "example-workspace-pro", "company": "Example Buyer Ltd",
         "email": "buyer@example.com", "net_amount": "120.00", "paid_at": paid_at,
         "licence_ends": paid_at + timedelta(days=365),
         # Optional UX return: persist opaque state at checkout; URL must be registered on the real marketplace.
         "return_url": "https://seller.example/checkout/done", "return_state": secrets.token_urlsafe(24)}


def request_for(o: dict) -> dict:
    utc = "%Y-%m-%dT%H:%M:%SZ"
    return {"externalOrderId": o["id"], "productRef": o["product_ref"],
            "buyer": {"organizationName": o["company"], "contactEmail": o["email"]},
            "price": {"currency": "EUR", "netLicensedAmount": o["net_amount"]},
            "validity": {"validFrom": o["paid_at"].strftime(utc), "validUntil": o["licence_ends"].strftime(utc)},
            "return": {"url": o["return_url"], "state": o["return_state"]}}  # not proof of issuance


# 1. Checkout completed: create the request with a key derived from the order.
key = idempotency_key_for_order(order["id"])
created = client.create_licensing_request(request_for(order), idempotency_key=key)
assert created.outcome in ("created", "replayed"), created.outcome
print(f"created: {created.request.request_id} (send the buyer to the onboarding link; never log it)")

# 2. A worker restarted after a timeout rebuilds the SAME body from the stored order with the SAME key: LicenChain
#    replays the existing request instead of creating a second one. (A different body under the key is a `conflict`.)
retried = client.create_licensing_request(request_for(order), idempotency_key=idempotency_key_for_order(order["id"]))
print(f"retry: {retried.outcome}")
changed = client.create_licensing_request({**request_for(order), "price": {"currency": "EUR", "netLicensedAmount": "99.00"}},
                                         idempotency_key=key)
print(f"changed body under the same key: {changed.outcome}")

# 3. Reconcile with Request Status (poll with backoff, or after an `unknown` create).
status = client.get_licensing_request_status(created.request.request_id, expected_external_order_id=order["id"])
print(f"status: {status.request.status if status.outcome == 'found' else status.outcome}")

# 4. Receive the signed licence.issued webhook. The dict stands in for your database (UNIQUE eventId).
stored: dict[str, StoredDelivery] = {}


def accept(event) -> LicenceIssuedDecision:
    kind = classify_delivery(stored.get(event.event_id), event)
    if kind != "new":
        return LicenceIssuedDecision("duplicate") if kind == "duplicate" else LicenceIssuedDecision("conflict", "event_conflict")
    stored[event.event_id] = StoredDelivery(event.event_id, event.payload_digest)  # commit, then activate
    return LicenceIssuedDecision("accepted")


handler = LicenceIssuedHandler(secrets=os.environ["LICENCHAIN_WEBHOOK_SECRET"],  # from your secret store
                               expect=LicenceIssuedExpectation("sandbox", "698ad784db903867111a8a87"), accept=accept)
with urllib.request.urlopen(f"{base_url}/_stub/licence-issued/{created.request.request_id}") as response:
    delivery = json.load(response)
for attempt in ("first delivery", "redelivery"):
    answer = handler.handle("POST", delivery["body"].encode(), delivery["headers"])
    print(f"{attempt}: {answer.status} duplicate={json.loads(answer.body)['duplicate']}")
