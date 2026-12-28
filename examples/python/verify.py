"""Licence Verify: allowed, denied and unavailable (Workspace runtime path). Run against the local stub:

    LICENCHAIN_BASE_URL=http://127.0.0.1:8787 LICENCHAIN_API_KEY=synthetic-seller-api-key-0123456789 python examples/python/verify.py
"""
import os

from licenchain import LicenChainClient, VerifyExpectation

base_url = os.environ["LICENCHAIN_BASE_URL"]
client = LicenChainClient(
    base_url=base_url,
    api_key=os.environ["LICENCHAIN_API_KEY"],  # from your secret store; never shipped to a browser or agent
    allow_insecure_loopback=base_url.startswith("http://127.0.0.1"),  # local stub only
)

# The expectation comes from YOUR records for the signed-in organisation, never from the request.
expect = VerifyExpectation("698ad784db903867111a8a87", product_ref="example-workspace-pro")

for token in (36, 39, 37, 38):
    result = client.verify_licence(f"11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:{token}", expect)
    if result.outcome == "allowed":
        until = result.licence.valid_until  # None: the licence has no end date
        print(f"allowed: {'valid until ' + until.isoformat() if until else 'no end date'}")  # then apply your seat policy
    elif result.outcome == "denied":
        print(f"denied: {result.reason}")  # business answer: show a licence message
    else:
        print(f"unavailable: {result.reason}")  # technical: fail closed, retry later
