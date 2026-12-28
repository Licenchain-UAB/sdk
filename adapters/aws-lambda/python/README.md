# licenchain-aws-lambda (Python)

AWS Lambda adapter for `licenchain-sdk`, with a FastAPI reference. Release candidate `0.1.0rc1`; not a stable release.

```python
import os
from licenchain import LicenChainClient
from licenchain_aws_lambda import protect, secrets_manager_secret, licence_issued_lambda

api_key = secrets_manager_secret('licenchain/api-key')
client = LicenChainClient(base_url=os.environ['LICENCHAIN_BASE_URL'], api_key=api_key,
                          on_unauthorized=api_key.invalidate_on_unauthorized)

@protect(client=client, resolve=subject_from_jwt_claims, authorize=lambda licence, event: seats_available(event))
def handler(event, context, licence): ...
```

The 401 hook allows one next-request refresh per provider per 60 seconds by default (monotonic; configure
`unauthorized_refresh_seconds`, minimum 1 second). Concurrent callers share the current fetch. A 401 still fails
closed and is never retried automatically; a later 401 after the cooldown may permit another refresh. Normal TTL
and failure backoff are independent; failed reads never return stale credentials. Use `invalidate()` only for an
explicit operator action, not the SDK callback. This is per warm process, not a distributed limiter.

FastAPI (install from a checkout of this repository, together with the SDK so pip never looks the names up on PyPI:
`pip install ./sdk/python "./adapters/aws-lambda/python[fastapi]"`):

```python
from licenchain_aws_lambda.fastapi import LicencePrivacyMiddleware, licence_dependency, licence_issued_endpoint

app.add_middleware(LicencePrivacyMiddleware)  # add it LAST, so no outer middleware can re-add cache headers
api = APIRouter(dependencies=[Depends(licence_dependency(client=client, resolve=resolve, authorize=authorize))])
app.add_api_route("/licenchain/events", licence_issued_endpoint(handler), methods=["POST"])
```

Without the middleware the dependency answers 503. Use an async `accept`, or `blocking_accept=True` for a synchronous store.
