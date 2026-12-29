# Changelog — licenchain-aws-lambda (Python)

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Keep the existing runtime adapter API and align its dependency with the coordinated SDK release, including updated core verification capabilities.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0rc1 (release candidate)

- `protect`: decorator for API Gateway v2 / Function URL handlers; runs only for an `allowed` licence and your
  `authorize` policy (seats, roles); 403 on denial or policy refusal, 503 on unavailability or resolver/config errors,
  401 without an IAM subject; responses are `private, no-store`.
- `licence_issued_lambda`: signed `licence.issued` receiver (exact body, base64 aware) on the SDK's durable-accept handler.
- `CachedSecret` and `secrets_manager_secret` (lazy `boto3`; bounded TTL; `invalidate()` on 401).
- FastAPI reference (`[fastapi]` extra, tested with FastAPI 0.141 / Starlette 1.7): `licence_dependency` for
  `Depends(...)` (verification on a bounded worker pool; sync resolve/authorize off the event loop; 401/403/503 as
  `HTTPException`; answers 503 if the middleware is missing), `LicencePrivacyMiddleware` (ASGI: every response to a
  gated request is `private, no-store`, including nested routers and exception handlers) and
  `licence_issued_endpoint` (bounded raw body; async `accept`, or `blocking_accept=True` for a synchronous store).
