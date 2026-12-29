# Changelog — @licenchain/aws-lambda

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Keep the existing runtime adapter API and align its dependency with the coordinated SDK release, including updated core verification capabilities.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0-rc.1 (release candidate)

- `withLicence`: API Gateway v2 / Function URL handler wrapper; runs only for an `allowed` licence your `authorize`
  policy accepts (seats, roles); 401/403/503 fail closed; responses are `private, no-store`.
- `licenceIssuedLambda`: signed `licence.issued` receiver (exact body, base64 aware) on the SDK's durable-accept handler.
- `cachedSecret`: TTL-bounded secret provider for the SDK `apiKey` (failures never cached; `invalidate()` on 401).
