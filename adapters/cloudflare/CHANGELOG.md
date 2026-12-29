# Changelog — @licenchain/cloudflare

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Keep the existing runtime adapter API and align its dependency with the coordinated SDK release, including updated core verification capabilities.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0-rc.1 (release candidate)

- `withLicence` (Workers) and `licencePagesMiddleware` (Pages Functions): your IAM resolves the caller and trusted
  expectation; the handler runs only for an `allowed` licence; denial (403), unavailability and misconfiguration (503)
  and missing identity (401) fail closed; licence-gated responses are never publicly cacheable.
- `licenceIssuedWebhook`: the SDK's durable-accept `licence.issued` handler with Worker secret bindings and rotation.
- `licenChainClientFromEnv`. Tested in workerd through Miniflare.
