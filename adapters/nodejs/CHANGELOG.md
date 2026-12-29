# Changelog — @licenchain/node

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Keep the existing runtime adapter API and align its dependency with the coordinated SDK release, including updated core verification capabilities.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0-rc.1 (release candidate)

- `licenceGuard`: Connect/Express-style middleware; `next()` only for an `allowed` licence (`req.licence`, response
  `private, no-store`), 403 on denial, 503 on unavailability or resolver failure, 401 without an IAM subject.
- `licenceIssuedNodeHandler`: `node:http` receiver for signed `licence.issued` webhooks (bounded raw body, SDK
  durable-accept handler; a body already consumed by a parser answers a retryable 503).
