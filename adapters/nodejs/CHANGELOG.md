# Changelog — @licenchain/node

## 0.1.0-rc.1 (release candidate)

- `licenceGuard`: Connect/Express-style middleware; `next()` only for an `allowed` licence (`req.licence`, response
  `private, no-store`), 403 on denial, 503 on unavailability or resolver failure, 401 without an IAM subject.
- `licenceIssuedNodeHandler`: `node:http` receiver for signed `licence.issued` webhooks (bounded raw body, SDK
  durable-accept handler; a body already consumed by a parser answers a retryable 503).
