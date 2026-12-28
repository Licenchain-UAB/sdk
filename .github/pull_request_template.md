## What and why

Refs public issue #

## Evidence (exact head)

| Check | Result | Label |
| --- | --- | --- |
| CI (contract, typescript, python) | | REAL (CI) |
| Shared vectors (TS / Python) | | SIMULATED (stub transport) |
| Runtime test (adapter) | | REAL runtime / SIMULATED |
| Sandbox | | REAL / NOT TESTED / BLOCKED |

## Contract and safety

- [ ] Uses only operations and fields in `contract/openapi.json` (or the documented `licence.issued` event)
- [ ] Fails closed; `denied` vs `unavailable` preserved; no secrets or licence keys logged
- [ ] At most 400 changed lines excluding lockfiles, vectors, generated files and snapshots
- [ ] No publishing, deployment, visibility change or customer integration change
