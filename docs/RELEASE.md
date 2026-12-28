# Release process

Use the single `sdk-release.yml` workflow on main. The default is artifact rehearsal, without publishing or OIDC identity. An explicit release channel, version, reviewed exact commit, public repository configuration and protected publisher environments are required for publication.

- **RC:** publish a SemVer prerelease to npm with the `rc` dist-tag and the equivalent PEP 440 prerelease to PyPI. Do not tag RC as latest or claim stable acceptance. Evidence of incomplete integration testing is documented in [ACCEPTANCE.md](ACCEPTANCE.md).
- **Stable:** all real integration, signed webhook, production contract and independent review receipts must be recorded in `docs/RELEASE-GATE.json` before the unchanged stable gate allows publication.

Both channels build/test and audit five npm tarballs and three wheels, check immutable hashes, and publish via protected GitHub environments. Configure npm trusted publishing for each package with `sdk-release.yml` and `sdk-npm-release`; PyPI trusted publishing uses `sdk-pypi-release`. New npm names may need an initial interactive package bootstrap; PyPI supports pending publishers. Do not store long-lived registry tokens in GitHub.

Use exact public source commit approval, publish core packages before their adapters and verify every registry digest. Retry only failed publication jobs using the same prepared artifacts. Never overwrite an immutable version or claim a release before the public bytes and install/import smoke tests are confirmed.
