// Public release guard. This file authorizes nothing; checked only in explicit publish mode.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { validatePin, assertServingEvidence } from './check-contract.mjs';
import { execFileSync } from 'node:child_process';
const assert = (ok, reason) => { if (!ok) throw new Error(reason); };
const json = file => JSON.parse(readFileSync(file, 'utf8'));
const env = process.env;
const repo = env.GITHUB_REPOSITORY;
const sha = env.EXPECTED_SHA;
const git = execFileSync('git', ['rev-parse', 'HEAD'], {encoding: 'utf8'}).trim();
assert(env.GITHUB_EVENT_NAME === 'workflow_dispatch' && env.GITHUB_REF === 'refs/heads/main', 'publish requires manual dispatch on main');
assert(sha?.length === 40 && /^[a-f0-9]{40}$/.test(sha) && sha === git && sha === env.GITHUB_SHA && sha === env.SDK_APPROVED_COMMIT, 'exact approved commit required');
assert(env.SDK_PUBLISH_ENABLED === 'true' && repo === env.SDK_PUBLIC_REPOSITORY && /^Licenchain-UAB\/[A-Za-z0-9._-]+$/i.test(repo ?? ''), 'public repository and owner release configuration required');
// Use the short-lived workflow read token only against GitHub's fixed API origin.
// Anonymous hosted-runner request limits may return 403 before publication.
const token = env.GH_RELEASE_READ_TOKEN;
assert(token, 'GitHub workflow read token required for release probes');
const retrieve = async path => {
  const res = await fetch('https://api.github.com'+path, {
    redirect:'error', signal: AbortSignal.timeout(20000),
    headers: {'User-Agent':'licenchain-sdk-release', 'Authorization':'Bearer '+token, 'Accept':'application/vnd.github+json'},
  });
  assert(res.ok, `GitHub release probe failed: ${res.status} (rate remaining: ${res.headers.get('x-ratelimit-remaining') ?? 'unknown'})`);
  return res.json();
};
const repository = await retrieve(`/repos/${repo}`);
assert(repository.private === false && repository.visibility === 'public' && repository.full_name === repo, 'actual repository must be public');
const head = await retrieve(`/repos/${repo}/commits/main`);
assert(head.sha === sha, 'main advanced after release approval; stop');
const channel = env.SDK_RELEASE_CHANNEL || "stable";
assert(channel === "stable" || channel === "rc", "explicit supported release channel required");
const root = json('package.json');
for (const dir of root.workspaces) {
  const pkg = json(`${dir}/package.json`);
  assert(pkg.repository.url === `git+https://github.com/${repo}.git`, 'npm provenance repository mismatch');
  const versionPattern = channel === 'rc' ? /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)-rc\.[1-9]\d*$/ : /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
  assert(pkg.version === env.RELEASE_VERSION && versionPattern.test(pkg.version), 'release channel version mismatch');
  assert(pkg.private !== true && pkg.license === 'MIT' && pkg.publishConfig?.access === 'public', 'public MIT package metadata required');
}
const pin = readFileSync('contract/openapi.json');
const provenance = json('contract/PROVENANCE.json');
const validated = validatePin(pin, provenance, {requireFormat2: true});
// RC approval is explicit and distinct from stable business acceptance.
if (channel === 'rc') {
  assert(env.SDK_RC_APPROVED === 'true', 'explicit prerelease approval required');
  assert(validated.contractFormat === 2, 'verified format-2 pin required');
  console.log('RC release guards passed. Stable acceptance is not claimed.');
  process.exit(0);
}
// Stable release: verified format-2 evidence, with an explicit version-scoped initial-release decision.
const evidence = json('docs/RELEASE-GATE.json');
assert(evidence.version === env.RELEASE_VERSION && evidence.contractFormat === 2 &&
  evidence.contractSha256 === validated.fileSha256 && evidence.publicContractSha256 === validated.semanticSha256, 'verified format-2 pin and matching release evidence required');
const initialOwnerRelease = evidence.mode === 'initial-owner-release';
const metadataOwnerPatch = evidence.mode === 'metadata-owner-patch';
const sdk110OwnerRelease = evidence.mode === 'sdk-1.1.0-owner-release';
const sdk111OwnerPatch = evidence.mode === 'sdk-1.1.1-owner-metadata-patch';
if (initialOwnerRelease) {
  assert(env.RELEASE_VERSION === '1.0.0' && env.SDK_STABLE_APPROVED_VERSION === env.RELEASE_VERSION,
    'initial stable release requires explicit owner approval for version 1.0.0');
  assert(evidence.reviewedSourceCommit === 'd5ccfac7f46541fba936d377d47d3cf614dc21cc' &&
    evidence.technicalReleaseReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52349052361' &&
    evidence.customerIntegrationAcceptance === 'tracked-separately',
    'initial-release technical receipt and separate acceptance required');
}
if (metadataOwnerPatch) {
  assert(env.RELEASE_VERSION === '1.0.1' && env.SDK_STABLE_APPROVED_VERSION === env.RELEASE_VERSION,
    'metadata patch requires explicit owner approval for version 1.0.1');
  assert(evidence.baseReleaseCommit === 'fc486d604226109a5a116493e627010834c018ce' &&
    evidence.reviewedSourceCommit === '6a044e629616c40288114d2c85424e3d750d100b' &&
    evidence.technicalReleaseReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52351665196' &&
    evidence.npmReleaseReceipt === 'https://github.com/Licenchain-UAB/Licenchain-dev/issues/837#issuecomment-8159680668' &&
    evidence.customerIntegrationAcceptance === 'tracked-separately',
    'metadata patch requires verified prior release and separately tracked customer acceptance');
  // Require exact reviewed 1.0.1 package/source bytes. Only this narrow release-evidence/guard update may differ.
  const reviewed = await retrieve(`/repos/${repo}/git/commits/${evidence.reviewedSourceCommit}`);
  assert(reviewed.parents.length === 1 && reviewed.parents[0].sha === evidence.baseReleaseCommit,
    'metadata patch must start at the verified 1.0.0 release');
  const currentTree = await retrieve(`/repos/${repo}/git/trees/${head.commit.tree.sha}?recursive=1`);
  const reviewedTree = await retrieve(`/repos/${repo}/git/trees/${reviewed.tree.sha}?recursive=1`);
  const guardFiles = new Set(["AGENTS.md","docs/RELEASE.md","docs/RELEASE-GATE.json","scripts/check-public-release.mjs",".github/workflows/sdk-release.yml"]);
  assert(currentTree.tree.find(e => e.path === '.github/workflows/sdk-release.yml' && e.type === 'blob')?.sha === '46a8a927960a3cffba2373480b5f075a01039d80',
    'metadata patch permits only the exact reviewed npm registry-readback workflow fix');
  assert(!currentTree.truncated && !reviewedTree.truncated, 'complete release trees required');
  const leaves = tree => tree.tree.filter(e => e.type !== 'tree' && !guardFiles.has(e.path))
    .map(e => `${e.path}:${e.mode}:${e.type}:${e.sha}`).sort();
  assert(JSON.stringify(leaves(currentTree)) === JSON.stringify(leaves(reviewedTree)),
    'metadata-only patch must match the exact independently reviewed package source');
}
if (sdk110OwnerRelease) {
  // Owner explicitly authorized 1.1.0 before customer integration acceptance on 2026-12-29.
  // Package source, tests, CI and publication workflow remain byte-identical to reviewed main.
  assert(env.RELEASE_VERSION === '1.1.0' && env.SDK_STABLE_APPROVED_VERSION === env.RELEASE_VERSION,
    'SDK 1.1.0 release requires explicit exact-version approval');
  assert(evidence.reviewedSourceCommit === '130203b69390e5df9631426c2f5ed4c55f3c3bf4' &&
    evidence.technicalReleaseReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52455594475' &&
    evidence.integrationCiReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52455794221' &&
    evidence.customerIntegrationAcceptance === 'tracked-separately',
    'SDK 1.1.0 technical receipts and separate customer acceptance required');
  const [ci, rehearsal, reviewed] = await Promise.all([
    retrieve('/repos/'+repo+'/actions/runs/52455794221'),
    retrieve('/repos/'+repo+'/actions/runs/52455594475'),
    retrieve('/repos/'+repo+'/git/commits/'+evidence.reviewedSourceCommit),
  ]);
  assert(ci.status === 'completed' && ci.conclusion === 'success' && ci.head_sha === evidence.reviewedSourceCommit &&
    rehearsal.status === 'completed' && rehearsal.conclusion === 'success' &&
    rehearsal.head_sha === 'd42f1889b36f4382db2aa9fa9565255d870b36c5',
    'reviewed SDK CI and artifact rehearsal must be successful');
  const [currentTree, reviewedTree] = await Promise.all([
    retrieve('/repos/'+repo+'/git/trees/'+head.commit.tree.sha+'?recursive=1'),
    retrieve('/repos/'+repo+'/git/trees/'+reviewed.tree.sha+'?recursive=1'),
  ]);
  const guardFiles = new Set(['AGENTS.md','docs/RELEASE.md','docs/RELEASE-GATE.json','docs/ACCEPTANCE.md',
    'scripts/check-public-release.mjs','scripts/check-contract.mjs','scripts/check-contract.test.mjs','contract/PROVENANCE.json']);
  assert(!currentTree.truncated && !reviewedTree.truncated, 'complete release trees required');
  const leaves = tree => tree.tree.filter(e => e.type !== 'tree' && !guardFiles.has(e.path))
    .map(e => [e.path,e.mode,e.type,e.sha].join(':')).sort();
  assert(JSON.stringify(leaves(currentTree)) === JSON.stringify(leaves(reviewedTree)),
    '1.1.0 requires the exact independently reviewed package source and unchanged CI/workflow');
  assert(createHash('sha256').update(readFileSync('contract/PROVENANCE.json')).digest('hex') === evidence.provenanceSha256 &&
    evidence.provenanceSha256 === '1677d764c03f3910ce8806f9156c373032b3552a4ac3e44a03c5d308efc5deb0', 'exact source-verified 1.1.0 provenance required');
}
if (sdk111OwnerPatch) {
  // Exact documentation-only patch approved after successful stable 1.1.0 publication.
  assert(env.RELEASE_VERSION === '1.1.1' && env.SDK_STABLE_APPROVED_VERSION === env.RELEASE_VERSION,
    'SDK 1.1.1 requires explicit exact-version approval');
  assert(evidence.baseReleaseCommit === 'e7a7e46fdc74e1acbe195f90a0b4689be9467282' &&
    evidence.reviewedSourceCommit === '494d41cace706e2e1cbf8d552c696d3deb8a196c' &&
    evidence.technicalReleaseReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52471079657' &&
    evidence.integrationCiReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52471079655' &&
    evidence.baseReleaseReceipt === 'https://github.com/Licenchain-UAB/sdk/actions/runs/52467067731' &&
    evidence.customerIntegrationAcceptance === 'tracked-separately',
    'SDK 1.1.1 exact patch receipts required');
  const [ci, rehearsal, baseRelease, reviewed] = await Promise.all([
    retrieve('/repos/'+repo+'/actions/runs/52471079655'),
    retrieve('/repos/'+repo+'/actions/runs/52471079657'),
    retrieve('/repos/'+repo+'/actions/runs/52467067731'),
    retrieve('/repos/'+repo+'/git/commits/'+evidence.reviewedSourceCommit),
  ]);
  assert([ci,rehearsal,baseRelease].every(r=>r.status === 'completed' && r.conclusion === 'success') &&
    ci.head_sha === evidence.reviewedSourceCommit && rehearsal.head_sha === evidence.reviewedSourceCommit &&
    baseRelease.head_sha === evidence.baseReleaseCommit, 'exact 1.1.1 CI, artifacts and previous release required');
  const [currentTree, reviewedTree] = await Promise.all([
    retrieve('/repos/'+repo+'/git/trees/'+head.commit.tree.sha+'?recursive=1'),
    retrieve('/repos/'+repo+'/git/trees/'+reviewed.tree.sha+'?recursive=1'),
  ]);
  const guardFiles = new Set(['AGENTS.md','docs/RELEASE.md','docs/RELEASE-GATE.json','docs/ACCEPTANCE.md','scripts/check-public-release.mjs']);
  assert(!currentTree.truncated && !reviewedTree.truncated, 'complete release trees required');
  const leaves = tree => tree.tree.filter(e=>e.type !== 'tree' && !guardFiles.has(e.path))
    .map(e=>[e.path,e.mode,e.type,e.sha].join(':')).sort();
  assert(JSON.stringify(leaves(currentTree)) === JSON.stringify(leaves(reviewedTree)),
    '1.1.1 requires the exact reviewed metadata-only source tree');
  assert(createHash('sha256').update(readFileSync('contract/PROVENANCE.json')).digest('hex') ===
    '1677d764c03f3910ce8806f9156c373032b3552a4ac3e44a03c5d308efc5deb0',
    '1.1.1 must retain the exact 1.1.0 verified provenance');
}
for (const environment of ['production', 'sandbox']) {
  const expected = validated.builds.find(b => b.environment === environment);
  assert(evidence[environment+'Build'] === expected.buildId &&
    evidence[environment+'SourceContractSha256'] === expected.sourceContractSha256, 'release evidence must match exact build and private source hash');
  // The initial release is pinned to source-verified compatibility; the Sandbox deployment may advance independently.
  if (metadataOwnerPatch && environment === 'sandbox') {
    // Sandbox Lambda reports the runtime boot timestamp, which can advance independently of the immutable build.
    // Re-anchor only this metadata patch's probe window to the freshly observed timestamp, never accept a new build.
    const response = await fetch('https://sandbox.licenchain.io/api/version', {
      redirect: 'error', signal: AbortSignal.timeout(20000), headers: {accept: 'application/json', 'cache-control': 'no-cache'},
    });
    assert(response.status === 200, 'Sandbox version unavailable');
    const live = await response.json();
    assert(live.environment === expected.environment && live.buildId === expected.buildId && live.version === expected.version &&
      typeof live.timestamp === 'string' && Number.isFinite(Date.parse(live.timestamp)) &&
      Date.parse(live.timestamp) >= Date.parse(expected.servedTimestamp) && Date.parse(live.timestamp) <= Date.now(),
      'Sandbox build or timestamp invalid; re-validate before release');
    await assertServingEvidence({...expected, servedTimestamp: live.timestamp});
  } else if ((sdk110OwnerRelease || sdk111OwnerPatch) && environment === 'sandbox') {
    // Known Lambda runtime timestamp defect: still require exact verified build/version
    // before/after probing all three operations. Never apply this outside the explicit versions above.
    await assertServingEvidence(expected, globalThis.fetch, {sandboxRuntimeTimestamp: true});
  } else if (!initialOwnerRelease || environment === 'production') await assertServingEvidence(expected);
}
if (initialOwnerRelease) {
  console.log('Initial stable release approved against verified pinned contract; customer integration acceptance tracked separately.');
  process.exit(0);
}
if (metadataOwnerPatch) {
  console.log('Owner-approved metadata-only 1.0.1 patch; exact reviewed source and live contract checked. Customer integration acceptance tracked separately.');
  process.exit(0);
}
if (sdk110OwnerRelease) {
  console.log('Owner-approved stable 1.1.0: exact reviewed source and live contract checked; customer integration acceptance tracked separately.');
  process.exit(0);
}
if (sdk111OwnerPatch) {
  console.log('Owner-approved stable 1.1.1 documentation-only patch; exact source and live contract checked. Customer integration acceptance tracked separately.');
  process.exit(0);
}
assert(evidence.acceptedSdkCommit?.length === 40 && /^[a-f0-9]{40}$/.test(evidence.acceptedSdkCommit), 'exact accepted private SDK source required');
for (const key of ['websiteRegression','workspaceRegression','realWebhookDelivery','contractPublication','snapshotReview','independentReview'])
  assert(typeof evidence[key] === 'string' && /^[A-Za-z0-9._:/-]{8,180}$/.test(evidence[key]) && !/pending|blocked|not.tested|simulated|placeholder|todo/i.test(evidence[key]), 'missing verified release receipt: '+key);
console.log('Public release guards passed; registry and protected-environment checks still apply.');
