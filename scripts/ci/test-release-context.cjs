const assert = require('node:assert/strict');
const { test } = require('node:test');
const { spawnSync } = require('node:child_process');
const { matchesGlob, resolve } = require('node:path');
const { resolveReleaseContext } = require('./release-context.cjs');

const root = resolve(__dirname, '../..');
const sourceSha = 'a'.repeat(40);
const workflowSha = 'b'.repeat(40);
const tag = 'v0.7.12';

function fixture(options = {}) {
  const calls = [];
  return {
    calls,
    context: { eventName: 'workflow_dispatch', ref: 'refs/heads/main', sha: workflowSha,
      repo: { owner: 'example', repo: 'project' }, ...options.context },
    releaseTag: tag,
    github: { rest: { repos: { getReleaseByTag: async args => {
      calls.push(['release', args.tag]);
      if (options.releaseExists) return { data: {} };
      throw Object.assign(new Error('release API error'), { status: options.status || 404 });
    } } } },
    runGit: (...args) => {
      calls.push(args);
      if (args[0] === 'rev-parse') {
        if (options.missingTag) throw new Error('missing tag');
        assert.equal(args[2], `refs/tags/${tag}^{commit}`);
        return sourceSha;
      }
      if (args[0] === 'merge-base') {
        assert.deepEqual(args, ['merge-base', '--is-ancestor', sourceSha, workflowSha]);
        if (options.notAncestor) throw new Error('not an ancestor');
        return '';
      }
      if (args[0] === 'show') {
        assert.equal(args[1], `${sourceSha}:Cargo.toml`);
        return `[workspace.package]\nversion = "${options.version || '0.7.12'}"\n`;
      }
      throw new Error(`Unexpected git command: ${args}`);
    },
  };
}

test('recovery resolves a version-matched unpublished tag in main', async () => {
  const input = fixture();
  assert.deepEqual(await resolveReleaseContext(input), { source_sha: sourceSha, tag, publish: 'true', channel: 'stable', prerelease: 'false', npm_tag: 'latest' });
  assert.equal(input.calls.filter(call => call[0] === 'rev-parse').length, 1);
});

test('PRs and ordinary manual builds never enable publication or inspect tags', async () => {
  for (const context of [
    { eventName: 'pull_request', ref: 'refs/pull/123/merge' },
    { eventName: 'workflow_dispatch', ref: 'refs/heads/main' },
    { eventName: 'workflow_dispatch', ref: 'refs/heads/feature' },
    { eventName: 'push', ref: 'refs/heads/main' },
  ]) {
    const input = fixture({ context });
    input.releaseTag = '';
    assert.deepEqual(await resolveReleaseContext(input), { source_sha: workflowSha, tag: '', publish: 'false' });
    assert.deepEqual(input.calls, []);
  }
});

test('recovery refuses non-main workflows and unsafe tag inputs before git access', async () => {
  const input = fixture({ context: { ref: 'refs/heads/feature' } });
  await assert.rejects(resolveReleaseContext(input), /must run from main/);
  assert.deepEqual(input.calls, []);
  for (const releaseTag of ['main', 'v0.7.12\n', 'v0.7.12\nmalicious', 'v0.7.12;echo', '../v0.7.12', '--help']) {
    const input = fixture();
    await assert.rejects(resolveReleaseContext({ ...input, releaseTag }), /Expected a version tag/);
    assert.deepEqual(input.calls, []);
  }
});

test('recovery refuses missing, unrelated, mismatched, and already published tags', async () => {
  for (const [options, message] of [
    [{ missingTag: true }, /missing tag/],
    [{ notAncestor: true }, /not an ancestor/],
    [{ version: '0.7.11' }, /workspace version/],
    [{ releaseExists: true }, /already exists/],
    [{ status: 403 }, /release API error/],
    [{ status: 503 }, /release API error/],
  ]) await assert.rejects(resolveReleaseContext(fixture(options)), message);
});

test('normal tag pushes retain publication but reject a moved tag', async () => {
  const input = fixture({ context: { eventName: 'push', ref: `refs/tags/${tag}`, sha: sourceSha } });
  input.releaseTag = '';
  assert.deepEqual(await resolveReleaseContext(input), { source_sha: sourceSha, tag, publish: 'true', channel: 'stable', prerelease: 'false', npm_tag: 'latest' });
  assert.ok(!input.calls.some(call => call[0] === 'release' || call[0] === 'merge-base'));
  await assert.rejects(resolveReleaseContext({ ...input, context: { ...input.context, sha: workflowSha } }), /triggering commit/);
});

function workflow(name) {
  const result = spawnSync(process.env.PYTHON || 'python3', ['-c',
    'import json,sys,yaml; print(json.dumps(yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)))',
    resolve(root, '.github/workflows', name),
  ], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test('workflow pins every active source checkout and keeps maintenance destinations', () => {
  const release = workflow('release.yml');
  for (const [name, job] of Object.entries(release.jobs)) {
    if (name === 'release-context' || job.if === '${{ false }}') continue;
    const needs = Array.isArray(job.needs) ? job.needs : [job.needs];
    assert.ok(needs.includes('release-context'), `${name} must depend on validated context`);
    if (job.uses) assert.equal(job.with.source_sha, '${{ needs.release-context.outputs.source_sha }}');
    for (const step of job.steps || []) {
      if (!step.uses?.startsWith('actions/checkout@')) continue;
      const expected = name === 'sync-mintlify' ? 'mintlify' : name === 'refresh-lockfile' ? 'main'
        : '${{ needs.release-context.outputs.source_sha }}';
      assert.equal(step.with.ref, expected, name);
    }
  }
  for (const filename of ['release-linux.yml', 'release-macos.yml', 'release-windows.yml', 'release-ruby.yml']) {
    const platform = workflow(filename);
    assert.equal(platform.on.workflow_call.inputs.source_sha.required, 'true');
    for (const job of Object.values(platform.jobs)) {
      for (const step of job.steps || []) {
        if (step.uses?.startsWith('actions/checkout@')) assert.equal(step.with.ref, '${{ inputs.source_sha }}', filename);
      }
    }
  }
  assert.equal(release.jobs['darwin-aarch64'].with.runner, 'macos-15');
  assert.equal(workflow('release-macos.yml').env.MACOSX_DEPLOYMENT_TARGET, '14.0');
  assert.equal(workflow('release-ruby.yml').env.MACOSX_DEPLOYMENT_TARGET, '14.0');
});

test('all publishers retain the complete platform and production validation gate', () => {
  const { jobs } = workflow('release.yml');
  const publishers = ['assemble', 'npm-publish', 'crates-publish', 'ruby-source-release', 'rubygems-publish',
    'pypi-core-publish', 'pypi-publish', 'docker-build', 'docker-manifest', 'go-sdk-tag', 'mcp-publish',
    'sync-mintlify', 'update-homebrew', 'update-winget', 'refresh-lockfile'];
  function dependsOn(job, target) {
    const needs = Array.isArray(job.needs) ? job.needs : [job.needs];
    return needs.includes(target) || needs.some(name => name && dependsOn(jobs[name], target));
  }
  for (const name of publishers) {
    assert.match(jobs[name].if, /needs\.release-context\.outputs\.publish == 'true'/, name);
    assert.ok(dependsOn(jobs[name], 'release-ready'), name);
  }
  const ready = jobs['release-ready'];
  const assertion = ready.steps.find(step => step.name === 'Assert every platform build succeeded').run;
  for (const name of ['release-context', 'linux-x86_64', 'linux-aarch64', 'darwin-aarch64', 'windows-x86_64', 'windows-aarch64', 'ruby']) {
    assert.ok(ready.needs.includes(name));
    assert.ok(assertion.includes(`needs.${name}.result`));
  }
  assert.ok(ready.steps.some(step => step.name === 'Verify release tag still identifies the built source'));
  assert.ok(ready.steps.some(step => step.name === 'Smoke test candidate SDK against production'));
  assert.ok(jobs.assemble.steps.some(step => step.run?.includes('--verify-tag')));
  const metadata = jobs['docker-manifest'].steps.find(step => step.uses?.startsWith('docker/metadata-action@'));
  for (const line of metadata.with.tags.split('\n').filter(line => line.includes('type=semver'))) {
    assert.ok(line.includes('value=${{ needs.release-context.outputs.tag }}'));
  }
});

test('recovery uses package installers from the workflow revision with tagged product sources', () => {
  const release = workflow('release.yml');
  const context = release.jobs['release-context'];
  const checkout = context.steps.find(step => step.uses?.startsWith('actions/checkout@'));
  assert.equal(checkout.with.ref, undefined, 'CI tools must come from the workflow revision');
  const upload = context.steps.find(step => step.with?.name === 'ci-release-tools');
  assert.ok(upload.uses.startsWith('actions/upload-artifact@'));
  assert.equal(upload.with['if-no-files-found'], 'error');
  for (const filename of ['install-apt-packages.sh', 'prepare-apt-fallback.py']) {
    assert.ok(upload.with.path.split('\n').includes(`scripts/ci/${filename}`));
  }
  let installers = 0;
  for (const filename of ['release.yml', 'release-linux.yml', 'release-macos.yml', 'release-ruby.yml']) {
    for (const job of Object.values(workflow(filename).jobs)) {
      if (job.if === '${{ false }}') continue;
      for (const [index, step] of (job.steps || []).entries()) {
        assert.ok(!step.run?.includes('sudo apt-get update'), 'active jobs must use the shared installer');
        if (!step.run?.includes('install-apt-packages.sh')) continue;
        installers++;
        assert.ok(step.run.includes('$RUNNER_TEMP/ci-release-tools/install-apt-packages.sh'));
        const download = job.steps.slice(0, index).find(item => item.with?.name === 'ci-release-tools');
        assert.ok(download?.uses.startsWith('actions/download-artifact@'));
        assert.equal(download.with.path, '${{ runner.temp }}/ci-release-tools');
        assert.equal(download.with['run-id'], undefined, 'never use helpers from another run');
        assert.equal(download.if, step.if);
      }
    }
  }
  assert.equal(installers, 10);
});

test('release asset collectors exclude workflow helper artifacts', () => {
  const { jobs } = workflow('release.yml');
  const helpers = jobs['release-context'].steps
    .filter(step => step.uses?.startsWith('actions/upload-artifact@'))
    .map(step => step.with.name);
  assert.ok(helpers.length > 0, 'exercise the actual workflow helper uploads');

  // Check the real collector patterns: merely checking that helpers have a
  // matching downloader misses collisions with the shipping artifact namespace.
  for (const name of ['release-ready', 'assemble', 'go-sdk-tag']) {
    const patterns = jobs[name].steps
      .filter(step => step.uses?.startsWith('actions/download-artifact@') && step.with?.pattern)
      .map(step => step.with.pattern);
    assert.ok(patterns.includes('release-*'), `${name} must collect all platform release assets`);
    for (const pattern of patterns) {
      for (const helper of helpers) {
        assert.equal(matchesGlob(helper, pattern), false, `${name}: ${pattern} includes CI helper ${helper}`);
      }
    }
  }
});

test('RC tag pushes and recovery share classification and version validation', async () => {
  for (const recovery of [false, true]) {
    const input = fixture();
    const candidate = 'v0.8.0-rc.1';
    input.releaseTag = recovery ? candidate : '';
    input.context = { ...input.context, eventName: recovery ? 'workflow_dispatch' : 'push',
      ref: recovery ? 'refs/heads/main' : `refs/tags/${candidate}`, sha: recovery ? workflowSha : sourceSha };
    input.runGit = (...args) => {
      if (args[0] === 'rev-parse') return sourceSha;
      if (args[0] === 'merge-base') return '';
      if (args[0] === 'show') return '[workspace.package]\nversion = "0.8.0-rc.1"\n';
      assert.fail(`Unexpected git command: ${args}`);
    };
    assert.deepEqual(await resolveReleaseContext(input), {
      source_sha: sourceSha, tag: candidate, publish: 'true', channel: 'rc', prerelease: 'true', npm_tag: 'rc',
    });
  }
});

test('public npm checks, maintenance and Docker aliases are stable-only', () => {
  const { jobs } = workflow('release.yml');
  const publicNpm = jobs['published-npm'];
  assert.ok(publicNpm?.needs.includes('npm-publish'), 'public npm smoke test must follow npm publication');
  assert.equal(workflow('release-selection.yml').jobs['published-npm'], undefined);
  for (const name of ['mcp-publish', 'sync-mintlify', 'update-homebrew', 'update-winget', 'refresh-lockfile', 'published-npm']) {
    assert.match(jobs[name].if, /needs\.release-context\.outputs\.channel == 'stable'/, name);
  }
  const metadata = jobs['docker-manifest'].steps.find(step => step.uses?.startsWith('docker/metadata-action@'));
  assert.equal(metadata.with.flavor, 'latest=false');
  for (const line of metadata.with.tags.trim().split('\n')) {
    if (line.includes('value=latest') || line.includes('pattern={{major}}.{{minor}}')) {
      assert.ok(line.includes("enable=${{ needs.release-context.outputs.channel == 'stable' }}"));
    }
    if (line.includes('value=rc')) assert.ok(line.includes("enable=${{ needs.release-context.outputs.channel == 'rc' }}"));
  }
  const assemble = jobs.assemble.steps.find(step => step.name === 'Create GitHub Release').run;
  assert.ok(assemble.includes('needs.release-context.outputs.prerelease'));
  assert.ok(assemble.includes('--prerelease --latest=false'));
});

test('Python publishers use distinct identities and the same validated wheel artifact', () => {
  const { jobs } = workflow('release.yml');
  const core = jobs['pypi-core-publish'];
  const sdk = jobs['pypi-publish'];
  assert.equal(core.environment.name, 'pypi-core');
  assert.deepEqual(sdk.strategy.matrix.include, [
    { package: 'microsandbox', environment: 'pypi' },
    { package: 'microsandbox-local', environment: 'pypi-local' },
    { package: 'microsandbox-remote', environment: 'pypi-remote' },
  ]);
  assert.equal(sdk.environment.name, '${{ matrix.environment }}');
  assert.equal(sdk.strategy['fail-fast'], 'false');
  assert.ok(sdk.needs.includes('pypi-core-publish'));
  for (const job of [core, sdk]) {
    assert.equal(job.permissions['id-token'], 'write');
    const downloads = job.steps.filter(step => step.uses?.startsWith('actions/download-artifact@'));
    assert.equal(downloads.length, 1);
    assert.equal(downloads[0].with.name, 'python-release-wheels');
    assert.equal(downloads[0].with.pattern, undefined);
    assert.equal(downloads[0].with['merge-multiple'], undefined);
  }
  assert.ok(core.steps.some(step => step.run?.includes('--package microsandbox-core')));
  assert.ok(sdk.steps.some(step => step.env?.PYPI_PACKAGE === '${{ matrix.package }}' &&
    step.run?.includes('--package "$PYPI_PACKAGE"')));
  const ready = jobs['release-ready'];
  const download = ready.steps.find(step => step.with?.pattern === 'python-sdk-*');
  assert.equal(download.with['merge-multiple'], undefined);
  assert.equal(download.with.path, 'python-downloads');
  const collectIndex = ready.steps.findIndex(step => step.run?.includes('python_release.py collect'));
  const installIndex = ready.steps.findIndex(step => step.name === 'Validate installed Python provider wheels');
  const uploadIndex = ready.steps.findIndex(step => step.with?.name === 'python-release-wheels');
  assert.ok(collectIndex >= 0 && installIndex > collectIndex && uploadIndex > installIndex);
  assert.equal(ready.steps[uploadIndex].with.path, 'python-artifacts/*.whl');
});

test('Ruby publisher uses trusted publishing and validated source and platform gem artifacts', () => {
  const { jobs } = workflow('release.yml');
  const sourceRelease = jobs['ruby-source-release'];
  const publish = jobs['rubygems-publish'];
  assert.ok(sourceRelease.needs.includes('assemble'));
  assert.ok(sourceRelease.needs.includes('crates-publish'));
  assert.equal(publish.environment.name, 'rubygems');
  assert.equal(publish.permissions['id-token'], 'write');
  assert.ok(publish.needs.includes('ruby-source-release'));

  const downloads = publish.steps.filter(step => step.uses?.startsWith('actions/download-artifact@'));
  assert.deepEqual(downloads.map(step => step.with.name), ['ruby-release-platform-gems', 'ruby-sdk-source']);
  for (const download of downloads) {
    assert.equal(download.with.pattern, undefined);
    assert.equal(download.with['merge-multiple'], undefined);
  }

  const validateIndex = publish.steps.findIndex(step => step.run?.includes('ruby-release.rb validate'));
  const authIndex = publish.steps.findIndex(step => step.uses?.startsWith('rubygems/configure-rubygems-credentials@'));
  const pushIndex = publish.steps.findIndex(step => step.run?.includes('ruby-release.rb publish'));
  assert.ok(validateIndex >= 0 && authIndex > validateIndex && pushIndex > authIndex);
  for (const platform of ['ruby', 'x86_64-linux-gnu', 'aarch64-linux-gnu', 'arm64-darwin', 'x64-mingw-ucrt']) {
    assert.ok(publish.steps[pushIndex].run.includes(platform), `missing platform ${platform} in publish step`);
  }

  const ready = jobs['release-ready'];
  const rubyDownload = ready.steps.find(step => step.with?.pattern === 'ruby-sdk-*');
  assert.equal(rubyDownload.with['merge-multiple'], undefined);
  assert.equal(rubyDownload.with.path, 'ruby-downloads');
  const rubyCollectIndex = ready.steps.findIndex(step => step.run?.includes('ruby-release.rb collect'));
  const rubyUploadIndex = ready.steps.findIndex(step => step.with?.name === 'ruby-release-platform-gems');
  assert.ok(rubyCollectIndex >= 0 && rubyUploadIndex > rubyCollectIndex);
  assert.equal(ready.steps[rubyUploadIndex].with.path, 'ruby-platform-artifacts/*.gem');
});
