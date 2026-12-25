// Each runner handles one job at a time. Move each target directory out of
// the checkout before the next git clean, without compressing or copying it.
// Keeping Cargo's normal output paths is important for Tauri and the packaging scripts.
const fs = require('node:fs');
const path = require('node:path');
const { GITHUB_WORKSPACE: repo, GITHUB_JOB: job, GITHUB_ENV, GITHUB_STATE, STATE_save } = process.env;
const workspaces = {
  check: ['.', 'vendor/webrtc-mdns'],
  bundles: ['.', 'gui/src-tauri'],
};
if (!Object.hasOwn(workspaces, job)) throw new Error('Unknown cache job');
const base = path.resolve(repo, '..', '.mom-cache');
const scope = job === 'bundles' ? 'release' : 'ci';
const saving = STATE_save === 'true';

if (!saving) {
  fs.appendFileSync(GITHUB_STATE, 'save=true\n');
  fs.appendFileSync(GITHUB_ENV, 'npm_config_store_dir=' + path.join(base, 'pnpm') + '\n');
  fs.appendFileSync(GITHUB_ENV, 'npm_config_prefer_offline=true\n');
  // A busy Windows workstation can have plenty of physical RAM left but
  // too little commit space for parallel rustc processes. Scope this to
  // this job. Only lower the worker count. Leave release builds alone.
  if (process.platform === 'win32' && scope === 'ci' && workspaces[job].length) {
    const shell = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const probe = require('node:child_process').spawnSync(shell, [
      '-NoProfile', '-NonInteractive', '-Command', '(Get-CimInstance Win32_OperatingSystem).FreeVirtualMemory',
    ], { encoding: 'utf8', timeout: 10000, windowsHide: true });
    // Win32_OperatingSystem reports KiB. Fall back to one worker if the
    // system cannot even launch a probe during memory pressure.
    const freeKiB = probe.status === 0 ? Number(probe.stdout.trim()) : 0;
    // Check the ceiling even on runners with a preconfigured worker
    // count. Leave room for overlapping node and desktop builds.
    if (!Number.isFinite(freeKiB) || freeKiB < 12 * 1024 ** 2) {
      fs.appendFileSync(GITHUB_ENV, 'CARGO_BUILD_JOBS=1\n');
      console.log('Windows commit headroom low or unavailable. Building one Cargo job at a time.');
    }
  }
  const { bavail, bsize } = fs.statfsSync(repo);
  if (bavail * bsize < 20 * 1024 ** 3) {
    console.log('::warning::Less than 20 GiB free. Reclaiming local Cargo build caches.');
    for (const lane of ['ci', 'release']) {
      fs.rmSync(path.join(base, lane), { recursive: true, force: true });
    }
  }
}

for (const workspace of workspaces[job]) {
  const target = path.join(repo, workspace, 'target');
  const cached = path.join(base, scope, workspace, 'target');
  const [from, to] = saving ? [target, cached] : [cached, target];
  if (!fs.existsSync(from)) {
    if (!saving) console.log('Cold Cargo cache for ' + workspace);
    continue;
  }
  if (!fs.lstatSync(from).isDirectory() || fs.existsSync(to)) {
    throw new Error('Unexpected cache path for ' + workspace);
  }
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.renameSync(from, to);
  console.log((saving ? 'Saved ' : 'Restored ') + scope + ' Cargo cache for ' + workspace);
}
