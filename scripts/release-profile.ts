import assert from 'node:assert/strict';

export type ReleaseProfile = 'default';
export function releaseProfile(value: unknown): ReleaseProfile {
  assert.ok(value === 'default', 'Unknown release profile');
  return value;
}

/** Inspect the compiled module without executing archive-supplied JavaScript. */
export function assertCompiledProfile(bytes: Uint8Array, profile: ReleaseProfile) {
  const markers = WebAssembly.Module.exports(new WebAssembly.Module(new Uint8Array(bytes))).filter(
    (item) => item.name.startsWith('mikaki_release_profile_'),
  );
  assert.deepEqual(
    markers,
    [{ name: `mikaki_release_profile_${profile}`, kind: 'function' }],
    'Compiled release profile differs',
  );
}

export function releaseArguments(args: string[]) {
  let profile: ReleaseProfile = 'default';
  let selected = false;
  let allowDirty = false;
  const operands: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--profile') {
      assert.ok(!selected, 'Duplicate release profile');
      profile = releaseProfile(args[++i]);
      selected = true;
    } else if (arg === '--allow-dirty') {
      assert.ok(!allowDirty, 'Duplicate dirty option');
      allowDirty = true;
    } else {
      assert.ok(!arg.startsWith('-'), 'Unknown release option');
      operands.push(arg);
    }
  }
  return { profile, allowDirty, operands };
}
