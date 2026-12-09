import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildCbom } from './build_cbom.ts';
import type { ReleaseProfile } from './release-profile.ts';

test('CBOM crypto inventory is source-checked for worker and userinfo-claim-worker', async () => {
  const normal = await buildCbom();
  assert.ok(normal.components.some((item) => item.name === 'ES256 native OIDC signer'));
  assert.ok(normal.components.some((item) => item.name === 'ES256 native OIDC verifier'));
  assert.ok(normal.components.every((item) => !item.name.includes('Chat')));
  assert.deepEqual(normal.metadata.properties, [
    { name: 'mikaki:release-profile', value: 'default' },
  ]);
  const claim = await buildCbom('userinfo-claim-worker');
  assert.ok(claim.components.every((item) => !item.name.includes('Chat')));
  assert.notEqual(normal.serialNumber, claim.serialNumber);
  await assert.rejects(
    buildCbom('worker', 'messaging-beta' as unknown as ReleaseProfile),
    /Unknown release profile/,
  );
});
