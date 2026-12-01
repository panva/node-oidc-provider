import { it } from 'node:test';
import assert from 'node:assert/strict';

import getCtxAccountClaims from '../../lib/helpers/account_claims.js';

it('gives the account callback copies of the claim selection and rejections', async () => {
  const requested = { nickname: null };
  const rejected = ['email'];
  const ctx = {
    oidc: {
      account: {
        accountId: 'account',
        async claims(_use, _scope, requestedClaims, rejectedClaims) {
          assert.deepEqual(requestedClaims, { nickname: null });
          requestedClaims.email = null;
          assert.deepEqual(rejectedClaims, ['email']);
          rejectedClaims.pop();
          return { nickname: 'Example' };
        },
      },
    },
  };

  const claims = await getCtxAccountClaims(ctx, 'userinfo', 'openid', requested, rejected);

  assert.deepEqual(claims, { sub: 'account', nickname: 'Example' });
  assert.deepEqual(requested, { nickname: null });
  assert.deepEqual(rejected, ['email']);
});
