import { NON_REJECTABLE_CLAIMS } from '../consts/non_rejectable_claims.js';

export function getEffectiveRejectedClaims(grant) {
  return grant.getRejectedOIDCClaims().filter((claim) => !NON_REJECTABLE_CLAIMS.has(claim));
}

export default (source, target, grant) => {
  const claims = { ...(source?.[target]) };
  const requested = Object.keys(claims);
  const granted = new Set(grant.getOIDCClaimsFiltered(new Set(requested)));

  for (const claim of requested) {
    if (NON_REJECTABLE_CLAIMS.has(claim)) continue;
    if (!granted.has(claim)) {
      delete claims[claim];
    }
  }
  return claims;
};
