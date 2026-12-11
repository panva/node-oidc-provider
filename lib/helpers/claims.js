import instance from './weak_cache.js';
import pick from './_/pick.js';
import merge from './_/merge.js';
import isPlainObject from './_/is_plain_object.js';
import isJsonObject from './_/is_json_object.js';

function sameClaimSource(source, other) {
  if (typeof source?.JWT === 'string') return source.JWT === other?.JWT;
  return typeof source?.endpoint === 'string'
    && source.endpoint === other?.endpoint
    && source.access_token === other?.access_token;
}

/** @import { Claims, Client, ClaimsParameterMember, UnknownObject } from '../../types/index.js' */
/** @import { KoaContextWithOIDC } from '../provider.js' */

/**
 * @typedef {{
 *   essential?: boolean | undefined;
 *   value?: string | undefined;
 *   values?: readonly string[] | undefined;
 *   [key: string]: unknown;
 * }} ClaimsParameterMemberShape
 */

/**
 * @typedef {{
 *   id_token?:
 *     | {
 *       [key: string]: null | ClaimsParameterMember;
 *     }
 *     | undefined;
 *   userinfo?:
 *     | {
 *       [key: string]: null | ClaimsParameterMember;
 *     }
 *     | undefined;
 * }} ClaimsParameterShape
 */

/**
 * @typedef {{
 *   scope<Receiver extends Claims>(this: Receiver, value?: string): Receiver;
 *   mask(value: UnknownObject): void;
 *   rejected(value?: readonly string[]): void;
 *   result(): Promise<UnknownObject>;
 * }} ClaimsShape
 */

/**
 * @typedef {{
 *   new (
 *     available: UnknownObject,
 *     context: { ctx: KoaContextWithOIDC; client?: Client | undefined }
 *       | { ctx?: undefined; client: Client },
 *   ): Claims;
 *   prototype: Claims;
 * }} ClaimsConstructor
 */

/** @returns {ClaimsConstructor} */
export default function getClaims(provider) {
  const {
    claims: claimConfig, claimsSupported, pairwiseIdentifier,
  } = instance(provider).configuration;

  return class Claims {
    #rejectedClaims = new Set();

    /**
     * @param {ConstructorParameters<ClaimsConstructor>[0]} available
     * @param {ConstructorParameters<ClaimsConstructor>[1]} context
     */
    constructor(available, { ctx, client = ctx ? ctx.oidc.client : undefined }) {
      if (!isPlainObject(available)) {
        throw new TypeError('expected claims to be an object, are you sure claims() method resolves with or returns one?');
      }
      if (!(client instanceof provider.Client)) {
        throw new TypeError('second argument must be a Client instance');
      }
      this.available = available;
      this.client = client;
      this.ctx = ctx;
      this.filter = {};
    }

    /** @type {import('../../types/index.js').Claims['scope']} */
    scope(value = '') {
      if (Object.keys(this.filter).length) {
        throw new Error('scope cannot be assigned after mask has been set');
      }
      value.split(' ').forEach((scope) => {
        this.mask(claimConfig[scope]);
      });
      return this;
    }

    /** @type {import('../../types/index.js').Claims['mask']} */
    mask(value) {
      merge(this.filter, value);
    }

    /** @type {import('../../types/index.js').Claims['rejected']} */
    rejected(value = []) {
      value.forEach((claim) => {
        delete this.filter[claim];
        this.#rejectedClaims.add(claim);
      });
    }

    /** @type {import('../../types/index.js').Claims['result']} */
    async result() {
      const { available } = this;
      const include = Object.entries(this.filter)
        .filter(([claim, value]) => (
          claim && claimsSupported.has(claim) && !this.#rejectedClaims.has(claim)
          && (value === null || isJsonObject(value))
        ))
        .map(([claim]) => claim);

      const claims = pick(available, ...include);

      if (available._claim_names && available._claim_sources) {
        const claimNames = pick(available._claim_names, ...include);
        // A claims source is returned whole and may appear under several names.
        const rejectedSources = new Set(Object.values(
          pick(available._claim_names, ...this.#rejectedClaims),
        ));
        const rejectedSourceDetails = Object.values(pick(available._claim_sources, ...rejectedSources));
        for (const [claim, source] of Object.entries(claimNames)) {
          const details = Object.hasOwn(available._claim_sources, source)
            ? available._claim_sources[source]
            : undefined;
          if (rejectedSources.has(source) || rejectedSourceDetails.some(
            (rejected) => sameClaimSource(details, rejected),
          )) {
            delete claimNames[claim];
          }
        }

        const sources = Object.values(claimNames);
        if (sources.length) {
          claims._claim_names = claimNames;
          claims._claim_sources = pick(available._claim_sources, ...sources);
        }
      }

      if (this.client.subjectType === 'pairwise' && claims.sub) {
        claims.sub = await pairwiseIdentifier(this.ctx, claims.sub, this.client);
      }

      return claims;
    }
  };
}
