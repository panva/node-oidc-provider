import { NON_REJECTABLE_CLAIMS } from '../consts/non_rejectable_claims.js';


/**
 * @typedef {{
 *   clientId?: string | undefined;
 *   accountId?: string | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 * }} GrantInput
 */

/** @import { Grant, AuthorizationDetail } from '../../types/index.js' */
/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   accountId?: string | undefined;
 *   clientId?: string | undefined;
 *   openid?: | {
 *     scope?: string | undefined;
 *     claims?: string[] | undefined;
 *   }
 *   | undefined;
 *   resources?: | {
 *     [resource: string]: string;
 *   }
 *   | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 *   rejected?: Pick<Grant, 'openid' | 'resources'> | undefined;
 * }} GrantFields
 */

/**
 * @typedef {ReturnType<typeof import('./grant.js').default>} GrantClass
 */

/**
 * @typedef {Omit<BaseToken, 'clientId'> & GrantFields
 *   & Pick<InstanceType<GrantClass>,
 *       | 'getOIDCScope'
 *       | 'getRejectedOIDCScope'
 *       | 'getOIDCScopeFiltered'
 *       | 'addOIDCScope'
 *       | 'rejectOIDCScope'
 *       | 'getOIDCScopeEncountered'
 *       | 'getResourceScope'
 *       | 'getRejectedResourceScope'
 *       | 'getResourceScopeFiltered'
 *       | 'addResourceScope'
 *       | 'rejectResourceScope'
 *       | 'getResourceScopeEncountered'
 *       | 'getOIDCClaims'
 *       | 'getRejectedOIDCClaims'
 *       | 'getOIDCClaimsFiltered'
 *       | 'addOIDCClaims'
 *       | 'rejectOIDCClaims'
 *       | 'getOIDCClaimsEncountered'
 *       | 'addRar'
 *     >} GrantShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & {
 *   new (properties?: GrantInput): Grant;
 *   prototype: Grant;
 * }} GrantConstructor
 */

export default (provider) => class Grant extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      'accountId',
      'clientId',
      'resources',
      'openid',
      'rejected',
      'rar',
      ...super.IN_PAYLOAD,
    ];
  }

  clean() {
    if (
      this.openid
      && (!this.openid.scope && (!this.openid.claims || this.openid.claims.length === 0))
    ) {
      delete this.openid;
    }

    if (this.resources) {
      for (const [identifier, value] of Object.entries(this.resources)) {
        if (!value) {
          delete this.resources[identifier];
        }
      }
      if (Object.keys(this.resources).length === 0) {
        delete this.resources;
      }
    }
  }

  async save(...args) {
    this.clean();
    if (this.rejected) this.clean.call(this.rejected);

    return super.save(...args);
  }

  /**
   * @returns {string}
   */
  getOIDCScope() {
    if (this.openid?.scope) {
      if (this.rejected) {
        const rejected = this.getOIDCScope.call(this.rejected).split(' ');
        const granted = new Set(this.openid.scope.split(' '));
        for (const scope of rejected) {
          if (scope !== 'openid') {
            granted.delete(scope);
          }
        }
        return [...granted].join(' ');
      }
      return this.openid.scope;
    }
    return '';
  }

  /**
   * @returns {string}
   */
  getRejectedOIDCScope() {
    this.rejected ||= {};
    return this.getOIDCScope.call(this.rejected);
  }

  /**
   * @param {string[] | Set<string>} filter
   * @returns {string}
   */
  getOIDCScopeFiltered(filter) {
    if (Array.isArray(filter)) {
      filter = new Set(filter);
    } else if (!(filter instanceof Set)) {
      throw new TypeError('"filter" must be an instance of Set');
    }
    const granted = this.getOIDCScope().split(' ');
    return granted.filter(Set.prototype.has.bind(filter)).join(' ');
  }

  /**
   * @param {string | string[] | Set<string>} scope
   * @returns {undefined}
   */
  addOIDCScope(scope) {
    if (scope instanceof Set) {
      scope = [...scope].join(' ');
    } else if (Array.isArray(scope)) {
      scope = scope.join(' ');
    } else if (typeof scope !== 'string') {
      throw new TypeError('"scope" must be a string');
    }
    this.openid ||= {};
    if (this.openid.scope) {
      this.openid.scope = [...new Set([...this.openid.scope.split(' '), ...scope.split(' ')])].join(' ');
    } else {
      this.openid.scope = scope;
    }
  }

  /**
   * @overload
   * @param {string | string[] | Set<string>} scope
   * @returns {undefined}
   */
  /**
   * @param {[scope: string | string[] | Set<string>]} args
   * @returns {undefined}
   */
  rejectOIDCScope(...args) {
    this.rejected ||= {};
    this.addOIDCScope.call(this.rejected, ...args);
  }

  /**
   * @returns {string}
   */
  getOIDCScopeEncountered() {
    const granted = this.getOIDCScope().split(' ');
    const rejected = this.getRejectedOIDCScope().split(' ');
    return granted.concat(rejected).join(' ');
  }

  /**
   * @param {string} resource
   * @returns {string}
   */
  getResourceScope(resource) {
    if (typeof resource !== 'string') {
      throw new TypeError('"resource" must be a string');
    }
    if (this.resources?.[resource]) {
      if (this.rejected) {
        const rejected = this.getResourceScope.call(this.rejected, resource).split(' ');
        const granted = new Set(this.resources[resource].split(' '));
        for (const scope of rejected) {
          granted.delete(scope);
        }
        return [...granted].join(' ');
      }
      return this.resources[resource];
    }
    return '';
  }

  /**
   * @overload
   * @param {string} resource
   * @returns {string}
   */
  /**
   * @param {[resource: string]} args
   * @returns {string}
   */
  getRejectedResourceScope(...args) {
    this.rejected ||= {};
    return this.getResourceScope.call(this.rejected, ...args);
  }

  /**
   * @param {string} resource
   * @param {string[] | Set<string>} filter
   * @returns {string}
   */
  getResourceScopeFiltered(resource, filter) {
    if (typeof resource !== 'string') {
      throw new TypeError('"resource" must be a string');
    }
    if (Array.isArray(filter)) {
      filter = new Set(filter);
    } else if (!(filter instanceof Set)) {
      throw new TypeError('"filter" must be an instance of Set');
    }
    const granted = this.getResourceScope(resource).split(' ');
    return granted.filter(Set.prototype.has.bind(filter)).join(' ');
  }

  /**
   * @param {string} resource
   * @param {string | string[] | Set<string>} scope
   * @returns {undefined}
   */
  addResourceScope(resource, scope) {
    if (typeof resource !== 'string') {
      throw new TypeError('"resource" must be a string');
    }
    if (scope instanceof Set) {
      scope = [...scope].join(' ');
    } else if (Array.isArray(scope)) {
      scope = scope.join(' ');
    } else if (typeof scope !== 'string') {
      throw new TypeError('"scope" must be a string');
    }
    this.resources ||= {};
    if (this.resources[resource]) {
      this.resources[resource] = [...new Set([...this.resources[resource].split(' '), ...scope.split(' ')])].join(' ');
    } else {
      this.resources[resource] = scope;
    }
  }

  /**
   * @overload
   * @param {string} resource
   * @param {string | string[] | Set<string>} scope
   * @returns {undefined}
   */
  /**
   * @param {[resource: string, scope: string | string[] | Set<string>]} args
   * @returns {undefined}
   */
  rejectResourceScope(...args) {
    this.rejected ||= {};
    this.addResourceScope.call(this.rejected, ...args);
  }

  /**
   * @param {string} resource
   * @returns {string}
   */
  getResourceScopeEncountered(resource) {
    if (typeof resource !== 'string') {
      throw new TypeError('"resource" must be a string');
    }
    const granted = this.getResourceScope(resource).split(' ');
    const rejected = this.getRejectedResourceScope(resource).split(' ');
    return granted.concat(rejected).join(' ');
  }

  /**
   * @returns {string[]}
   */
  getOIDCClaims() {
    if (this.openid?.claims) {
      if (this.rejected) {
        const rejected = this.getRejectedOIDCClaims();
        const granted = new Set(this.openid.claims);
        for (const claim of rejected) {
          if (!NON_REJECTABLE_CLAIMS.has(claim)) {
            granted.delete(claim);
          }
        }
        return [...granted];
      }
      return this.openid.claims;
    }
    return [];
  }

  /**
   * @returns {string[]}
   */
  getRejectedOIDCClaims() {
    return [...this.rejected?.openid?.claims ?? []];
  }

  /**
   * @param {string[] | Set<string>} filter
   * @returns {string[]}
   */
  getOIDCClaimsFiltered(filter) {
    if (Array.isArray(filter)) {
      filter = new Set(filter);
    } else if (!(filter instanceof Set)) {
      throw new TypeError('"filter" must be an instance of Set');
    }
    const granted = this.getOIDCClaims();
    return granted.filter(Set.prototype.has.bind(filter));
  }

  /**
   * @param {string[] | Set<string>} claims
   * @returns {undefined}
   */
  addOIDCClaims(claims) {
    if (claims instanceof Set) {
      claims = [...claims];
    } else if (!Array.isArray(claims)) {
      throw new TypeError('"claims" must be an array');
    }
    if (claims.some((claim) => typeof claim !== 'string')) {
      throw new TypeError('"claims" must be an array of strings');
    }
    this.openid ||= {};
    if (this.openid.claims) {
      this.openid.claims = [...new Set([...this.openid.claims, ...claims])];
    } else {
      this.openid.claims = [...claims];
    }
  }

  /**
   * @overload
   * @param {string[] | Set<string>} claims
   * @returns {undefined}
   */
  /**
   * @param {[claims: string[] | Set<string>]} args
   * @returns {undefined}
   */
  rejectOIDCClaims(...args) {
    this.rejected ||= {};
    this.addOIDCClaims.call(this.rejected, ...args);
  }

  /**
   * @returns {string[]}
   */
  getOIDCClaimsEncountered() {
    const granted = this.getOIDCClaims();
    const rejected = this.getRejectedOIDCClaims();
    return granted.concat(rejected);
  }

  /**
   * @param {AuthorizationDetail} detail
   * @returns {undefined}
   */
  addRar(detail) {
    this.rar ||= [];
    this.rar.push(detail);
  }
};
