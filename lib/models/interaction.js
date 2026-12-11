import instance from '../helpers/weak_cache.js';
import epochTime from '../helpers/epoch_time.js';


/** @import { Interaction, UnknownObject, PromptDetail, InteractionResults } from '../../types/index.js' */
/** @import { BaseModel, BaseModelConstructor } from './base_model.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'Interaction';
 *   iat: number;
 *   exp: number;
 *   session?: | {
 *     accountId: string;
 *     uid: string;
 *     cookie: string;
 *     acr?: string | undefined;
 *     amr?: string[] | undefined;
 *   }
 *   | undefined;
 *   params: UnknownObject;
 *   prompt: PromptDetail;
 *   result?: InteractionResults | undefined;
 *   returnTo: string;
 *   deviceCode?: string | undefined;
 *   trusted?: string[] | undefined;
 *   lastSubmission?: InteractionResults | undefined;
 *   grantId?: string | undefined;
 *   cid: string;
 * }} InteractionFields
 */

/**
 * @typedef {ReturnType<typeof import('./interaction.js').default>} InteractionClass
 */

/**
 * @typedef {Omit<BaseModel, 'kind' | 'iat' | 'exp' | 'save'> & InteractionFields
 *   & Pick<InstanceType<InteractionClass>,
 *       | 'uid'
 *       | 'save'
 *       | 'persist'
 *     >} InteractionShape
 */

/**
 * @typedef {Omit<BaseModelConstructor, 'prototype'> & {
 *   new (): Interaction;
 *   prototype: Interaction;
 * }} InteractionConstructor
 */

export default (provider) => class Interaction extends instance(provider).BaseModel {
  constructor(jti, payload) {
    if (payload !== undefined) {
      if (payload.session instanceof instance(provider).BaseModel) {
        const { session } = payload;
        Object.assign(payload, session.accountId ? {
          session: {
            accountId: session.accountId,
            ...(session.uid ? { uid: session.uid } : undefined),
            ...(session.jti ? { cookie: session.jti } : undefined),
            ...(session.acr ? { acr: session.acr } : undefined),
            ...(session.amr ? { amr: session.amr } : undefined),
          },
        } : { session: undefined });
      }

      if (payload.grant instanceof instance(provider).BaseModel) {
        const { grant } = payload;
        if (grant.jti) {
          Object.assign(payload, { grantId: grant.jti });
        }
      }

      super({ jti, ...payload });
    } else {
      super(jti);
    }
  }

  /**
   * @returns {string}
   */
  get uid() {
    return this.jti;
  }

  set uid(value) {
    this.jti = value;
  }

  /**
   * @param {number} ttl
   * @returns {Promise<string>}
   */
  async save(ttl) {
    if (typeof ttl !== 'number') {
      throw new TypeError('"ttl" argument must be a number');
    }
    return super.save(ttl);
  }

  /**
   * @returns {Promise<string>}
   */
  async persist() {
    if (typeof this.exp !== 'number') {
      throw new TypeError('persist can only be called on previously persisted Interactions');
    }
    return this.save(this.exp - epochTime());
  }

  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'session',
      'params',
      'prompt',
      'result',
      'returnTo',
      'trusted',
      'grantId',
      'lastSubmission',
      'deviceCode',
      'cid',
      'parJti',
    ];
  }
};
