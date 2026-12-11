import * as util from 'node:util';

import MemoryAdapter, { createMemoryAdapter } from '../adapters/memory_adapter.js';

import instance from './weak_cache.js';
import * as attention from './attention.js';
import isConstructable from './type_validators.js';

/** @import { CanBePromise } from '../index.js' */
/** @import {
 *   AdapterPayload,
 *   Adapter,
 *   AdapterConstructor,
 *   UnknownObject,
 *   ClientAuthorizationState,
 *   InteractionResults,
 *   PromptDetail,
 *   ClaimsParameter,
 *   AllClientMetadata,
 *   AuthorizationDetail,
 *   Provider,
 * } from '../../types/index.js' */

/**
 * @typedef {AllClientMetadata & {
 *     accountId?: string | undefined;
 *     acr?: string | undefined;
 *     amr?: string[] | undefined;
 *     aud?: string | string[] | undefined;
 *     authorizations?:
 *         | {
 *             [clientId: string]: ClientAuthorizationState;
 *         }
 *         | undefined;
 *     authTime?: number | undefined;
 *     claims?: ClaimsParameter | undefined;
 *     cid?: string | undefined;
 *     clientId?: string | undefined;
 *     codeChallenge?: string | undefined;
 *     codeChallengeMethod?: string | undefined;
 *     consumed?: any;
 *     deviceCode?: string | undefined;
 *     deviceInfo?: UnknownObject | undefined;
 *     error?: string | undefined;
 *     errorDescription?: string | undefined;
 *     exp?: number | undefined;
 *     expiresWithSession?: boolean | undefined;
 *     extra?: UnknownObject | undefined;
 *     format?: string | undefined;
 *     grantId?: string | undefined;
 *     gty?: string | undefined;
 *     iat?: number | undefined;
 *     iiat?: number | undefined;
 *     inFlight?: boolean | undefined;
 *     jti?: string | undefined;
 *     kind?: string | undefined;
 *     lastSubmission?: InteractionResults | undefined;
 *     loginTs?: number | undefined;
 *     nonce?: string | undefined;
 *     parJti?: string | undefined;
 *     params?: UnknownObject | undefined;
 *     policies?: string[] | undefined;
 *     prompt?: PromptDetail | undefined;
 *     redirectUri?: string | undefined;
 *     request?: string | undefined;
 *     rar?: AuthorizationDetail[] | undefined;
 *     resource?: string | string[] | undefined;
 *     result?: InteractionResults | undefined;
 *     returnTo?: string | undefined;
 *     rotations?: number | undefined;
 *     scope?: string | undefined;
 *     session?:
 *         | {
 *             accountId?: string | undefined;
 *             acr?: string | undefined;
 *             amr?: string[] | undefined;
 *             cookie?: string | undefined;
 *             uid?: string | undefined;
 *         }
 *         | undefined;
 *     sessionUid?: string | undefined;
 *     sid?: string | undefined;
 *     trusted?: boolean | string[] | undefined;
 *     attestationJkt?: string | undefined;
 *     dpopJkt?: string | undefined;
 *     iss?: string | undefined;
 *     state?: UnknownObject | undefined;
 *     transient?: boolean | undefined;
 *     uid?: string | undefined;
 *     userCode?: string | undefined;
 *     txCode?: string | undefined;
 *     jkt?: string | undefined;
 *     ["x5t#S256"]?: string | undefined;
 * }} AdapterPayloadShape
 */

/**
 * @typedef {{
 *     upsert(id: string, payload: AdapterPayload, expiresIn?: number): Promise<undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 *     find(id: string): Promise<AdapterPayload | undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 *     findByUserCode(userCode: string): Promise<AdapterPayload | undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 *     findByUid(uid: string): Promise<AdapterPayload | undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 *     consume(id: string): Promise<undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 *     destroy(id: string): Promise<undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 *     revokeByGrantId(grantId: string): Promise<undefined | void>; // eslint-disable-line @typescript-eslint/no-invalid-void-type
 * }} AdapterShape
 */

/**
 * @typedef {(name: string) => Adapter} AdapterFactory
 */

/**
 * @typedef {{
 *     new(name: string): Adapter;
 * }} AdapterConstructorShape
 */

/**
 * @this {Provider}
 * @param {AdapterConstructor | AdapterFactory} [adapter]
 */
export default function initializeAdapter(adapter = MemoryAdapter) {
  let Adapter = adapter;
  if (adapter === MemoryAdapter) {
    attention.warn('a quick start development-only in-memory adapter is used, you MUST change it in'
    + ' order to not lose all stateful provider data upon restart and to be able to share these'
    + ' between processes');
    Adapter = createMemoryAdapter(instance(this).configuration.clockTolerance);
  } else {
    const constructable = isConstructable(adapter);
    const executable = typeof adapter === 'function' && !util.types.isAsyncFunction(adapter);

    if (!constructable && !executable) {
      throw new Error('Expected "adapter" to be a constructor or a factory function, provide a valid adapter in Provider config.');
    }
  }

  instance(this).Adapter = Adapter;
}
