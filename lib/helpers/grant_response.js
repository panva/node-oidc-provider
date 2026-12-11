import isPlainObject from './_/is_plain_object.js';

/** @import { TokenResponse as PublicTokenResponse, TokenResponseInput as PublicTokenResponseInput } from '../../types/native-grants.js' */
/** @import { AuthorizationDetail, Provider } from '../../types/index.js' */

const reservedTokenResponseParameters = /** @type {const} */ ([
  'access_token',
  'authorization_details',
  'expires_in',
  'id_token',
  'issued_token_type',
  'refresh_token',
  'scope',
  'token_type',
]);
/** @type {Set<string>} */
const reserved = new Set(reservedTokenResponseParameters);

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {(typeof reservedTokenResponseParameters)[number]} ReservedTokenResponseParameter
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @template {object} [Parameters=Record<never, never>]
 * @typedef {{
 *   accessToken: string;
 *   tokenType: string;
 *   authorizationDetails?: readonly AuthorizationDetail[] | undefined;
 *   expiresIn?: number | undefined;
 *   idToken?: string | undefined;
 *   issuedTokenType?: string | undefined;
 *   parameters?: (Parameters & Partial<Record<ReservedTokenResponseParameter, never>>) | undefined;
 *   refreshToken?: string | undefined;
 *   scope?: string | undefined;
 * }} TokenResponseInput
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {{
 *   access_token: string;
 *   token_type: string;
 *   authorization_details?: readonly AuthorizationDetail[] | undefined;
 *   expires_in?: number | undefined;
 *   id_token?: string | undefined;
 *   issued_token_type?: string | undefined;
 *   refresh_token?: string | undefined;
 *   scope?: string | undefined;
 * }} TokenResponse
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @template {object} [Parameters=Record<never, never>]
 * @overload
 * @param {Provider} provider
 * @param {PublicTokenResponseInput<Parameters>} input
 * @returns {PublicTokenResponse & Omit<Parameters, ReservedTokenResponseParameter>}
 */
/**
 * @template {object} [Parameters=Record<never, never>]
 * @param {Provider} provider
 * @param {PublicTokenResponseInput<Parameters>} input
 * @returns {PublicTokenResponse & Omit<Parameters, ReservedTokenResponseParameter>}
 */
export function buildTokenResponse(provider, {
  accessToken,
  authorizationDetails,
  expiresIn,
  idToken,
  issuedTokenType,
  parameters,
  refreshToken,
  scope,
  tokenType,
} = /** @type {PublicTokenResponseInput<Parameters>} */ ({})) {
  if (!provider || typeof provider !== 'object') {
    throw new TypeError('provider must be an oidc-provider instance');
  }

  if (typeof accessToken !== 'string' || !accessToken) {
    throw new TypeError('accessToken must be a non-empty string');
  }

  if (typeof tokenType !== 'string' || !tokenType) {
    throw new TypeError('tokenType must be a non-empty string');
  }

  const responseParameters = parameters === undefined ? {} : parameters;
  if (!isPlainObject(responseParameters)) {
    throw new TypeError('parameters must be a plain object');
  }

  for (const name of Object.keys(responseParameters)) {
    if (reserved.has(name)) {
      throw new TypeError(`parameters must not contain reserved member ${name}`);
    }
  }

  return /** @type {PublicTokenResponse & Omit<Parameters, ReservedTokenResponseParameter>} */ (Object.fromEntries(Object.entries({
    ...responseParameters,
    access_token: accessToken,
    expires_in: expiresIn,
    id_token: idToken,
    issued_token_type: issuedTokenType,
    refresh_token: refreshToken,
    scope,
    token_type: tokenType,
    authorization_details: authorizationDetails,
  }).filter(([, value]) => value !== undefined)));
}
