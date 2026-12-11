// biome-ignore-all lint/suspicious/noEmptyInterface: Preserve augmentable public interfaces.

/* eslint-disable @typescript-eslint/no-empty-interface, @typescript-eslint/no-empty-object-type */

// Public entry point for the declaration build. The implementation and signatures live in lib/.

import Koa from 'koa';
import type * as Index from '../lib/index.js';
import type * as Keys from '../lib/helpers/initialize_keystore.js';
import type * as Metadata from '../lib/helpers/client_schema.js';
import type * as ProviderSource from '../lib/provider.js';
import type * as Fetch from '../lib/helpers/fetch_request.js';
import type * as ClaimsSource from '../lib/helpers/claims.js';
import type * as Options from '../lib/helpers/defaults.js';
import type * as Resources from '../lib/helpers/resource_server.js';
import type * as ErrorOutput from '../lib/helpers/err_out.js';
import type * as Adapters from '../lib/helpers/initialize_adapter.js';
import type { AccessTokenShape as AccessTokenInstance, AccessTokenConstructor } from '../lib/models/access_token.js';
import type { AuthorizationCodeShape as AuthorizationCodeInstance, AuthorizationCodeConstructor } from '../lib/models/authorization_code.js';
import type { BackchannelAuthenticationRequestShape as BackchannelAuthenticationRequestInstance, BackchannelAuthenticationRequestConstructor } from '../lib/models/backchannel_authentication_request.js';
import type { ClaimsShape as ClaimsInstance, ClaimsConstructor } from '../lib/helpers/claims.js';
import type { ClientShape as ClientInstance, ClientConstructor } from '../lib/models/client.js';
import type { ClientCredentialsShape as ClientCredentialsInstance, ClientCredentialsConstructor } from '../lib/models/client_credentials.js';
import type { DeviceCodeShape as DeviceCodeInstance, DeviceCodeConstructor } from '../lib/models/device_code.js';
import type { GrantShape as GrantInstance, GrantConstructor } from '../lib/models/grant.js';
import type { IdTokenShape as IdTokenInstance, IdTokenConstructor } from '../lib/models/id_token.js';
import type { InitialAccessTokenShape as InitialAccessTokenInstance, InitialAccessTokenConstructor } from '../lib/models/initial_access_token.js';
import type { InteractionShape as InteractionInstance, InteractionConstructor } from '../lib/models/interaction.js';
import type { OIDCContextShape as OIDCContextInstance, OIDCContextConstructor } from '../lib/helpers/oidc_context.js';
import type { PreAuthorizedCodeShape as PreAuthorizedCodeInstance, PreAuthorizedCodeConstructor } from '../lib/models/pre_authorized_code.js';
import type { PushedAuthorizationRequestShape as PushedAuthorizationRequestInstance, PushedAuthorizationRequestConstructor } from '../lib/models/pushed_authorization_request.js';
import type { RefreshTokenShape as RefreshTokenInstance, RefreshTokenConstructor } from '../lib/models/refresh_token.js';
import type { RegistrationAccessTokenShape as RegistrationAccessTokenInstance, RegistrationAccessTokenConstructor } from '../lib/models/registration_access_token.js';
import type { ReplayDetectionShape as ReplayDetectionInstance, ReplayDetectionConstructor } from '../lib/models/replay_detection.js';
import type { SessionShape as SessionInstance, SessionConstructor } from '../lib/models/session.js';

export interface UnknownObject extends Index.UnknownObjectShape {}

export type { CanBePromise } from '../lib/index.js';

export interface JWK extends Keys.JWKShape {}
export interface JWKS extends Keys.JWKSShape {}

export interface AllClientMetadata extends Metadata.AllClientMetadataShape {}
export interface ClientMetadata extends Metadata.ClientMetadataShape {}

export interface ClientAuthorizationState extends ProviderSource.ClientAuthorizationStateShape {}
export interface PromptDetail extends ProviderSource.PromptDetailShape {}
export interface TokenEndpointGrantParameters extends ProviderSource.TokenEndpointGrantParametersShape {}
export interface InteractionResults extends ProviderSource.InteractionResultsShape {}

export type { KoaContextWithOIDC, TokenEndpointGrantContext } from '../lib/provider.js';

export interface HttpOptions extends Fetch.HttpOptionsShape {}

export type { AsymmetricSigningAlgorithm, SymmetricSigningAlgorithm, SigningAlgorithm, SigningAlgorithmWithNone, EncryptionAlgValues, EncryptionEncValues } from '../lib/consts/jwa.js';

export type { ResponseType, CIBADeliveryMode, SubjectTypes, ClientAuthMethod } from '../lib/consts/configuration.js';

export interface ClaimsParameterMember extends ClaimsSource.ClaimsParameterMemberShape {}
export interface ClaimsParameter extends ClaimsSource.ClaimsParameterShape {}

export interface AuthorizationDetail extends Options.AuthorizationDetailShape {}
export interface JWTVerificationResult extends Options.JWTVerificationResultShape {}
export interface KeyAttestation extends Options.KeyAttestationShape {}
export interface OpenID4VCIProofType extends Options.OpenID4VCIProofTypeShape {}
export interface OpenID4VCICredentialConfiguration extends Options.OpenID4VCICredentialConfigurationShape {}
export interface OpenID4VCICredentialEncryption extends Options.OpenID4VCICredentialEncryptionShape {}
export interface OpenID4VCIMetadata extends Options.OpenID4VCIMetadataShape {}
export interface OpenID4VCICredentialContext extends Options.OpenID4VCICredentialContextShape {}
export interface OpenID4VCIIssueCredentialContext extends Options.OpenID4VCIIssueCredentialContextShape {}
export interface OpenID4VCICredentialResponse extends Options.OpenID4VCICredentialResponseShape {}
export interface AccountClaims extends Options.AccountClaimsShape {}
export interface Account extends Options.AccountShape {}
export interface CookiesSetOptions extends Options.CookiesSetOptionsShape {}
export interface JWTStructured extends Options.JWTStructuredShape {}
export interface RichAuthorizationRequestType extends Options.RichAuthorizationRequestTypeShape {}
export interface RichAuthorizationRequestsConfigurationBase extends Options.RichAuthorizationRequestsConfigurationBaseShape {}
export interface RichAuthorizationRequestsDisabledConfiguration extends Options.RichAuthorizationRequestsDisabledConfigurationShape {}
export interface RichAuthorizationRequestsInactiveConfiguration extends Options.RichAuthorizationRequestsInactiveConfigurationShape {}
export interface RichAuthorizationRequestsActiveConfiguration extends Options.RichAuthorizationRequestsActiveConfigurationShape {}
export interface FapiDisabledConfiguration extends Options.FapiDisabledConfigurationShape {}
export interface FapiEnabledConfiguration extends Options.FapiEnabledConfigurationShape {}
export interface CIBAConfigurationBase extends Options.CIBAConfigurationBaseShape {}
export interface CIBADisabledConfiguration extends Options.CIBADisabledConfigurationShape {}
export interface CIBAEnabledConfiguration extends Options.CIBAEnabledConfigurationShape {}
export interface MTLSConfigurationBase extends Options.MTLSConfigurationBaseShape {}
export interface MTLSDisabledConfiguration extends Options.MTLSDisabledConfigurationShape {}
export interface MTLSEnabledWithoutCertificateConfiguration extends Options.MTLSEnabledWithoutCertificateConfigurationShape {}
export interface MTLSEnabledClientAuthenticationConfiguration extends Options.MTLSEnabledClientAuthenticationConfigurationShape {}
export interface MTLSEnabledDynamicTlsClientAuthConfiguration extends Options.MTLSEnabledDynamicTlsClientAuthConfigurationShape {}
export interface AttestClientAuthConfigurationBase extends Options.AttestClientAuthConfigurationBaseShape {}
export interface AttestClientAuthDisabledConfiguration extends Options.AttestClientAuthDisabledConfigurationShape {}
export interface AttestClientAuthEnabledConfiguration extends Options.AttestClientAuthEnabledConfigurationShape {}
export interface OpenID4VCIConfigurationBase extends Options.OpenID4VCIConfigurationBaseShape {}
export interface OpenID4VCIDisabledConfiguration extends Options.OpenID4VCIDisabledConfigurationShape {}
export interface OpenID4VCIEnabledConfiguration extends Options.OpenID4VCIEnabledConfigurationShape {}
export interface Configuration extends Options.ConfigurationShape {}

export type { FindAccount, TokenFormat, FapiProfile, TTLFunction, OpenID4VCIProofs, TLSClientAuthProperty, RotateRegistrationAccessTokenFunction, IssueRegistrationAccessTokenFunction, JsonObject, JsonArray, JsonPrimitive, JsonValue, AuthorizationDetailsForGrantSource, AuthorizationDetailsForAccessToken, AuthorizationDetailsForIntrospection, RichAuthorizationRequestsConfiguration, FapiConfiguration, CIBATriggerAuthenticationDevice, CIBAValidateRequestContext, CIBAVerifyUserCode, CIBAConfiguration, MTLSGetCertificate, MTLSCertificateAuthorized, MTLSCertificateSubjectMatches, MTLSEnabledCertificateConfiguration, MTLSEnabledDynamicCertificateFlagsConfiguration, MTLSConfiguration, AttestationSignaturePublicKey, AttestClientAuthConfiguration, OpenID4VCIIssueCredential, OpenID4VCIKeyAttestationSignaturePublicKey, OpenID4VCIConfiguration } from '../lib/helpers/defaults.js';

export interface ResourceServer extends Resources.ResourceServerShape {}
export interface ResourceServerInstance extends Resources.ResourceServerInstanceShape {}

export interface ErrorOut extends ErrorOutput.ErrorOutShape {}

export interface AdapterPayload extends Adapters.AdapterPayloadShape {}
export interface Adapter extends Adapters.AdapterShape {}
export interface AdapterConstructor extends Adapters.AdapterConstructorShape {}

export type { AdapterFactory } from '../lib/helpers/initialize_adapter.js';

type EventName = keyof ProviderSource.ProviderEventArguments;
type Listener<Event extends EventName> = (...args: ProviderSource.ProviderEventArguments[Event]) => void;

type PublicProviderMembers = Pick<ProviderSource.Provider,
  | 'issuer'
  | 'urlFor'
  | 'registerGrantType'
  | 'cookieName'
  | 'registerResponseMode'
  | 'pathFor'
  | 'interactionResult'
  | 'interactionFinished'
  | 'interactionDetails'
  | 'backchannelResult'
  | 'OIDCContext'
  | 'Claims'
  | 'BaseToken'
  | 'IdToken'
  | 'Client'
  | 'Grant'
  | 'Session'
  | 'Interaction'
  | 'AccessToken'
  | 'AuthorizationCode'
  | 'RefreshToken'
  | 'ClientCredentials'
  | 'InitialAccessToken'
  | 'RegistrationAccessToken'
  | 'DeviceCode'
  | 'BackchannelAuthenticationRequest'
  | 'PreAuthorizedCode'
  | 'PushedAuthorizationRequest'
  | 'ReplayDetection'
  | 'ResourceServer'
>;

export interface Provider extends PublicProviderMembers {}

export declare class Provider extends Koa {
  constructor(...args: ConstructorParameters<typeof ProviderSource.Provider>);
  /** @deprecated */
  readonly app: Koa;
  static get ctx(): typeof ProviderSource.Provider.ctx;
  addListener<Event extends EventName>(event: Event, listener: Listener<Event>): this;
  on<Event extends EventName>(event: Event, listener: Listener<Event>): this;
  once<Event extends EventName>(event: Event, listener: Listener<Event>): this;
  prependListener<Event extends EventName>(event: Event, listener: Listener<Event>): this;
  prependOnceListener<Event extends EventName>(event: Event, listener: Listener<Event>): this;
}

export default Provider;

interface AccessToken extends AccessTokenInstance {}
declare const AccessToken: AccessTokenConstructor;

interface AuthorizationCode extends AuthorizationCodeInstance {}
declare const AuthorizationCode: AuthorizationCodeConstructor;

interface BackchannelAuthenticationRequest extends BackchannelAuthenticationRequestInstance {}
declare const BackchannelAuthenticationRequest: BackchannelAuthenticationRequestConstructor;

interface Claims extends Omit<ClaimsInstance, 'scope'> {
  scope(value?: string): this;
}
declare const Claims: { new(...args: ConstructorParameters<ClaimsConstructor>): Claims; prototype: Claims };

interface Client extends ClientInstance {}
declare const Client: ClientConstructor;

interface ClientCredentials extends ClientCredentialsInstance {}
declare const ClientCredentials: ClientCredentialsConstructor;

interface DeviceCode extends DeviceCodeInstance {}
declare const DeviceCode: DeviceCodeConstructor;

interface Grant extends GrantInstance {}
declare const Grant: GrantConstructor;

interface IdToken extends IdTokenInstance {}
declare const IdToken: IdTokenConstructor;

interface InitialAccessToken extends InitialAccessTokenInstance {}
declare const InitialAccessToken: InitialAccessTokenConstructor;

interface Interaction extends InteractionInstance {}
declare const Interaction: InteractionConstructor;

interface OIDCContext extends OIDCContextInstance {}
declare const OIDCContext: OIDCContextConstructor;

interface PreAuthorizedCode extends PreAuthorizedCodeInstance {}
declare const PreAuthorizedCode: PreAuthorizedCodeConstructor;

interface PushedAuthorizationRequest extends PushedAuthorizationRequestInstance {}
declare const PushedAuthorizationRequest: PushedAuthorizationRequestConstructor;

interface RefreshToken extends RefreshTokenInstance {}
declare const RefreshToken: RefreshTokenConstructor;

interface RegistrationAccessToken extends RegistrationAccessTokenInstance {}
declare const RegistrationAccessToken: RegistrationAccessTokenConstructor;

interface ReplayDetection extends ReplayDetectionInstance {}
declare const ReplayDetection: ReplayDetectionConstructor;

interface Session extends SessionInstance {}
declare const Session: SessionConstructor;

export type {
  AccessToken,
  AuthorizationCode,
  BackchannelAuthenticationRequest,
  Claims,
  Client,
  ClientCredentials,
  DeviceCode,
  Grant,
  IdToken,
  InitialAccessToken,
  Interaction,
  OIDCContext,
  PreAuthorizedCode,
  PushedAuthorizationRequest,
  RefreshToken,
  RegistrationAccessToken,
  ReplayDetection,
  Session,
};

export * as errors from './native-errors.js';
export * as interactionPolicy from './native-interaction-policy.js';
export { ExternalSigningKey } from './native-external-signing-key.js';
