/** @import { ProviderEventArguments } from '../lib/provider.js' */

/**
 * @param {keyof ProviderEventArguments} name
 * @param {string} description
 * @param {{ mapped?: boolean, parameterNames?: Record<string, string> }} [options]
 */
function event(name, description, { mapped = false, parameterNames = {} } = {}) {
  return { name, description, mapped, parameterNames };
}

export default [
  event(
    'access_token.destroyed',
    'whenever an access token is destroyed',
    { parameterNames: { 'accessToken': 'token' } },
  ),
  event(
    'access_token.saved',
    'whenever an opaque access token is saved',
    { parameterNames: { 'accessToken': 'token' } },
  ),
  event(
    'access_token.issued',
    'whenever a structured access token is issued',
    { parameterNames: { 'accessToken': 'token' } },
  ),
  event(
    'authorization_code.consumed',
    'whenever an authorization code is consumed',
    { parameterNames: { 'authorizationCode': 'code' } },
  ),
  event(
    'authorization_code.destroyed',
    'whenever an authorization code is destroyed',
    { parameterNames: { 'authorizationCode': 'code' } },
  ),
  event(
    'authorization_code.saved',
    'whenever an authorization code is saved',
    { parameterNames: { 'authorizationCode': 'code' } },
  ),
  event(
    'authorization.accepted',
    'with every syntactically correct authorization request pending resolving',
  ),
  event(
    'authorization.error',
    'whenever a handled error is encountered at the `authorization_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'authorization.success',
    'with every successfully completed authorization request; `response` is provided when a response object has been assembled',
  ),
  event(
    'backchannel.error',
    'whenever an error is encountered for a client during backchannel-logout',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'backchannel.success',
    'whenever a client is successfully notified about logout through backchannel-logout features',
  ),
  event(
    'backchannel_authentication.error',
    'whenever a handled error is encountered at the `backchannel_authentication_endpoint`',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'backchannel_authentication_request.consumed',
    'whenever a backchannel authentication request is consumed',
  ),
  event(
    'backchannel_authentication_request.destroyed',
    'whenever a backchannel authentication request is destroyed',
  ),
  event(
    'backchannel_authentication_request.saved',
    'whenever a backchannel authentication request is saved',
  ),
  event(
    'challenge.error',
    'whenever a handled error is encountered at the `challenge_endpoint`',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'jwks.error',
    'whenever a handled error is encountered at the `jwks_uri`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'client_credentials.destroyed',
    'whenever client credentials token is destroyed',
    { parameterNames: { 'clientCredentials': 'token' } },
  ),
  event(
    'client_credentials.saved',
    'whenever an opaque client credentials token is saved',
    { parameterNames: { 'clientCredentials': 'token' } },
  ),
  event(
    'client_credentials.issued',
    'whenever a structured client credentials token is issued',
    { parameterNames: { 'clientCredentials': 'token' } },
  ),
  event(
    'code_verification.error',
    'whenever a handled error is encountered at the `code_verification` endpoint',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'credential.error',
    'whenever a handled error is encountered at the `credential_endpoint`',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'device_authorization.error',
    'whenever a handled error is encountered at the `device_authorization_endpoint`',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'device_authorization.success',
    'with every successful device authorization request',
    { mapped: true },
  ),
  event(
    'device_code.consumed',
    'whenever a device code is consumed',
    { parameterNames: { 'deviceCode': 'code' } },
  ),
  event(
    'device_code.destroyed',
    'whenever a device code is destroyed',
    { parameterNames: { 'deviceCode': 'code' } },
  ),
  event(
    'device_code.saved',
    'whenever a device code is saved',
    { parameterNames: { 'deviceCode': 'code' } },
  ),
  event(
    'device_resume.error',
    'whenever a handled error is encountered when resuming a device authorization grant interaction',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'discovery.error',
    'whenever a handled error is encountered at the `/.well-known/openid-configuration` endpoint',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'end_session.error',
    'whenever a handled error is encountered at the `end_session` endpoint',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'end_session.success',
    'with every success end session request',
  ),
  event(
    'end_session_confirm.error',
    'whenever a handled error is encountered at the `end_session` confirmation endpoint',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'end_session_success.error',
    'whenever a handled error is encountered at the `end_session` success endpoint',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'grant.destroyed',
    'whenever a grant is destroyed',
  ),
  event(
    'grant.error',
    'whenever a handled error is encountered at the `token_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'grant.revoked',
    'whenever tokens resulting from a single grant are about to be revoked. `grantId` is a random string. Use this to cascade the token revocation in cases where your adapter cannot provide this functionality',
  ),
  event(
    'grant.saved',
    'whenever a grant is saved',
  ),
  event(
    'grant.success',
    'with every successful grant request. Useful i.e. for collecting metrics or triggering any action you need to execute after succeeded grant',
  ),
  event(
    'initial_access_token.destroyed',
    'whenever inital access token is destroyed',
    { mapped: true },
  ),
  event(
    'initial_access_token.saved',
    'whenever inital access token is saved',
    { mapped: true },
  ),
  event(
    'interaction.destroyed',
    'whenever interaction session is destroyed',
  ),
  event(
    'interaction.ended',
    'whenever interaction has been resolved and the authorization request continues being processed',
  ),
  event(
    'interaction.saved',
    'whenever interaction session is saved',
  ),
  event(
    'interaction.started',
    'whenever interaction is being requested from the end-user',
    { parameterNames: { 'interaction': 'prompt' } },
  ),
  event(
    'introspection.error',
    'whenever a handled error is encountered at the `introspection_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'replay_detection.destroyed',
    'whenever a replay detection object is destroyed',
    { parameterNames: { 'replayDetection': 'token' } },
  ),
  event(
    'replay_detection.saved',
    'whenever a replay detection object is saved',
    { parameterNames: { 'replayDetection': 'token' } },
  ),
  event(
    'openid_credential_issuer.error',
    'whenever a handled error is encountered at the `/.well-known/openid-credential-issuer` endpoint',
    { mapped: true, parameterNames: { 'err': 'error' } },
  ),
  event(
    'pre_authorized_code.consumed',
    'whenever a pre-authorized code is consumed',
    { mapped: true },
  ),
  event(
    'pre_authorized_code.destroyed',
    'whenever a pre-authorized code is destroyed',
    { mapped: true },
  ),
  event(
    'pre_authorized_code.saved',
    'whenever a pre-authorized code is saved',
    { mapped: true },
  ),
  event(
    'pushed_authorization_request.error',
    'whenever a handled error is encountered in the POST `pushed_authorization_request` endpoint',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'pushed_authorization_request.success',
    'with every successful request object endpoint response',
  ),
  event(
    'pushed_authorization_request.destroyed',
    'whenever a pushed authorization request object is destroyed',
    { parameterNames: { 'pushedAuthorizationRequest': 'token' } },
  ),
  event(
    'pushed_authorization_request.saved',
    'whenever a pushed authorization request object is saved',
    { parameterNames: { 'pushedAuthorizationRequest': 'token' } },
  ),
  event(
    'refresh_token.consumed',
    'whenever a refresh token is consumed',
    { parameterNames: { 'refreshToken': 'token' } },
  ),
  event(
    'refresh_token.destroyed',
    'whenever a refresh token is destroyed',
    { parameterNames: { 'refreshToken': 'token' } },
  ),
  event(
    'refresh_token.saved',
    'whenever a refresh token is saved',
    { parameterNames: { 'refreshToken': 'token' } },
  ),
  event(
    'registration_access_token.destroyed',
    'whenever registration access token is destroyed',
    { parameterNames: { 'registrationAccessToken': 'token' } },
  ),
  event(
    'registration_access_token.saved',
    'whenever registration access token is saved',
    { parameterNames: { 'registrationAccessToken': 'token' } },
  ),
  event(
    'registration_create.error',
    'whenever a handled error is encountered in the POST `registration_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'registration_create.success',
    'with every successful client registration request',
  ),
  event(
    'registration_delete.error',
    'whenever a handled error is encountered in the DELETE `registration_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'registration_delete.success',
    'with every successful delete client registration request',
  ),
  event(
    'registration_read.error',
    'whenever a handled error is encountered in the GET `registration_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'registration_update.error',
    'whenever a handled error is encountered in the PUT `registration_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'registration_update.success',
    'with every successful update client registration request',
  ),
  event(
    'revocation.error',
    'whenever a handled error is encountered at the `revocation_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'server_error',
    'whenever an exception is thrown or promise rejected from either the Provider or your provided adapters. If it comes from the library you should probably report it',
    { parameterNames: { 'err': 'error' } },
  ),
  event(
    'session.destroyed',
    'whenever session is destroyed',
  ),
  event(
    'session.saved',
    'whenever session is saved',
  ),
  event(
    'userinfo.error',
    'whenever a handled error is encountered at the `userinfo_endpoint`',
    { parameterNames: { 'err': 'error' } },
  ),
];
