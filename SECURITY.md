# Security Policy

## Supported Versions

The following major versions are currently supported with security updates.

| Version                                                       | End-of-life |
| ------------------------------------------------------------- | ----------- |
| [v9.x](https://github.com/panva/node-oidc-provider/tree/v9.x) | TBD         |

End-of-life for the current release will be determined prior to the release of its successor.

## Reporting a Vulnerability

Vulnerabilities must be reported using the [project's security advisory](https://github.com/panva/node-oidc-provider/security/advisories/new).

**All vulnerability reports MUST be submitted through the channel listed above.** This allows the maintainers to assess the report, collaborate on remediation, and coordinate disclosure in a responsible manner.

CVE identifiers for this project, whether for confirmed, rejected, disputed, or untriaged reports, may only be requested or coordinated by the maintainers, or with the maintainers' explicit consent, through the GitHub Security Advisory process. Submitting a report through the project's security advisory does not authorize reporters to request CVE identifiers from, disclose details to, or otherwise coordinate with third-party CVE Numbering Authorities (CNAs), such as MITRE, for this project.

If the maintainers reject a report through the project's documented channel, that rejection does not authorize the reporter to bypass the project's security disclosure process by pursuing a CVE assignment through a third-party CNA. The maintainers reserve the right to request rejection, withdrawal, or dispute of any CVE entry that was requested, assigned, or coordinated without prior explicit consent from the maintainers.

## Threat Model

This section documents the threat model for `oidc-provider`, an OAuth 2.0 Authorization Server implementation for Node.js with OpenID Connect support.

### Purpose and Intended Users

This library is intended for developers building OAuth 2.0 Authorization Servers and OpenID Connect Providers. It provides a comprehensive, certified implementation that can be configured and extended to fit various use cases.

### Trust Assumptions

#### Underlying Cryptographic Primitives

This library trusts that the cryptographic implementations provided by the runtime and its dependencies are correct and secure. The library delegates cryptographic operations to these implementations and does not attempt to validate or verify their correctness.

#### Runtime Environment

The library assumes it is running in a trusted execution environment. The following are considered outside the scope of this library's threat model:

- **Prototype pollution attacks**: If an attacker can modify JavaScript prototypes, this is considered a vulnerability in the user's application code or the runtime environment, not in this library.
- **Debugger access**: If an attacker has debugger access to the running process, they can inspect memory, modify variables, and bypass security controls. This is a runtime-level compromise, not a library vulnerability.
- **Runtime compromise**: Attacks that compromise the JavaScript runtime itself (e.g., malicious runtime modifications, compromised Node.js binaries) are not considered attacks on this library.

#### Configuration and User Code

Configuration provided by users is considered trusted. This includes adapter implementations, client registrations, policies, and all other configuration options. The library does not validate that configuration choices are secure for the user's specific deployment context.

#### Inbound HTTP Requests and Reverse Proxies

Applications are responsible for restricting incoming requests to the public schemes and authorities (hostnames and ports) their deployment intends to serve, including any endpoint aliases.

The library derives endpoint URLs in the request context from the effective public request URL to support different deployment topologies, including reverse proxies, application mount paths, and endpoint aliases served on explicitly supported public hosts. It assumes the hosting application or ingress has already validated the public scheme and authority. The configured issuer identifier establishes the provider's protocol identity; it does not configure HTTP virtual-host routing or restrict accepted request authorities.

Unexpected authorities must be rejected before requests reach oidc-provider, whether they are supplied through the `Host` header, HTTP/2 `:authority`, or an absolute-form request target. This requirement also applies when Node.js terminates TLS directly. A TLS certificate or binding the listener to a particular address and port does not itself enforce the HTTP request authority.

When proxy trust is enabled through `provider.proxy = true` or the hosting Koa application, the library trusts `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For`. The backend must only accept connections from trusted proxies. Those proxies must overwrite or remove forwarding headers supplied by untrusted clients and derive forwarded values from validated request and connection information. Deployments with multiple proxies must establish this trust boundary at each hop.

See [Trusting TLS offloading proxies](docs/README.md#trusting-tls-offloading-proxies) for deployment requirements and an nginx example.

#### Outbound Network Access

Applications are responsible for restricting outbound requests to destinations appropriate for their deployment, including when enabling features that fetch client-supplied URLs. These restrictions may be enforced through application, network, or proxy policy.

The built-in check for special-use IP addresses is a best-effort SSRF mitigation that depends on a supported Undici dispatcher and the fetch implementation honoring the supplied dispatcher. If protection cannot be initialized, the library emits a warning and continues making requests without this check. Environment proxy dispatchers and other unsupported dispatchers require destination restrictions enforced through application, network, or proxy policy. See the [`fetch` documentation](docs/README.md#fetch) for configuration requirements and limitations.

#### Storage Adapter

The storage adapter (for persisting tokens, sessions, grants, etc.) is user-provided code and is considered trusted. The security of stored data depends on the adapter implementation and the underlying storage system chosen by the user.

#### Side-Channel Attacks

This library delegates cryptographic operations to underlying libraries. Any resistance to side-channel attacks (timing attacks, cache attacks, etc.) is entirely dependent on the underlying cryptographic implementations and is outside the scope of this library.

### Security Guarantees

This library aims to provide the following security guarantees when the trust assumptions above are met:

- **Specification compliance**: Correct implementation of OAuth 2.0, OpenID Connect, and related specifications (including FAPI 1.0/2.0, CIBA), validated through OpenID Foundation conformance testing.
- **Secure defaults**: The library ships with secure default settings that follow current best practices.
- **Protocol security mechanisms**: Correct implementation of security mechanisms including:
  - PKCE support and enforcement options
  - Secure token generation
  - Token binding (DPoP, mTLS)
  - Session management
  - Issuer identification
  - JWT validation
- **Input validation**: Validation of inputs from clients and end-users.

### Out of Scope

#### Key Management

This library does not handle key storage. Users are responsible for securely storing, managing, and rotating cryptographic keys.

#### Memory Clearing

This library does not guarantee that key material or other sensitive data is cleared from memory after use. Secure memory management is the responsibility of the user and the runtime environment.

### Threat Actors and Security Properties

This library aims to provide the security properties defined by the OAuth 2.0 and OpenID Connect specifications. For detailed security considerations, refer to [RFC 6819 (OAuth 2.0 Threat Model)](https://www.rfc-editor.org/info/rfc6819/), [OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/info/rfc9700/), and [OpenID Connect Core 1.0 Security Considerations](https://openid.net/specs/openid-connect-core-1_0.html#Security).

### What is NOT Considered a Vulnerability

The following are explicitly **not** considered vulnerabilities in this library:

- **Prototype pollution** ([CWE-1321](https://cwe.mitre.org/data/definitions/1321.html)): Attacks that exploit JavaScript prototype pollution are considered vulnerabilities in user application code or the runtime, not this library.
- **Object injection** ([CWE-915](https://cwe.mitre.org/data/definitions/915.html)): Similar to prototype pollution, object injection attacks are outside the scope of this library.
- **Debugger/inspector access** ([CWE-489](https://cwe.mitre.org/data/definitions/489.html)): If an attacker can attach a debugger to the process, they have already compromised the runtime environment.
- **Memory inspection**: Reading process memory, heap dumps, or core dumps to extract key material is a runtime-level attack.
- **Side-channel attacks** ([CWE-208](https://cwe.mitre.org/data/definitions/208.html)): Timing attacks, cache attacks, and other side-channel vulnerabilities in the underlying cryptographic implementations are not vulnerabilities in this library.
- **Compromised runtime environment**: Malicious or backdoored JavaScript runtimes, compromised system libraries, or tampered cryptographic implementations.
- **Supply chain attacks on the runtime** ([CWE-1357](https://cwe.mitre.org/data/definitions/1357.html)): Compromised Node.js binaries or similar supply chain attacks on the execution environment.
- **Supply chain attacks on dependencies** ([CWE-1357](https://cwe.mitre.org/data/definitions/1357.html)): This library has dependencies. Supply chain compromises of dependencies are not considered vulnerabilities in this library.
- **Denial of service via resource exhaustion** ([CWE-400](https://cwe.mitre.org/data/definitions/400.html)): While the library validates inputs, it does not implement resource limits. Applications should implement their own rate limiting and resource management.
- **Misconfiguration**: Security issues arising from insecure configuration choices (e.g., weak policies, insecure client settings) are the user's responsibility.
- **HTTP authority and proxy misconfiguration**: Attacks that require accepting requests for unintended public authorities, trusting forwarding headers from untrusted peers, or allowing clients to bypass a trusted proxy are deployment issues. This exclusion does not apply to protocol validation failures reproducible when the documented [request authority and proxy trust requirements](#inbound-http-requests-and-reverse-proxies) are met.
- **Insecure adapter implementations**: Security issues in user-provided storage adapters are the user's responsibility.
- **Development-only features**: Bugs or issues in features explicitly documented as development-only (e.g., `features.devInteractions`, the built-in development-only signing keys used when no `jwks` is configured, the in-memory adapter) are not considered vulnerabilities. These features are intended solely for development and demonstration purposes and must not be used in production deployments.
