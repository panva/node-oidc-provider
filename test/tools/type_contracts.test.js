import { describe, before, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  readFileSync,
  readdirSync,
} from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parse } from '@babel/parser';

import * as errors from '../../lib/helpers/errors.js';
import * as grantHelpers from '../../lib/helpers/grants.js';
import * as interactionPolicy from '../../lib/helpers/interaction_policy/index.js';
import { Provider } from '../../lib/provider.js';
import { declarationContentHash, isArtifactPath, REQUIRED_FILE_PATHS, TYPES_SCHEMA_VERSION } from '../../tools/dt/declaration-files.mjs';

const root = new URL('../../', import.meta.url);
const generatorUrl = new URL('docs/update-configuration.js', root);
const typeContractsUrl = new URL('docs/type-contracts.js', root);
const eventSourceUrl = new URL('types/events.js', root);
const eventsDocumentationUrl = new URL('docs/events.md', root);
const readmeUrl = new URL('docs/README.md', root);
const packageUrl = new URL('package.json', root);
const libDirectory = fileURLToPath(new URL('lib/', root));

const parserOptions = {
  plugins: ['typescript'],
  sourceType: 'module',
};
const listenerMethods = [
  'addListener',
  'on',
  'once',
  'prependListener',
  'prependOnceListener',
];
const extensionMethods = [
  'urlFor',
  'pathFor',
  'cookieName',
  'registerResponseMode',
  'backchannelResult',
  'interactionResult',
  'interactionFinished',
  'interactionDetails',
  'registerGrantType',
];

function generateTypes() {
  return execFileSync(process.execPath, [fileURLToPath(generatorUrl), '--types-json'], {
    cwd: fileURLToPath(root),
    encoding: 'utf8',
  });
}

function exportedValues(ast) {
  return ast.program.body.flatMap(({ type, exportKind, declaration, specifiers }) => {
    if (type !== 'ExportNamedDeclaration') return [];
    if (declaration?.type === 'VariableDeclaration') return declaration.declarations.map(({ id }) => id.name);
    if (declaration?.type === 'ClassDeclaration' || declaration?.type === 'TSDeclareFunction') return [declaration.id.name];
    if (exportKind === 'type') return [];
    return specifiers.filter((specifier) => specifier.exportKind !== 'type').map(({ exported }) => exported.name);
  }).sort();
}

function declaration(ast, type, name) {
  return ast.program.body
    .map((node) => node.type === 'ExportNamedDeclaration' || node.type === 'ExportDefaultDeclaration' ? node.declaration : node)
    .find((node) => node?.type === type && node.id?.name === name);
}

function propertySignatures(node, name) {
  const result = [];

  function visit(value) {
    if (Array.isArray(value)) {
      value.forEach(visit);
      return;
    }
    if (!value || typeof value !== 'object') return;

    if (
      value.type === 'TSPropertySignature'
      && value.key.type === 'Identifier'
      && value.key.name === name
    ) {
      result.push(value);
    }

    for (const [key, child] of Object.entries(value)) {
      if (key !== 'loc' && !key.endsWith('Comments')) visit(child);
    }
  }

  visit(node);
  return result;
}

function hasJSDocContaining(node, expected) {
  return node.leadingComments?.some((comment) => (
    comment.type === 'CommentBlock'
    && comment.value.startsWith('*')
    && comment.value.includes(expected)
  ));
}

function javascriptFiles(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return javascriptFiles(path);
    return path.endsWith('.js') ? [path] : [];
  });
}

const sourceAvailable = existsSync(generatorUrl) && existsSync(typeContractsUrl) && existsSync(eventSourceUrl);

describe('provider-owned type contracts', () => {
  let artifact;
  let declarations;
  let configuration;
  let events;
  let renderEventsDocumentation;
  let readConfigurationContract;
  let validateEvents;

  before(async () => {
    if (!sourceAvailable) return;
    artifact = JSON.parse(generateTypes());
    const { emitDeclarations } = await import('../../tools/dt/emit-types.mjs');
    declarations = emitDeclarations();
    const contracts = await import(typeContractsUrl.href);
    ({ readConfigurationContract, renderEventsDocumentation, validateEvents } = contracts);
    configuration = readConfigurationContract(contracts.configurationProperties(declarations.get('lib/helpers/defaults.d.ts')));
    events = contracts.readProviderEvents(declarations.get('lib/provider.d.ts'));
  }, { timeout: 3000 });

  it('emits a deterministic, versioned, hash-valid artifact without rewriting documentation', { timeout: 3000, skip: !sourceAvailable }, () => {
    const readme = readFileSync(readmeUrl);
    const eventDocumentation = readFileSync(eventsDocumentationUrl);
    const output = generateTypes();
    const repeated = generateTypes();

    assert.equal(output, repeated);
    assert.deepEqual(readFileSync(readmeUrl), readme);
    assert.deepEqual(readFileSync(eventsDocumentationUrl), eventDocumentation);

    const parsed = JSON.parse(output);
    assert.deepEqual(Object.keys(parsed), [
      'schemaVersion',
      'providerVersion',
      'hash',
      'files',
    ]);
    assert.equal(parsed.schemaVersion, TYPES_SCHEMA_VERSION);
    assert.equal(parsed.providerVersion, JSON.parse(readFileSync(packageUrl)).version);
    assert.match(parsed.hash, /^[a-f0-9]{64}$/);
    const paths = Object.keys(parsed.files);
    assert.deepEqual(paths, paths.toSorted());
    assert.ok(paths.every(isArtifactPath));
    assert.ok(paths.length > REQUIRED_FILE_PATHS.length);
    assert.ok(REQUIRED_FILE_PATHS.every((path) => paths.includes(path)));

    for (const [path, source] of Object.entries(parsed.files)) {
      assert.equal(typeof source, 'string');
      assert.notEqual(source.length, 0);
      parse(source, parserOptions);
      if (path.startsWith('declarations/') && path !== 'declarations/lib/helpers/defaults.d.ts') {
        assert.equal(source.replace(/^(?:\/\* eslint-disable[^\n]*\*\/\n)+/, ''), declarations.get(path.slice('declarations/'.length)), path);
      }
    }

    assert.equal(parsed.hash, declarationContentHash(parsed.files));
    const contracts = parse(parsed.files['declarations/lib/helpers/defaults.d.ts'], parserOptions);

    const conditionalFeatures = declaration(
      contracts,
      'TSTypeAliasDeclaration',
      'ConditionalRichAuthorizationRequestFeatures',
    );
    for (const [name, expected] of [
      ['openid4vci', 'OpenID for Verifiable Credential Issuance 1.0'],
      ['introspection', 'RFC7662'],
      ['richAuthorizationRequests', 'RFC9396'],
    ]) {
      const properties = propertySignatures(conditionalFeatures, name);
      assert.equal(properties.length, 4);
      assert.equal(properties.every((property) => hasJSDocContaining(property, expected)), true);
    }

    const inactiveRar = declaration(
      contracts,
      'TSTypeAliasDeclaration',
      'RichAuthorizationRequestsInactiveConfigurationShape',
    );
    const [inactiveTypes] = propertySignatures(inactiveRar, 'types');
    assert.notEqual(inactiveTypes, undefined);
    assert.equal(hasJSDocContaining(inactiveTypes, 'authorization details type identifiers'), true);
    assert.doesNotMatch(parsed.files['declarations/lib/helpers/defaults.d.ts'], /@configuration-(?:path|docs|dynamic)|@generate\b|(?:BEGIN|END) GENERATED OIDC-PROVIDER/);
  });

  it('keeps the DT root and custom-grant entry points linked to the native declarations', { timeout: 3000, skip: !sourceAvailable }, () => {
    assert.match(artifact.files['index.d.ts'], /declarations\/types\/index\.js/);
    assert.match(artifact.files['lib/helpers/grants.d.ts'], /declarations\/types\/native-grants\.js/);
    const index = parse(artifact.files['declarations/types/index.d.ts'], parserOptions);
    for (const name of ['Configuration', 'ClientMetadata', 'JWK', 'JWKS', 'Provider']) {
      assert.ok(declaration(index, 'TSInterfaceDeclaration', name), name);
    }
    assert.match(declarations.get('lib/helpers/oidc_context.d.ts'), /clientAttestation[\s\S]*dpop_combined/);
    assert.match(declarations.get('lib/consts/configuration.d.ts'), /attest_jwt_client_auth_dpop/);
    assert.match(declarations.get('lib/consts/jwa.d.ts'), /ML-DSA-87/);
  });

  it('copies the canonical DT tests byte-for-byte', { timeout: 3000, skip: !sourceAvailable }, () => {
    assert.equal(artifact.files['oidc-provider-tests.ts'], readFileSync(new URL('types/oidc-provider-tests.ts', root), 'utf8').replaceAll('\r\n', '\n'));
  });

  it('rejects repeated configuration paths on unrelated declarations', { timeout: 3000, skip: !sourceAvailable }, () => {
    const source = `${configuration.source}
interface UnrelatedConfiguration {
  // @configuration-path clientBasedCORS
  clientBasedCORS?: ((ctx: KoaContextWithOIDC, origin: string, client: Client) => boolean) | undefined;
}
`;

    assert.throws(() => readConfigurationContract(source), (error) => { assert.ok(error.message.includes('configuration path clientBasedCORS is repeated by unrelated declarations')); return true; });
  });

  it('keeps documentation-only repetitions out of the configuration contract', { timeout: 3000, skip: !sourceAvailable }, () => {
    const contract = configuration;

    assert.equal(contract.paths.get('features.openid4vci').length, 1);
    assert.equal(contract.paths.get('features.introspection').length, 1);
    assert.equal(contract.paths.get('features.richAuthorizationRequests').length, 1);
    assert.equal(contract.paths.get('features.richAuthorizationRequests.types').length, 2);
  });

  it('rejects documentation-only repetitions without a declared configuration path', { timeout: 3000, skip: !sourceAvailable }, () => {
    const source = configuration.source.replace(
      '// @configuration-docs features.openid4vci',
      '// @configuration-docs features.unknown.openid4vci',
    );

    assert.throws(() => readConfigurationContract(source), (error) => { assert.ok(error.message.includes('configuration-docs marker for features.unknown.openid4vci has no declared configuration path')); return true; });
  });

  it('rejects multiple documentation-rendering markers on one property', { timeout: 3000, skip: !sourceAvailable }, () => {
    const marker = '// @configuration-docs features.openid4vci';
    const configurationSource = configuration.source;

    for (const repeated of [marker, '// @configuration-path features.openid4vci']) {
      const source = configurationSource.replace(marker, `${marker}\n        ${repeated}`);
      assert.throws(() => readConfigurationContract(source), (error) => { assert.ok(error.message.includes('property openid4vci has multiple configuration documentation markers')); return true; });
    }
  });

  it('rejects documentation-only repetitions on unrelated declarations', { timeout: 3000, skip: !sourceAvailable }, () => {
    const source = `${configuration.source}
interface UnrelatedConfiguration {
  // @configuration-docs clientBasedCORS
  clientBasedCORS?: ((ctx: KoaContextWithOIDC, origin: string, client: Client) => boolean) | undefined;
}
`;

    assert.throws(() => readConfigurationContract(source), (error) => { assert.ok(error.message.includes('configuration docs for clientBasedCORS are repeated by unrelated declarations Configuration and UnrelatedConfiguration')); return true; });
  });

  it('rejects repeated configuration paths that widen requiredness', { timeout: 3000, skip: !sourceAvailable }, () => {
    const source = configuration.source.replace(
      'certificateBoundAccessTokens?: boolean | undefined;',
      'certificateBoundAccessTokens: boolean;',
    );

    assert.throws(() => readConfigurationContract(source), (error) => { assert.ok(error.message.includes('configuration path features.mTLS.certificateBoundAccessTokens makes a required property optional')); return true; });
  });

  it('rejects repeated configuration paths that widen Boolean literals', { timeout: 3000, skip: !sourceAvailable }, () => {
    const source = configuration.source.replace(
      'certificateBoundAccessTokens?: boolean | undefined;',
      'certificateBoundAccessTokens?: true | undefined;',
    );

    assert.throws(() => readConfigurationContract(source), (error) => { assert.ok(error.message.includes('configuration path features.mTLS.certificateBoundAccessTokens widens or changes its type')); return true; });
  });

  it('keeps every declared Provider extension method backed by the runtime prototype', { timeout: 3000, skip: !sourceAvailable }, () => {
    const implementation = parse(declarations.get('lib/provider.d.ts'), parserOptions);
    const provider = declaration(implementation, 'ClassDeclaration', 'Provider');
    const methods = provider.body.body
      .filter((node) => node.type === 'TSDeclareMethod' && node.kind === 'method')
      .map((node) => node.key.name);

    assert.ok(extensionMethods.every((name) => methods.includes(name)));
    for (const name of extensionMethods) {
      assert.equal(typeof Object.getOwnPropertyDescriptor(Provider.prototype, name)?.value, 'function');
    }
    for (const name of listenerMethods) {
      assert.equal(typeof Provider.prototype[name], 'function');
    }
  });

  it('matches interaction policy, error, and grant-helper value exports to runtime exports', { timeout: 3000, skip: !sourceAvailable }, () => {
    const exportedFrom = (file) => exportedValues(parse(artifact.files[`declarations/${file}`], parserOptions));
    assert.deepEqual(exportedFrom('types/native-interaction-policy.d.ts'), Object.keys(interactionPolicy).sort());
    assert.match(artifact.files['declarations/types/native-errors.d.ts'], /export \* from ['"]\.\.\/lib\/helpers\/errors\.js['"]/);
    assert.deepEqual(exportedFrom('lib/helpers/errors.d.ts'), Object.keys(errors).sort());
    assert.deepEqual(exportedFrom('lib/helpers/grants.d.ts'), Object.keys(grantHelpers).sort());
  });

  it('covers every documented event with a static emission or known model lifecycle family', { timeout: 3000, skip: !sourceAvailable }, () => {
    const names = validateEvents(events);
    ((actual) => { assert.ok(Array.isArray(actual)); assert.notEqual(actual.length, 0); })(events);
    assert.equal(names.size, events.length);

    const staticallyEmitted = new Set();
    const errorHandlerEvents = new Set();
    for (const file of javascriptFiles(libDirectory)) {
      const source = readFileSync(file, 'utf8');
      for (const match of source.matchAll(
        /(?:\bprovider|ctx\.oidc\.provider|oidc\.provider)\.emit\(\s*['"]([^'"]+)['"]/g,
      )) {
        staticallyEmitted.add(match[1]);
      }
      for (const match of source.matchAll(/\berror\(\s*['"]([^'"]+)['"]\)/g)) {
        errorHandlerEvents.add(match[1]);
      }
    }

    const modelLifecycleFamilies = {
      access_token: ['destroyed', 'saved', 'issued'],
      authorization_code: ['consumed', 'destroyed', 'saved'],
      backchannel_authentication_request: ['consumed', 'destroyed', 'saved'],
      client_credentials: ['destroyed', 'saved', 'issued'],
      device_code: ['consumed', 'destroyed', 'saved'],
      grant: ['destroyed', 'saved'],
      initial_access_token: ['destroyed', 'saved'],
      interaction: ['destroyed', 'saved'],
      pre_authorized_code: ['consumed', 'destroyed', 'saved'],
      pushed_authorization_request: ['destroyed', 'saved'],
      refresh_token: ['consumed', 'destroyed', 'saved'],
      registration_access_token: ['destroyed', 'saved'],
      replay_detection: ['destroyed', 'saved'],
      session: ['destroyed', 'saved'],
    };
    const modelLifecycleEvents = Object.entries(modelLifecycleFamilies)
      .flatMap(([model, lifecycle]) => lifecycle.map((event) => `${model}.${event}`));
    const covered = new Set([
      ...staticallyEmitted,
      ...errorHandlerEvents,
      ...modelLifecycleEvents,
    ]);

    assert.deepEqual([...covered].sort(), [...names].sort());
  });

  it('renders the checked-in event documentation deterministically', { timeout: 3000, skip: !sourceAvailable }, () => {
    const rendered = renderEventsDocumentation(events);

    assert.equal(rendered, renderEventsDocumentation(events));
    assert.equal(rendered, readFileSync(eventsDocumentationUrl, 'utf8'));
  });

  it('keeps the DT bundle out of the published package allowlist', { timeout: 3000, skip: !sourceAvailable }, () => {
    const packageJson = JSON.parse(readFileSync(packageUrl));

    assert.ok(!('types' in Object(packageJson)));
    assert.ok(!('typings' in Object(packageJson)));
    ((actual) => { assert.ok(Array.isArray(actual)); assert.notEqual(actual.length, 0); })(packageJson.files);
    assert.equal(packageJson.files.some((entry) => entry === 'types' || entry.startsWith('types/')), false);
  });
});
