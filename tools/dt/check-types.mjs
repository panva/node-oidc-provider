import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { runCompiler } from './emit-types.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const { files } = JSON.parse(execFileSync(process.execPath, ['docs/update-configuration.js', '--types-json'], {
  cwd: root,
  encoding: 'utf8',
  maxBuffer: 16 * 1024 * 1024,
}));
const directory = mkdtempSync(join(tmpdir(), 'oidc-provider-types-'));

try {
  writeFileSync(join(directory, 'package.json'), '{"type":"module"}\n');
  symlinkSync(join(root, 'node_modules'), join(directory, 'node_modules'), 'junction');
  for (const [name, contents] of Object.entries(files)) {
    const path = join(directory, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, contents);
  }

  const smokeTest = 'public-type-parity.ts';
  writeFileSync(join(directory, smokeTest), `
import Provider, { type AccessToken, type Configuration } from 'oidc-provider';
import * as oidc from 'oidc-provider';

declare module 'oidc-provider' {
  interface Configuration {
    smokeOption?: true;
  }
  interface Account {
    smokeAccount?: string;
  }
  interface TokenEndpointGrantParameters {
    smokeGrant?: string;
  }
  interface AccessToken {
    smokeToken?: string;
  }
}

const configuration: Configuration = { smokeOption: true };
const provider = new Provider('https://issuer.example', { smokeOption: configuration.smokeOption });
const findAccessToken: Promise<AccessToken | undefined> = provider.AccessToken.find('token');
void findAccessToken.then((token) => token?.smokeToken?.toUpperCase());
provider.registerGrantType('smoke', (ctx) => {
  ctx.oidc.account?.smokeAccount?.toUpperCase();
  ctx.oidc.params.smokeGrant?.toUpperCase();
});
provider.removeAllListeners().Grant;

// @ts-expect-error This model is exported as a type and constructed through Provider.
oidc.AuthorizationCode;
`);

  writeFileSync(join(directory, 'tsconfig.json'), JSON.stringify({
    compilerOptions: {
      module: 'node16',
      lib: ['es6'],
      noEmit: true,
      noImplicitAny: true,
      noImplicitThis: true,
      strictFunctionTypes: true,
      strictNullChecks: true,
      forceConsistentCasingInFileNames: true,
      types: [],
      paths: {
        'oidc-provider': ['./index.d.ts'],
        'oidc-provider/lib/helpers/grants.js': ['./lib/helpers/grants.d.ts'],
        // DT resolves this import from @types/koa to its CJS declaration dependency.
        'content-disposition': [join(root, 'node_modules/@types/content-disposition/index.d.ts')],
      },
    },
    files: [...Object.keys(files), smokeTest],
  }));
  runCompiler(['--project', 'tsconfig.json', '--pretty', 'false'], directory);
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
} finally {
  rmSync(directory, { force: true, recursive: true });
}
