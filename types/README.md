# DefinitelyTyped declarations

TypeScript compiles the JSDoc in `lib/` with `--declaration --emitDeclarationOnly`.
The declaration entry points in this directory keep the package's public export
names and augmentable interfaces connected to the emitted implementation types.
The npm build strips JSDoc when it copies runtime JavaScript into `dist/`.

- Annotate public functions and methods with JSDoc `@param`, `@returns`,
  `@template`, and `@overload`. Define named types with `@typedef`. Factories
  for provider-bound classes use explicit public return types to describe
  their constructors and dynamically populated instance fields.
- Document configuration defaults in `lib/helpers/defaults.js`.
  `ConfigurationOption` ties a property to its documented runtime path.
  `ConfigurationOptionDocumentation` repeats the docs on a related refinement.
  `DynamicConfigurationOption` marks namespaces with application-defined keys.
- Update the event argument tuples in `lib/provider.js` and event descriptions
  in `types/events.js`. Add consumer cases to `types/oidc-provider-tests.ts`
  when changing the public surface.

```sh
node docs/update-configuration.js
npm run test:types
node docs/update-configuration.js --types-json
```

The release workflow runs the last command on the released tag. It bundles the
root and grant-helper entry points, their emitted declaration dependencies, and
consumer tests. See [the DefinitelyTyped release handoff](../tools/dt/README.md).
