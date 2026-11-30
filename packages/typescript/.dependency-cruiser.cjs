/** Architecture rules for the TypeScript package. Run with `npm run lint:arch`. */
const THIRD_PARTY = ['npm', 'npm-dev', 'npm-optional', 'npm-peer', 'npm-bundled', 'npm-no-pkg', 'npm-unknown'];

/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'core-must-not-import-adapters',
      comment: 'Dependency rule: adapters may import core, never the other way round.',
      severity: 'error',
      from: { path: '^src/core' },
      to: { path: '^src/adapters' },
    },
    {
      name: 'no-circular',
      comment: 'Circular dependencies (type-only imports included) are not allowed in src.',
      severity: 'error',
      from: { path: '^src' },
      to: { circular: true },
    },
    {
      name: 'no-third-party-in-core-and-adapters',
      comment: 'VibeShield has zero runtime dependencies. Node built-ins are fine, node_modules packages are not.',
      severity: 'error',
      from: { path: '^src/(core|adapters)/' },
      to: { dependencyTypes: THIRD_PARTY },
    },
  ],
  options: {
    doNotFollow: { path: 'node_modules' },
    tsConfig: { fileName: 'tsconfig.json' },
    tsPreCompilationDeps: true,
    enhancedResolveOptions: {
      exportsFields: ['exports'],
      conditionNames: ['import', 'require', 'node', 'default', 'types'],
      mainFields: ['module', 'main', 'types', 'typings'],
    },
  },
};
