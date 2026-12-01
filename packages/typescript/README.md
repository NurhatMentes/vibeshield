# vibeshield-core (TypeScript)

Zero-dependency runtime security layer for Next.js App Router API Routes and Express-style handlers.

```bash
npm install vibeshield-core
```

```typescript
import { vibeShield } from 'vibeshield-core';

export const POST = vibeShield(async (req) => {
  const body = await req.json(); // already sanitized
  return Response.json({ ok: true, body });
});
```

Requires Node.js 22.12 or newer.

This is the TypeScript package of the VibeShield monorepo. The full documentation, the feature
overview and the Python counterpart live in the [repository README](https://github.com/NurhatMentes/vibeshield#readme);
the code layout is described in [docs/architecture.md](https://github.com/NurhatMentes/vibeshield/blob/main/docs/architecture.md).

## Development

```bash
npm ci
npm run typecheck   # src, tests, examples and scripts
npm run lint:arch   # dependency rule: core never imports adapters
npm test
npm run build
```
