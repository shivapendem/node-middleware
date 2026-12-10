# req-shield

Zero-dependency Node.js / Express security middleware for **early request blocking**, **path-traversal defense**, and **vulnerability scanner probe protection**.

Designed to be used just like `compression()`:

```ts
import express from 'express';
import earlyBlock from 'req-shield';

const app = express();
app.use(earlyBlock());
```

## Features

- **Zero runtime dependencies** — works with Express, Connect, Fastify (`@fastify/express`), and raw Node.js `http.createServer`.
- **Dual ESM & CommonJS + TypeScript** — ships with ESM, CommonJS, and `.d.ts` type declarations.
- **Path-traversal defense** — blocks `../`, `/..`, URL-encoded (`%2e%2e%2f`), double/multi-encoded (`%252e`), overlong UTF-8 (`%c0%ae`), backslash (`..\\`), and Unicode lookalike separators (`\uFF0E`, `\u2025`, `\uFF0F`, `\u2215`, etc.).
- **Vulnerability probe blocking** — immediately drops common scanner targets (`/.env`, `/.git`, `/.aws`, `/wp-admin`, `/wp-login`, `/phpmyadmin`, `/actuator`, `/.ds_store`, `/backup.sql`, `.php`, etc.) and dangerous extensions (`.env`, `.git`, `.bak`, `.old`, `.swp`).
- **Query & body safe** — inspects only the URL pathname; never touches query parameters (`?text=...`) or POST/PUT bodies, avoiding false positives on legitimate user input.
- **Configurable protection** — optional IP allow/block lists, HTTP method allow/block lists, User-Agent blocking, custom `blockIf` predicate, custom status/body, and `onBlock` hook for metrics/logging.

## Installation

```bash
npm install req-shield
```

## Usage

### ESM / TypeScript

```ts
import express from 'express';
import earlyBlock from 'req-shield';

const app = express();

// Default protection (404 { detail: 'Not Found' })
app.use(earlyBlock());
```

### CommonJS

```js
const express = require('express');
const earlyBlock = require('req-shield');

const app = express();
app.use(earlyBlock());
```

### Zero-config drop-in (`earlyBlockProbes`)

```ts
import { earlyBlockProbes } from 'req-shield';

app.use(earlyBlockProbes);
```

### Raw Node.js `http` server

```ts
import http from 'node:http';
import earlyBlock from 'req-shield';

const guard = earlyBlock();

const server = http.createServer((req, res) => {
  guard(req, res, () => {
    res.statusCode = 200;
    res.end('OK');
  });
});
```

### Dynamic Path & Predefined Rule Management

The middleware returned by `earlyBlock()` provides chainable methods to add request paths to block, remove predefined routes from the blocklist, or manage allowlisted paths at runtime:

```ts
import express from 'express';
import earlyBlock from 'req-shield';

const app = express();
const guard = earlyBlock();

guard
  // Add custom paths to block
  .addBlockedPath('/internal-debug')
  .addBlockedPaths(['/secret-metrics', '/admin-panel'])
  // Remove predefined blocked routes (e.g. allow /actuator or .php)
  .removeBlockedPath('/actuator')
  .removeBlockedPaths(['/pma', '.php'])
  // Manage allowlisted paths
  .addAllowedPath('/.git/public-badge')
  .removeAllowedPath('/.git/public-badge')
  // Manage blocked file extensions
  .addBlockedExtension('log')
  .removeBlockedExtension('bak');

app.use(guard);
```

You can also exclude predefined patterns/extensions directly via options:

```ts
app.use(
  earlyBlock({
    excludePatterns: ['/actuator', '.php'],
    excludeExtensions: ['bak'],
  }),
);
```

### Sanitization, Injection Blocking, Logging & Security Headers

```ts
app.use(
  earlyBlock({
    // Sanitize req.body, req.query, and req.params
    enableSanitization: true,
    sanitization: {
      stripXss: true,
      stripNullBytes: true,
      stripNoSqlOperators: true,
      stripPrototypePollution: true,
      stripSqlInjection: true,
      trimStrings: true,
    },
    // Or reject prototype pollution / NoSQL injection payloads outright
    blockPrototypePollution: true,
    blockNoSqlInjection: true,
    maxUrlLength: 2048,
    // Set baseline defensive security headers
    enableSecurityHeaders: true,
    // Structured logging for blocked, sanitized, and (optionally) allowed requests
    enableLogging: true,
    logAllowed: false,
  }),
);
```

### Adaptive Rate Limiting (Strike System)

Automatically temporarily block all requests from any IP that triggers too many blocks in a sliding time window:

```ts
const guard = earlyBlock({
  enableAdaptiveBlocking: true,
  adaptiveBlocking: {
    maxStrikes: 5,           // ban after > 5 blocked requests
    windowSeconds: 60,       // within a 60-second window
    blockDurationSeconds: 300, // ban all requests for 5 minutes
    strikeStatusCode: 429,
    exemptIps: ['127.0.0.1'],
  },
});

app.use(guard);

// Runtime inspection & management
guard.getStrikeInfo('203.0.113.10');
guard.unblockIp('203.0.113.10');
guard.clearStrikes();
```

### User-Agent Blocking Addon (`blockUserAgent`)

Use `blockUserAgent` as a dedicated middleware addon to block all requests matching specific User-Agent(s), or use `addBlockedUserAgent` / `enableScannerUserAgentBlock` / `blockEmptyUserAgent` on `earlyBlock()`:

```ts
import express from 'express';
import earlyBlock, { blockUserAgent } from 'req-shield';

const app = express();

// Dedicated User-Agent blocking addon
app.use(blockUserAgent(['BadBot', /evil-crawler/i], { statusCode: 403 }));

// Or configure on earlyBlock() with chainable methods
const guard = earlyBlock({
  enableScannerUserAgentBlock: true, // blocks sqlmap, nikto, nmap, nuclei, wpscan, etc.
  blockEmptyUserAgent: true,
});
guard.addBlockedUserAgent('CustomScraper').removeBlockedUserAgent('nmap');
app.use(guard);
```

### Required Auth / Header Rules (`requireHeaders` & `requireAuthHeader`)

Block requests that lack an `Authorization` header or fail custom `(A && B) || C` header presence rules (checks both `req.headers` and `req.rawHeaders`):

```ts
import express from 'express';
import earlyBlock, { requireHeaders } from 'req-shield';

const app = express();

// Shorthand: require Authorization header (excluding /health)
app.use(
  earlyBlock({
    requireAuthHeader: true,
    headerExcludePaths: ['/health'],
  }),
);

// Single header or array shorthand (all listed headers required)
app.use(requireHeaders(['testtoken']));
app.use(requireHeaders(['x-api-key', 'x-api-secret']));

// Compound rule: require (x-client-id AND x-signature) OR authorization OR testtoken
app.use(
  requireHeaders({
    anyOf: [['x-client-id', 'x-signature'], 'authorization', 'testtoken'],
  }),
);
```

### Custom Configuration

```ts
app.use(
  earlyBlock({
    extraPatterns: ['/internal-debug'],
    extraExtensions: ['log', 'sql'],
    allowPaths: ['/public/actuator'],
    blockedMethods: ['TRACE', 'TRACK'],
    blockedIps: ['203.0.113.42'],
    trustProxy: true,
    blockedUserAgents: ['sqlmap', /nikto/i],
    blockIf: (req) => req.headers?.['x-suspicious'] === '1',
    statusCode: 403,
    responseBody: (_req, ctx) => ({
      error: 'Forbidden',
      reason: ctx.reason,
    }),
    onBlock: (_req, _res, ctx) => {
      console.warn('Blocked request:', ctx.reason, ctx.path, ctx.ip);
    },
  }),
);
```

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `blockPathTraversal` | `boolean` | `true` | Block `../`, encoded, overlong, and Unicode traversal sequences. |
| `maxDecodeDepth` | `number` | `4` | Max `decodeURIComponent` passes for nested encoding detection. |
| `patterns` | `string[]` | `DEFAULT_BLOCKED_PATTERNS` | Replace default blocked probe substrings. |
| `extraPatterns` | `string[]` | `[]` | Append additional probe substrings to block. |
| `excludePatterns` | `string[]` | `[]` | Remove predefined (or configured) probe patterns from blocking. |
| `blockedExtensions` | `string[]` | `['env', 'git', 'bak', 'old', 'swp']` | Replace default blocked file extensions. |
| `extraExtensions` | `string[]` | `[]` | Append additional file extensions to block. |
| `excludeExtensions` | `string[]` | `[]` | Remove predefined (or configured) file extensions from blocking. |
| `allowPaths` | `Array<string \| RegExp>` | `[]` | Paths that bypass probe/extension checks (traversal still blocked). |
| `blockedMethods` | `string[]` | `[]` | HTTP methods to block (e.g. `['TRACE']`). |
| `allowedMethods` | `string[]` | `undefined` | If set, only these HTTP methods are allowed. |
| `blockedIps` | `Array<string \| RegExp>` | `[]` | Client IPs to block. |
| `allowedIps` | `Array<string \| RegExp>` | `undefined` | If set, only matching client IPs are allowed. |
| `trustProxy` | `boolean` | `false` | Read client IP from `X-Forwarded-For` header. |
| `blockedUserAgents` | `Array<string \| RegExp>` | `[]` | User-Agent substrings or RegExps to block. |
| `enableScannerUserAgentBlock` | `boolean` | `false` | Block known vulnerability scanner User-Agents (`DEFAULT_BLOCKED_USER_AGENTS`). |
| `blockEmptyUserAgent` | `boolean` | `false` | Block requests with a missing or empty `User-Agent` header. |
| `requireAuthHeader` | `boolean` | `false` | Require a non-empty `Authorization` header. |
| `requiredHeaders` | `RequiredHeaderRule` | `undefined` | Require header(s) via string, `string[]`, `{ allOf }`, or `{ anyOf }`. |
| `headerExcludePaths` | `Array<string \| RegExp>` | `[]` | Paths that bypass `requireAuthHeader` / `requiredHeaders`. |
| `missingHeaderStatusCode` | `number` | `401` | HTTP status code returned when a required header is missing. |
| `missingHeaderResponseBody` | `unknown \| ((req, ctx) => unknown)` | `{ detail: 'Unauthorized' }` | Response body returned when a required header is missing. |
| `blockIf` | `(req) => boolean \| string` | `undefined` | Custom predicate to block requests. |
| `statusCode` | `number` | `404` | HTTP status code returned when blocked. |
| `responseBody` | `unknown \| ((req, ctx) => unknown)` | `{ detail: 'Not Found' }` | Response body returned when blocked. |
| `onBlock` | `(req, res, ctx) => void` | `undefined` | Callback invoked when a request is blocked. |
| `enableSanitization` | `boolean` | `false` | Sanitize `req.body`, `req.query`, `req.params` (and optionally headers). |
| `sanitization` | `SanitizationOptions` | `{}` | Configure XSS, null-byte, NoSQL, prototype-pollution, SQLi, and custom sanitization. |
| `blockPrototypePollution` | `boolean` | `false` | Reject requests containing `__proto__`, `constructor`, or `prototype` keys. |
| `blockNoSqlInjection` | `boolean` | `false` | Reject requests containing `$`-prefixed NoSQL operator keys. |
| `maxUrlLength` | `number` | `undefined` | Block requests whose URL exceeds this length. |
| `enableSecurityHeaders` | `boolean` | `false` | Set `X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection`, `Referrer-Policy`. |
| `enableLogging` | `boolean` | `false` | Enable structured logging for blocked and sanitized requests. |
| `logAllowed` | `boolean` | `false` | Also log allowed requests when `enableLogging` is `true`. |
| `logger` | `LoggerLike \| ((event) => void)` | `console` | Custom logger object or event callback. |
| `enableAdaptiveBlocking` | `boolean` | `false` | Enable in-memory strike tracking to temporarily ban repeat-offending IPs. |
| `adaptiveBlocking` | `AdaptiveBlockingOptions` | `{}` | Configure `maxStrikes`, `windowSeconds`, `blockDurationSeconds`, `strikeStatusCode`, `exemptIps`, `maxTrackedIps`. |
| `dryRun` | `boolean` | `false` | Report-only mode: logs and calls `onBlock` with `dryRun: true`, then calls `next()` without blocking. |

## Scripts

```bash
npm run typecheck
npm run build
npm test
```

## License

MIT
