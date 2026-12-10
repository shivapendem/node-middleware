/**
 * Structural request interface compatible with Express, Connect, Fastify, and Node http.IncomingMessage.
 */
export interface RequestLike {
  url?: string;
  originalUrl?: string;
  path?: string;
  method?: string;
  ip?: string;
  headers?: Record<string, string | string[] | undefined>;
  rawHeaders?: string[];
  query?: Record<string, unknown>;
  body?: unknown;
  params?: Record<string, unknown>;
  socket?: {
    remoteAddress?: string;
  };
}

/**
 * Structural response interface compatible with Express, Connect, and Node http.ServerResponse.
 */
export interface ResponseLike {
  statusCode: number;
  status?: (code: number) => ResponseLike;
  json?: (body: unknown) => unknown;
  send?: (body: unknown) => unknown;
  setHeader?: (name: string, value: string | string[]) => unknown;
  end?: (chunk?: unknown) => unknown;
}

export type NextFunction = (err?: unknown) => void;

export type Middleware = (
  req: RequestLike,
  res: ResponseLike,
  next: NextFunction,
) => void;

/**
 * Middleware function returned by `earlyBlock()` with chainable methods
 * to dynamically add/remove blocked paths, allowed paths, and extensions.
 */
export interface EarlyBlockMiddleware extends Middleware {
  /** Add a path/substring pattern to block (case-insensitive). */
  addBlockedPath(pattern: string): EarlyBlockMiddleware;
  /** Add multiple path/substring patterns to block. */
  addBlockedPaths(patterns: string[]): EarlyBlockMiddleware;
  /** Remove a path/substring pattern from the active blocklist (including predefined ones). */
  removeBlockedPath(pattern: string): EarlyBlockMiddleware;
  /** Remove multiple path/substring patterns from the active blocklist. */
  removeBlockedPaths(patterns: string[]): EarlyBlockMiddleware;
  /** Add a path or RegExp to the allowlist (bypasses probe/extension checks). */
  addAllowedPath(path: string | RegExp): EarlyBlockMiddleware;
  /** Remove a path or RegExp from the allowlist. */
  removeAllowedPath(path: string | RegExp): EarlyBlockMiddleware;
  /** Add a file extension (with or without leading dot) to block. */
  addBlockedExtension(ext: string): EarlyBlockMiddleware;
  /** Remove a file extension from the active blocklist (including predefined ones). */
  removeBlockedExtension(ext: string): EarlyBlockMiddleware;
  /** Return a snapshot of currently active blocked path patterns. */
  getBlockedPatterns(): string[];
  /** Return a snapshot of currently active allowlist paths. */
  getAllowedPaths(): Array<string | RegExp>;
  /** Return a snapshot of currently active blocked extensions. */
  getBlockedExtensions(): string[];
  /** Return current adaptive-blocking strike info for a client IP. */
  getStrikeInfo(ip: string): StrikeInfo;
  /** Manually lift a temporary adaptive ban and clear strikes for an IP. */
  unblockIp(ip: string): EarlyBlockMiddleware;
  /** Clear all tracked adaptive-blocking strikes and temporary bans. */
  clearStrikes(): EarlyBlockMiddleware;
  /** Add a User-Agent substring (case-insensitive) or RegExp to block all matching requests. */
  addBlockedUserAgent(ua: string | RegExp): EarlyBlockMiddleware;
  /** Add multiple User-Agent substrings or RegExps to block. */
  addBlockedUserAgents(uas: Array<string | RegExp>): EarlyBlockMiddleware;
  /** Remove a User-Agent substring or RegExp from the active blocklist. */
  removeBlockedUserAgent(ua: string | RegExp): EarlyBlockMiddleware;
  /** Return a snapshot of currently active blocked User-Agent matchers. */
  getBlockedUserAgents(): Array<string | RegExp>;
}

export type BlockReason =
  | 'path_traversal'
  | 'probe_pattern'
  | 'blocked_extension'
  | 'blocked_method'
  | 'blocked_ip'
  | 'blocked_user_agent'
  | 'missing_header'
  | 'prototype_pollution'
  | 'nosql_injection'
  | 'url_too_long'
  | 'rate_limited'
  | 'custom';

export interface StrikeInfo {
  strikes: number;
  blockedUntil: number | null;
  isBlocked: boolean;
}

/**
 * Boolean expression for required HTTP headers:
 * - `string`: that header must be present and non-empty
 * - `string[]`: all listed headers must be present (AND)
 * - `{ allOf: RequiredHeaderRule[] }`: all nested rules must pass (AND)
 * - `{ anyOf: RequiredHeaderRule[] }`: at least one nested rule must pass (OR)
 *
 * Example `(a && b) || c`:
 * `{ anyOf: [['x-api-key', 'x-signature'], 'authorization'] }`
 */
export type RequiredHeaderRule =
  | string
  | string[]
  | { allOf: RequiredHeaderRule[] }
  | { anyOf: RequiredHeaderRule[] };

export interface AdaptiveBlockingOptions {
  /**
   * Maximum number of blocked attempts allowed within `windowSeconds` before the IP
   * is temporarily blocked for all requests. Once strikes exceed `maxStrikes`, the IP is banned.
   * @default 5
   */
  maxStrikes?: number;
  /**
   * Sliding time window in seconds during which strikes are counted.
   * @default 60
   */
  windowSeconds?: number;
  /**
   * Duration in seconds for which a banned IP has all requests blocked.
   * @default 300
   */
  blockDurationSeconds?: number;
  /**
   * HTTP status code sent when an IP is temporarily banned by adaptive blocking.
   * @default 429
   */
  strikeStatusCode?: number;
  /**
   * Response body (or factory) sent when an IP is temporarily banned by adaptive blocking.
   * @default { detail: 'Too Many Requests' }
   */
  strikeResponseBody?: unknown | ((req: RequestLike, ctx: BlockContext) => unknown);
  /**
   * Maximum number of distinct IPs tracked in memory (oldest entry evicted when full).
   * @default 10000
   */
  maxTrackedIps?: number;
  /**
   * IPs or RegExps exempt from adaptive strike tracking and temporary bans.
   */
  exemptIps?: Array<string | RegExp>;
  /**
   * Optional clock function (ms since epoch) for testing.
   * @default Date.now
   */
  now?: () => number;
}

export type SanitizeTarget = 'body' | 'query' | 'params' | 'headers';

export interface SanitizationOptions {
  /** Sanitize `req.body`. @default true */
  sanitizeBody?: boolean;
  /** Sanitize `req.query`. @default true */
  sanitizeQuery?: boolean;
  /** Sanitize `req.params`. @default true */
  sanitizeParams?: boolean;
  /** Sanitize `req.headers`. @default false */
  sanitizeHeaders?: boolean;
  /** Strip null bytes (`\0` / `%00`). @default true */
  stripNullBytes?: boolean;
  /** Remove MongoDB/NoSQL `$`-prefixed operator keys from objects. @default true */
  stripNoSqlOperators?: boolean;
  /** Remove `__proto__`, `constructor`, and `prototype` keys from objects. @default true */
  stripPrototypePollution?: boolean;
  /** Strip `<script>` tags, `javascript:`/`vbscript:`/`data:text/html` URIs, and inline `on*=` handlers. @default true */
  stripXss?: boolean;
  /** Strip common SQL injection comment/statement patterns (`--`, `/*...*\/`, `; DROP/DELETE/UNION SELECT`). @default false */
  stripSqlInjection?: boolean;
  /** Trim leading/trailing whitespace on string values. @default false */
  trimStrings?: boolean;
  /** Maximum recursion depth when sanitizing nested objects/arrays. @default 10 */
  maxDepth?: number;
  /** Optional custom string sanitizer hook. */
  customSanitizer?: (
    value: string,
    context: { target: SanitizeTarget; key?: string },
  ) => string;
}

export interface MiddlewareLogEvent {
  level: 'info' | 'warn' | 'error';
  event: 'blocked' | 'sanitized' | 'allowed';
  path: string;
  url?: string;
  method?: string;
  ip?: string;
  userAgent?: string;
  referer?: string;
  reason?: BlockReason;
  blockedBy?: string;
  detail?: string;
  statusCode?: number;
  dryRun?: boolean;
  sanitizedTargets?: SanitizeTarget[];
}

export interface LoggerLike {
  info?: (message: string, meta?: unknown) => void;
  warn?: (message: string, meta?: unknown) => void;
  error?: (message: string, meta?: unknown) => void;
}

export interface BlockContext {
  reason: BlockReason;
  detail?: string;
  path: string;
  method?: string;
  ip?: string;
  dryRun?: boolean;
}

export interface EarlyBlockOptions {
  /**
   * Block path traversal attempts (e.g. `../`, `/..`, unicode/overlong/URL-encoded bypasses).
   * @default true
   */
  blockPathTraversal?: boolean;

  /**
   * Maximum number of `decodeURIComponent` passes when checking for double/multi-encoded traversal.
   * @default 4
   */
  maxDecodeDepth?: number;

  /**
   * Replace the default blocked probe patterns (e.g. `/.env`, `/.git`, `/wp-admin`).
   * All patterns are matched case-insensitively against the URL pathname.
   */
  patterns?: string[];

  /**
   * Additional probe patterns to append to the active pattern list.
   */
  extraPatterns?: string[];

  /**
   * Predefined (or configured) probe patterns to remove/exclude from blocking
   * (e.g. `['/actuator', '.php']`).
   */
  excludePatterns?: string[];

  /**
   * Replace the default blocked file extensions (without leading dot).
   * @default ['env', 'git', 'bak', 'old', 'swp']
   */
  blockedExtensions?: string[];

  /**
   * Additional file extensions (without leading dot) to block.
   */
  extraExtensions?: string[];

  /**
   * Predefined (or configured) file extensions to remove/exclude from blocking.
   */
  excludeExtensions?: string[];

  /**
   * Paths or patterns that bypass probe-pattern and extension checks.
   * Note: path-traversal checks still apply unless `blockPathTraversal` is `false`.
   */
  allowPaths?: Array<string | RegExp>;

  /**
   * HTTP methods to block (case-insensitive, e.g. `['TRACE', 'TRACK']`).
   */
  blockedMethods?: string[];

  /**
   * HTTP methods to allow (case-insensitive). If specified, any method not in this list is blocked.
   */
  allowedMethods?: string[];

  /**
   * Client IP addresses or patterns to block.
   */
  blockedIps?: Array<string | RegExp>;

  /**
   * Client IP addresses or patterns to allow. If specified, any IP not matching is blocked.
   */
  allowedIps?: Array<string | RegExp>;

  /**
   * When `true`, reads the leftmost IP from `X-Forwarded-For` before falling back to `req.ip` / `req.socket.remoteAddress`.
   * @default false
   */
  trustProxy?: boolean;

  /**
   * User-Agent substrings (case-insensitive) or RegExps to block.
   */
  blockedUserAgents?: Array<string | RegExp>;

  /**
   * Automatically block requests matching known vulnerability scanner User-Agents
   * (e.g. `sqlmap`, `nikto`, `nmap`, `nuclei`, `wpscan`, `gobuster`, etc.).
   * @default false
   */
  enableScannerUserAgentBlock?: boolean;

  /**
   * Block requests that have a missing or empty `User-Agent` header.
   * @default false
   */
  blockEmptyUserAgent?: boolean;

  /**
   * Shorthand to require a non-empty `Authorization` header on requests.
   * @default false
   */
  requireAuthHeader?: boolean;

  /**
   * Required header rule (e.g. `'authorization'`, `['x-api-key', 'x-signature']`,
   * or `{ anyOf: [['a', 'b'], 'c'] }` for `(a && b) || c`).
   */
  requiredHeaders?: RequiredHeaderRule;

  /**
   * Paths or patterns that bypass `requireAuthHeader` / `requiredHeaders` checks
   * (e.g. `['/health', '/login']`).
   */
  headerExcludePaths?: Array<string | RegExp>;

  /**
   * HTTP status code returned when a required header is missing.
   * @default 401
   */
  missingHeaderStatusCode?: number;

  /**
   * Response body (or factory) returned when a required header is missing.
   * @default { detail: 'Unauthorized' }
   */
  missingHeaderResponseBody?: unknown | ((req: RequestLike, ctx: BlockContext) => unknown);

  /**
   * Custom predicate to block requests. Return `true` or a non-empty reason string to block.
   */
  blockIf?: (req: RequestLike) => boolean | string;

  /**
   * HTTP status code sent when a request is blocked.
   * @default 404
   */
  statusCode?: number;

  /**
   * Response body (or factory function) sent when a request is blocked.
   * @default { detail: 'Not Found' }
   */
  responseBody?: unknown | ((req: RequestLike, ctx: BlockContext) => unknown);

  /**
   * Optional hook invoked whenever a request is blocked (useful for metrics or structured logging).
   */
  onBlock?: (req: RequestLike, res: ResponseLike, ctx: BlockContext) => void;

  /**
   * Enable automatic sanitization of `req.body`, `req.query`, `req.params` (and optionally `req.headers`)
   * to remove XSS, null bytes, prototype pollution, NoSQL operators, and optional SQL injection patterns.
   * @default false
   */
  enableSanitization?: boolean;

  /**
   * Fine-grained sanitization options (used when `enableSanitization` is `true`).
   */
  sanitization?: SanitizationOptions;

  /**
   * Immediately block requests containing `__proto__`, `constructor`, or `prototype` keys in query/body/params.
   * @default false
   */
  blockPrototypePollution?: boolean;

  /**
   * Immediately block requests containing `$`-prefixed NoSQL operator keys in query/body/params.
   * @default false
   */
  blockNoSqlInjection?: boolean;

  /**
   * Maximum allowed URL length (`req.originalUrl || req.url`). Requests exceeding this are blocked.
   */
  maxUrlLength?: number;

  /**
   * Set baseline defensive security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
   * `X-XSS-Protection: 0`, `Referrer-Policy: no-referrer`) on responses.
   * @default false
   */
  enableSecurityHeaders?: boolean;

  /**
   * Enable structured logging for blocked and sanitized requests (and optionally allowed requests via `logAllowed`).
   * @default false
   */
  enableLogging?: boolean;

  /**
   * When `enableLogging` is `true`, also log allowed requests that passed through without being blocked.
   * @default false
   */
  logAllowed?: boolean;

  /**
   * Custom logger object (`info`, `warn`, `error`) or callback function used when `enableLogging` is `true`.
   * Defaults to `console`.
   */
  logger?: LoggerLike | ((event: MiddlewareLogEvent) => void);

  /**
   * Enable adaptive rate limiting / strike tracking: if an IP triggers blocks more than
   * `maxStrikes` times in `windowSeconds`, temporarily block all its requests.
   * @default false
   */
  enableAdaptiveBlocking?: boolean;

  /**
   * Configuration for adaptive rate limiting / strike tracking (used when `enableAdaptiveBlocking` is `true`).
   */
  adaptiveBlocking?: AdaptiveBlockingOptions;

  /**
   * Report-only / dry-run mode: evaluates all blocking rules and invokes `onBlock` and `logger`
   * with `dryRun: true`, but calls `next()` instead of blocking the request.
   * @default false
   */
  dryRun?: boolean;
}
