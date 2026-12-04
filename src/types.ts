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
}

export type BlockReason =
  | 'path_traversal'
  | 'probe_pattern'
  | 'blocked_extension'
  | 'blocked_method'
  | 'blocked_ip'
  | 'blocked_user_agent'
  | 'prototype_pollution'
  | 'nosql_injection'
  | 'url_too_long'
  | 'custom';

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
  method?: string;
  ip?: string;
  reason?: BlockReason;
  detail?: string;
  statusCode?: number;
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
}
