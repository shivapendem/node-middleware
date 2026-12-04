import {
  DEFAULT_BLOCKED_EXTENSIONS,
  DEFAULT_BLOCKED_PATTERNS,
  extractPathname,
  hasPathTraversal,
} from './pathProtection.js';
import {
  hasNoSqlOperatorKey,
  hasPrototypePollutionKey,
  sanitizeValue,
} from './sanitize.js';
import { StrikeTracker } from './strikeTracker.js';
import type {
  BlockContext,
  BlockReason,
  EarlyBlockMiddleware,
  EarlyBlockOptions,
  LoggerLike,
  MiddlewareLogEvent,
  NextFunction,
  RequestLike,
  ResponseLike,
  SanitizeTarget,
} from './types.js';

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildExtensionRegex(extensions: string[]): RegExp | null {
  const cleaned = extensions
    .map((ext) => ext.trim().replace(/^\./, ''))
    .filter(Boolean)
    .map(escapeRegex);

  if (cleaned.length === 0) return null;
  return new RegExp(`\\.(?:${cleaned.join('|')})$`, 'i');
}

function getHeader(req: RequestLike, name: string): string | undefined {
  const headers = req.headers;
  if (!headers) return undefined;

  const target = name.toLowerCase();
  const direct = headers[target] ?? headers[name];
  if (typeof direct === 'string') return direct;
  if (Array.isArray(direct)) return direct[0];

  for (const [key, val] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      return Array.isArray(val) ? val[0] : val;
    }
  }
  return undefined;
}

function getClientIp(req: RequestLike, trustProxy: boolean): string | undefined {
  if (trustProxy) {
    const forwarded = getHeader(req, 'x-forwarded-for');
    if (forwarded) {
      const first = forwarded.split(',')[0]?.trim();
      if (first) return first;
    }
  }
  return req.ip || req.socket?.remoteAddress;
}

function matchesAny(value: string, matchers: Array<string | RegExp>, caseInsensitive = false): boolean {
  const normalized = caseInsensitive ? value.toLowerCase() : value;
  for (const matcher of matchers) {
    if (typeof matcher === 'string') {
      const target = caseInsensitive ? matcher.toLowerCase() : matcher;
      if (normalized === target) return true;
    } else {
      matcher.lastIndex = 0;
      if (matcher.test(value)) return true;
    }
  }
  return false;
}

function matchesSubstringOrRegex(value: string, matchers: Array<string | RegExp>): boolean {
  const lower = value.toLowerCase();
  for (const matcher of matchers) {
    if (typeof matcher === 'string') {
      if (lower.includes(matcher.toLowerCase())) return true;
    } else {
      matcher.lastIndex = 0;
      if (matcher.test(value)) return true;
    }
  }
  return false;
}

function applySecurityHeaders(res: ResponseLike): void {
  res.setHeader?.('X-Content-Type-Options', 'nosniff');
  res.setHeader?.('X-Frame-Options', 'DENY');
  res.setHeader?.('X-XSS-Protection', '0');
  res.setHeader?.('Referrer-Policy', 'no-referrer');
}

function emitLog(
  enabled: boolean,
  logger: LoggerLike | ((event: MiddlewareLogEvent) => void) | undefined,
  event: MiddlewareLogEvent,
): void {
  if (!enabled) return;
  if (typeof logger === 'function') {
    logger(event);
    return;
  }
  const target: LoggerLike = logger ?? console;
  const prefix = event.dryRun ? '[req-shield] [DRY-RUN]' : '[req-shield]';
  const msg = `${prefix} ${event.event.toUpperCase()} ${event.method ?? 'UNKNOWN'} ${event.path}`;
  if (event.level === 'warn') {
    target.warn?.(msg, event);
  } else if (event.level === 'error') {
    target.error?.(msg, event);
  } else {
    target.info?.(msg, event);
  }
}

function sendBlockedResponse(res: ResponseLike, statusCode: number, body: unknown): void {
  if (typeof res.status === 'function') {
    const chained = res.status(statusCode);
    if (typeof chained?.json === 'function' && typeof body === 'object' && body !== null) {
      chained.json(body);
      return;
    }
    if (typeof chained?.send === 'function') {
      chained.send(body);
      return;
    }
  }

  res.statusCode = statusCode;
  if (typeof body === 'object' && body !== null) {
    res.setHeader?.('Content-Type', 'application/json; charset=utf-8');
    res.end?.(JSON.stringify(body));
  } else {
    res.setHeader?.('Content-Type', 'text/plain; charset=utf-8');
    res.end?.(body == null ? '' : String(body));
  }
}

/**
 * Creates an early-block security middleware that protects Node.js / Express apps
 * by immediately rejecting path-traversal attempts, vulnerability scanner probes,
 * dangerous file extensions, and optional IP / method / User-Agent rules.
 *
 * Usage:
 * ```ts
 * import express from 'express';
 * import earlyBlock from 'req-shield';
 *
 * const app = express();
 * app.use(earlyBlock());
 * ```
 */
export function earlyBlock(options: EarlyBlockOptions = {}): EarlyBlockMiddleware {
  const {
    blockPathTraversal = true,
    maxDecodeDepth = 4,
    patterns,
    extraPatterns = [],
    excludePatterns = [],
    blockedExtensions,
    extraExtensions = [],
    excludeExtensions = [],
    allowPaths = [],
    blockedMethods = [],
    allowedMethods,
    blockedIps = [],
    allowedIps,
    trustProxy = false,
    blockedUserAgents = [],
    blockIf,
    statusCode = 404,
    responseBody = { detail: 'Not Found' },
    onBlock,
    enableSanitization = false,
    sanitization = {},
    blockPrototypePollution = false,
    blockNoSqlInjection = false,
    maxUrlLength,
    enableSecurityHeaders = false,
    enableLogging = false,
    logAllowed = false,
    logger,
    enableAdaptiveBlocking = false,
    adaptiveBlocking = {},
    dryRun = false,
  } = options;

  const strikeTracker = enableAdaptiveBlocking
    ? new StrikeTracker(adaptiveBlocking)
    : null;
  const strikeStatusCode = adaptiveBlocking.strikeStatusCode ?? 429;
  const strikeResponseBody = adaptiveBlocking.strikeResponseBody ?? {
    detail: 'Too Many Requests',
  };
  const exemptIps = adaptiveBlocking.exemptIps ?? [];

  const activePatternSet = new Set<string>(
    [...(patterns ?? DEFAULT_BLOCKED_PATTERNS), ...extraPatterns].map((p) =>
      p.toLowerCase(),
    ),
  );
  for (const excluded of excludePatterns) {
    activePatternSet.delete(excluded.toLowerCase());
  }

  const normalizeExt = (ext: string): string =>
    ext.trim().replace(/^\./, '').toLowerCase();

  const activeExtensionSet = new Set<string>(
    [...(blockedExtensions ?? DEFAULT_BLOCKED_EXTENSIONS), ...extraExtensions]
      .map(normalizeExt)
      .filter(Boolean),
  );
  for (const excluded of excludeExtensions) {
    activeExtensionSet.delete(normalizeExt(excluded));
  }

  let extensionRegex = buildExtensionRegex([...activeExtensionSet]);
  const activeAllowPaths: Array<string | RegExp> = [...allowPaths];

  const blockedMethodSet = new Set(blockedMethods.map((m) => m.toUpperCase()));
  const allowedMethodSet = allowedMethods
    ? new Set(allowedMethods.map((m) => m.toUpperCase()))
    : null;

  function earlyBlockMiddleware(
    req: RequestLike,
    res: ResponseLike,
    next: NextFunction,
  ): void {
    const rawUrl = req.originalUrl || req.url || req.path || '';
    const rawPath = extractPathname(rawUrl);
    const method = req.method?.toUpperCase();
    const clientIp = getClientIp(req, trustProxy);
    const userAgent = getHeader(req, 'user-agent');
    const referer = getHeader(req, 'referer');

    if (enableSecurityHeaders) {
      applySecurityHeaders(res);
    }

    const reject = (
      reason: BlockReason,
      detail?: string,
      blockedBy?: string,
      overrideStatus?: number,
      overrideBody?: unknown,
    ): void => {
      const effectiveStatus = overrideStatus ?? statusCode;
      const isAdaptiveExempt =
        !clientIp ||
        (exemptIps.length > 0 && matchesAny(clientIp, exemptIps));

      if (strikeTracker && reason !== 'rate_limited' && !isAdaptiveExempt) {
        strikeTracker.recordStrike(clientIp);
      }

      const ctx: BlockContext = {
        reason,
        detail,
        path: rawPath,
        method,
        ip: clientIp,
        dryRun,
      };
      emitLog(enableLogging, logger, {
        level: 'warn',
        event: 'blocked',
        path: rawPath,
        url: rawUrl,
        method,
        ip: clientIp,
        userAgent,
        referer,
        reason,
        blockedBy: blockedBy ?? reason,
        detail,
        statusCode: effectiveStatus,
        dryRun,
      });
      onBlock?.(req, res, ctx);
      if (dryRun) {
        next();
        return;
      }
      const bodySource = overrideBody !== undefined ? overrideBody : responseBody;
      const body =
        typeof bodySource === 'function'
          ? (bodySource as (r: RequestLike, c: BlockContext) => unknown)(req, ctx)
          : bodySource;
      sendBlockedResponse(res, effectiveStatus, body);
    };

    // 0a. Adaptive rate limiting / strike ban check (blocks all requests from banned IPs)
    if (
      strikeTracker &&
      clientIp &&
      !(exemptIps.length > 0 && matchesAny(clientIp, exemptIps)) &&
      strikeTracker.isBlocked(clientIp)
    ) {
      reject(
        'rate_limited',
        'Temporarily blocked due to repeated violations',
        'adaptiveBlocking',
        strikeStatusCode,
        strikeResponseBody,
      );
      return;
    }

    // 0b. Max URL length check
    if (typeof maxUrlLength === 'number' && rawUrl.length > maxUrlLength) {
      reject('url_too_long', `length=${rawUrl.length}`, 'maxUrlLength');
      return;
    }

    // 1. Method checks
    if (method) {
      if (allowedMethodSet && !allowedMethodSet.has(method)) {
        reject('blocked_method', method, `allowedMethods:${method}`);
        return;
      }
      if (blockedMethodSet.has(method)) {
        reject('blocked_method', method, `blockedMethods:${method}`);
        return;
      }
    }

    // 2. IP allow/block checks
    if (allowedIps && (!clientIp || !matchesAny(clientIp, allowedIps))) {
      reject('blocked_ip', clientIp, 'allowedIps');
      return;
    }
    if (blockedIps.length > 0 && clientIp && matchesAny(clientIp, blockedIps)) {
      reject('blocked_ip', clientIp, `blockedIps:${clientIp}`);
      return;
    }

    // 3. User-Agent checks
    if (blockedUserAgents.length > 0 && userAgent) {
      if (matchesSubstringOrRegex(userAgent, blockedUserAgents)) {
        reject('blocked_user_agent', userAgent, 'blockedUserAgents');
        return;
      }
    }

    // 4. Path traversal checks (always enforced before allowPaths unless disabled)
    if (blockPathTraversal && hasPathTraversal(rawPath, maxDecodeDepth)) {
      reject('path_traversal', rawPath, 'blockPathTraversal');
      return;
    }

    // 5. Allowlist bypass for probe patterns & extensions
    const isAllowlisted =
      activeAllowPaths.length > 0 && matchesAny(rawPath, activeAllowPaths, true);

    if (!isAllowlisted) {
      const urlPath = rawPath.toLowerCase();

      // 6. Sensitive probe patterns (.env, .git, wp-admin, etc.)
      for (const pattern of activePatternSet) {
        if (urlPath.includes(pattern)) {
          reject('probe_pattern', pattern, `probePattern:${pattern}`);
          return;
        }
      }

      // 7. Dangerous file extensions
      if (extensionRegex && extensionRegex.test(urlPath)) {
        reject('blocked_extension', urlPath, 'blockedExtension');
        return;
      }
    }

    // 8. Injection blocking checks on parsed payloads (before sanitization)
    const maxDepth = sanitization.maxDepth ?? 10;
    if (blockPrototypePollution) {
      if (
        hasPrototypePollutionKey(req.query, maxDepth) ||
        hasPrototypePollutionKey(req.body, maxDepth) ||
        hasPrototypePollutionKey(req.params, maxDepth)
      ) {
        reject(
          'prototype_pollution',
          'Prototype pollution key detected',
          'blockPrototypePollution',
        );
        return;
      }
    }

    if (blockNoSqlInjection) {
      if (
        hasNoSqlOperatorKey(req.query, maxDepth) ||
        hasNoSqlOperatorKey(req.body, maxDepth) ||
        hasNoSqlOperatorKey(req.params, maxDepth)
      ) {
        reject(
          'nosql_injection',
          'NoSQL operator key detected',
          'blockNoSqlInjection',
        );
        return;
      }
    }

    // 9. Custom predicate
    if (blockIf) {
      const customResult = blockIf(req);
      if (customResult) {
        const detail = typeof customResult === 'string' ? customResult : undefined;
        reject('custom', detail, detail ? `blockIf:${detail}` : 'blockIf');
        return;
      }
    }

    // 10. Request data sanitization (when enableSanitization is true)
    if (enableSanitization) {
      const sanitizedTargets: SanitizeTarget[] = [];

      if ((sanitization.sanitizeQuery ?? true) && req.query !== undefined) {
        const resQuery = sanitizeValue(req.query, sanitization, 'query');
        if (resQuery.modified) {
          req.query = resQuery.value as Record<string, unknown>;
          sanitizedTargets.push('query');
        }
      }

      if ((sanitization.sanitizeBody ?? true) && req.body !== undefined) {
        const resBody = sanitizeValue(req.body, sanitization, 'body');
        if (resBody.modified) {
          req.body = resBody.value;
          sanitizedTargets.push('body');
        }
      }

      if ((sanitization.sanitizeParams ?? true) && req.params !== undefined) {
        const resParams = sanitizeValue(req.params, sanitization, 'params');
        if (resParams.modified) {
          req.params = resParams.value as Record<string, unknown>;
          sanitizedTargets.push('params');
        }
      }

      if (sanitization.sanitizeHeaders && req.headers !== undefined) {
        const resHeaders = sanitizeValue(req.headers, sanitization, 'headers');
        if (resHeaders.modified) {
          req.headers = resHeaders.value as Record<string, string | string[] | undefined>;
          sanitizedTargets.push('headers');
        }
      }

      if (sanitizedTargets.length > 0) {
        emitLog(enableLogging, logger, {
          level: 'info',
          event: 'sanitized',
          path: rawPath,
          url: rawUrl,
          method,
          ip: clientIp,
          userAgent,
          referer,
          sanitizedTargets,
        });
      }
    }

    if (logAllowed) {
      emitLog(enableLogging, logger, {
        level: 'info',
        event: 'allowed',
        path: rawPath,
        url: rawUrl,
        method,
        ip: clientIp,
        userAgent,
        referer,
      });
    }

    next();
  }

  const middleware = earlyBlockMiddleware as EarlyBlockMiddleware;

  middleware.addBlockedPath = (pattern: string) => {
    const normalized = pattern.trim().toLowerCase();
    if (normalized) activePatternSet.add(normalized);
    return middleware;
  };

  middleware.addBlockedPaths = (list: string[]) => {
    for (const p of list) middleware.addBlockedPath(p);
    return middleware;
  };

  middleware.removeBlockedPath = (pattern: string) => {
    activePatternSet.delete(pattern.trim().toLowerCase());
    return middleware;
  };

  middleware.removeBlockedPaths = (list: string[]) => {
    for (const p of list) middleware.removeBlockedPath(p);
    return middleware;
  };

  middleware.addAllowedPath = (path: string | RegExp) => {
    if (typeof path === 'string') {
      const exists = activeAllowPaths.some(
        (p) => typeof p === 'string' && p.toLowerCase() === path.toLowerCase(),
      );
      if (!exists) activeAllowPaths.push(path);
    } else {
      const exists = activeAllowPaths.some(
        (p) =>
          p instanceof RegExp &&
          p.source === path.source &&
          p.flags === path.flags,
      );
      if (!exists) activeAllowPaths.push(path);
    }
    return middleware;
  };

  middleware.removeAllowedPath = (path: string | RegExp) => {
    for (let i = activeAllowPaths.length - 1; i >= 0; i--) {
      const item = activeAllowPaths[i];
      if (typeof path === 'string' && typeof item === 'string') {
        if (item.toLowerCase() === path.toLowerCase()) {
          activeAllowPaths.splice(i, 1);
        }
      } else if (path instanceof RegExp && item instanceof RegExp) {
        if (item.source === path.source && item.flags === path.flags) {
          activeAllowPaths.splice(i, 1);
        }
      }
    }
    return middleware;
  };

  middleware.addBlockedExtension = (ext: string) => {
    const normalized = normalizeExt(ext);
    if (normalized) {
      activeExtensionSet.add(normalized);
      extensionRegex = buildExtensionRegex([...activeExtensionSet]);
    }
    return middleware;
  };

  middleware.removeBlockedExtension = (ext: string) => {
    const normalized = normalizeExt(ext);
    if (activeExtensionSet.delete(normalized)) {
      extensionRegex = buildExtensionRegex([...activeExtensionSet]);
    }
    return middleware;
  };

  middleware.getBlockedPatterns = () => [...activePatternSet];
  middleware.getAllowedPaths = () => [...activeAllowPaths];
  middleware.getBlockedExtensions = () => [...activeExtensionSet];

  middleware.getStrikeInfo = (ip: string) =>
    strikeTracker
      ? strikeTracker.getInfo(ip)
      : { strikes: 0, blockedUntil: null, isBlocked: false };

  middleware.unblockIp = (ip: string) => {
    strikeTracker?.unblock(ip);
    return middleware;
  };

  middleware.clearStrikes = () => {
    strikeTracker?.clear();
    return middleware;
  };

  return middleware;
}

/**
 * Pre-configured default middleware instance for zero-config drop-in usage:
 * `app.use(earlyBlockProbes);`
 */
export const earlyBlockProbes: EarlyBlockMiddleware = earlyBlock();
