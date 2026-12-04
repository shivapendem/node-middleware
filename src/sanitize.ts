import type { SanitizationOptions, SanitizeTarget } from './types.js';

const PROTOTYPE_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Checks whether an object/array tree contains own `__proto__`, `constructor`, or `prototype` keys.
 */
export function hasPrototypePollutionKey(value: unknown, maxDepth = 10, depth = 0): boolean {
  if (depth > maxDepth || typeof value !== 'object' || value === null) {
    return false;
  }

  if (Array.isArray(value)) {
    return value.some((item) => hasPrototypePollutionKey(item, maxDepth, depth + 1));
  }

  if (!isPlainObject(value)) {
    return false;
  }

  for (const key of Object.getOwnPropertyNames(value)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      return true;
    }
    if (hasPrototypePollutionKey(value[key], maxDepth, depth + 1)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether an object/array tree contains `$`-prefixed NoSQL operator keys (e.g. `$gt`, `$ne`, `$where`).
 */
export function hasNoSqlOperatorKey(value: unknown, maxDepth = 10, depth = 0): boolean {
  if (depth > maxDepth || typeof value !== 'object' || value === null) {
    return false;
  }

  if (Array.isArray(value)) {
    return value.some((item) => hasNoSqlOperatorKey(item, maxDepth, depth + 1));
  }

  if (!isPlainObject(value)) {
    return false;
  }

  for (const key of Object.keys(value)) {
    if (key.startsWith('$')) {
      return true;
    }
    if (hasNoSqlOperatorKey(value[key], maxDepth, depth + 1)) {
      return true;
    }
  }
  return false;
}

/**
 * Sanitizes a single string to remove null bytes, XSS payloads, and optional SQL injection patterns.
 */
export function sanitizeString(
  input: string,
  options: SanitizationOptions = {},
  target: SanitizeTarget = 'body',
  key?: string,
): string {
  const {
    stripNullBytes = true,
    stripXss = true,
    stripSqlInjection = false,
    trimStrings = false,
    customSanitizer,
  } = options;

  let out = input;

  if (stripNullBytes) {
    out = out.replace(/\0/g, '').replace(/%00/gi, '');
  }

  if (stripXss) {
    // Strip <script>...</script> blocks and standalone <script ...> / </script> tags
    out = out
      .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '')
      .replace(/<\/?script\b[^>]*>/gi, '')
      // Strip dangerous URI schemes
      .replace(/\b(?:javascript|vbscript)\s*:/gi, '')
      .replace(/\bdata\s*:\s*text\/html\b/gi, '')
      // Strip inline HTML event handlers (e.g., onerror=, onload=, onclick=)
      .replace(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  }

  if (stripSqlInjection) {
    out = out
      // Strip SQL block comments and end-of-line comments
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(?:^|\s)--[^\r\n]*/g, '')
      // Strip chained destructive SQL statements
      .replace(/;\s*(?:drop|delete|truncate|alter|exec|execute|union\s+select)\b/gi, '');
  }

  if (trimStrings) {
    out = out.trim();
  }

  if (customSanitizer) {
    out = customSanitizer(out, { target, key });
  }

  return out;
}

/**
 * Recursively sanitizes an unknown value (string, array, or plain object).
 * Returns `{ value, modified }` so callers can detect if any mutation occurred.
 */
export function sanitizeValue(
  input: unknown,
  options: SanitizationOptions = {},
  target: SanitizeTarget = 'body',
  depth = 0,
  key?: string,
): { value: unknown; modified: boolean } {
  const maxDepth = options.maxDepth ?? 10;
  if (depth > maxDepth) {
    return { value: input, modified: false };
  }

  if (typeof input === 'string') {
    const sanitized = sanitizeString(input, options, target, key);
    return { value: sanitized, modified: sanitized !== input };
  }

  if (Array.isArray(input)) {
    let modified = false;
    const out = input.map((item) => {
      const res = sanitizeValue(item, options, target, depth + 1, key);
      if (res.modified) modified = true;
      return res.value;
    });
    return { value: modified ? out : input, modified };
  }

  if (!isPlainObject(input)) {
    return { value: input, modified: false };
  }

  const stripNoSql = options.stripNoSqlOperators ?? true;
  const stripProto = options.stripPrototypePollution ?? true;

  let modified = false;
  const out: Record<string, unknown> = {};

  for (const prop of Object.getOwnPropertyNames(input)) {
    if (stripProto && PROTOTYPE_POLLUTION_KEYS.has(prop)) {
      modified = true;
      continue;
    }
    if (stripNoSql && prop.startsWith('$')) {
      modified = true;
      continue;
    }
    const res = sanitizeValue(input[prop], options, target, depth + 1, prop);
    if (res.modified) modified = true;
    out[prop] = res.value;
  }

  return { value: modified ? out : input, modified };
}
