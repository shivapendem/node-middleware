/**
 * Common path substrings and patterns targeted by automated vulnerability/bot scanners.
 */
export const DEFAULT_BLOCKED_PATTERNS: readonly string[] = [
  '/.env',
  '/.git',
  '/config.env',
  '/.svn',
  '/.htaccess',
  '/.aws',
  '/wp-admin',
  '/wp-login',
  '/wp-content',
  '/wp-includes',
  '/phpmyadmin',
  '/pma',
  '/actuator',
  '/.ds_store',
  '/backup.sql',
  '/dump.sql',
  '/database.sql',
  '/phpinfo.php',
  '/xmlrpc.php',
  '.php',
];

/**
 * File extensions commonly targeted by vulnerability scanners.
 */
export const DEFAULT_BLOCKED_EXTENSIONS: readonly string[] = [
  'env',
  'git',
  'bak',
  'old',
  'swp',
];

/**
 * Normalizes unicode characters and overlong/non-standard encodings to standard ASCII
 * e.g., Fullwidth Full Stop (`\uFF0E`), Two Dot Leader (`\u2025`),
 * Fullwidth Solidus (`\uFF0F`), Division Slash (`\u2215`), Fraction Slash (`\u2044`),
 * Fullwidth Reverse Solidus (`\uFF3C`).
 */
export function normalizeUnicodeSeparators(str: string): string {
  // NFKC decomposes and normalizes fullwidth compatibility forms (e.g. fullwidth dot -> ., fullwidth slash -> /)
  let normalized = str.normalize('NFKC');

  // Explicit mapping for slash, dot and backslash Unicode lookalikes
  normalized = normalized
    .replace(/[\u2024\u2025\u2026\uFF0E\u3002]/g, '.') // One/Two/Three Dot Leaders, Fullwidth Full Stop, Ideographic Full Stop
    .replace(/[\u2215\u2044\uFF0F\u002F]/g, '/')       // Division Slash, Fraction Slash, Fullwidth Slash
    .replace(/[\uFF3C\u2216\uFE68\u005C]/g, '/');      // Fullwidth Reverse Solidus, Set Minus, Small Reverse Solidus, Backslash

  // Overlong UTF-8 hex sequences (common IIS/Apache/Nginx bypass attempts)
  normalized = normalized
    .replace(/%(?:c0%ae|e0%80%ae|c1%9e)/gi, '.')       // Overlong dot
    .replace(/%(?:c0%af|e0%80%af|c1%8f)/gi, '/')       // Overlong slash
    .replace(/%(?:c0%5c|c1%9c|e0%80%dc)/gi, '/');      // Overlong backslash

  return normalized;
}

/**
 * Safely decodes URI components multiple times to detect obfuscated / URL-encoded traversal sequences
 * e.g., `%2e%2e%2f`, `%252e%252e%252f`, `%25252e`, etc.
 */
export function decodeFully(str: string, maxDepth = 4): string {
  let decoded = str;
  for (let i = 0; i < maxDepth; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      // If malformed percent encoding like %c0%ae, continue
      break;
    }
  }
  return decoded;
}

function checkDotsAndSlashes(text: string): boolean {
  const unified = text.replace(/\\/g, '/');
  return (
    unified.includes('../') ||
    unified.includes('/..') ||
    unified === '..' ||
    unified.startsWith('..') ||
    unified.endsWith('..') ||
    /\.\.[\/\\]/.test(unified) ||
    /[\/\\]\.\./.test(unified)
  );
}

/**
 * Checks whether a path contains path-traversal sequences like `../` or `/..` or unicode/URL-encoded equivalents.
 */
export function hasPathTraversal(pathOrUrl: string, maxDecodeDepth = 4): boolean {
  if (!pathOrUrl) return false;

  // 1. Check raw string after unicode normalization
  const normalizedRaw = normalizeUnicodeSeparators(pathOrUrl);
  if (checkDotsAndSlashes(normalizedRaw)) return true;

  // 2. Check fully URL-decoded string after unicode normalization
  const fullyDecoded = normalizeUnicodeSeparators(decodeFully(pathOrUrl, maxDecodeDepth));
  if (checkDotsAndSlashes(fullyDecoded)) return true;

  // 3. Check regex for hex/unicode dot bypasses (e.g. %2e, %u002e)
  const regexCheck = pathOrUrl
    .replace(/%(?:2e|u002e)/gi, '.')
    .replace(/%(?:2f|5c|u002f|u005c)/gi, '/');
  if (checkDotsAndSlashes(regexCheck)) return true;

  return false;
}

/**
 * Strips query parameters, fragment identifiers, and extracts ONLY the path portion of the URL.
 * Ensures that query parameters (`?text=...&query=...`) and request bodies are NEVER checked
 * by path validation.
 */
export function extractPathname(urlOrPath: string): string {
  if (!urlOrPath) return '';
  const queryIndex = urlOrPath.indexOf('?');
  const fragmentIndex = urlOrPath.indexOf('#');
  let cutIndex = urlOrPath.length;

  if (queryIndex !== -1) cutIndex = Math.min(cutIndex, queryIndex);
  if (fragmentIndex !== -1) cutIndex = Math.min(cutIndex, fragmentIndex);

  return urlOrPath.slice(0, cutIndex);
}
