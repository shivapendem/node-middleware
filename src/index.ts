import { earlyBlock, earlyBlockProbes } from './middleware.js';

export { earlyBlock, earlyBlockProbes } from './middleware.js';
export {
  DEFAULT_BLOCKED_EXTENSIONS,
  DEFAULT_BLOCKED_PATTERNS,
  decodeFully,
  extractPathname,
  hasPathTraversal,
  normalizeUnicodeSeparators,
} from './pathProtection.js';
export {
  hasNoSqlOperatorKey,
  hasPrototypePollutionKey,
  sanitizeString,
  sanitizeValue,
} from './sanitize.js';
export type {
  BlockContext,
  BlockReason,
  EarlyBlockMiddleware,
  EarlyBlockOptions,
  LoggerLike,
  Middleware,
  MiddlewareLogEvent,
  NextFunction,
  RequestLike,
  ResponseLike,
  SanitizationOptions,
  SanitizeTarget,
} from './types.js';

export default earlyBlock;
