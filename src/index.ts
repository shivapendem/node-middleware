import { earlyBlock, earlyBlockProbes } from './middleware.js';

export {
  DEFAULT_BLOCKED_USER_AGENTS,
  blockUserAgent,
  earlyBlock,
  earlyBlockProbes,
  normalizeIp,
  requireHeaders,
} from './middleware.js';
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
export { StrikeTracker } from './strikeTracker.js';
export type {
  AdaptiveBlockingOptions,
  BlockContext,
  BlockReason,
  EarlyBlockMiddleware,
  EarlyBlockOptions,
  LoggerLike,
  Middleware,
  MiddlewareLogEvent,
  NextFunction,
  RequestLike,
  RequiredHeaderRule,
  ResponseLike,
  SanitizationOptions,
  SanitizeTarget,
  StrikeInfo,
} from './types.js';

export default earlyBlock;
