import type { AdaptiveBlockingOptions, StrikeInfo } from './types.js';

interface StrikeRecord {
  timestamps: number[];
  blockedUntil: number | null;
}

/**
 * Bounded in-memory sliding-window strike tracker for adaptive rate limiting.
 * Tracks blocked attempts per IP and temporarily bans IPs that exceed `maxStrikes`
 * within `windowSeconds`.
 */
export class StrikeTracker {
  private readonly maxStrikes: number;
  private readonly windowMs: number;
  private readonly blockDurationMs: number;
  private readonly maxTrackedIps: number;
  private readonly now: () => number;
  private readonly records = new Map<string, StrikeRecord>();

  constructor(options: AdaptiveBlockingOptions = {}) {
    this.maxStrikes = Math.max(0, options.maxStrikes ?? 5);
    this.windowMs = Math.max(1, options.windowSeconds ?? 60) * 1000;
    this.blockDurationMs = Math.max(1, options.blockDurationSeconds ?? 300) * 1000;
    this.maxTrackedIps = Math.max(1, options.maxTrackedIps ?? 10_000);
    this.now = options.now ?? Date.now;
  }

  private getOrCreate(ip: string): StrikeRecord {
    const existing = this.records.get(ip);
    if (existing) {
      // Refresh insertion order for LRU eviction
      this.records.delete(ip);
      this.records.set(ip, existing);
      return existing;
    }

    if (this.records.size >= this.maxTrackedIps) {
      const oldestKey = this.records.keys().next().value;
      if (oldestKey !== undefined) {
        this.records.delete(oldestKey);
      }
    }

    const created: StrikeRecord = { timestamps: [], blockedUntil: null };
    this.records.set(ip, created);
    return created;
  }

  private prune(record: StrikeRecord, currentTime: number): void {
    const cutoff = currentTime - this.windowMs;
    while (record.timestamps.length > 0 && record.timestamps[0] <= cutoff) {
      record.timestamps.shift();
    }
    if (record.blockedUntil !== null && currentTime >= record.blockedUntil) {
      record.blockedUntil = null;
    }
  }

  private normalize(ip: string): string {
    return ip.trim().replace(/^::ffff:/i, '');
  }

  /**
   * Returns `true` if the IP is currently under a temporary adaptive ban.
   */
  isBlocked(ip: string): boolean {
    const key = this.normalize(ip);
    const record = this.records.get(key);
    if (!record) return false;

    const currentTime = this.now();
    this.prune(record, currentTime);

    if (record.blockedUntil !== null) {
      return true;
    }

    if (record.timestamps.length === 0) {
      this.records.delete(key);
    }
    return false;
  }

  /**
   * Records a blocked attempt for `ip`. Returns `true` if this strike triggered a temporary ban.
   */
  recordStrike(ip: string): boolean {
    const key = this.normalize(ip);
    const currentTime = this.now();
    const record = this.getOrCreate(key);
    this.prune(record, currentTime);

    if (record.blockedUntil !== null) {
      return true;
    }

    record.timestamps.push(currentTime);
    if (record.timestamps.length > this.maxStrikes) {
      record.blockedUntil = currentTime + this.blockDurationMs;
      record.timestamps = [];
      return true;
    }
    return false;
  }

  /**
   * Returns current strike count and ban status for `ip`.
   */
  getInfo(ip: string): StrikeInfo {
    const key = this.normalize(ip);
    const record = this.records.get(key);
    if (!record) {
      return { strikes: 0, blockedUntil: null, isBlocked: false };
    }

    const currentTime = this.now();
    this.prune(record, currentTime);

    return {
      strikes: record.timestamps.length,
      blockedUntil: record.blockedUntil,
      isBlocked: record.blockedUntil !== null,
    };
  }

  unblock(ip: string): void {
    this.records.delete(this.normalize(ip));
  }

  clear(): void {
    this.records.clear();
  }
}
