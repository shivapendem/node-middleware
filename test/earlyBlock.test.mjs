import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import earlyBlock, {
  DEFAULT_BLOCKED_PATTERNS,
  StrikeTracker,
  blockUserAgent,
  earlyBlockProbes,
  extractPathname,
  hasPathTraversal,
  normalizeIp,
  requireHeaders,
} from '../dist/esm/index.js';

const require = createRequire(import.meta.url);
const cjsEarlyBlock = require('../dist/cjs/index.js');

function createMockReq(overrides = {}) {
  return {
    url: '/',
    originalUrl: undefined,
    method: 'GET',
    headers: {},
    socket: { remoteAddress: '127.0.0.1' },
    ...overrides,
  };
}

function createMockRes() {
  const res = {
    statusCode: 200,
    headers: {},
    body: undefined,
    ended: false,
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(payload) {
      res.body = payload;
      res.ended = true;
      return res;
    },
    send(payload) {
      res.body = payload;
      res.ended = true;
      return res;
    },
    setHeader(name, value) {
      res.headers[name.toLowerCase()] = value;
    },
    end(chunk) {
      res.body = chunk;
      res.ended = true;
    },
  };
  return res;
}

function runMiddleware(mw, reqOverrides = {}) {
  const req = createMockReq(reqOverrides);
  const res = createMockRes();
  let nextCalled = false;
  mw(req, res, () => {
    nextCalled = true;
  });
  return { req, res, nextCalled };
}

describe('req-shield / earlyBlock', () => {
  it('supports both ESM default import and CommonJS require() like compression()', () => {
    assert.equal(typeof earlyBlock, 'function');
    assert.equal(typeof cjsEarlyBlock, 'function');
    assert.equal(typeof cjsEarlyBlock.earlyBlockProbes, 'function');

    const mwEsm = earlyBlock();
    const mwCjs = cjsEarlyBlock();

    const ok = runMiddleware(mwEsm, { originalUrl: '/api/health' });
    assert.equal(ok.nextCalled, true);

    const blocked = runMiddleware(mwCjs, { originalUrl: '/.env' });
    assert.equal(blocked.nextCalled, false);
    assert.equal(blocked.res.statusCode, 404);
    assert.deepEqual(blocked.res.body, { detail: 'Not Found' });
  });

  it('allows legitimate requests and ignores query strings and fragments', () => {
    const mw = earlyBlock();

    for (const url of [
      '/api/v1/users',
      '/api/search?text=../../etc/passwd&q=.env',
      '/api/chat?msg=%EF%BC%8E%EF%BC%8E%2Fsecret',
      '/docs/guide#../section',
    ]) {
      const { nextCalled, res } = runMiddleware(mw, { originalUrl: url });
      assert.equal(nextCalled, true, `Expected ${url} to pass`);
      assert.equal(res.ended, false);
    }
  });

  it('blocks path traversal including URL-encoded, double-encoded, overlong, and unicode lookalikes', () => {
    const mw = earlyBlock();

    const traversalPaths = [
      '/../etc/passwd',
      '/api/files/../../secret',
      '/..',
      '/%2e%2e/%2e%2e/etc/passwd',
      '/%252e%252e%252fetc/passwd',
      '/%c0%ae%c0%ae/%c0%afetc/passwd',
      '/\uFF0E\uFF0E\uFF0Fetc/passwd',
      '/\u2025\u2215secret',
      '/..\\..\\windows\\win.ini',
      '/%u002e%u002e%u002fconfig',
    ];

    for (const url of traversalPaths) {
      const { nextCalled, res } = runMiddleware(mw, { originalUrl: url });
      assert.equal(nextCalled, false, `Expected traversal ${url} to be blocked`);
      assert.equal(res.statusCode, 404);
    }
  });

  it('blocks default vulnerability scanner probe patterns (case-insensitive)', () => {
    const mw = earlyBlock();
    assert.ok(DEFAULT_BLOCKED_PATTERNS.includes('/.env'));

    for (const url of [
      '/.env',
      '/.ENV',
      '/.git/HEAD',
      '/wp-admin/install.php',
      '/WP-LOGIN.php',
      '/phpmyadmin/',
      '/actuator/env',
      '/.DS_Store',
      '/backup.sql',
      '/shell.php',
    ]) {
      const { nextCalled, res } = runMiddleware(mw, { originalUrl: url });
      assert.equal(nextCalled, false, `Expected probe ${url} to be blocked`);
      assert.equal(res.statusCode, 404);
    }
  });

  it('blocks dangerous file extensions', () => {
    const mw = earlyBlock();

    for (const url of ['/app.bak', '/settings.old', '/.index.swp', '/prod.env']) {
      const { nextCalled, res } = runMiddleware(mw, { originalUrl: url });
      assert.equal(nextCalled, false, `Expected extension ${url} to be blocked`);
      assert.equal(res.statusCode, 404);
    }
  });

  it('supports allowPaths while still enforcing path traversal protection', () => {
    const mw = earlyBlock({
      allowPaths: ['/public/actuator', /^\/legacy\/.*\.php$/i],
    });

    assert.equal(
      runMiddleware(mw, { originalUrl: '/public/actuator' }).nextCalled,
      true,
    );
    assert.equal(
      runMiddleware(mw, { originalUrl: '/legacy/report.php' }).nextCalled,
      true,
    );
    // Path traversal is still blocked even if path resembles allowlist
    assert.equal(
      runMiddleware(mw, { originalUrl: '/public/actuator/../../.env' }).nextCalled,
      false,
    );
  });

  it('supports extraPatterns, extraExtensions, and custom statusCode/responseBody/onBlock', () => {
    const events = [];
    const mw = earlyBlock({
      extraPatterns: ['/admin-secret'],
      extraExtensions: ['log'],
      statusCode: 403,
      responseBody: (_req, ctx) => ({ blocked: true, reason: ctx.reason }),
      onBlock: (_req, _res, ctx) => events.push(ctx),
    });

    const r1 = runMiddleware(mw, { originalUrl: '/admin-secret/panel' });
    assert.equal(r1.nextCalled, false);
    assert.equal(r1.res.statusCode, 403);
    assert.deepEqual(r1.res.body, { blocked: true, reason: 'probe_pattern' });

    const r2 = runMiddleware(mw, { originalUrl: '/var/error.log' });
    assert.equal(r2.nextCalled, false);
    assert.equal(r2.res.statusCode, 403);
    assert.deepEqual(r2.res.body, { blocked: true, reason: 'blocked_extension' });

    assert.equal(events.length, 2);
  });

  it('supports method, IP, User-Agent, and custom blockIf protection', () => {
    const mw = earlyBlock({
      blockedMethods: ['TRACE'],
      blockedIps: ['10.0.0.99'],
      trustProxy: true,
      blockedUserAgents: ['sqlmap', /nikto/i],
      blockIf: (req) => (req.headers?.['x-evil'] === '1' ? 'evil_header' : false),
    });

    assert.equal(runMiddleware(mw, { method: 'TRACE' }).nextCalled, false);
    assert.equal(
      runMiddleware(mw, { headers: { 'x-forwarded-for': '10.0.0.99, 1.2.3.4' } })
        .nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mw, { headers: { 'user-agent': 'sqlmap/1.7' } }).nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mw, { headers: { 'user-agent': 'Nikto/2.1' } }).nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mw, { headers: { 'x-evil': '1' } }).nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mw, {
        method: 'GET',
        headers: { 'user-agent': 'Mozilla/5.0', 'x-forwarded-for': '8.8.8.8' },
      }).nextCalled,
      true,
    );
  });

  it('exports earlyBlockProbes as a ready-to-use middleware and path helpers', () => {
    assert.equal(runMiddleware(earlyBlockProbes, { originalUrl: '/.git' }).nextCalled, false);
    assert.equal(runMiddleware(earlyBlockProbes, { originalUrl: '/ok' }).nextCalled, true);
    assert.equal(hasPathTraversal('/a/../b'), true);
    assert.equal(extractPathname('/a/b?x=1#y'), '/a/b');
  });

  it('works with Node http.IncomingMessage and http.ServerResponse', () => {
    const mw = earlyBlock();

    const makeHttpPair = (url) => {
      const socket = new PassThrough();
      const req = new http.IncomingMessage(socket);
      req.url = url;
      req.method = 'GET';
      const res = new http.ServerResponse(req);
      let rawChunks = '';
      socket.on('data', (chunk) => {
        rawChunks += chunk.toString();
      });
      res.assignSocket(socket);
      return { req, res, getRaw: () => rawChunks };
    };

    const ok = makeHttpPair('/api/ping');
    let okNext = false;
    mw(ok.req, ok.res, () => {
      okNext = true;
    });
    assert.equal(okNext, true);

    const blocked = makeHttpPair('/.env');
    let blockedNext = false;
    mw(blocked.req, blocked.res, () => {
      blockedNext = true;
    });
    assert.equal(blockedNext, false);
    assert.equal(blocked.res.statusCode, 404);
    assert.ok(blocked.getRaw().includes('{"detail":"Not Found"}'));
  });

  it('supports excludePatterns and excludeExtensions in options to remove predefined rules', () => {
    const mw = earlyBlock({
      excludePatterns: ['/actuator', '.php'],
      excludeExtensions: ['.bak'],
    });

    assert.equal(runMiddleware(mw, { originalUrl: '/actuator/health' }).nextCalled, true);
    assert.equal(runMiddleware(mw, { originalUrl: '/legacy/page.php' }).nextCalled, true);
    assert.equal(runMiddleware(mw, { originalUrl: '/file.bak' }).nextCalled, true);
    // Other predefined patterns remain blocked
    assert.equal(runMiddleware(mw, { originalUrl: '/.env' }).nextCalled, false);
  });

  it('supports chainable methods to add/remove blocked paths, allowed paths, and extensions', () => {
    const mw = earlyBlock();

    // Initially /actuator is blocked and /custom-secret is allowed
    assert.equal(runMiddleware(mw, { originalUrl: '/actuator/info' }).nextCalled, false);
    assert.equal(runMiddleware(mw, { originalUrl: '/custom-secret' }).nextCalled, true);

    // Add blocked paths & remove predefined /actuator
    mw.addBlockedPath('/custom-secret')
      .addBlockedPaths(['/internal-a', '/internal-b'])
      .removeBlockedPath('/actuator')
      .removeBlockedPaths(['/pma', '.php']);

    assert.equal(runMiddleware(mw, { originalUrl: '/custom-secret' }).nextCalled, false);
    assert.equal(runMiddleware(mw, { originalUrl: '/internal-a/x' }).nextCalled, false);
    assert.equal(runMiddleware(mw, { originalUrl: '/actuator/info' }).nextCalled, true);
    assert.equal(runMiddleware(mw, { originalUrl: '/pma' }).nextCalled, true);
    assert.equal(runMiddleware(mw, { originalUrl: '/status.php' }).nextCalled, true);

    assert.ok(mw.getBlockedPatterns().includes('/custom-secret'));
    assert.equal(mw.getBlockedPatterns().includes('/actuator'), false);

    // Add and remove allowed paths (ignores)
    mw.addAllowedPath('/.git/public-badge');
    assert.equal(runMiddleware(mw, { originalUrl: '/.git/public-badge' }).nextCalled, true);
    assert.equal(mw.getAllowedPaths().length, 1);

    mw.removeAllowedPath('/.git/public-badge');
    assert.equal(runMiddleware(mw, { originalUrl: '/.git/public-badge' }).nextCalled, false);
    assert.equal(mw.getAllowedPaths().length, 0);

    // Add and remove blocked extensions
    mw.addBlockedExtension('log').removeBlockedExtension('bak');
    assert.equal(runMiddleware(mw, { originalUrl: '/app.log' }).nextCalled, false);
    assert.equal(runMiddleware(mw, { originalUrl: '/app.bak' }).nextCalled, true);
    assert.ok(mw.getBlockedExtensions().includes('log'));
    assert.equal(mw.getBlockedExtensions().includes('bak'), false);
  });

  it('sanitizes XSS, null bytes, NoSQL operators, prototype pollution, and SQLi when enableSanitization is true', () => {
    const mw = earlyBlock({
      enableSanitization: true,
      sanitization: {
        stripSqlInjection: true,
        trimStrings: true,
      },
    });

    const payload = JSON.parse(
      '{"name":"  <script>alert(1)</script>Alice\\u0000  ","bio":"javascript:evil() <img onerror=alert(1) src=x>","filter":{"$gt":"","ok":"yes"},"__proto__":{"admin":true},"sql":"1; DROP TABLE users -- comment"}',
    );

    const { req, nextCalled } = runMiddleware(mw, {
      originalUrl: '/api/profile',
      method: 'POST',
      query: { q: '<script>x</script>hello%00', $ne: '1' },
      body: payload,
      params: { id: '42/*comment*/' },
    });

    assert.equal(nextCalled, true);
    assert.equal(req.query.q, 'hello');
    assert.equal('$ne' in req.query, false);

    assert.equal(req.body.name, 'Alice');
    assert.equal(req.body.bio, 'evil() <img  src=x>');
    assert.deepEqual(req.body.filter, { ok: 'yes' });
    assert.equal(Object.prototype.hasOwnProperty.call(req.body, '__proto__'), false);
    assert.equal(req.body.sql, '1 TABLE users');
    assert.equal(req.params.id, '42');
  });

  it('does not mutate req.body or req.query when enableSanitization is false (default)', () => {
    const mw = earlyBlock();
    const { req, nextCalled } = runMiddleware(mw, {
      originalUrl: '/api/comments',
      body: { html: '<script>alert(1)</script>' },
      query: { q: '<script>x</script>' },
    });

    assert.equal(nextCalled, true);
    assert.equal(req.body.html, '<script>alert(1)</script>');
    assert.equal(req.query.q, '<script>x</script>');
  });

  it('supports blockPrototypePollution, blockNoSqlInjection, maxUrlLength, and enableSecurityHeaders', () => {
    const mw = earlyBlock({
      blockPrototypePollution: true,
      blockNoSqlInjection: true,
      maxUrlLength: 40,
      enableSecurityHeaders: true,
    });

    const protoPayload = JSON.parse('{"__proto__":{"polluted":true}}');
    const rProto = runMiddleware(mw, {
      originalUrl: '/api/test',
      body: protoPayload,
    });
    assert.equal(rProto.nextCalled, false);
    assert.equal(rProto.res.statusCode, 404);
    assert.equal(rProto.res.headers['x-content-type-options'], 'nosniff');
    assert.equal(rProto.res.headers['x-frame-options'], 'DENY');

    const rNoSql = runMiddleware(mw, {
      originalUrl: '/api/users',
      query: { $where: '1==1' },
    });
    assert.equal(rNoSql.nextCalled, false);

    const rLong = runMiddleware(mw, {
      originalUrl: '/api/' + 'a'.repeat(50),
    });
    assert.equal(rLong.nextCalled, false);

    const rOk = runMiddleware(mw, { originalUrl: '/api/ok' });
    assert.equal(rOk.nextCalled, true);
    assert.equal(rOk.res.headers['x-content-type-options'], 'nosniff');
    assert.equal(rOk.res.headers['referrer-policy'], 'no-referrer');
  });

  it('emits structured enriched logs when enableLogging is true', () => {
    const logs = [];
    const mw = earlyBlock({
      enableLogging: true,
      enableSanitization: true,
      logAllowed: true,
      logger: (event) => logs.push(event),
    });

    runMiddleware(mw, {
      originalUrl: '/.env?probe=1',
      headers: {
        'user-agent': 'ScannerBot/1.0',
        referer: 'https://evil.example/scan',
      },
    });
    runMiddleware(mw, {
      originalUrl: '/api/items?page=2',
      headers: { 'user-agent': 'Mozilla/5.0' },
      body: { title: '<script>bad</script>clean' },
    });
    runMiddleware(mw, { originalUrl: '/api/health' });

    assert.equal(logs[0].event, 'blocked');
    assert.equal(logs[0].level, 'warn');
    assert.equal(logs[0].reason, 'probe_pattern');
    assert.equal(logs[0].blockedBy, 'probePattern:/.env');
    assert.equal(logs[0].url, '/.env?probe=1');
    assert.equal(logs[0].path, '/.env');
    assert.equal(logs[0].method, 'GET');
    assert.equal(logs[0].ip, '127.0.0.1');
    assert.equal(logs[0].userAgent, 'ScannerBot/1.0');
    assert.equal(logs[0].referer, 'https://evil.example/scan');

    assert.equal(logs[1].event, 'sanitized');
    assert.equal(logs[1].url, '/api/items?page=2');
    assert.equal(logs[1].userAgent, 'Mozilla/5.0');
    assert.deepEqual(logs[1].sanitizedTargets, ['body']);

    assert.equal(logs[2].event, 'allowed');
    assert.equal(logs[2].url, '/api/items?page=2');
    assert.equal(logs[3].event, 'allowed');
    assert.equal(logs[3].url, '/api/health');
  });

  it('temporarily blocks an IP after exceeding maxStrikes within windowSeconds and unblocks after blockDurationSeconds', () => {
    let nowMs = 1_000_000;
    const events = [];
    const mw = earlyBlock({
      enableAdaptiveBlocking: true,
      adaptiveBlocking: {
        maxStrikes: 2,
        windowSeconds: 60,
        blockDurationSeconds: 120,
        now: () => nowMs,
      },
      onBlock: (_req, _res, ctx) => events.push(ctx),
    });

    const attackerIp = '203.0.113.10';

    // 1st and 2nd strikes: blocked with 404, but not yet banned
    assert.equal(
      runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: attackerIp } }).res.statusCode,
      404,
    );
    assert.equal(
      runMiddleware(mw, { originalUrl: '/.git', socket: { remoteAddress: attackerIp } }).res.statusCode,
      404,
    );
    assert.equal(mw.getStrikeInfo(attackerIp).strikes, 2);
    assert.equal(mw.getStrikeInfo(attackerIp).isBlocked, false);
    // Legitimate request still passes before exceeding maxStrikes
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/health', socket: { remoteAddress: attackerIp } }).nextCalled,
      true,
    );

    // 3rd strike (> maxStrikes=2) triggers temporary ban
    assert.equal(
      runMiddleware(mw, { originalUrl: '/wp-admin', socket: { remoteAddress: attackerIp } }).res.statusCode,
      404,
    );
    assert.equal(mw.getStrikeInfo(attackerIp).isBlocked, true);

    // Now even legitimate requests from attackerIp are blocked with 429
    const bannedRes = runMiddleware(mw, {
      originalUrl: '/api/health',
      socket: { remoteAddress: attackerIp },
    });
    assert.equal(bannedRes.nextCalled, false);
    assert.equal(bannedRes.res.statusCode, 429);
    assert.deepEqual(bannedRes.res.body, { detail: 'Too Many Requests' });
    assert.equal(events.at(-1).reason, 'rate_limited');

    // Different IP is unaffected
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/health', socket: { remoteAddress: '203.0.113.11' } }).nextCalled,
      true,
    );

    // Advance clock past blockDurationSeconds (120s) -> ban expires
    nowMs += 120_000;
    assert.equal(mw.getStrikeInfo(attackerIp).isBlocked, false);
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/health', socket: { remoteAddress: attackerIp } }).nextCalled,
      true,
    );
  });

  it('expires old strikes outside windowSeconds and supports exemptIps, unblockIp, clearStrikes, and maxTrackedIps', () => {
    let nowMs = 2_000_000;
    const mw = earlyBlock({
      enableAdaptiveBlocking: true,
      adaptiveBlocking: {
        maxStrikes: 2,
        windowSeconds: 30,
        blockDurationSeconds: 60,
        exemptIps: ['127.0.0.1'],
        now: () => nowMs,
      },
    });

    // 2 strikes at t=0
    runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: '198.51.100.5' } });
    runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: '198.51.100.5' } });

    // Advance 31s -> old strikes expire, so another strike does NOT trigger ban
    nowMs += 31_000;
    runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: '198.51.100.5' } });
    assert.equal(mw.getStrikeInfo('198.51.100.5').isBlocked, false);
    assert.equal(mw.getStrikeInfo('198.51.100.5').strikes, 1);

    // Exempt IP never accumulates strikes or gets banned
    for (let i = 0; i < 5; i++) {
      runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: '127.0.0.1' } });
    }
    assert.equal(mw.getStrikeInfo('127.0.0.1').isBlocked, false);
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/ok', socket: { remoteAddress: '127.0.0.1' } }).nextCalled,
      true,
    );

    // Manual unblockIp and clearStrikes
    runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: '198.51.100.5' } });
    runMiddleware(mw, { originalUrl: '/.env', socket: { remoteAddress: '198.51.100.5' } });
    assert.equal(mw.getStrikeInfo('198.51.100.5').isBlocked, true);
    mw.unblockIp('198.51.100.5');
    assert.equal(mw.getStrikeInfo('198.51.100.5').isBlocked, false);

    // Bounded maxTrackedIps eviction
    const tracker = new StrikeTracker({ maxStrikes: 1, maxTrackedIps: 2, now: () => nowMs });
    tracker.recordStrike('1.1.1.1');
    tracker.recordStrike('2.2.2.2');
    tracker.recordStrike('3.3.3.3'); // evicts 1.1.1.1
    assert.equal(tracker.getInfo('1.1.1.1').strikes, 0);
    assert.equal(tracker.getInfo('2.2.2.2').strikes, 1);
    assert.equal(tracker.getInfo('3.3.3.3').strikes, 1);
    mw.clearStrikes();
  });

  it('supports dryRun: true (report-only mode) without blocking requests', () => {
    const logs = [];
    const hookEvents = [];
    const mw = earlyBlock({
      dryRun: true,
      enableLogging: true,
      logger: (event) => logs.push(event),
      onBlock: (_req, _res, ctx) => hookEvents.push(ctx),
    });

    const probe = runMiddleware(mw, { originalUrl: '/.env' });
    assert.equal(probe.nextCalled, true);
    assert.equal(probe.res.ended, false);

    const traversal = runMiddleware(mw, { originalUrl: '/../../etc/passwd' });
    assert.equal(traversal.nextCalled, true);
    assert.equal(traversal.res.ended, false);

    assert.equal(hookEvents.length, 2);
    assert.equal(hookEvents[0].dryRun, true);
    assert.equal(hookEvents[0].reason, 'probe_pattern');
    assert.equal(hookEvents[1].dryRun, true);
    assert.equal(hookEvents[1].reason, 'path_traversal');

    assert.equal(logs.length, 2);
    assert.equal(logs[0].dryRun, true);
    assert.equal(logs[0].blockedBy, 'probePattern:/.env');
  });

  it('normalizes IPv6-mapped IPv4 (::ffff:) and whitespace in blockedIps, allowedIps, and adaptiveBlocking', () => {
    assert.equal(normalizeIp('  ::ffff:82.158.198.218  '), '82.158.198.218');
    assert.equal(normalizeIp('::FFFF:10.0.0.1'), '10.0.0.1');

    const mwBlocked = earlyBlock({
      blockedIps: ['82.158.198.218'],
    });
    assert.equal(
      runMiddleware(mwBlocked, {
        originalUrl: '/api/health',
        socket: { remoteAddress: '::ffff:82.158.198.218' },
      }).nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mwBlocked, {
        originalUrl: '/api/health',
        ip: '  ::FFFF:82.158.198.218  ',
      }).nextCalled,
      false,
    );

    const mwAllowed = earlyBlock({
      allowedIps: ['::ffff:10.0.0.1'],
    });
    assert.equal(
      runMiddleware(mwAllowed, {
        originalUrl: '/api/health',
        ip: ' 10.0.0.1 ',
      }).nextCalled,
      true,
    );

    const mwAdaptive = earlyBlock({
      enableAdaptiveBlocking: true,
      adaptiveBlocking: { maxStrikes: 1, windowSeconds: 60, blockDurationSeconds: 60 },
    });
    runMiddleware(mwAdaptive, {
      originalUrl: '/.env',
      socket: { remoteAddress: '::ffff:203.0.113.50' },
    });
    runMiddleware(mwAdaptive, {
      originalUrl: '/.git',
      ip: '203.0.113.50',
    });
    assert.equal(mwAdaptive.getStrikeInfo('::ffff:203.0.113.50').isBlocked, true);
    assert.equal(mwAdaptive.getStrikeInfo('203.0.113.50').isBlocked, true);
    assert.equal(
      runMiddleware(mwAdaptive, {
        originalUrl: '/api/ok',
        socket: { remoteAddress: '203.0.113.50' },
      }).res.statusCode,
      429,
    );
  });

  it('supports blockUserAgent addon, chainable UA methods, enableScannerUserAgentBlock, and blockEmptyUserAgent', () => {
    // Standalone addon: blocks all requests matching the specified User-Agent(s)
    const uaGuard = blockUserAgent(['BadBot', /evil-crawler/i], { statusCode: 403 });
    assert.equal(
      runMiddleware(uaGuard, {
        originalUrl: '/api/health',
        headers: { 'user-agent': 'MyBadBot/2.0' },
      }).res.statusCode,
      403,
    );
    assert.equal(
      runMiddleware(uaGuard, {
        originalUrl: '/api/health',
        headers: { 'user-agent': 'Evil-Crawler/1.0' },
      }).nextCalled,
      false,
    );
    // Does not block /.env since blockUserAgent only enforces User-Agent rules
    assert.equal(
      runMiddleware(uaGuard, {
        originalUrl: '/.env',
        headers: { 'user-agent': 'Mozilla/5.0' },
      }).nextCalled,
      true,
    );

    // Chainable methods + enableScannerUserAgentBlock + blockEmptyUserAgent
    const mw = earlyBlock({
      enableScannerUserAgentBlock: true,
      blockEmptyUserAgent: true,
    });

    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/ok', headers: {} }).nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/ok', headers: { 'user-agent': 'nuclei - Open-source' } }).nextCalled,
      false,
    );

    mw.addBlockedUserAgent('CustomScraper').addBlockedUserAgents([/headless/i]);
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/ok', headers: { 'user-agent': 'CustomScraper/1.0' } }).nextCalled,
      false,
    );
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/ok', headers: { 'user-agent': 'HeadlessChrome' } }).nextCalled,
      false,
    );

    mw.removeBlockedUserAgent('CustomScraper');
    assert.equal(
      runMiddleware(mw, { originalUrl: '/api/ok', headers: { 'user-agent': 'CustomScraper/1.0' } }).nextCalled,
      true,
    );
    assert.ok(mw.getBlockedUserAgents().length > 0);
  });

  it('enforces requireAuthHeader, (A && B) || C requiredHeaders, rawHeaders fallback, and headerExcludePaths', () => {
    // 1. requireAuthHeader + rawHeaders fallback + headerExcludePaths
    const authMw = earlyBlock({
      requireAuthHeader: true,
      headerExcludePaths: ['/health'],
    });

    const missing = runMiddleware(authMw, { originalUrl: '/api/private', headers: {} });
    assert.equal(missing.nextCalled, false);
    assert.equal(missing.res.statusCode, 401);
    assert.deepEqual(missing.res.body, { detail: 'Unauthorized' });

    // Empty Authorization header is rejected
    assert.equal(
      runMiddleware(authMw, {
        originalUrl: '/api/private',
        headers: { authorization: '   ' },
      }).nextCalled,
      false,
    );

    // Excluded path passes without Authorization
    assert.equal(
      runMiddleware(authMw, { originalUrl: '/health', headers: {} }).nextCalled,
      true,
    );

    // rawHeaders fallback works even if headers map is empty
    assert.equal(
      runMiddleware(authMw, {
        originalUrl: '/api/private',
        headers: {},
        rawHeaders: ['Authorization', 'Bearer secret-token'],
      }).nextCalled,
      true,
    );

    // 2. (A && B) || C via requiredHeaders / requireHeaders addon
    const headerGuard = requireHeaders({
      anyOf: [['x-client-id', 'x-signature'], 'authorization'],
    });

    // Neither (A && B) nor C -> blocked 401
    assert.equal(
      runMiddleware(headerGuard, { originalUrl: '/api/data', headers: {} }).res.statusCode,
      401,
    );
    // Only A (missing B and C) -> blocked 401
    assert.equal(
      runMiddleware(headerGuard, {
        originalUrl: '/api/data',
        headers: { 'x-client-id': 'abc' },
      }).nextCalled,
      false,
    );
    // A && B -> allowed
    assert.equal(
      runMiddleware(headerGuard, {
        originalUrl: '/api/data',
        headers: { 'x-client-id': 'abc', 'x-signature': 'sig123' },
      }).nextCalled,
      true,
    );
    // C alone -> allowed
    assert.equal(
      runMiddleware(headerGuard, {
        originalUrl: '/api/data',
        headers: { authorization: 'Bearer tok' },
      }).nextCalled,
      true,
    );
  });
});
