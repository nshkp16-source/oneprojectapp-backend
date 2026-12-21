const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_WINDOW_MS = 5 * 60 * 1000;
const MAX_TRACKED_KEYS = 10_000;

function retryAfterSeconds(lockedUntil, now) {
  return Math.max(1, Math.ceil((lockedUntil - now) / 1000));
}

export function createLoginLockout(options = {}) {
  const maxAttempts = Number.isSafeInteger(options.maxAttempts) && options.maxAttempts > 0
    ? options.maxAttempts
    : DEFAULT_MAX_ATTEMPTS;
  const windowMs = Number.isSafeInteger(options.windowMs) && options.windowMs > 0
    ? options.windowMs
    : DEFAULT_WINDOW_MS;
  const now = options.now || Date.now;
  const attemptsByKey = new Map();

  const cleanup = () => {
    const currentTime = now();
    for (const [key, state] of attemptsByKey) {
      const expiry = state.lockedUntil || state.windowStartedAt + windowMs;
      if (expiry <= currentTime) attemptsByKey.delete(key);
    }
  };
  const cleanupTimer = setInterval(cleanup, windowMs);
  cleanupTimer.unref?.();

  function browserKey(req) {
    const browserId = req.get?.('x-login-browser-id') || req.headers?.['x-login-browser-id'];
    if (typeof browserId === 'string' && /^[a-zA-Z0-9-]{16,80}$/.test(browserId)) {
      return `browser:${browserId}`;
    }
    const address = req.ip || req.socket?.remoteAddress || 'unknown';
    const userAgent = req.get?.('user-agent') || req.headers?.['user-agent'] || '';
    return `client:${address}:${userAgent}`;
  }

  function accountKey(req) {
    const body = req.body || {};
    const role = body.role || (req.path === '/client/login' ? 'Client' : '');
    const email = body.company_email || body.email || '';
    if (!role || !email) return null;
    return `${browserKey(req)}:account:${String(role).trim().toLowerCase()}:${String(email).trim().toLowerCase()}`;
  }

  function keysFor(req) {
    const browser = browserKey(req);
    const account = accountKey(req);
    return account ? [browser, account] : [browser];
  }

  function lockoutResponse(res, lockedUntil, currentTime) {
    const retry = retryAfterSeconds(lockedUntil, currentTime);
    res.set('Retry-After', String(retry));
    return res.status(429).json({
      error: 'Too many failed login attempts.',
      retryAfterSeconds: retry,
    });
  }

  return {
    middleware(req, res, next) {
      const currentTime = now();
      for (const key of keysFor(req)) {
        const state = attemptsByKey.get(key);
        if (state?.lockedUntil > currentTime) {
          return lockoutResponse(res, state.lockedUntil, currentTime);
        }
        if (state && (state.lockedUntil || state.windowStartedAt + windowMs) <= currentTime) {
          attemptsByKey.delete(key);
        }
      }
      next();
    },

    recordFailure(req, res, scope = 'account') {
      const key = scope === 'browser' ? browserKey(req) : accountKey(req) || browserKey(req);
      const currentTime = now();
      let state = attemptsByKey.get(key);

      if (state?.lockedUntil > currentTime) {
        return lockoutResponse(res, state.lockedUntil, currentTime);
      }
      if (!state || state.lockedUntil || currentTime - state.windowStartedAt >= windowMs) {
        if (attemptsByKey.size >= MAX_TRACKED_KEYS) cleanup();
        if (attemptsByKey.size >= MAX_TRACKED_KEYS) {
          const oldestKey = attemptsByKey.keys().next().value;
          if (oldestKey !== undefined) attemptsByKey.delete(oldestKey);
        }
        state = { attempts: 0, windowStartedAt: currentTime };
      }

      state.attempts += 1;
      if (state.attempts >= maxAttempts) {
        state.lockedUntil = currentTime + windowMs;
        attemptsByKey.set(key, state);
        return lockoutResponse(res, state.lockedUntil, currentTime);
      }
      attemptsByKey.set(key, state);
      return null;
    },

    recordSuccess(req) {
      for (const key of keysFor(req)) attemptsByKey.delete(key);
    },

    close() {
      clearInterval(cleanupTimer);
    },
  };
}
