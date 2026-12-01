export function createRequestLimiters(rateLimit, options = {}) {
  const positiveInteger = (value, fallback) =>
    Number.isSafeInteger(value) && value > 0 ? value : fallback;
  const apiWindowMs = positiveInteger(options.apiWindowMs, 60 * 1000);
  const authWindowMs = positiveInteger(options.authWindowMs, 15 * 60 * 1000);
  const apiMax = positiveInteger(options.apiMax, 600);
  const authMax = positiveInteger(options.authMax, 20);
  const loginWindowMs = positiveInteger(options.loginWindowMs, 5 * 60 * 1000);
  const loginMax = positiveInteger(options.loginMax, 5);

  const createLimiter = (windowMs, limit, message, extra = {}) => rateLimit({
    windowMs,
    limit,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: message },
    ...extra,
  });

  const loginLimiter = createLimiter(
    loginWindowMs,
    loginMax,
    'Too many failed login attempts.',
    {
      skipSuccessfulRequests: true,
      handler: (req, res) => {
        const resetAt = req.rateLimit?.resetTime;
        const retryAfterSeconds = resetAt instanceof Date
          ? Math.max(1, Math.ceil((resetAt.getTime() - Date.now()) / 1000))
          : Math.ceil(loginWindowMs / 1000);
        res.set('Retry-After', String(retryAfterSeconds));
        res.status(429).json({ error: 'Too many failed login attempts.', retryAfterSeconds });
      },
    }
  );

  return {
    apiLimiter: createLimiter(apiWindowMs, apiMax, 'Too many requests. Please try again shortly.'),
    loginLimiter,
    authLimiter: createLimiter(
      authWindowMs,
      authMax,
      'Too many sign-in or verification attempts. Please try again later.',
      { skipSuccessfulRequests: true }
    ),
  };
}
