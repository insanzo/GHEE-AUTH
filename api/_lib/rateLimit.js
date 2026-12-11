const buckets = new Map();

export function checkRateLimit(key, maxRequests = 60, windowMs = 60_000) {
  const now = Date.now();
  let entry = buckets.get(key);
  if (!entry || now > entry.resetAt) {
    entry = { count: 1, resetAt: now + windowMs };
    buckets.set(key, entry);
    return { allowed: true, remaining: maxRequests - 1 };
  }
  entry.count += 1;
  if (buckets.size > 5000) {
    for (const [k, v] of buckets.entries()) {
      if (now > v.resetAt) buckets.delete(k);
    }
  }
  return {
    allowed: entry.count <= maxRequests,
    remaining: Math.max(0, maxRequests - entry.count),
    retryAfterSec: Math.ceil((entry.resetAt - now) / 1000),
  };
}
