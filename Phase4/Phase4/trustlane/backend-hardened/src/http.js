// Shared HTTP helpers for the hardened build.
//
// FIX-AVAIL (carried over since Phase 1): on Express 4 an async handler that rejects is NOT passed to the
// error middleware - the rejection is unhandled and Node 20+ terminates the whole process. A single
// GET /jobs/abc (Postgres error 22P02 on the integer cast) was enough to take the API down for everyone.
// Every async handler in backend-hardened/src/routes is now wrapped with asyncHandler(), and every
// numeric route parameter is validated by validateIdParam() before any SQL runs.

// An error that carries a safe HTTP status and a client-safe message.
class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.expose = status < 500;
  }
}
const httpError = (status, message) => new HttpError(status, message);

// FIX-AVAIL: forwards any rejection/throw from an async handler to next(err) so the error middleware
// answers the request and the process stays up.
const asyncHandler = (fn) => function wrapped(req, res, next) {
  Promise.resolve(fn(req, res, next)).catch(next);
};

// FIX-AVAIL: route ids are SERIAL (int4) columns. Accept only canonical positive integers that fit in
// int4; anything else (abc, 1.5, -1, 0x10, 1e3, 99999999999) gets 400 before reaching Postgres.
const INT4_MAX = 2147483647;
function parsePositiveInt(value) {
  if (typeof value === 'number') value = String(value);
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,9}$/.test(value)) return null;
  const n = Number(value);
  return n <= INT4_MAX ? n : null;
}
function validateIdParam(req, res, next, value, name) {
  const n = parsePositiveInt(value);
  if (n === null) return res.status(400).json({ error: `invalid ${name}: must be a positive integer` });
  req.params[name] = String(n);
  next();
}
// Registers the validator for every named param a router uses.
function validateIds(router, ...names) {
  for (const name of names) router.param(name, validateIdParam);
}

module.exports = { HttpError, httpError, asyncHandler, parsePositiveInt, validateIds, INT4_MAX };
