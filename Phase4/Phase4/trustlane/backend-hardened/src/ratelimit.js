const rateLimit = require('express-rate-limit');
// FIX-V14: per-IP throttling on the sensitive routes the Phase 2 findings log called out.
// Limits are configurable via env so a staging/QA run can relax them without changing the
// production default (8/15min for login), matching standard real-world testing practice.
const limiter = (windowMs, envName, dflt, error) => rateLimit({
  windowMs, max: Number(process.env[envName] || dflt), standardHeaders: true, legacyHeaders: false, message: { error }
});
const loginLimiter = limiter(15 * 60 * 1000, 'LOGIN_RATE_MAX', 8, 'too many login attempts, try again later');
const forgotLimiter = limiter(60 * 60 * 1000, 'FORGOT_RATE_MAX', 5, 'too many reset requests, try again later');
// FIX-V14: the token-consuming /auth/reset endpoint was not throttled in Phase 3.
const resetLimiter = limiter(15 * 60 * 1000, 'RESET_RATE_MAX', 10, 'too many password reset attempts, try again later');
// Registration runs bcrypt on every call (FIX-V02), so it is throttled to stop it being used as a CPU sink.
const registerLimiter = limiter(60 * 60 * 1000, 'REGISTER_RATE_MAX', 20, 'too many registrations, try again later');
const withdrawLimiter = limiter(60 * 60 * 1000, 'WITHDRAW_RATE_MAX', 10, 'too many withdrawal requests, try again later');
module.exports = { loginLimiter, forgotLimiter, resetLimiter, registerLimiter, withdrawLimiter };
