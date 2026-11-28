// utils/otp_lock.js
export const OTP_EXPIRY_MS = 10 * 60 * 1000        // 10 min OTP life
export const OTP_MAX_ATTEMPTS = 3                  // wrong tries before lock
export const OTP_RESEND_COOLDOWN_MS = 60 * 1000    // 1 min between resends

// Escalating lock durations (ms). After last level, repeat last.
export const LOCK_DURATIONS_MS = [
  1 * 60 * 1000,       // level 1 → 1 min
  5 * 60 * 1000,       // level 2 → 5 min
  10 * 60 * 1000,      // level 3 → 10 min
  30 * 60 * 1000,      // level 4 → 30 min
  24 * 60 * 60 * 1000  // level 5 → 24 h (max cap)
]

export function getLockDuration(level) {
  const idx = Math.min(level, LOCK_DURATIONS_MS.length - 1)
  return LOCK_DURATIONS_MS[level === 0 ? 0 : idx - 1] ?? LOCK_DURATIONS_MS[0]
}

export function generateOtp() {
  return String(Math.floor(100000 + Math.random() * 900000)) // 6 digits
}