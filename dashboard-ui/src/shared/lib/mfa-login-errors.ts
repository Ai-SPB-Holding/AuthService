/** Stable `error` values from `POST /auth/login/mfa` (see `UnauthorizedWithReason` on backend). */
const MFA_LOGIN_ERROR_MESSAGES: Record<string, string> = {
  mfa_step_up_invalid:
    "Sign-in session is invalid. Enter your email and password again, then enter a new authenticator code.",
  mfa_step_up_expired_or_used:
    "This sign-in step expired or was already used. Sign in with your password again, then enter one fresh code.",
  mfa_totp_invalid:
    "Invalid authenticator code. Open the entry you added when enabling 2FA (same email/issuer) and try again.",
  mfa_step_up_unavailable:
    "Sign-in verification is temporarily unavailable (server cache). Try again in a moment or contact the administrator to check Redis.",
};

export function mfaLoginErrorMessage(backendError: string | undefined): string | undefined {
  if (!backendError) {
    return undefined;
  }
  return MFA_LOGIN_ERROR_MESSAGES[backendError] ?? undefined;
}
