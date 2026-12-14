import type { TFunction } from "i18next";

export type PasswordPolicy = {
  min_length: number;
  require_uppercase: boolean;
  require_lowercase: boolean;
  require_digit: boolean;
  require_symbol: boolean;
};

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  min_length: 10,
  require_uppercase: false,
  require_lowercase: false,
  require_digit: false,
  require_symbol: false,
};

export type PasswordPolicyCheck = {
  id: string;
  label: string;
  ok: boolean;
};

export function normalizePasswordPolicy(
  policy?: Partial<PasswordPolicy> | null,
): PasswordPolicy {
  const min = Number(policy?.min_length ?? DEFAULT_PASSWORD_POLICY.min_length);
  return {
    min_length: Number.isFinite(min) ? Math.min(128, Math.max(8, Math.floor(min))) : 10,
    require_uppercase: Boolean(policy?.require_uppercase),
    require_lowercase: Boolean(policy?.require_lowercase),
    require_digit: Boolean(policy?.require_digit),
    require_symbol: Boolean(policy?.require_symbol),
  };
}

export function passwordPolicyChecks(
  password: string,
  policy: PasswordPolicy,
  t: TFunction<"tenantManager">,
): PasswordPolicyCheck[] {
  const chars = Array.from(password);
  const checks: PasswordPolicyCheck[] = [
    {
      id: "length",
      label: t("passwordPolicy.minLength", { count: policy.min_length }),
      ok: chars.length >= policy.min_length,
    },
  ];
  if (policy.require_uppercase) {
    checks.push({
      id: "upper",
      label: t("passwordPolicy.uppercase"),
      ok: chars.some((c) => c >= "A" && c <= "Z"),
    });
  }
  if (policy.require_lowercase) {
    checks.push({
      id: "lower",
      label: t("passwordPolicy.lowercase"),
      ok: chars.some((c) => c >= "a" && c <= "z"),
    });
  }
  if (policy.require_digit) {
    checks.push({
      id: "digit",
      label: t("passwordPolicy.digit"),
      ok: chars.some((c) => c >= "0" && c <= "9"),
    });
  }
  if (policy.require_symbol) {
    checks.push({
      id: "symbol",
      label: t("passwordPolicy.symbol"),
      ok: chars.some((c) => !/[A-Za-z0-9\s]/.test(c)),
    });
  }
  return checks;
}

export function passwordMeetsPolicy(
  password: string,
  policy: PasswordPolicy,
  t: TFunction<"tenantManager">,
): boolean {
  return passwordPolicyChecks(password, policy, t).every((c) => c.ok);
}

export function passwordPolicySummary(
  policy: PasswordPolicy,
  t: TFunction<"tenantManager">,
): string {
  const parts = [t("passwordPolicy.summaryMin", { count: policy.min_length })];
  if (policy.require_uppercase) parts.push(t("passwordPolicy.summaryUpper"));
  if (policy.require_lowercase) parts.push(t("passwordPolicy.summaryLower"));
  if (policy.require_digit) parts.push(t("passwordPolicy.summaryDigit"));
  if (policy.require_symbol) parts.push(t("passwordPolicy.summarySymbol"));
  return parts.join(", ");
}
