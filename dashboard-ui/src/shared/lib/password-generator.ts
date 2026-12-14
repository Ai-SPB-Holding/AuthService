export type PasswordStrength = "simple" | "medium" | "strong";

const LOWER = "abcdefghjkmnpqrstuvwxyz";
const UPPER = "ABCDEFGHJKMNPQRSTUVWXYZ";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%&*-_+=?";

function pick(chars: string, count: number): string {
  let out = "";
  const arr = new Uint32Array(count);
  crypto.getRandomValues(arr);
  for (let i = 0; i < count; i += 1) {
    out += chars[arr[i]! % chars.length];
  }
  return out;
}

function shuffle(value: string): string {
  const arr = value.split("");
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j]!, arr[i]!];
  }
  return arr.join("");
}

/** Client-side password generator for tenant manager invites (min 10 chars for Auth API). */
export function generatePassword(strength: PasswordStrength): string {
  if (strength === "simple") {
    return shuffle(pick(LOWER + DIGITS, 12));
  }
  if (strength === "medium") {
    return shuffle(
      pick(LOWER, 4) + pick(UPPER, 3) + pick(DIGITS, 4) + pick(SYMBOLS, 2),
    );
  }
  return shuffle(
    pick(LOWER, 5) + pick(UPPER, 4) + pick(DIGITS, 5) + pick(SYMBOLS, 4),
  );
}
