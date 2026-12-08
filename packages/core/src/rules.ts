import { isIPv6 } from "node:net";
import type { Rule } from "./types.js";

export function luhn(s: string): boolean {
  const d = s.replace(/[\s-]/g, "");
  if (!/^\d{13,19}$/.test(d)) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  return sum % 10 === 0;
}

const ID_PROVINCES = new Set([
  11, 12, 13, 14, 15, 16, 17, 18, 19,
  21,
  31, 32, 33, 34, 35, 36,
  51, 52, 53,
  61, 62, 63, 64, 65,
  71, 72, 73, 74, 75, 76,
  81, 82,
  91, 92, 93, 94, 95, 96,
]);
const DAYS_IN_MONTH = [0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** NIK: 16 digits, real Kemendagri province code, valid day (+40 for female) & month, non-zero serial. */
export function validNik(s: string): boolean {
  if (!/^\d{16}$/.test(s)) return false;
  const prov = Number(s.slice(0, 2));
  const kab = Number(s.slice(2, 4));
  const kec = Number(s.slice(4, 6));
  let day = Number(s.slice(6, 8));
  const month = Number(s.slice(8, 10));
  const serial = Number(s.slice(12, 16));
  if (day > 40) day -= 40;
  const maxDay = DAYS_IN_MONTH[month] ?? 0;
  return ID_PROVINCES.has(prov) && kab >= 1 && kec >= 1 && month >= 1 && month <= 12 && day >= 1 && day <= maxDay && serial >= 1;
}

const IBAN_COUNTRIES = new Set([
  "AD", "AE", "AL", "AT", "AZ", "BA", "BE", "BG", "BH", "BR", "BY", "CH", "CR", "CY", "CZ",
  "DE", "DK", "DO", "EE", "EG", "ES", "FI", "FO", "FR", "GB", "GE", "GI", "GL", "GR", "GT",
  "HR", "HU", "IE", "IL", "IQ", "IS", "IT", "JO", "KW", "KZ", "LB", "LC", "LI", "LT", "LU",
  "LV", "MC", "MD", "ME", "MK", "MR", "MT", "MU", "NL", "NO", "PK", "PL", "PS", "PT", "QA",
  "RO", "RS", "SA", "SC", "SE", "SI", "SK", "SM", "ST", "SV", "TL", "TN", "TR", "UA", "VA",
  "VG", "XK",
]);

/** ISO 13616 IBAN validation with MOD-97 checksum. */
export function validIban(s: string): boolean {
  const clean = s.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  if (!IBAN_COUNTRIES.has(clean.slice(0, 2))) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let digits = "";
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    digits += code >= 65 && code <= 90 ? String(code - 55) : rearranged[i];
  }
  return BigInt(digits) % 97n === 1n;
}

function validIpv4(s: string): boolean {
  return s.split(".").every((p) => Number(p) <= 255 && String(Number(p)) === p);
}

/** Calculate Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = s.length;
  for (const n of counts.values()) {
    const p = n / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PLACEHOLDER_RE =
  /^(?:<[^>]+>|\[[^\]]+\]|\*+|x+|your[_-].*|changeme|example.*|sample.*|dummy.*|todo.*|null|none|undefined|true|false)$/i;
const NON_SECRET_KEY_PREFIX =
  /(?:^|[_.-])(?:public|primary|foreign|cache|sort|partition|routing|schema|translation|i18n|locale|label|storage|bucket|object|file|path|url|host|port|region|version|commit|sha256|sha512|integrity|etag|csrf|page|next|cursor)[_-]?(?:key|token|secret)?$/i;

/** Validate that a candidate string looks like a high-entropy random credential rather than prose, UUID, path, or identifier. */
export function isHighEntropySecret(candidate: string): boolean {
  if (candidate.length < 20 || candidate.length > 256) return false;
  if (PLACEHOLDER_RE.test(candidate) || UUID_RE.test(candidate)) return false;
  if (/^sha(?:1|256|384|512)-/i.test(candidate)) return false;
  if (/:\/\/|^\/[A-Za-z0-9._/-]+$|^[A-Za-z]:\\|\.(?:js|ts|tsx|jsx|json|yaml|yml|md|pem|crt|sql|sh|py|html|css)$/i.test(candidate)) {
    return false;
  }
  // Reject pure lowercase/uppercase words or pure camelCase/PascalCase code identifiers without digits/symbols.
  if (/^[a-z_-]+$/.test(candidate) || /^[A-Z_-]+$/.test(candidate)) return false;
  if (/^[A-Za-z]+$/.test(candidate)) return false;

  const h = shannonEntropy(candidate);
  if (/^[0-9a-fA-F]{32,128}$/.test(candidate)) {
    return /\d/.test(candidate) && /[a-fA-F]/.test(candidate) && h >= 3.25;
  }

  const hasLower = /[a-z]/.test(candidate);
  const hasUpper = /[A-Z]/.test(candidate);
  const hasDigit = /\d/.test(candidate);
  const hasSym = /[+/=_-]/.test(candidate);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSym);
  if (!hasDigit && classes < 3) return false;
  return h >= 3.85;
}

export const PII_RULES: Rule[] = [
  {
    id: "pii.email", category: "pii", label: "EMAIL", severity: "medium", profiles: ["intl", "id", "us", "eu"],
    pattern: /(?:(?<=mailto:)|(?<![:/A-Za-z0-9._%+-]))[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g,
  },
  {
    id: "pii.phone.id", category: "pii", label: "PHONE", severity: "medium", profiles: ["id"],
    pattern: /(?<![\d])(?:\+62|62|0)8[1-9]\d{7,10}(?!\d)/g,
  },
  {
    id: "pii.phone.intl", category: "pii", label: "PHONE", severity: "medium", profiles: ["intl", "us", "eu"],
    pattern: /(?<![\w+])\+1[2-9]\d{9}(?!\d)|(?<![\w+])\+(?:[2-57-9]\d|6[013-9])\d{6,12}(?!\d)/g,
  },
  {
    id: "pii.nik", category: "pii", label: "NIK", severity: "high", profiles: ["id"],
    pattern: /(?<!\d)\d{16}(?!\d)/g, validate: validNik,
  },
  {
    id: "pii.npwp", category: "pii", label: "NPWP", severity: "high", profiles: ["id"],
    pattern: /(?<!\d)\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\d)/g,
  },
  {
    id: "pii.iban", category: "pii", label: "IBAN", severity: "high", profiles: ["eu"],
    pattern: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g, validate: validIban,
  },
  {
    id: "pii.card", category: "pii", label: "CARD", severity: "critical", profiles: ["intl", "id", "us", "eu"],
    pattern: /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g, validate: luhn,
  },
  {
    id: "pii.ipv4", category: "pii", label: "IP", severity: "low", profiles: ["intl", "id", "us", "eu"],
    pattern: /(?<![A-Za-z\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g, validate: validIpv4,
  },
  {
    id: "pii.ipv6", category: "pii", label: "IP", severity: "low", profiles: ["intl", "id", "us", "eu"],
    pattern: /(?<![:\w])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![:\w])/g,
    validate: isIPv6,
  },
  {
    id: "pii.ssn.us", category: "pii", label: "SSN", severity: "high", profiles: ["us"],
    pattern: /(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/g,
  },
];

export const SECRET_RULES: Rule[] = [
  { id: "secret.aws.access", category: "secret", label: "AWS_ACCESS_KEY", severity: "critical",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "secret.github.pat", category: "secret", label: "GITHUB_TOKEN", severity: "critical",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b/g },
  { id: "secret.gitlab.pat", category: "secret", label: "GITLAB_TOKEN", severity: "critical",
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: "secret.slack", category: "secret", label: "SLACK_TOKEN", severity: "high",
    pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: "secret.stripe", category: "secret", label: "STRIPE_KEY", severity: "critical",
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g },
  { id: "secret.openai", category: "secret", label: "API_KEY", severity: "critical",
    pattern: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: "secret.google.api", category: "secret", label: "GOOGLE_API_KEY", severity: "high",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "secret.jwt", category: "secret", label: "JWT", severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { id: "secret.private_key", category: "secret", label: "PRIVATE_KEY", severity: "critical",
    pattern: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: "secret.bearer", category: "secret", label: "BEARER_TOKEN", severity: "high",
    pattern: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})/gd, group: 1 },
  { id: "secret.db_url", category: "secret", label: "DB_CREDENTIAL", severity: "critical",
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:/@]+:([^\s@]+)@/gd, group: 1 },
  {
    id: "secret.entropy",
    category: "secret",
    label: "HIGH_ENTROPY_SECRET",
    severity: "high",
    pattern:
      /\b([A-Za-z0-9_.-]{0,48}(?:secret|token|api[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|service[_-]?role[_-]?key|webhook[_-]?key|master[_-]?key|auth[_-]?key|access[_-]?key|passphrase)|X-API-Key|Authorization)\b["']?\s*(?:[:=]\s*(?:Bearer\s+|Token\s+|ApiKey\s+)?|\s+(?:Token|ApiKey)\s+)["']?([A-Za-z0-9+/=_-]{20,256})/gid,
    group: 2,
    validate: isHighEntropySecret,
  },
  {
    id: "secret.assignment",
    category: "secret",
    label: "PASSWORD",
    severity: "high",
    pattern:
      /\b([A-Za-z0-9_.-]{0,48}?(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bot[_-]?token))\b["']?\s*[:=]\s*["']?([^\s"',;]{6,})/gid,
    group: 2,
    validate: (m) =>
      !PLACEHOLDER_RE.test(m) &&
      !UUID_RE.test(m) &&
      !/^\/[A-Za-z0-9._/-]+$|^[A-Za-z]:\\|\.(?:js|ts|tsx|jsx|json|yaml|yml|md|pem|crt|key|sql|sh|py|html|css)$/i.test(m),
  },
];

export { NON_SECRET_KEY_PREFIX };
