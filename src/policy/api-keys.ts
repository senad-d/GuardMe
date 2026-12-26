// Each service documents the start of its keys, so that a scanner can find them.
const KEY_FORMS: readonly (readonly [name: string, form: string])[] = [
  ["github-token", "gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"],
  ["gitlab-token", String.raw`gl(?:pat|ptt|rt|dt|cbt)-[\w-]{20,}`],
  ["npm-token", "npm_[A-Za-z0-9]{20,}"],
  ["pypi-token", String.raw`pypi-AgE[\w-]{40,}`],
  ["docker-token", String.raw`dckr_(?:pat|oat)_[\w-]{20,}`],
  ["slack-token", String.raw`xox[abeoprs]-[\w-]{20,}|xapp-[\w-]{20,}|hooks\.slack\.com/(?:services|workflows)/[\w/-]{20,}`],
  ["stripe-key", "[sr]k_live_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9+/]{24,}"],
  ["google-key", String.raw`AIza[\w-]{30,}|GOCSPX-[\w-]{20,}`],
  ["anthropic-key", String.raw`sk-ant-[\w-]{20,}`],
  ["openai-key", String.raw`sk-(?!ant-)[\w-]{20,}`],
  ["huggingface-token", "hf_[A-Za-z0-9]{30,}"],
  ["sendgrid-key", String.raw`SG\.[\w-]{16,}\.[\w-]{16,}`],
  ["digitalocean-token", "do[opr]_v1_[a-f0-9]{40,}"],
  ["shopify-token", "shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"],
  ["vault-token", String.raw`hv[sb]\.[\w-]{24,}`],
];
// A line break or a tab of a JSON text and an encoded character of an address end in a letter or digit too.
const KEY_ALTERNATIVES = KEY_FORMS.map(([, form]) => `(${form})`).join("|");
const KEY = new RegExp(String.raw`(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]|%[0-9A-Fa-f]{2}))(?:${KEY_ALTERNATIVES})`, "gu");
const PLACEHOLDER = /123456|abcdef|x{4}|0{6}|your|example|sample|placeholder|redacted|changeme|\bhidden\b/iu;
const MIN_DISTINCT = 10;

export interface ApiKeyText {
  readonly text: string;
  readonly names: readonly string[];
}

export function hideApiKeys(text: string): ApiKeyText {
  const names = new Set<string>();
  const shown = text.replace(KEY, (key: string, ...found: unknown[]) => {
    const name = KEY_FORMS[found.indexOf(key)]?.[0];
    if (name === undefined || !isRealKey(name, key)) return key;
    names.add(name);
    return `[hidden by GuardMe: ${name}]`;
  });
  return { text: shown, names: [...names] };
}

// `sk-` starts names of styles and packages too, and other services give out such a key as one hex number.
function isRealKey(name: string, key: string): boolean {
  if (PLACEHOLDER.test(key) || new Set(key).size < MIN_DISTINCT) return false;
  const isMixed = /[a-z]/u.test(key) && /[A-Z]/u.test(key);
  if (name === "openai-key") return (isMixed && /\d/u.test(key)) || /[a-f\d]{32}/u.test(key);
  return isMixed || /\d/u.test(key);
}
