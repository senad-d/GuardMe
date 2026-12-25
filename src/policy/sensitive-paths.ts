const ENV_TEMPLATE_SUFFIXES = new Set(["example", "sample", "template", "dist"]);
const SOURCE_FILE_NAME = /\.(?:[cm]?[jt]s|[jt]sx)$/u;

export function hasGlobWildcard(segment: string): boolean {
  return segment.includes("*") || segment.includes("?") || segment.includes("[") || segment.includes("]");
}

export function isProtectedEnvFileSegment(segment: string): boolean {
  const lower = segment.toLowerCase();
  if (lower === ".env") {
    return true;
  }
  if (!lower.startsWith(".env")) {
    return false;
  }
  if (hasGlobWildcard(lower)) {
    return true;
  }
  if (!lower.startsWith(".env.") || SOURCE_FILE_NAME.test(lower)) {
    return false;
  }
  return !ENV_TEMPLATE_SUFFIXES.has(lower.slice(lower.lastIndexOf(".") + 1));
}

export function isEnvTemplateFileSegment(segment: string): boolean {
  const lower = segment.toLowerCase();
  return lower.startsWith(".env.") && !hasGlobWildcard(lower) && ENV_TEMPLATE_SUFFIXES.has(lower.slice(lower.lastIndexOf(".") + 1));
}

export function containsCredentialKeyword(value: string): boolean {
  const lower = value.toLowerCase();
  const judged = SOURCE_FILE_NAME.test(lower) ? lower.slice(0, lower.replaceAll("\\", "/").lastIndexOf("/") + 1) : lower;
  return /(?:credential|secret|token)s?(?![a-z0-9])/u.test(judged);
}
