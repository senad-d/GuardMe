const MAX_OPEN_LISTINGS = 256;
const openListings = new Set<string>();

export function markEnvironmentListing(toolCallId: string): void {
  if (openListings.size >= MAX_OPEN_LISTINGS) {
    const [oldest] = openListings;
    if (oldest !== undefined) openListings.delete(oldest);
  }
  openListings.add(toolCallId);
}

export function takeEnvironmentListing(toolCallId: unknown): boolean {
  return typeof toolCallId === "string" && openListings.delete(toolCallId);
}
