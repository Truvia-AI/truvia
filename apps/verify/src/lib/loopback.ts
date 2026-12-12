/**
 * Hosts where plain http is acceptable (architecture §9): the parsed WHATWG URL hostname
 * must be exactly one of these. IPv6 hostnames keep their brackets after parsing.
 */
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname);
}
