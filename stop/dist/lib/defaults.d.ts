/**
 * defaults.ts — Built-in security rule data shipped with the action.
 *
 * These constants replace the old .txt files (network_hosts.txt, process_rules.txt, etc.)
 * that were read at runtime by the bash composite action. By embedding them as typed
 * constants we get compile-time safety, easier maintenance, and no filesystem dependency.
 *
 * Each constant is used by rules.ts when the corresponding "enable_default_*" input is true.
 * User-supplied extras (from action inputs) are appended after these defaults.
 */
/** Hostnames allowed by default for outbound connections (package registries, GitHub, CDNs). */
export declare const DEFAULT_NETWORK_HOSTS: string[];
/** RFC 1918 private ranges — always included when default network rules are on. */
export declare const DEFAULT_NETWORK_IPS: string[];
/** A network profile restricts a specific process to only connect to its expected hosts. */
export interface NetworkProfile {
    process: string;
    allowed_hosts: string[];
}
/**
 * Default per-process network profiles.
 * When active, npm/node may only reach npm registries, pip/python may only reach PyPI.
 * This prevents supply-chain attacks where a compromised package phones home to an
 * unexpected domain.
 */
export declare const DEFAULT_NETWORK_PROFILES: NetworkProfile[];
/** A blocked chain defines a process that should be denied when spawned by certain ancestors. */
export interface BlockedChain {
    process: string;
    ancestors: string[];
}
/**
 * Default blocked process chains.
 *
 * Matching semantics (see kntrl `internal/handlers/tracer/events_process.go`
 * `isAncestryBlocked`): the leaf process name must equal `process`, AND every
 * entry in `ancestors` must appear somewhere in the actual ancestry chain
 * (order-independent set inclusion).
 *
 * Reality of the npm process tree: when `npm install` runs a postinstall hook,
 * the actual ancestry of the leaf is
 *   `node(npm-cli) → sh -c "node postinstall.js" → node(postinstall) → sh -c "<cmd>" → <leaf>`
 * — `npm` itself never appears as a `comm` because the npm CLI is a Node script.
 * Rules below therefore use `node` + `sh` to catch the real-world exfil chain,
 * and retain the legacy `npm`-only entries as a defense-in-depth alias for
 * configurations where `npm` shows up via a wrapper script.
 */
export declare const DEFAULT_BLOCKED_CHAINS: BlockedChain[];
/** Executables blocked unconditionally regardless of ancestry (dangerous tools). */
export declare const DEFAULT_BLOCKED_EXECUTABLES: string[];
/** Explicit DNS endpoints for Azure-backed Ubuntu runners and public resolvers.
 * These grant only TCP/UDP port 53 in the socket-scoped kntrl agent.
 * Never populate this list implicitly from runner-controlled resolv.conf.
 */
export declare const DEFAULT_DNS_SERVERS: string[];
/** File paths monitored for reads (credential files, auth configs, cloud secrets). */
export declare const DEFAULT_FILE_MONITORED_PATHS: string[];
/** File paths protected from writes (system security files that should never be modified). */
export declare const DEFAULT_FILE_PROTECTED_PATHS: string[];
/** Environment variables monitored for access (secrets, tokens, credentials). */
export declare const DEFAULT_FILE_ENV_VARS: string[];
