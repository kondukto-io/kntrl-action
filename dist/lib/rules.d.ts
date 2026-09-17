/**
 * rules.ts — Generate the kntrl rules directory from action inputs.
 *
 * This module replaces ~180 lines of bash (echo/cat + python JSON→YAML) from the
 * old composite action. It builds a typed JavaScript object representing the full
 * rules.yaml structure, then serializes it using the `yaml` library.
 *
 * The generated rules directory contains:
 *   - rules.yaml          — Main policy file consumed by the kntrl agent
 *   - supply_chain.rego   — OPA Rego rules for advanced supply-chain protection (optional)
 *   - <custom>.rego       — User-provided Rego files (optional)
 *
 * DNS is always explicit, including an empty list when disabled. Other rule
 * sections are included when defaults or user inputs enable them.
 */
import { ActionInputs } from "./inputs";
interface RulesObject {
    version: string;
    mode: string;
    rules: {
        network?: {
            allowed_hosts?: string[];
            allowed_ips?: string[];
            allow_local_ranges?: boolean;
            allow_github_meta?: boolean;
            allow_metadata?: boolean;
            profiles?: Array<{
                process: string;
                allowed_hosts: string[];
            }>;
        };
        process?: {
            enabled: boolean;
            blocked_chains?: Array<{
                process: string;
                ancestors: string[];
            }>;
            blocked_executables?: string[];
        };
        dns?: {
            allowed_servers: string[];
        };
        file?: {
            enabled: boolean;
            monitored_paths?: string[];
            protected_paths?: string[];
            monitored_env_vars?: string[];
        };
    };
    webhooks: never[];
}
/**
 * Build the /tmp/kntrl-rules directory with rules.yaml and optional Rego files.
 * Returns the directory path to pass to the kntrl daemon's --rules-dir flag.
 */
export declare function buildRulesDir(inputs: ActionInputs): string;
/**
 * Construct the rules.yaml object by merging defaults with user overrides.
 * DNS is always explicit so disabling defaults also disables agent fallback.
 */
export declare function buildRulesObject(inputs: ActionInputs): RulesObject;
export {};
