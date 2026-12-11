import { createHash } from "node:crypto";

export const TYPES_SCHEMA_VERSION = 5;
export const DECLARATION_DIRECTORY = "declarations";
export const REQUIRED_FILE_PATHS = ["index.d.ts", "lib/helpers/grants.d.ts", "oidc-provider-tests.ts"];

export function isDeclarationTreePath(path) {
    return typeof path === "string" && /^declarations\/(?:[\w-]+\/)*[\w-]+(?:\.[\w-]+)*\.d\.ts$/.test(path);
}

export function isArtifactPath(path) {
    return REQUIRED_FILE_PATHS.includes(path) || isDeclarationTreePath(path);
}

export function declarationContentHash(files) {
    const entries = Object.keys(files).sort().map((path) => [path, files[path]]);
    return createHash("sha256").update(JSON.stringify({ files: Object.fromEntries(entries) })).digest("hex");
}
