#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import {
    DECLARATION_DIRECTORY,
    declarationContentHash,
    isArtifactPath,
    isDeclarationTreePath,
    REQUIRED_FILE_PATHS,
    TYPES_SCHEMA_VERSION,
} from "./declaration-files.mjs";

const STATUS_SCHEMA_VERSION = 1;
const PROVENANCE_PATTERN = /^\/\/ oidc-provider types artifact .*; schema \d+; sha256 [a-f0-9]{64}\n?/m;

function fail(message) {
    console.error(`update-types: ${message}`);
    process.exit(1);
}

function usage() {
    return "usage: node update-types.mjs --package-dir <absolute-path> [--check | --status] (--artifact <path> | <provider-checkout>)";
}

function parseArguments(argv) {
    let mode = "update";
    let artifactPath;
    let packageDirectory;
    const positional = [];

    for (let index = 0; index < argv.length; index += 1) {
        const argument = argv[index];
        if (argument === "--check" || argument === "--status") {
            if (mode !== "update") fail("--check and --status cannot be combined");
            mode = argument.slice(2);
        } else if (argument === "--package-dir") {
            if (packageDirectory !== undefined) fail("--package-dir may only be specified once");
            packageDirectory = argv[index + 1];
            if (!packageDirectory || !isAbsolute(packageDirectory)) fail("--package-dir requires an absolute path");
            index += 1;
        } else if (argument === "--artifact") {
            if (artifactPath !== undefined) fail("--artifact may only be specified once");
            artifactPath = argv[index + 1];
            if (!artifactPath || artifactPath.startsWith("-")) fail("--artifact requires a path");
            index += 1;
        } else if (argument.startsWith("-")) {
            fail(`unknown option ${JSON.stringify(argument)}`);
        } else {
            positional.push(argument);
        }
    }

    if ((artifactPath === undefined && positional.length !== 1) || (artifactPath !== undefined && positional.length)) {
        fail(usage());
    }

    if (packageDirectory === undefined) fail("--package-dir is required");

    return {
        artifactPath: artifactPath === undefined ? undefined : resolve(artifactPath),
        mode,
        packageDirectory,
        providerDirectory: artifactPath === undefined ? resolve(positional[0]) : undefined,
    };
}

function readJson(path, label) {
    try {
        return JSON.parse(readFileSync(path, "utf8"));
    } catch (error) {
        fail(`could not read ${label} at ${path}: ${error.message}`);
    }
}

function versionLine(version, label) {
    if (typeof version !== "string") {
        fail(`${label} has an invalid version: ${JSON.stringify(version)}`);
    }
    const match = /^(\d+)\.(\d+)(?:\.|$)/.exec(version);
    if (!match) {
        fail(`${label} has an invalid version: ${JSON.stringify(version)}`);
    }
    return { major: Number(match[1]), minor: Number(match[2]) };
}

function compareVersionLines(left, right) {
    return left.major - right.major || left.minor - right.minor;
}

function targetTypesVersion(providerLine) {
    return `${providerLine.major}.${providerLine.minor}.9999`;
}

function exactKeys(value, expected, label) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
        fail(`${label} must be an object`);
    }

    const actual = Object.keys(value).sort();
    const sortedExpected = [...expected].sort();
    if (actual.length !== sortedExpected.length || actual.some((key, index) => key !== sortedExpected[index])) {
        fail(`${label} must have exactly these keys: ${sortedExpected.join(", ")}`);
    }
}

function declarationText(value, label) {
    if (typeof value !== "string" || !value.trim()) {
        fail(`${label} must be a non-empty string`);
    }
    if (value.includes("\r")) {
        fail(`${label} must use LF line endings`);
    }
    return value;
}

function dprintExecutable(repositoryDirectory) {
    const directory = resolve(repositoryDirectory, "node_modules", "dprint");
    const packageMetadata = readJson(resolve(directory, "package.json"), "dprint package.json");
    const declared = typeof packageMetadata.bin === "string" ? packageMetadata.bin : packageMetadata.bin?.dprint;
    if (typeof declared !== "string" || !declared) {
        fail("dprint package.json must declare a dprint executable");
    }

    const executable = resolve(directory, declared);
    const relativeExecutable = relative(directory, executable);
    if (
        !relativeExecutable
        || isAbsolute(relativeExecutable)
        || relativeExecutable === ".."
        || relativeExecutable.startsWith(`..${sep}`)
    ) {
        fail("dprint package.json declares an invalid executable path");
    }
    return executable;
}

function validateArtifact(payload, expectedProviderVersion) {
    exactKeys(
        payload,
        ["schemaVersion", "providerVersion", "hash", "files"],
        "provider types artifact",
    );
    if (payload.schemaVersion !== TYPES_SCHEMA_VERSION) {
        fail(`unsupported provider types schema version ${JSON.stringify(payload.schemaVersion)}`);
    }
    versionLine(payload.providerVersion, "provider types artifact");
    if (expectedProviderVersion !== undefined && payload.providerVersion !== expectedProviderVersion) {
        fail(
            `provider types artifact is for ${
                JSON.stringify(payload.providerVersion)
            }, expected ${expectedProviderVersion}`,
        );
    }
    if (typeof payload.hash !== "string" || !/^[a-f0-9]{64}$/.test(payload.hash)) {
        fail("provider types artifact hash must be a lowercase hexadecimal SHA-256 digest");
    }

    const { files } = payload;
    if (!files || typeof files !== "object" || Array.isArray(files)) fail("provider types files must be an object");
    for (const path of REQUIRED_FILE_PATHS) {
        if (!Object.hasOwn(files, path)) fail(`provider types files are missing ${path}`);
    }
    const paths = Object.keys(files);
    if (new Set(paths.map((path) => path.toLowerCase())).size !== paths.length) {
        fail("provider types files contain paths that differ only by case");
    }
    for (const path of paths) {
        if (!isArtifactPath(path)) fail(`unmanaged provider types file: ${path}`);
        declarationText(files[path], `provider types files.${path}`);
    }

    const actualHash = declarationContentHash(files);
    if (actualHash !== payload.hash) {
        fail(`provider types artifact hash mismatch: expected ${payload.hash}, calculated ${actualHash}`);
    }

    return payload;
}

function artifactMetadata(payload) {
    return `// oidc-provider types artifact ${
        JSON.stringify(payload.providerVersion)
    }; schema ${payload.schemaVersion}; sha256 ${payload.hash}`;
}

function formatOutputs(current, candidate, packageDirectory) {
    const repositoryDirectory = resolve(packageDirectory, "..", "..");
    const executable = dprintExecutable(repositoryDirectory);
    const directory = mkdtempSync(join(tmpdir(), "oidc-provider-dprint-"));
    try {
        function writeInputs(label, inputs) {
            return new Map([...inputs].map(([path, source]) => {
                const target = join(directory, label, path);
                mkdirSync(dirname(target), { recursive: true });
                writeFileSync(target, path === "index.d.ts" ? source.replace(PROVENANCE_PATTERN, "") : source);
                return [path, target];
            }));
        }

        const currentFiles = writeInputs("current", current);
        const candidateFiles = writeInputs("candidate", candidate);
        const result = spawnSync(process.execPath, [
            executable, "fmt", "--stdin-files", "--incremental=false", "--config-discovery=false", "--no-gitignore",
            "--config", resolve(repositoryDirectory, ".dprint.jsonc"),
        ], {
            cwd: directory,
            encoding: "utf8",
            input: `${[...currentFiles.values(), ...candidateFiles.values()].join("\n")}\n`,
            maxBuffer: 16 * 1024 * 1024,
        });
        if (result.error) throw result.error;
        if (result.status !== 0) throw new Error(result.stderr.trim() || `dprint exited with status ${result.status}`);

        return [currentFiles, candidateFiles].map((files) => (
            new Map([...files].map(([path, target]) => [path, readFileSync(target, "utf8")]))
        ));
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
}

function generateArtifact(providerDirectory) {
    const result = spawnSync(process.execPath, ["docs/update-configuration.js", "--types-json"], {
        cwd: providerDirectory,
        encoding: "utf8",
        maxBuffer: 16 * 1024 * 1024,
    });
    if (result.error) {
        fail(`could not run the provider types generator: ${result.error.message}`);
    }
    if (result.status !== 0) {
        if (result.stderr) process.stderr.write(result.stderr);
        fail(`provider types generator exited with status ${result.status}`);
    }

    try {
        return JSON.parse(result.stdout);
    } catch (error) {
        fail(`provider types generator returned invalid JSON: ${error.message}`);
    }
}

function renderedHash(outputs) {
    return createHash("sha256").update(JSON.stringify(Object.fromEntries(outputs))).digest("hex");
}

function safeOutput(packageDirectory, path) {
    if (path !== "package.json" && !isArtifactPath(path)) fail(`unmanaged output path: ${path}`);
    const target = resolve(packageDirectory, path);
    for (let current = target; current !== packageDirectory; current = dirname(current)) {
        const entry = lstatSync(current, { throwIfNoEntry: false });
        if (!entry) continue;
        if (entry.isSymbolicLink()) fail(`managed output must not contain a symbolic link: ${path}`);
        if (current === target ? !entry.isFile() : !entry.isDirectory()) fail(`invalid managed output: ${path}`);
    }
    return target;
}

function readManagedFiles(packageDirectory, paths) {
    const tree = resolve(packageDirectory, DECLARATION_DIRECTORY);
    const directory = lstatSync(tree, { throwIfNoEntry: false });
    if (directory?.isSymbolicLink()) fail(`managed output must not contain a symbolic link: ${DECLARATION_DIRECTORY}`);
    if (directory && !directory.isDirectory()) fail(`invalid managed directory: ${DECLARATION_DIRECTORY}`);
    const currentPaths = new Set(paths);
    if (directory) {
        for (const entry of readdirSync(tree, { recursive: true, withFileTypes: true })) {
            const path = relative(packageDirectory, join(entry.parentPath, entry.name)).split(sep).join("/");
            if (entry.isSymbolicLink()) fail(`managed output must not contain a symbolic link: ${path}`);
            if (isDeclarationTreePath(path)) currentPaths.add(path);
        }
    }
    if (new Set([...currentPaths].map((path) => path.toLowerCase())).size !== currentPaths.size) {
        fail("managed outputs contain paths that differ only by case");
    }
    const files = new Map();
    for (const path of [...currentPaths].sort()) {
        const target = safeOutput(packageDirectory, path);
        try {
            files.set(path, readFileSync(target, "utf8"));
        } catch (error) {
            if (error.code !== "ENOENT") throw error;
        }
    }
    return files;
}

const parsed = parseArguments(process.argv.slice(2));
const { artifactPath, mode, providerDirectory } = parsed;
const packageDirectory = realpathSync(parsed.packageDirectory);
const packagePath = safeOutput(packageDirectory, "package.json");
const typesPackage = readJson(packagePath, "@types package.json");

if (typesPackage.name !== "@types/oidc-provider") {
    fail(`expected @types/oidc-provider, found ${JSON.stringify(typesPackage.name)}`);
}

let artifactPayload;
let expectedProviderVersion;
if (artifactPath === undefined) {
    const providerPackage = readJson(resolve(providerDirectory, "package.json"), "provider package.json");
    if (providerPackage.name !== "oidc-provider") {
        fail(`expected oidc-provider, found ${JSON.stringify(providerPackage.name)}`);
    }
    expectedProviderVersion = providerPackage.version;
    artifactPayload = generateArtifact(providerDirectory);
} else {
    artifactPayload = readJson(artifactPath, "provider types artifact");
}
const artifact = validateArtifact(artifactPayload, expectedProviderVersion);

const typesLine = versionLine(typesPackage.version, "@types/oidc-provider");
const providerLine = versionLine(artifact.providerVersion, "oidc-provider");
const lineComparison = compareVersionLines(providerLine, typesLine);
if (mode === "check" && lineComparison !== 0) {
    fail(
        `version mismatch: @types/oidc-provider is ${typesLine.major}.${typesLine.minor}.x but oidc-provider is ${providerLine.major}.${providerLine.minor}.x`,
    );
}

const candidateOutputs = new Map(Object.keys(artifact.files).sort().map((path) => [path, artifact.files[path]]));
const currentOutputs = readManagedFiles(packageDirectory, candidateOutputs.keys());
let currentRendered;
let candidateRendered;
try {
    [currentRendered, candidateRendered] = formatOutputs(currentOutputs, candidateOutputs, packageDirectory);
} catch (error) {
    fail(`could not format declarations with DefinitelyTyped's dprint: ${error.message}`);
}
const managedPaths = [...new Set([...candidateOutputs.keys(), ...currentOutputs.keys()])].sort();
const renderedChanges = managedPaths.filter((path) => currentRendered.get(path) !== candidateRendered.get(path));
const reasons = [];
if (renderedChanges.some((path) => path.endsWith(".d.ts"))) reasons.push("declarations");
if (renderedChanges.includes("oidc-provider-tests.ts")) reasons.push("tests");
if (providerLine.major > typesLine.major) reasons.push("major-version");

const olderTrackedLine = lineComparison < 0;
const updateRequired = !olderTrackedLine && reasons.length > 0;
const warning = olderTrackedLine
    ? `oidc-provider ${artifact.providerVersion} is older than the tracked @types/oidc-provider ${typesLine.major}.${typesLine.minor}.x line; skipping`
    : undefined;

const outputs = new Map(candidateRendered);
outputs.set("index.d.ts", `${artifactMetadata(artifact)}\n${candidateRendered.get("index.d.ts")}`);
outputs.set("oidc-provider-tests.ts", candidateOutputs.get("oidc-provider-tests.ts"));
const changed = managedPaths.filter((path) => currentOutputs.get(path) !== outputs.get(path));
const candidateVersion = targetTypesVersion(providerLine);
if (updateRequired && typesPackage.version !== candidateVersion) {
    outputs.set("package.json", `${JSON.stringify({ ...typesPackage, version: candidateVersion }, null, 4)}\n`);
    changed.push("package.json");
}

if (mode === "status") {
    const status = {
        schemaVersion: STATUS_SCHEMA_VERSION,
        updateRequired,
        reasons: updateRequired ? reasons : [],
        providerVersion: artifact.providerVersion,
        typesVersion: typesPackage.version,
        currentHash: renderedHash(currentRendered),
        candidateHash: renderedHash(candidateRendered),
        changedFiles: updateRequired ? changed : [],
    };
    if (warning !== undefined) status.warning = warning;
    process.stdout.write(`${JSON.stringify(status)}\n`);
} else if (olderTrackedLine) {
    console.warn(`update-types: ${warning}`);
} else {
    if (mode === "update" && !updateRequired) {
        console.log("No declaration update is required for this oidc-provider release.");
        process.exit(0);
    }

    if (!changed.length) {
        console.log("oidc-provider declaration mirrors are up to date.");
    } else if (mode === "check") {
        fail(`declaration mirrors are not up to date: ${changed.join(", ")}`);
    } else {
        const targets = changed.map((path) => [path, safeOutput(packageDirectory, path)]);
        for (const [path, target] of targets) {
            if (outputs.has(path)) {
                mkdirSync(dirname(target), { recursive: true });
                writeFileSync(target, outputs.get(path));
            } else {
                rmSync(target);
            }
        }
        console.log(`Updated oidc-provider declaration mirrors: ${changed.join(", ")}.`);
    }
}
