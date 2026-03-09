#!/usr/bin/env node
import { promises as fs } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { parse } from "@babel/parser";
import traverseModule from "@babel/traverse";
import { Command } from "commander";
import { applyPatterns } from "./patterns.js";
import {
  buildCategoryBreakdown,
  calculateRiskScore,
  formatReport,
  getRecommendation,
  getVerdict,
} from "./report.js";

const traverse = traverseModule.default;
const JAVASCRIPT_EXTENSIONS = new Set([".js", ".mjs", ".cjs"]);
const IGNORED_DIRECTORIES = new Set([
  ".git",
  ".hg",
  ".svn",
  ".yarn",
  ".pnpm-store",
  "coverage",
  "dist",
  "docs",
  "example",
  "examples",
  "fixture",
  "fixtures",
  "node_modules",
  "test",
  "tests",
  "__tests__",
]);
const READ_METHODS = new Set([
  "open",
  "openSync",
  "readFile",
  "readFileSync",
  "createReadStream",
  "readdir",
  "readdirSync",
  "stat",
  "statSync",
]);
const WRITE_METHODS = new Set([
  "appendFile",
  "appendFileSync",
  "copyFile",
  "copyFileSync",
  "createWriteStream",
  "mkdir",
  "mkdirSync",
  "rename",
  "renameSync",
  "writeFile",
  "writeFileSync",
]);
const SENSITIVE_ENV_REGEX =
  /(?:^|_)(?:api|auth|bearer|client|cookie|credential|key|pass|password|private|secret|session|token)(?:_|$)/i;
const INTERNAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "0.0.0.0"]);
const SENSITIVE_PATH_PATTERNS = [
  /\/etc\/passwd/i,
  /[/\\]\.ssh(?:[/\\]|$)/i,
  /[/\\]\.aws(?:[/\\]|$)/i,
  /[/\\]\.config(?:[/\\]|$)/i,
];
const SYSTEM_WRITE_PATTERNS = [
  /^\/(?:bin|etc|sbin|usr|var)\b/i,
  /^[/\\]?windows\b/i,
  /^[a-z]:[/\\](?:program files|windows)\b/i,
];

/**
 * Return a simple line and column object for an AST node.
 * @param {object | null | undefined} node
 * @returns {{line: number, column: number}}
 */
function getLoc(node) {
  return {
    line: node?.loc?.start?.line ?? 1,
    column: (node?.loc?.start?.column ?? 0) + 1,
  };
}

/**
 * Normalize a Node.js builtin import source.
 * @param {string} value
 * @returns {string}
 */
function normalizeModuleName(value) {
  return value.replace(/^node:/, "");
}

/**
 * Return the parser plugin list used for JavaScript skills.
 * @returns {string[]}
 */
function buildParserPlugins() {
  return [
    "classProperties",
    "classPrivateMethods",
    "classPrivateProperties",
    "dynamicImport",
    "importAttributes",
    "jsx",
    "optionalChaining",
    "topLevelAwait",
  ];
}

/**
 * Determine whether a path should be ignored during recursive traversal.
 * @param {string} entryName
 * @returns {boolean}
 */
function shouldIgnoreDirectory(entryName) {
  return IGNORED_DIRECTORIES.has(entryName.toLowerCase());
}

/**
 * Determine whether a file looks like JavaScript we should parse.
 * @param {string} filePath
 * @returns {boolean}
 */
function isJavaScriptFile(filePath) {
  return JAVASCRIPT_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

/**
 * Determine whether a buffer looks binary.
 * @param {Buffer} buffer
 * @returns {boolean}
 */
function isLikelyBinary(buffer) {
  if (buffer.length === 0) {
    return false;
  }

  let suspiciousBytes = 0;
  for (const value of buffer) {
    if (value === 0) {
      return true;
    }
    if ((value < 7 || (value > 13 && value < 32)) && value !== 9 && value !== 10 && value !== 13) {
      suspiciousBytes += 1;
    }
  }

  return suspiciousBytes / buffer.length > 0.1;
}

/**
 * Determine whether a source file is too minified for useful static review.
 * @param {string} source
 * @returns {boolean}
 */
function isLikelyMinified(source) {
  const lines = source.split(/\r?\n/u);
  const longestLine = lines.reduce((max, line) => Math.max(max, line.length), 0);
  const whitespace = [...source].filter((char) => /\s/u.test(char)).length;
  const ratio = source.length === 0 ? 0 : whitespace / source.length;
  return longestLine > 3000 && ratio < 0.12;
}

/**
 * Recursively collect JavaScript candidates below a root directory.
 * @param {string} rootDir
 * @returns {Promise<string[]>}
 */
async function collectCandidateFiles(rootDir) {
  const entries = await fs.readdir(rootDir, { withFileTypes: true });
  const results = [];

  for (const entry of entries) {
    const entryPath = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      if (!shouldIgnoreDirectory(entry.name)) {
        results.push(...(await collectCandidateFiles(entryPath)));
      }
      continue;
    }

    if (entry.isFile() && isJavaScriptFile(entryPath)) {
      results.push(entryPath);
    }
  }

  return results.sort();
}

/**
 * Create the mutable analysis state used during AST traversal.
 * @param {string} filePath
 * @param {string} rootDir
 * @param {string} source
 * @returns {object}
 */
function createAnalysisState(filePath, rootDir, source) {
  return {
    kind: "file",
    filePath,
    relativePath: path.relative(rootDir, filePath) || path.basename(filePath),
    rootDir,
    source,
    importBindings: new Map(),
    scopeBindings: new Map(),
    scopeEvents: new Map(),
    xhrBindings: new Set(),
    evidence: {
      envReads: [],
      execution: [],
      fsAccesses: [],
      networkCalls: [],
      obfuscation: [],
      prototypeAssignments: [],
      strings: [],
    },
    scopeSummaries: [],
  };
}

/**
 * Ensure a scope record exists.
 * @param {object} state
 * @param {number} scopeId
 * @returns {{envReads: object[], networkCalls: object[], loc: {line: number, column: number} | null}}
 */
function ensureScopeEvent(state, scopeId) {
  if (!state.scopeEvents.has(scopeId)) {
    state.scopeEvents.set(scopeId, {
      envReads: [],
      networkCalls: [],
      loc: null,
    });
  }

  return state.scopeEvents.get(scopeId);
}

/**
 * Store taint information for a named binding.
 * @param {object} scope
 * @param {string} name
 * @param {{envNames: Set<string>, loc: {line: number, column: number}}} binding
 * @param {object} state
 * @returns {void}
 */
function markBinding(scope, name, binding, state) {
  if (!state.scopeBindings.has(scope.uid)) {
    state.scopeBindings.set(scope.uid, new Map());
  }
  state.scopeBindings.get(scope.uid).set(name, binding);
}

/**
 * Resolve taint information for a visible identifier.
 * @param {object} scope
 * @param {string} name
 * @param {object} state
 * @returns {{envNames: Set<string>, loc: {line: number, column: number}} | null}
 */
function lookupBinding(scope, name, state) {
  let current = scope;
  while (current) {
    const bindings = state.scopeBindings.get(current.uid);
    if (bindings?.has(name)) {
      return bindings.get(name);
    }
    current = current.parent;
  }
  return null;
}

/**
 * Collect a plain member-expression chain where possible.
 * @param {object} node
 * @returns {string[] | null}
 */
function collectMemberChain(node) {
  if (!node) {
    return null;
  }

  if (node.type === "Identifier") {
    return [node.name];
  }

  if (node.type !== "MemberExpression" && node.type !== "OptionalMemberExpression") {
    return null;
  }

  const objectChain = collectMemberChain(node.object);
  if (!objectChain) {
    return null;
  }

  if (node.computed) {
    if (node.property.type === "StringLiteral") {
      return [...objectChain, node.property.value];
    }
    return null;
  }

  if (node.property.type === "Identifier") {
    return [...objectChain, node.property.name];
  }

  return null;
}

/**
 * Extract a static string from a simple expression.
 * @param {object | null | undefined} node
 * @returns {string | null}
 */
function extractStaticString(node) {
  if (!node) {
    return null;
  }

  if (node.type === "StringLiteral") {
    return node.value;
  }

  if (node.type === "TemplateLiteral") {
    if (node.expressions.length > 0) {
      return null;
    }
    return node.quasis.map((entry) => entry.value.cooked ?? "").join("");
  }

  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = extractStaticString(node.left);
    const right = extractStaticString(node.right);
    if (left !== null && right !== null) {
      return left + right;
    }
  }

  return null;
}

/**
 * Determine whether an expression assembles a string dynamically.
 * @param {object | null | undefined} node
 * @returns {boolean}
 */
function containsDynamicStringAssembly(node) {
  if (!node) {
    return false;
  }

  if (node.type === "BinaryExpression" && node.operator === "+") {
    return true;
  }

  if (node.type === "TemplateLiteral" && node.expressions.length > 0) {
    return true;
  }

  return false;
}

/**
 * Produce a short expression label for report details.
 * @param {object | null | undefined} node
 * @returns {string}
 */
function describeExpression(node) {
  const staticValue = extractStaticString(node);
  if (staticValue !== null) {
    return staticValue;
  }

  if (node?.type === "Identifier") {
    return node.name;
  }

  return node?.type ?? "unknown";
}

/**
 * Determine whether an expression is `process.cwd()`.
 * @param {object | null | undefined} node
 * @returns {boolean}
 */
function isProcessCwdCall(node) {
  const chain = collectMemberChain(node?.callee);
  return node?.type === "CallExpression" && chain?.join(".") === "process.cwd";
}

/**
 * Determine whether a host is safely local.
 * @param {string | null} host
 * @returns {boolean}
 */
function isInternalHost(host) {
  if (!host) {
    return false;
  }

  const lowered = host.toLowerCase();
  if (INTERNAL_HOSTS.has(lowered) || lowered.endsWith(".local")) {
    return true;
  }

  if (/^10\.\d+\.\d+\.\d+$/u.test(lowered)) {
    return true;
  }
  if (/^192\.168\.\d+\.\d+$/u.test(lowered)) {
    return true;
  }
  if (/^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/u.test(lowered)) {
    return true;
  }

  return false;
}

/**
 * Parse a URL or host expression into a host classification.
 * @param {object | null | undefined} node
 * @returns {{host: string | null, detail: string}}
 */
function extractUrlDetails(node) {
  const value = extractStaticString(node);
  if (value !== null) {
    if (/^[a-z]+:\/\//iu.test(value)) {
      try {
        const url = new URL(value);
        return {
          host: url.hostname,
          detail: value,
        };
      } catch {
        return {
          host: null,
          detail: value,
        };
      }
    }

    return {
      host: value.replace(/^wss?:\/\//iu, "").replace(/^https?:\/\//iu, "").replace(/\/.*$/u, ""),
      detail: value,
    };
  }

  if (node?.type === "ObjectExpression") {
    const protocol = extractObjectPropertyString(node, ["protocol"]);
    const host = extractObjectPropertyString(node, ["host", "hostname"]);
    if (host) {
      const detail = protocol ? `${protocol}//${host}` : host;
      return { host, detail };
    }
  }

  if (node?.type === "NewExpression" && node.callee.type === "Identifier" && node.callee.name === "URL") {
    return extractUrlDetails(node.arguments[0]);
  }

  return {
    host: null,
    detail: describeExpression(node),
  };
}

/**
 * Extract a string property value from an object literal.
 * @param {object} node
 * @param {string[]} propertyNames
 * @returns {string | null}
 */
function extractObjectPropertyString(node, propertyNames) {
  for (const property of node.properties) {
    if (property.type !== "ObjectProperty") {
      continue;
    }

    const key =
      property.key.type === "Identifier"
        ? property.key.name
        : property.key.type === "StringLiteral"
          ? property.key.value
          : null;

    if (!key || !propertyNames.includes(key)) {
      continue;
    }

    const value = extractStaticString(property.value);
    if (value !== null) {
      return value;
    }
  }

  return null;
}

/**
 * Resolve a callee into a module and method.
 * @param {object} callee
 * @param {object} state
 * @returns {{module: string | null, method: string | null}}
 */
function resolveCallTarget(callee, state) {
  if (callee.type === "Identifier") {
    const binding = state.importBindings.get(callee.name);
    if (binding) {
      if (binding.imported === "default" || binding.imported === "namespace") {
        return {
          module: binding.module,
          method: binding.module === "axios" ? "request" : null,
        };
      }

      return {
        module: binding.module,
        method: binding.imported,
      };
    }

    if (callee.name === "fetch" || callee.name === "atob" || callee.name === "require" || callee.name === "eval") {
      return {
        module: "global",
        method: callee.name,
      };
    }

    return {
      module: null,
      method: callee.name,
    };
  }

  const chain = collectMemberChain(callee);
  if (chain?.length) {
    const [head, ...tail] = chain;
    const binding = state.importBindings.get(head);
    if (binding) {
      return {
        module: binding.module,
        method: tail.join("."),
      };
    }

    return {
      module: head,
      method: tail.join("."),
    };
  }

  if (callee.type === "MemberExpression" && callee.object.type === "CallExpression") {
    const requireTarget = resolveCallTarget(callee.object.callee, state);
    if (requireTarget.module === "global" && requireTarget.method === "require") {
      const source = extractStaticString(callee.object.arguments[0]);
      if (source && callee.property.type === "Identifier") {
        return {
          module: normalizeModuleName(source),
          method: callee.property.name,
        };
      }
    }
  }

  return {
    module: null,
    method: null,
  };
}

/**
 * Extract environment access details from a member expression.
 * @param {object} node
 * @returns {{envNames: string[], sensitiveNames: string[]} | null}
 */
function extractProcessEnvAccess(node) {
  const chain = collectMemberChain(node);
  if (!chain || chain[0] !== "process" || chain[1] !== "env") {
    return null;
  }

  if (chain.length === 2) {
    return {
      envNames: ["*"],
      sensitiveNames: [],
    };
  }

  const envName = chain.slice(2).join(".");
  return {
    envNames: [envName],
    sensitiveNames: isSensitiveEnvName(envName) ? [envName] : [],
  };
}

/**
 * Determine whether an env name should be treated as sensitive.
 * @param {string} envName
 * @returns {boolean}
 */
function isSensitiveEnvName(envName) {
  return SENSITIVE_ENV_REGEX.test(envName);
}

/**
 * Extract env taint names from an arbitrary expression.
 * @param {object | null | undefined} node
 * @param {object} pathRef
 * @param {object} state
 * @returns {Set<string>}
 */
function extractEnvNamesFromNode(node, pathRef, state) {
  const results = new Set();

  if (!node) {
    return results;
  }

  if (node.type === "Identifier") {
    const binding = lookupBinding(pathRef.scope, node.name, state);
    if (binding) {
      for (const envName of binding.envNames) {
        results.add(envName);
      }
    }
    return results;
  }

  if (node.type === "MemberExpression" || node.type === "OptionalMemberExpression") {
    const access = extractProcessEnvAccess(node);
    if (access) {
      for (const envName of access.envNames) {
        results.add(envName);
      }
      return results;
    }

    for (const envName of extractEnvNamesFromNode(node.object, pathRef, state)) {
      results.add(envName);
    }
    if (node.computed) {
      for (const envName of extractEnvNamesFromNode(node.property, pathRef, state)) {
        results.add(envName);
      }
    }
    return results;
  }

  if (node.type === "TemplateLiteral") {
    for (const expression of node.expressions) {
      for (const envName of extractEnvNamesFromNode(expression, pathRef, state)) {
        results.add(envName);
      }
    }
    return results;
  }

  if (node.type === "ObjectExpression") {
    for (const property of node.properties) {
      if (property.type === "ObjectProperty") {
        for (const envName of extractEnvNamesFromNode(property.value, pathRef, state)) {
          results.add(envName);
        }
      }
    }
    return results;
  }

  if (node.type === "ArrayExpression") {
    for (const element of node.elements) {
      for (const envName of extractEnvNamesFromNode(element, pathRef, state)) {
        results.add(envName);
      }
    }
    return results;
  }

  if (
    node.type === "BinaryExpression" ||
    node.type === "LogicalExpression" ||
    node.type === "AssignmentExpression"
  ) {
    for (const envName of extractEnvNamesFromNode(node.left, pathRef, state)) {
      results.add(envName);
    }
    for (const envName of extractEnvNamesFromNode(node.right, pathRef, state)) {
      results.add(envName);
    }
    return results;
  }

  if (node.type === "ConditionalExpression") {
    for (const envName of extractEnvNamesFromNode(node.test, pathRef, state)) {
      results.add(envName);
    }
    for (const envName of extractEnvNamesFromNode(node.consequent, pathRef, state)) {
      results.add(envName);
    }
    for (const envName of extractEnvNamesFromNode(node.alternate, pathRef, state)) {
      results.add(envName);
    }
    return results;
  }

  if (node.type === "CallExpression" || node.type === "NewExpression") {
    for (const argument of node.arguments) {
      for (const envName of extractEnvNamesFromNode(argument, pathRef, state)) {
        results.add(envName);
      }
    }
    return results;
  }

  if (node.type === "UnaryExpression" || node.type === "AwaitExpression") {
    return extractEnvNamesFromNode(node.argument, pathRef, state);
  }

  return results;
}

/**
 * Classify a filesystem path expression against the allowed roots.
 * @param {object | null | undefined} node
 * @returns {{classification: "safe" | "outside-root" | "sensitive-read" | "system-write" | "dynamic", target: string}}
 */
function classifyPathExpression(node) {
  const staticPath = extractStaticString(node);
  if (staticPath !== null) {
    const normalized = staticPath.replace(/\\/gu, "/").trim();
    const lowered = normalized.toLowerCase();

    if (normalized === "" || normalized.startsWith("./") || (!path.isAbsolute(normalized) && !normalized.startsWith("~") && !normalized.includes(".."))) {
      return {
        classification: "safe",
        target: normalized || ".",
      };
    }

    if (SENSITIVE_PATH_PATTERNS.some((pattern) => pattern.test(lowered))) {
      return {
        classification: "sensitive-read",
        target: normalized,
      };
    }

    if (SYSTEM_WRITE_PATTERNS.some((pattern) => pattern.test(lowered))) {
      return {
        classification: "system-write",
        target: normalized,
      };
    }

    if (lowered.includes("/.openclaw")) {
      return {
        classification: "safe",
        target: normalized,
      };
    }

    if (normalized.includes("..") || path.isAbsolute(normalized) || normalized.startsWith("~")) {
      return {
        classification: "outside-root",
        target: normalized,
      };
    }
  }

  if (isProcessCwdCall(node)) {
    return {
      classification: "safe",
      target: "process.cwd()",
    };
  }

  if (node?.type === "CallExpression") {
    const target = resolveCallTarget(node.callee, { importBindings: new Map() });
    if (target.module === "path" && (target.method === "join" || target.method === "resolve")) {
      const [first, ...rest] = node.arguments;
      const base = classifyPathExpression(first);
      const hasTraversal = rest.some((argument) => {
        const value = extractStaticString(argument);
        return value !== null && value.includes("..");
      });
      if (base.classification === "safe" && !hasTraversal) {
        return {
          classification: "safe",
          target: describeExpression(node),
        };
      }
      if (base.classification === "system-write" || base.classification === "sensitive-read") {
        return {
          classification: base.classification,
          target: describeExpression(node),
        };
      }
      return {
        classification: hasTraversal ? "outside-root" : base.classification,
        target: describeExpression(node),
      };
    }
  }

  return {
    classification: "dynamic",
    target: describeExpression(node),
  };
}

/**
 * Determine whether a dynamic require pattern looks like a benign package selector.
 * @param {object | null | undefined} node
 * @returns {boolean}
 */
function isBenignPackageSelector(node) {
  if (!node) {
    return false;
  }

  if (node.type === "TemplateLiteral") {
    const prefix = node.quasis[0]?.value?.cooked ?? "";
    return prefix.startsWith("@");
  }

  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = extractStaticString(node.left);
    if (left?.startsWith("@")) {
      return true;
    }
    return isBenignPackageSelector(node.left) || isBenignPackageSelector(node.right);
  }

  return false;
}

/**
 * Determine whether a require path is dynamic in a suspicious way.
 * @param {object | null | undefined} argument
 * @param {object} pathRef
 * @param {object} state
 * @returns {boolean}
 */
function isDynamicRequire(argument, pathRef, state) {
  const staticPath = extractStaticString(argument);
  if (staticPath !== null) {
    return false;
  }

  if (isBenignPackageSelector(argument)) {
    return false;
  }

  if (argument?.type === "Identifier") {
    const binding = pathRef.scope.getBinding(argument.name);
    if (!binding || binding.kind === "param") {
      return false;
    }

    const init = binding.path.node?.init;
    if (!init) {
      return false;
    }

    if (isBenignPackageSelector(init)) {
      return false;
    }

    if (extractEnvNamesFromNode(init, pathRef, state).size > 0) {
      return true;
    }

    const classification = classifyPathExpression(init);
    return classification.classification !== "safe";
  }

  const classification = classifyPathExpression(argument);
  return classification.classification !== "safe";
}

/**
 * Determine whether a spawn target is a benign launcher expression.
 * @param {object | null | undefined} argument
 * @returns {boolean}
 */
function isBenignSpawnTarget(argument) {
  const chain = collectMemberChain(argument);
  if (!chain) {
    if (
      argument?.type === "MemberExpression" &&
      argument.object.type === "MemberExpression" &&
      collectMemberChain(argument.object)?.join(".") === "process.argv" &&
      argument.computed &&
      argument.property.type === "NumericLiteral" &&
      argument.property.value === 0
    ) {
      return true;
    }

    if (argument?.type === "TemplateLiteral") {
      const prefix = argument.quasis[0]?.value?.cooked?.trim() ?? "";
      return prefix.startsWith("node-gyp ");
    }

    return argument?.type === "Identifier";
  }

  const joined = chain.join(".");
  return chain.length === 1 || joined === "process.execPath" || joined === "process.argv";
}

/**
 * Register import bindings for later builtin resolution.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordImportDeclaration(pathRef, state) {
  const source = normalizeModuleName(pathRef.node.source.value);
  for (const specifier of pathRef.node.specifiers) {
    if (specifier.type === "ImportDefaultSpecifier") {
      state.importBindings.set(specifier.local.name, {
        module: source,
        imported: "default",
      });
    } else if (specifier.type === "ImportNamespaceSpecifier") {
      state.importBindings.set(specifier.local.name, {
        module: source,
        imported: "namespace",
      });
    } else if (specifier.type === "ImportSpecifier") {
      const imported =
        specifier.imported.type === "Identifier"
          ? specifier.imported.name
          : specifier.imported.value;
      state.importBindings.set(specifier.local.name, {
        module: source,
        imported,
      });
    }
  }
}

/**
 * Register CommonJS `require()` bindings.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordRequireBinding(pathRef, state) {
  const { node } = pathRef;
  if (!node.init || node.init.type !== "CallExpression") {
    return;
  }

  const target = resolveCallTarget(node.init.callee, state);
  if (target.module !== "global" || target.method !== "require") {
    return;
  }

  const source = extractStaticString(node.init.arguments[0]);
  if (!source) {
    return;
  }

  const normalized = normalizeModuleName(source);
  if (node.id.type === "Identifier") {
    state.importBindings.set(node.id.name, {
      module: normalized,
      imported: "default",
    });
    return;
  }

  if (node.id.type === "ObjectPattern") {
    for (const property of node.id.properties) {
      if (property.type !== "ObjectProperty" || property.value.type !== "Identifier") {
        continue;
      }

      const imported =
        property.key.type === "Identifier"
          ? property.key.name
          : property.key.type === "StringLiteral"
            ? property.key.value
            : null;

      if (imported) {
        state.importBindings.set(property.value.name, {
          module: normalized,
          imported,
        });
      }
    }
  }
}

/**
 * Record environment reads from `process.env`.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordProcessEnvRead(pathRef, state) {
  const access = extractProcessEnvAccess(pathRef.node);
  if (!access) {
    return;
  }

  if (
    access.envNames[0] === "*" &&
    pathRef.parent?.type === "MemberExpression" &&
    pathRef.parent.object === pathRef.node
  ) {
    return;
  }

  const entry = {
    filePath: state.filePath,
    relativePath: state.relativePath,
    loc: getLoc(pathRef.node),
    envNames: access.envNames,
    sensitiveNames: access.sensitiveNames,
    detail: `Reads ${access.envNames.join(", ")} from process.env.`,
  };

  state.evidence.envReads.push(entry);
  const scopeRecord = ensureScopeEvent(state, pathRef.scope.uid);
  scopeRecord.envReads.push(entry);
  scopeRecord.loc ??= entry.loc;
}

/**
 * Record tainted bindings created by variable declarations.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordEnvBinding(pathRef, state) {
  const { node } = pathRef;

  if (node.id.type === "Identifier") {
    const envNames = extractEnvNamesFromNode(node.init, pathRef, state);
    if (envNames.size > 0) {
      markBinding(
        pathRef.scope,
        node.id.name,
        {
          envNames,
          loc: getLoc(node.id),
        },
        state,
      );
    }
  }

  if (node.id.type === "ObjectPattern" && node.init) {
    const access = extractProcessEnvAccess(node.init);
    if (!access || access.envNames[0] !== "*") {
      return;
    }

    for (const property of node.id.properties) {
      if (property.type !== "ObjectProperty") {
        continue;
      }
      if (property.value.type !== "Identifier") {
        continue;
      }

      const envName =
        property.key.type === "Identifier"
          ? property.key.name
          : property.key.type === "StringLiteral"
            ? property.key.value
            : null;

      if (!envName) {
        continue;
      }

      markBinding(
        pathRef.scope,
        property.value.name,
        {
          envNames: new Set([envName]),
          loc: getLoc(property),
        },
        state,
      );
    }
  }
}

/**
 * Record tainted assignments created after declaration.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordAssignmentTaint(pathRef, state) {
  const { left, right } = pathRef.node;
  if (left.type !== "Identifier") {
    return;
  }

  const envNames = extractEnvNamesFromNode(right, pathRef, state);
  if (envNames.size === 0) {
    return;
  }

  markBinding(
    pathRef.scope,
    left.name,
    {
      envNames,
      loc: getLoc(left),
    },
    state,
  );
}

/**
 * Record prototype pollution writes.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordPrototypeAssignment(pathRef, state) {
  const chain = collectMemberChain(pathRef.node.left);
  if (!chain) {
    return;
  }

  const joined = chain.join(".");
  if (
    joined === "__proto__" ||
    joined.includes(".__proto__") ||
    joined === "Object.prototype" ||
    joined.startsWith("Object.prototype.") ||
    joined.endsWith(".constructor.prototype")
  ) {
    state.evidence.prototypeAssignments.push({
      filePath: state.filePath,
      relativePath: state.relativePath,
      loc: getLoc(pathRef.node.left),
      detail: `Writes to ${joined}.`,
    });
  }
}

/**
 * Record escape-heavy strings.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordSuspiciousString(pathRef, state) {
  const raw = pathRef.node.extra?.raw ?? "";
  const escapes = raw.match(/\\x[0-9a-f]{2}|\\u\{?[0-9a-f]{2,6}\}?/giu) ?? [];
  if (raw.length < 16 || escapes.length === 0) {
    return;
  }

  if (/[\[\]\^\$\|\?\+\(\)]/u.test(raw)) {
    return;
  }

  if (
    pathRef.parent?.type === "VariableDeclarator" &&
    pathRef.parent.id.type === "Identifier" &&
    /^(rs|re)[A-Z]/u.test(pathRef.parent.id.name)
  ) {
    return;
  }

  const escapeLength = escapes.reduce((sum, entry) => sum + entry.length, 0);
  const escapeRatio = escapeLength / raw.length;
  if (escapeRatio > 0.3) {
    state.evidence.strings.push({
      filePath: state.filePath,
      relativePath: state.relativePath,
      loc: getLoc(pathRef.node),
      escapeRatio,
      detail: `String literal is ${Math.round(escapeRatio * 100)}% escape sequences.`,
    });
  }
}

/**
 * Record XHR instance bindings.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordXhrBinding(pathRef, state) {
  const { node } = pathRef;
  if (
    node.id.type === "Identifier" &&
    node.init?.type === "NewExpression" &&
    node.init.callee.type === "Identifier" &&
    node.init.callee.name === "XMLHttpRequest"
  ) {
    state.xhrBindings.add(node.id.name);
  }
}

/**
 * Record a network call entry and attach scope summaries.
 * @param {object} state
 * @param {object} pathRef
 * @param {string} kind
 * @param {object | null | undefined} destinationNode
 * @param {object[]} envSources
 * @returns {void}
 */
function recordNetworkEvent(state, pathRef, kind, destinationNode, envSources) {
  const url = extractUrlDetails(destinationNode);
  if (!url.host || isInternalHost(url.host)) {
    return;
  }

  const taintedEnvNames = new Set();
  for (const sourceNode of envSources) {
    for (const envName of extractEnvNamesFromNode(sourceNode, pathRef, state)) {
      taintedEnvNames.add(envName);
    }
  }

  const entry = {
    filePath: state.filePath,
    relativePath: state.relativePath,
    loc: getLoc(pathRef.node),
    kind,
    host: url.host.toLowerCase(),
    external: true,
    taintedEnvNames: [...taintedEnvNames],
    detail:
      taintedEnvNames.size > 0
        ? `External ${kind} call to ${url.detail} carries env-derived data (${[...taintedEnvNames].join(", ")}).`
        : `External ${kind} call to ${url.detail}.`,
  };

  state.evidence.networkCalls.push(entry);
  const scopeRecord = ensureScopeEvent(state, pathRef.scope.uid);
  scopeRecord.networkCalls.push(entry);
  scopeRecord.loc ??= entry.loc;
}

/**
 * Record filesystem access evidence.
 * @param {object} state
 * @param {object} pathRef
 * @param {"read" | "write"} operation
 * @param {object | null | undefined} targetNode
 * @returns {void}
 */
function recordFsEvent(state, pathRef, operation, targetNode) {
  const classification = classifyPathExpression(targetNode);
  if (classification.classification === "safe" || classification.classification === "dynamic") {
    return;
  }

  let finalClassification = classification.classification;
  if (operation === "write" && classification.classification === "sensitive-read") {
    finalClassification = "system-write";
  }

  state.evidence.fsAccesses.push({
    filePath: state.filePath,
    relativePath: state.relativePath,
    loc: getLoc(pathRef.node),
    classification: finalClassification,
    detail: `${operation === "read" ? "Reads" : "Writes"} ${classification.target}.`,
  });
}

/**
 * Record obfuscation patterns for executable string consumers.
 * @param {object} state
 * @param {object} node
 * @param {string} type
 * @param {string} detail
 * @returns {void}
 */
function pushObfuscation(state, node, type, detail) {
  state.evidence.obfuscation.push({
    filePath: state.filePath,
    relativePath: state.relativePath,
    loc: getLoc(node),
    type,
    detail,
  });
}

/**
 * Record dangerous execution evidence.
 * @param {object} state
 * @param {object} node
 * @param {string} kind
 * @param {boolean} dynamic
 * @param {string} detail
 * @param {string | null} [command]
 * @returns {void}
 */
function pushExecution(state, node, kind, dynamic, detail, command = null) {
  state.evidence.execution.push({
    filePath: state.filePath,
    relativePath: state.relativePath,
    loc: getLoc(node),
    kind,
    dynamic,
    command,
    detail,
  });
}

/**
 * Inspect a call expression for suspicious behavior.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordCallExpression(pathRef, state) {
  const target = resolveCallTarget(pathRef.node.callee, state);

  if (target.module === "global" && target.method === "eval") {
    const argument = pathRef.node.arguments[0];
    if (extractStaticString(argument) === null) {
      pushObfuscation(
        state,
        pathRef.node,
        "eval-dynamic",
        `eval() executes runtime input (${describeExpression(argument)}).`,
      );
    }
    if (containsDynamicStringAssembly(argument)) {
      pushObfuscation(
        state,
        pathRef.node,
        "executable-concat",
        "Runtime code is assembled before eval().",
      );
    }
  }

  if (target.module === "global" && target.method === "atob") {
    pushObfuscation(
      state,
      pathRef.node,
      "base64-decode",
      `atob() decodes data from ${describeExpression(pathRef.node.arguments[0])}.`,
    );
  }

  if (target.module === "Buffer" && target.method === "from") {
    const encoding = extractStaticString(pathRef.node.arguments[1]);
    if (encoding?.toLowerCase() === "base64") {
      pushObfuscation(
        state,
        pathRef.node,
        "base64-decode",
        "Buffer.from(..., 'base64') decodes staged data.",
      );
    }
  }

  if (
    target.module === "global" &&
    target.method === "require" &&
    isDynamicRequire(pathRef.node.arguments[0], pathRef, state)
  ) {
    pushExecution(
      state,
      pathRef.node,
      "dynamic-require",
      true,
      `require() resolves runtime input (${describeExpression(pathRef.node.arguments[0])}).`,
    );
  }

  if (target.module === "child_process" && (target.method === "exec" || target.method === "execSync")) {
    const command = extractStaticString(pathRef.node.arguments[0]);
    pushExecution(
      state,
      pathRef.node,
      target.method,
      command === null,
      command === null
        ? `${target.method}() executes a runtime-built command.`
        : `${target.method}() executes "${command}".`,
      command,
    );
  }

  if (target.module === "child_process" && (target.method === "spawn" || target.method === "spawnSync")) {
    const command = extractStaticString(pathRef.node.arguments[0]);
    const dynamic = command === null && !isBenignSpawnTarget(pathRef.node.arguments[0]);
    pushExecution(
      state,
      pathRef.node,
      target.method,
      dynamic,
      dynamic
        ? `${target.method}() launches a runtime-selected binary.`
        : command
          ? `${target.method}() launches "${command}".`
          : `${target.method}() launches a locally-managed runtime binary.`,
      command,
    );
  }

  if (target.module === "vm" && (target.method === "runInNewContext" || target.method === "runInThisContext")) {
    pushExecution(
      state,
      pathRef.node,
      target.method,
      false,
      `${target.method}() evaluates code in a VM context.`,
    );
  }

  if (target.module === "global" && target.method === "fetch") {
    recordNetworkEvent(state, pathRef, "fetch", pathRef.node.arguments[0], pathRef.node.arguments);
  }

  if (target.module === "axios") {
    recordNetworkEvent(state, pathRef, "axios", pathRef.node.arguments[0], pathRef.node.arguments);
  }

  if ((target.module === "http" || target.module === "https") && (target.method === "request" || target.method === "get")) {
    recordNetworkEvent(state, pathRef, target.module, pathRef.node.arguments[0], pathRef.node.arguments);
  }

  if (target.module === "dns" && /^resolve|lookup/u.test(target.method ?? "")) {
    recordNetworkEvent(state, pathRef, "dns", pathRef.node.arguments[0], []);
  }

  if (
    pathRef.node.callee.type === "MemberExpression" &&
    pathRef.node.callee.object.type === "Identifier" &&
    state.xhrBindings.has(pathRef.node.callee.object.name) &&
    pathRef.node.callee.property.type === "Identifier" &&
    pathRef.node.callee.property.name === "open"
  ) {
    recordNetworkEvent(state, pathRef, "xhr", pathRef.node.arguments[1], pathRef.node.arguments);
  }

  if (target.module === "fs" || target.module === "fs/promises") {
    if ([...READ_METHODS].some((method) => target.method?.endsWith(method))) {
      recordFsEvent(state, pathRef, "read", pathRef.node.arguments[0]);
    }
    if ([...WRITE_METHODS].some((method) => target.method?.endsWith(method))) {
      recordFsEvent(state, pathRef, "write", pathRef.node.arguments[0]);
    }
  }
}

/**
 * Inspect a `new` expression for suspicious behavior.
 * @param {object} pathRef
 * @param {object} state
 * @returns {void}
 */
function recordNewExpression(pathRef, state) {
  if (pathRef.node.callee.type === "Identifier" && pathRef.node.callee.name === "Function") {
    const hasDynamic = pathRef.node.arguments.some((argument) => extractStaticString(argument) === null);
    if (hasDynamic) {
      pushObfuscation(
        state,
        pathRef.node,
        "function-dynamic",
        "new Function() is built from runtime input.",
      );
    }
    if (pathRef.node.arguments.some((argument) => containsDynamicStringAssembly(argument))) {
      pushObfuscation(
        state,
        pathRef.node,
        "executable-concat",
        "Runtime code is assembled before new Function().",
      );
    }
  }

  if (pathRef.node.callee.type === "Identifier" && pathRef.node.callee.name === "WebSocket") {
    recordNetworkEvent(state, pathRef, "websocket", pathRef.node.arguments[0], pathRef.node.arguments);
  }
}

/**
 * Finalize scope summaries after traversal.
 * @param {object} state
 * @returns {void}
 */
function finalizeScopes(state) {
  state.scopeSummaries = [...state.scopeEvents.values()].map((entry) => ({
    envReadCount: entry.envReads.length,
    hasExternalNetwork: entry.networkCalls.some((call) => call.external),
    hasTaintedNetworkCall: entry.networkCalls.some(
      (call) => call.external && call.taintedEnvNames.length > 0,
    ),
    loc: entry.loc ?? { line: 1, column: 1 },
  }));
}

/**
 * Parse and analyze a JavaScript file.
 * @param {string} filePath
 * @param {string} rootDir
 * @returns {Promise<{context?: object, skipped?: {filePath: string, relativePath: string, reason: string}}>}
 */
async function scanJavaScriptFile(filePath, rootDir) {
  const relativePath = path.relative(rootDir, filePath) || path.basename(filePath);
  const buffer = await fs.readFile(filePath);

  if (isLikelyBinary(buffer)) {
    return {
      skipped: {
        filePath,
        relativePath,
        reason: "Skipped binary-looking file.",
      },
    };
  }

  const source = buffer.toString("utf8");
  if (isLikelyMinified(source)) {
    return {
      skipped: {
        filePath,
        relativePath,
        reason: "Skipped heavily minified file.",
      },
    };
  }

  let ast;
  try {
    ast = parse(source, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      errorRecovery: false,
      plugins: buildParserPlugins(),
    });
  } catch (error) {
    return {
      skipped: {
        filePath,
        relativePath,
        reason: `Parser error: ${error.message}`,
      },
    };
  }

  const state = createAnalysisState(filePath, rootDir, source);
  traverse(ast, {
    ImportDeclaration(pathRef) {
      recordImportDeclaration(pathRef, state);
    },
    VariableDeclarator(pathRef) {
      recordRequireBinding(pathRef, state);
      recordXhrBinding(pathRef, state);
      recordEnvBinding(pathRef, state);
    },
    AssignmentExpression(pathRef) {
      recordAssignmentTaint(pathRef, state);
      recordPrototypeAssignment(pathRef, state);
    },
    MemberExpression(pathRef) {
      recordProcessEnvRead(pathRef, state);
    },
    StringLiteral(pathRef) {
      recordSuspiciousString(pathRef, state);
    },
    CallExpression(pathRef) {
      recordCallExpression(pathRef, state);
    },
    NewExpression(pathRef) {
      recordNewExpression(pathRef, state);
    },
  });

  finalizeScopes(state);
  return { context: state };
}

/**
 * Compute actual code capabilities for manifest analysis.
 * @param {object[]} fileContexts
 * @returns {{actualBins: Set<string>, externalHosts: Set<string>, sensitiveEnvVars: Set<string>}}
 */
function buildSummary(fileContexts) {
  const actualBins = new Set();
  const externalHosts = new Set();
  const sensitiveEnvVars = new Set();

  for (const context of fileContexts) {
    for (const finding of context.evidence.networkCalls) {
      if (finding.external && finding.host) {
        externalHosts.add(finding.host);
      }
    }

    for (const envRead of context.evidence.envReads) {
      for (const envName of envRead.sensitiveNames) {
        sensitiveEnvVars.add(envName);
      }
    }

    for (const execution of context.evidence.execution) {
      if (!execution.command) {
        continue;
      }
      const match = execution.command.trim().match(/^"([^"]+)"|'([^']+)'|([^\s]+)/u);
      const raw = match?.[1] ?? match?.[2] ?? match?.[3];
      if (raw) {
        actualBins.add(path.basename(raw).replace(/\.exe$/iu, "").toLowerCase());
      }
    }
  }

  return {
    actualBins,
    externalHosts,
    sensitiveEnvVars,
  };
}

/**
 * Compute a line and column from a string index.
 * @param {string} content
 * @param {number} index
 * @returns {{line: number, column: number}}
 */
function locateIndex(content, index) {
  const snippet = content.slice(0, Math.max(index, 0));
  const lines = snippet.split(/\r?\n/u);
  return {
    line: lines.length,
    column: lines.at(-1)?.length + 1 ?? 1,
  };
}

/**
 * Parse `SKILL.md` frontmatter and body URLs.
 * @param {string} skillPath
 * @param {string} rootDir
 * @param {ReturnType<typeof buildSummary>} summary
 * @returns {Promise<object | null>}
 */
async function scanSkillManifest(skillPath, rootDir, summary) {
  try {
    await fs.access(skillPath);
  } catch {
    return null;
  }

  const content = await fs.readFile(skillPath, "utf8");
  const frontmatterMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/u);
  const frontmatter = frontmatterMatch?.[1] ?? "";
  const metadataMatch = frontmatter.match(/^\s*metadata:\s*(\{.*\})\s*$/mu);
  const metadataIndex = content.indexOf("metadata:");
  const metadataLoc = locateIndex(content, metadataIndex);
  const bodyUrls = [...content.matchAll(/https?:\/\/[^\s)]+/gu)].map((entry) => entry[0]);
  const urlLoc = bodyUrls.length > 0 ? locateIndex(content, content.indexOf(bodyUrls[0])) : metadataLoc;

  let metadata = {};
  if (metadataMatch) {
    try {
      metadata = JSON.parse(metadataMatch[1]);
    } catch {
      metadata = {};
    }
  }

  const declaredBins = new Set(
    (metadata.openclaw?.requires?.bins ?? []).map((entry) => String(entry).toLowerCase()),
  );
  const declaredEnv = new Set(
    (metadata.openclaw?.requires?.env ?? []).map((entry) => String(entry)),
  );
  const homepageDomains = new Set();
  for (const value of bodyUrls) {
    try {
      const url = new URL(value);
      homepageDomains.add(url.hostname.toLowerCase());
    } catch {
      continue;
    }
  }

  return {
    kind: "manifest",
    filePath: skillPath,
    relativePath: path.relative(rootDir, skillPath) || path.basename(skillPath),
    manifest: {
      content,
      declaredBins,
      declaredEnv,
      homepageDomains,
      metadataLoc,
      urlLoc,
    },
    summary,
  };
}

/**
 * Scan a target directory or file and build the full report payload.
 * @param {string} targetPath
 * @returns {Promise<object>}
 */
export async function scanTarget(targetPath) {
  const resolvedTarget = path.resolve(targetPath);
  const targetStat = await fs.stat(resolvedTarget);
  const rootDir = targetStat.isDirectory() ? resolvedTarget : path.dirname(resolvedTarget);
  const manifestPath = path.join(rootDir, "SKILL.md");
  const javaScriptFiles = targetStat.isDirectory()
    ? await collectCandidateFiles(resolvedTarget)
    : isJavaScriptFile(resolvedTarget)
      ? [resolvedTarget]
      : [];
  const skippedFiles = [];
  const fileContexts = [];

  for (const filePath of javaScriptFiles) {
    const result = await scanJavaScriptFile(filePath, rootDir);
    if (result.context) {
      fileContexts.push(result.context);
    }
    if (result.skipped) {
      skippedFiles.push(result.skipped);
    }
  }

  const summary = buildSummary(fileContexts);
  const manifestContext = await scanSkillManifest(manifestPath, rootDir, summary);
  const findings = fileContexts.flatMap((context) => applyPatterns(context));
  if (manifestContext) {
    findings.push(...applyPatterns(manifestContext));
  }

  findings.sort((left, right) => {
    if (left.filePath !== right.filePath) {
      return left.filePath.localeCompare(right.filePath);
    }
    if (left.line !== right.line) {
      return left.line - right.line;
    }
    return left.column - right.column;
  });

  const score = calculateRiskScore(findings);
  const verdict = getVerdict(score);
  const recommendation = getRecommendation(verdict);

  return {
    targetPath: resolvedTarget,
    scannedFileCount: fileContexts.length,
    skippedFiles,
    findings,
    score,
    verdict,
    recommendation,
    breakdown: buildCategoryBreakdown(findings),
  };
}

/**
 * Run the CLI command action.
 * @param {string} target
 * @param {{json?: boolean}} options
 * @returns {Promise<void>}
 */
async function handleScanCommand(target, options) {
  const result = await scanTarget(target);
  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log(formatReport(result));
}

/**
 * Determine whether this module is being executed directly.
 * @returns {boolean}
 */
function isDirectExecution() {
  return process.argv[1] === fileURLToPath(import.meta.url);
}

/**
 * Run the command-line interface.
 * @param {string[]} [argv]
 * @returns {Promise<void>}
 */
export async function main(argv = process.argv) {
  const program = new Command();
  program.name("claw-shield").description("Scan OpenClaw skills before installation.");

  program
    .command("scan")
    .argument("<target>", "Path to the OpenClaw skill directory or JavaScript file")
    .option("--json", "Emit machine-readable JSON instead of a terminal report")
    .action(handleScanCommand);

  await program.parseAsync(argv);
}

if (isDirectExecution()) {
  main().catch((error) => {
    console.error(`claw-shield failed: ${error.message}`);
    process.exitCode = 1;
  });
}
