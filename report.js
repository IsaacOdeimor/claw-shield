import chalk, { Chalk } from "chalk";
import { SEVERITY_POINTS } from "./patterns.js";

/**
 * Return a color-capable chalk instance or a plain formatter.
 * @param {boolean} useColor
 * @returns {Chalk}
 */
function createPalette(useColor) {
  return useColor ? chalk : new Chalk({ level: 0 });
}

/**
 * Convert a finding severity into a score increment.
 * @param {"critical" | "high" | "medium" | "low"} severity
 * @returns {number}
 */
export function getSeverityPoints(severity) {
  return SEVERITY_POINTS[severity] ?? 0;
}

/**
 * Calculate the bounded risk score for a finding set.
 * @param {object[]} findings
 * @returns {number}
 */
export function calculateRiskScore(findings) {
  const total = findings.reduce((sum, finding) => sum + getSeverityPoints(finding.severity), 0);
  return Math.min(100, total);
}

/**
 * Convert a score into a verdict label.
 * @param {number} score
 * @returns {"SAFE" | "SUSPICIOUS" | "DANGEROUS" | "CRITICAL"}
 */
export function getVerdict(score) {
  if (score <= 10) {
    return "SAFE";
  }
  if (score <= 49) {
    return "SUSPICIOUS";
  }
  if (score <= 79) {
    return "DANGEROUS";
  }
  return "CRITICAL";
}

/**
 * Convert a verdict into an installation recommendation.
 * @param {"SAFE" | "SUSPICIOUS" | "DANGEROUS" | "CRITICAL"} verdict
 * @returns {"INSTALL" | "INSTALL WITH CAUTION" | "DO NOT INSTALL"}
 */
export function getRecommendation(verdict) {
  if (verdict === "SAFE") {
    return "INSTALL";
  }
  if (verdict === "SUSPICIOUS") {
    return "INSTALL WITH CAUTION";
  }
  return "DO NOT INSTALL";
}

/**
 * Build the category summary used in the terminal report.
 * @param {object[]} findings
 * @returns {Array<{category: string, findings: number, points: number}>}
 */
export function buildCategoryBreakdown(findings) {
  const categories = new Map();

  for (const finding of findings) {
    const current = categories.get(finding.category) ?? {
      category: finding.category,
      findings: 0,
      points: 0,
    };
    current.findings += 1;
    current.points += getSeverityPoints(finding.severity);
    categories.set(finding.category, current);
  }

  return [...categories.values()].sort((left, right) => right.points - left.points);
}

/**
 * Colorize a severity label.
 * @param {Chalk} palette
 * @param {"critical" | "high" | "medium" | "low"} severity
 * @returns {string}
 */
function formatSeverity(palette, severity) {
  if (severity === "critical") {
    return palette.redBright(severity.toUpperCase());
  }
  if (severity === "high") {
    return palette.red(severity.toUpperCase());
  }
  if (severity === "medium") {
    return palette.yellow(severity.toUpperCase());
  }
  return palette.blue(severity.toUpperCase());
}

/**
 * Colorize a verdict label.
 * @param {Chalk} palette
 * @param {"SAFE" | "SUSPICIOUS" | "DANGEROUS" | "CRITICAL"} verdict
 * @returns {string}
 */
function formatVerdict(palette, verdict) {
  if (verdict === "SAFE") {
    return palette.green(verdict);
  }
  if (verdict === "SUSPICIOUS") {
    return palette.yellow(verdict);
  }
  if (verdict === "DANGEROUS") {
    return palette.red(verdict);
  }
  return palette.redBright(verdict);
}

/**
 * Format a single finding for terminal output.
 * @param {Chalk} palette
 * @param {object} finding
 * @returns {string}
 */
function formatFinding(palette, finding) {
  const location = `${finding.relativePath}:${finding.line}:${finding.column}`;
  return `- [${formatSeverity(palette, finding.severity)}] ${finding.id} ${location} ${finding.detail}`;
}

/**
 * Render the full terminal report.
 * @param {object} result
 * @param {{color?: boolean}} [options]
 * @returns {string}
 */
export function formatReport(result, options = {}) {
  const palette = createPalette(options.color ?? true);
  const lines = [
    palette.bold("CLAW SHIELD SAFETY REPORT"),
    `Target: ${result.targetPath}`,
    `JavaScript files scanned: ${result.scannedFileCount}`,
    `Files skipped: ${result.skippedFiles.length}`,
    `RISK SCORE: ${result.score}/100`,
    `VERDICT: ${formatVerdict(palette, result.verdict)}`,
    `Recommendation: ${palette.bold(result.recommendation)}`,
    "",
    "Breakdown:",
  ];

  if (result.breakdown.length === 0) {
    lines.push("- No findings.");
  } else {
    for (const entry of result.breakdown) {
      lines.push(`- ${entry.category}: ${entry.points} points across ${entry.findings} finding(s)`);
    }
  }

  lines.push("", "Findings:");

  if (result.findings.length === 0) {
    lines.push("- None.");
  } else {
    for (const finding of result.findings) {
      lines.push(formatFinding(palette, finding));
    }
  }

  if (result.skippedFiles.length > 0) {
    lines.push("", "Skipped:");
    for (const entry of result.skippedFiles) {
      lines.push(`- ${entry.relativePath}: ${entry.reason}`);
    }
  }

  return lines.join("\n");
}
