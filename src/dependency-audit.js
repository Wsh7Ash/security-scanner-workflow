const fs = require("fs-extra");
const path = require("path");
const { execSync } = require("child_process");

async function auditDependencies(rootDir, config) {
  const findings = [];

  // Node.js - npm audit
  if (fs.existsSync(path.join(rootDir, "package.json"))) {
    findings.push(...(await auditNpm(rootDir)));
  }

  // Python - pip audit / safety
  if (fs.existsSync(path.join(rootDir, "requirements.txt")) || fs.existsSync(path.join(rootDir, "Pipfile"))) {
    findings.push(...(await auditPython(rootDir)));
  }

  // Go - go vuln check
  if (fs.existsSync(path.join(rootDir, "go.mod"))) {
    findings.push(...(await auditGo(rootDir)));
  }

  return findings;
}

async function auditNpm(rootDir) {
  const findings = [];
  try {
    const result = execSync("npm audit --json", {
      cwd: rootDir,
      encoding: "utf8",
      timeout: 60000,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const audit = JSON.parse(result);
    const vulnerabilities = audit.vulnerabilities || {};

    for (const [name, info] of Object.entries(vulnerabilities)) {
      findings.push({
        type: "dependency",
        rule: "npm-audit",
        severity: mapNpmSeverity(info.severity),
        package: name,
        version: info.range || "unknown",
        message: `Vulnerable npm package: ${name}`,
        description: info.title || `Known vulnerability in ${name}`,
        fix: info.fixAvailable ? `Update to ${info.fixAvailable.name || "latest"}` : "No fix available",
        via: info.via?.map((v) => typeof v === "string" ? v : v.title).join(", ") || "",
      });
    }
  } catch (error) {
    // npm audit may return non-zero exit code when vulnerabilities found
    try {
      const audit = JSON.parse(error.stdout || "{}");
      const vulnerabilities = audit.vulnerabilities || {};
      for (const [name, info] of Object.entries(vulnerabilities)) {
        findings.push({
          type: "dependency",
          rule: "npm-audit",
          severity: mapNpmSeverity(info.severity),
          package: name,
          version: info.range || "unknown",
          message: `Vulnerable npm package: ${name}`,
          description: info.title || `Known vulnerability in ${name}`,
          fix: info.fixAvailable ? `Update to ${info.fixAvailable.name || "latest"}` : "No fix available",
          via: info.via?.map((v) => typeof v === "string" ? v : v.title).join(", ") || "",
        });
      }
    } catch {
      // Could not parse audit output
    }
  }
  return findings;
}

async function auditPython(rootDir) {
  const findings = [];
  try {
    const result = execSync("pip audit --format json 2>/dev/null || echo '[]'", {
      cwd: rootDir,
      encoding: "utf8",
      timeout: 60000,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const audit = JSON.parse(result);
    for (const vuln of audit) {
      findings.push({
        type: "dependency",
        rule: "pip-audit",
        severity: mapPipSeverity(vuln.severity),
        package: vuln.package,
        version: vuln.version || "unknown",
        message: `Vulnerable Python package: ${vuln.package}`,
        description: vuln.description || `Known vulnerability in ${vuln.package}`,
        fix: vuln.fix_versions?.length ? `Update to ${vuln.fix_versions.join(" or ")}` : "No fix available",
        via: vuln.aliases?.join(", ") || "",
      });
    }
  } catch {
    // pip audit not available or no vulnerabilities
  }
  return findings;
}

async function auditGo(rootDir) {
  const findings = [];
  try {
    const result = execSync("go vulncheck ./... 2>/dev/null || echo ''", {
      cwd: rootDir,
      encoding: "utf8",
      timeout: 120000,
      stdio: ["pipe", "pipe", "pipe"],
    });

    // Parse go vulncheck output
    const lines = result.split("\n").filter((l) => l.includes("Vulnerability"));
    for (const line of lines) {
      findings.push({
        type: "dependency",
        rule: "go-vulncheck",
        severity: "high",
        package: line.trim(),
        version: "unknown",
        message: `Go vulnerability: ${line.trim()}`,
        description: line.trim(),
        fix: "Check go.dev/vuln for updates",
        via: "",
      });
    }
  } catch {
    // go vulncheck not available
  }
  return findings;
}

function mapNpmSeverity(severity) {
  const map = {
    critical: "critical",
    high: "high",
    moderate: "medium",
    low: "low",
    info: "info",
  };
  return map[severity] || "medium";
}

function mapPipSeverity(severity) {
  const map = {
    CRITICAL: "critical",
    HIGH: "high",
    MEDIUM: "medium",
    LOW: "low",
  };
  return map[severity] || "medium";
}

module.exports = { auditDependencies };
