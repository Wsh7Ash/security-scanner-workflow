function generateReport(findings, score, config) {
  const reports = {};

  // Group findings by severity
  const bySeverity = {
    critical: findings.filter((f) => f.severity === "critical"),
    high: findings.filter((f) => f.severity === "high"),
    medium: findings.filter((f) => f.severity === "medium"),
    low: findings.filter((f) => f.severity === "low"),
    info: findings.filter((f) => f.severity === "info"),
  };

  // Markdown report
  if (config.reportFormat?.includes("markdown") || !config.reportFormat) {
    let md = "## 🛡️ Security Scan Report\n\n";
    md += `**Security Score: ${score.grade}** (${score.points}/100)\n\n`;

    md += "| Severity | Count |\n|----------|-------|\n";
    for (const [sev, items] of Object.entries(bySeverity)) {
      if (items.length > 0) {
        md += `| ${sev} | ${items.length} |\n`;
      }
    }

    md += "\n";

    for (const [severity, items] of Object.entries(bySeverity)) {
      if (items.length === 0) continue;
      const emoji = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" }[severity] || "⚪";
      md += `### ${emoji} ${severity.toUpperCase()} (${items.length})\n\n`;
      for (const item of items) {
        md += `- **${item.file}**${item.line ? `:${item.line}` : ""} — ${item.message}\n`;
        if (item.fix) md += `  - 💡 Fix: ${item.fix}\n`;
      }
      md += "\n";
    }

    if (findings.length === 0) {
      md += "✅ No security issues found!\n";
    }

    md += "\n---\n_Automated scan by [Security Scanner Workflow](https://github.com/Wsh7Ash/security-scanner-workflow)_";
    reports.markdown = md;
  }

  // SARIF report
  if (config.reportFormat?.includes("sarif")) {
    const sarif = {
      $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Security Scanner Workflow",
              version: "1.0.0",
              rules: findings.map((f, i) => ({
                id: f.rule || `rule-${i}`,
                shortDescription: { text: f.message },
                properties: { severity: f.severity },
              })),
            },
          },
          results: findings.map((f) => ({
            ruleId: f.rule,
            level: mapSeverityToSarif(f.severity),
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: f.line ? { startLine: f.line } : undefined,
                },
              },
            ],
          })),
        },
      ],
    };
    reports.sarif = JSON.stringify(sarif, null, 2);
  }

  return reports;
}

function mapSeverityToSarif(severity) {
  const map = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
    info: "note",
  };
  return map[severity] || "warning";
}

module.exports = { generateReport };
