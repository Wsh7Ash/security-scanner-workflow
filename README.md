# Security Scanner Workflow

A GitHub Action that performs automated security scanning on your repository — dependency audits, secret detection, code vulnerability analysis, and compliance checks with detailed reporting.

## Features

- 🔐 **Secret detection** — scan for leaked API keys, tokens, and credentials
- 📦 **Dependency audit** — check for known vulnerabilities in dependencies
- 🐛 **Code vulnerability scan** — static analysis for security anti-patterns
- 📊 **Security report** — detailed SARIF and Markdown reports
- 🛡️ **Compliance checks** — OWASP Top 10, CWE coverage
- 🚫 **Block on critical** — fail workflow on critical vulnerabilities
- 📈 **Security score** — A-F grading for your repository
- 🔔 **Notifications** — Slack/Discord alerts for new vulnerabilities

## Usage

```yaml
name: Security Scan
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 6am

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Security Scanner
        uses: Wsh7Ash/security-scanner-workflow@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          config-path: .securityrc.json
```

## Configuration

Create a `.securityrc.json`:

```json
{
  "secretDetection": true,
  "dependencyAudit": true,
  "codeScan": true,
  "blockOnCritical": true,
  "blockOnHigh": false,
  "ignorePaths": ["vendor/", "node_modules/", ".git/"],
  "ignoreRules": [],
  "reportFormat": ["sarif", "markdown"],
  "severity": "medium",
  "notify": {
    "slack": "https://hooks.slack.com/..."
  }
}
```

## Project Structure

```
security-scanner-workflow/
├── src/
│   ├── index.js           # Action entry point
│   ├── secret-scanner.js  # Secret/credential detection
│   ├── dependency-audit.js # Dependency vulnerability check
│   ├── code-scanner.js    # Static security analysis
│   ├── reporter.js        # Report generation (SARIF, MD)
│   ├── scorer.js          # Security scoring engine
│   └── utils/
│       ├── patterns.js    # Secret patterns database
│       ├── github-api.js  # GitHub API wrapper
│       └── config.js      # Configuration loader
├── action.yml
├── test/
│   ├── secret-scanner.test.js
│   ├── dependency-audit.test.js
│   └── code-scanner.test.js
├── package.json
└── README.md
```

## License

MIT
