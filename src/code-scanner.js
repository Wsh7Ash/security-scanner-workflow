const fs = require("fs-extra");
const path = require("path");

const CODE_RULES = [
  {
    name: "sql-injection",
    severity: "critical",
    patterns: [
      /query\s*\(\s*["'].*\+\s*.*["']\s*\)/,
      /execute\s*\(\s*["'].*\+\s*.*["']\s*\)/,
      /raw\s*\(\s*["'].*\+\s/,
    ],
    description: "Potential SQL injection: string concatenation in SQL query",
    fix: "Use parameterized queries instead of string concatenation",
  },
  {
    name: "xss-innerhtml",
    severity: "high",
    patterns: [
      /\.innerHTML\s*=\s*(?!["']<)/,
      /document\.write\s*\(/,
    ],
    description: "Potential XSS: unsafe HTML injection",
    fix: "Use textContent or a sanitization library",
  },
  {
    name: "eval-usage",
    severity: "critical",
    patterns: [
      /\beval\s*\(/,
      /new\s+Function\s*\(/,
    ],
    description: "Dangerous eval/Function usage detected",
    fix: "Avoid eval(). Use JSON.parse() for data or Function constructors for dynamic code",
  },
  {
    name: "hardcoded-credentials",
    severity: "high",
    patterns: [
      /password\s*=\s*["'][^"']+["']/,
      /api_key\s*=\s*["'][^"']+["']/,
      /secret\s*=\s*["'][^"']+["']/,
      /token\s*=\s*["'][^"']+["']/i,
    ],
    description: "Hardcoded credential detected",
    fix: "Use environment variables or secret management",
  },
  {
    name: "insecure-random",
    severity: "medium",
    patterns: [
      /Math\.random\(\)/,
    ],
    description: "Insecure random number generator for security-sensitive context",
    fix: "Use crypto.randomBytes() or crypto.getRandomValues() for security purposes",
  },
  {
    name: "disabled-tls",
    severity: "high",
    patterns: [
      /rejectUnauthorized\s*:\s*false/,
      /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']/,
      /process\.env\.NODE_TLS_REJECT_UNAUTHORIZED/,
    ],
    description: "TLS certificate verification disabled",
    fix: "Never disable TLS certificate verification in production",
  },
  {
    name: "command-injection",
    severity: "critical",
    patterns: [
      /exec\s*\(\s*["'].*\+\s/,
      /execSync\s*\(\s*["'].*\+\s/,
      /spawn\s*\(\s*["'].*\+\s/,
      /execFile\s*\(\s*["'].*\+\s/,
    ],
    description: "Potential command injection: unsanitized input in shell command",
    fix: "Use execFile with arguments array instead of string interpolation",
  },
  {
    name: "path-traversal",
    severity: "high",
    patterns: [
      /readFile\s*\(\s*.*\+\s*req\./,
      /readFileSync\s*\(\s*.*\+\s*req\./,
      /writeFile\s*\(\s*.*\+\s*req\./,
      /createReadStream\s*\(\s*.*\+\s*req\./,
    ],
    description: "Potential path traversal: user input in file path",
    fix: "Validate and sanitize file paths. Use path.resolve() and check against allowed directories",
  },
  {
    name: "cors-wildcard",
    severity: "medium",
    patterns: [
      /Access-Control-Allow-Origin.*\*/,
      /cors\s*\(\s*\{[^}]*origin.*\*[^}]*\}/,
    ],
    description: "CORS wildcard origin detected",
    fix: "Specify allowed origins instead of using wildcard",
  },
  {
    name: "unsafe-deserialize",
    severity: "critical",
    patterns: [
      /pickle\.loads\s*\(/,
      /yaml\.load\s*\(/,
      /unserialize\s*\(/,
    ],
    description: "Unsafe deserialization detected",
    fix: "Use yaml.safe_load() or validate input before deserialization",
  },
];

async function scanCode(rootDir, config) {
  const findings = [];
  const ignorePaths = config.ignorePaths || ["node_modules/", ".git/", "vendor/", "dist/", ".next/"];

  const files = await getAllSourceFiles(rootDir, ignorePaths);

  for (const filePath of files) {
    const relativePath = path.relative(rootDir, filePath);
    const ext = path.extname(filePath);

    // Only scan relevant file types
    const scanableExts = [".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".java", ".rb", ".php"];
    if (!scanableExts.includes(ext)) continue;

    try {
      const content = await fs.readFile(filePath, "utf8");
      const lines = content.split("\n");

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const lineNum = i + 1;

        for (const rule of CODE_RULES) {
          // Skip ignored rules
          if (config.ignoreRules?.includes(rule.name)) continue;

          for (const pattern of rule.patterns) {
            if (pattern.test(line)) {
              // Skip comments
              const trimmed = line.trim();
              if (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("/*")) continue;

              findings.push({
                type: "code",
                rule: rule.name,
                severity: rule.severity,
                file: relativePath,
                line: lineNum,
                message: rule.description,
                description: rule.description,
                fix: rule.fix,
                code: line.trim(),
              });
            }
          }
        }
      }
    } catch {
      // Skip unreadable files
    }
  }

  return findings;
}

async function getAllSourceFiles(dir, ignorePaths) {
  const results = [];
  const entries = await fs.readdir(dir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    const relativePath = path.relative(dir, fullPath) + "/";

    if (ignorePaths.some((p) => relativePath.startsWith(p))) continue;

    if (entry.isDirectory()) {
      const subFiles = await getAllSourceFiles(fullPath, ignorePaths);
      results.push(...subFiles);
    } else {
      results.push(fullPath);
    }
  }

  return results;
}

module.exports = { scanCode };
