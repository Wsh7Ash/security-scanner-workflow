const fs = require("fs-extra");
const path = require("path");
const { SECRET_PATTERNS } = require("./utils/patterns");

async function scanSecrets(rootDir, config) {
  const findings = [];
  const ignorePaths = config.ignorePaths || ["node_modules/", ".git/", "vendor/", "dist/"];

  const files = await getAllFiles(rootDir, ignorePaths);

  for (const filePath of files) {
    const relativePath = path.relative(rootDir, filePath);

    // Skip binary files
    const ext = path.extname(filePath);
    const binaryExts = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".exe", ".dll", ".so", ".zip", ".tar", ".gz", ".woff", ".woff2", ".ttf", ".eot", ".pdf"];
    if (binaryExts.includes(ext.toLowerCase())) continue;

    try {
      const content = await fs.readFile(filePath, "utf8");
      const lines = content.split("\n");

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        for (const pattern of SECRET_PATTERNS) {
          const match = line.match(pattern.regex);
          if (match) {
            // Check if this is in a known safe context (e.g., example, test)
            const isTest = relativePath.includes(".test.") || relativePath.includes("__tests__") || relativePath.includes("spec");
            const isExample = relativePath.includes("example") || relativePath.includes("sample") || line.includes("your-") || line.includes("xxx");

            if (isTest || isExample) continue;

            findings.push({
              type: "secret",
              rule: pattern.name,
              severity: pattern.severity || "critical",
              file: relativePath,
              line: i + 1,
              message: `Potential ${pattern.name} detected`,
              description: pattern.description,
              match: maskSecret(match[0]),
            });
          }
        }
      }
    } catch {
      // Skip files that can't be read as text
    }
  }

  return findings;
}

function maskSecret(value) {
  if (value.length <= 8) return "***";
  return value.substring(0, 4) + "***" + value.substring(value.length - 4);
}

async function getAllFiles(dir, ignorePaths) {
  const results = [];
  const entries = await fs.readdir(dir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    const relativePath = path.relative(dir, fullPath) + "/";

    if (ignorePaths.some((p) => relativePath.startsWith(p))) continue;

    if (entry.isDirectory()) {
      const subFiles = await getAllFiles(fullPath, ignorePaths);
      results.push(...subFiles);
    } else {
      results.push(fullPath);
    }
  }

  return results;
}

module.exports = { scanSecrets };
