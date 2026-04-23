const fs = require("fs-extra");
const path = require("path");

const DEFAULT_CONFIG = {
  secretDetection: true,
  dependencyAudit: true,
  codeScan: true,
  blockOnCritical: true,
  blockOnHigh: false,
  ignorePaths: ["node_modules/", ".git/", "vendor/", "dist/", ".next/"],
  ignoreRules: [],
  reportFormat: ["sarif", "markdown"],
  severity: "medium",
  notify: null,
};

function loadConfig(configPath, overrides) {
  let config = { ...DEFAULT_CONFIG };

  try {
    const fullPath = path.join(process.cwd(), configPath);
    if (fs.existsSync(fullPath)) {
      const fileConfig = fs.readJsonSync(fullPath);
      config = deepMerge(config, fileConfig);
    }
  } catch {
    // Config file doesn't exist or is invalid
  }

  if (overrides) {
    Object.keys(overrides).forEach((key) => {
      if (overrides[key] !== undefined && overrides[key] !== null) {
        config[key] = overrides[key];
      }
    });
  }

  return config;
}

function deepMerge(target, source) {
  const result = { ...target };
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === "object" && !Array.isArray(source[key])) {
      result[key] = deepMerge(target[key] || {}, source[key]);
    } else {
      result[key] = source[key];
    }
  }
  return result;
}

module.exports = { loadConfig, DEFAULT_CONFIG };
