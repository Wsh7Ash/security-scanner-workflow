const { scanSecrets } = require("../src/secret-scanner");
const { scanCode } = require("../src/code-scanner");
const { calculateScore } = require("../src/scorer");
const fs = require("fs-extra");
const path = require("path");

describe("Secret Scanner", () => {
  const tmpDir = path.join(__dirname, "tmp-secrets");

  beforeEach(() => {
    fs.ensureDirSync(tmpDir);
  });

  afterEach(() => {
    fs.removeSync(tmpDir);
  });

  test("detects AWS access key", async () => {
    fs.writeFileSync(path.join(tmpDir, "config.js"), 'const key = "AKIAIOSFODNN7EXAMPLE";');
    const findings = await scanSecrets(tmpDir, { ignorePaths: [] });
    expect(findings.some((f) => f.rule === "AWS Access Key")).toBe(true);
  });

  test("detects GitHub token", async () => {
    fs.writeFileSync(path.join(tmpDir, "config.js"), 'const token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn";');
    const findings = await scanSecrets(tmpDir, { ignorePaths: [] });
    expect(findings.some((f) => f.rule === "GitHub Token")).toBe(true);
  });

  test("detects private key", async () => {
    fs.writeFileSync(path.join(tmpDir, "key.pem"), "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...");
    const findings = await scanSecrets(tmpDir, { ignorePaths: [] });
    expect(findings.some((f) => f.rule === "Private Key")).toBe(true);
  });

  test("skips test files", async () => {
    fs.writeFileSync(path.join(tmpDir, "app.test.js"), 'const key = "AKIAIOSFODNN7EXAMPLE";');
    const findings = await scanSecrets(tmpDir, { ignorePaths: [] });
    expect(findings.length).toBe(0);
  });
});

describe("Code Scanner", () => {
  const tmpDir = path.join(__dirname, "tmp-code");

  beforeEach(() => {
    fs.ensureDirSync(tmpDir);
  });

  afterEach(() => {
    fs.removeSync(tmpDir);
  });

  test("detects eval usage", async () => {
    fs.writeFileSync(path.join(tmpDir, "app.js"), 'eval(userInput);');
    const findings = await scanCode(tmpDir, { ignorePaths: [], ignoreRules: [] });
    expect(findings.some((f) => f.rule === "eval-usage")).toBe(true);
  });

  test("detects SQL injection", async () => {
    fs.writeFileSync(path.join(tmpDir, "db.js"), 'query("SELECT * FROM users WHERE id=" + userId);');
    const findings = await scanCode(tmpDir, { ignorePaths: [], ignoreRules: [] });
    expect(findings.some((f) => f.rule === "sql-injection")).toBe(true);
  });

  test("detects disabled TLS", async () => {
    fs.writeFileSync(path.join(tmpDir, "client.js"), 'https.get({rejectUnauthorized: false});');
    const findings = await scanCode(tmpDir, { ignorePaths: [], ignoreRules: [] });
    expect(findings.some((f) => f.rule === "disabled-tls")).toBe(true);
  });

  test("skips comment lines", async () => {
    fs.writeFileSync(path.join(tmpDir, "app.js"), "// eval(userInput);");
    const findings = await scanCode(tmpDir, { ignorePaths: [], ignoreRules: [] });
    expect(findings.some((f) => f.rule === "eval-usage")).toBe(false);
  });
});

describe("Security Scorer", () => {
  test("scores A for no findings", () => {
    const score = calculateScore([]);
    expect(score.grade).toBe("A");
    expect(score.points).toBe(100);
  });

  test("deducts for critical findings", () => {
    const findings = [{ severity: "critical" }, { severity: "critical" }];
    const score = calculateScore(findings);
    expect(score.points).toBe(50);
    expect(score.grade).toBe("F");
  });

  test("deducts for high findings", () => {
    const findings = [{ severity: "high" }, { severity: "high" }];
    const score = calculateScore(findings);
    expect(score.points).toBe(80);
    expect(score.grade).toBe("B");
  });
});
