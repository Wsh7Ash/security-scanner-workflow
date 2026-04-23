const core = require("@actions/core");
const github = require("@actions/github");
const { loadConfig } = require("./utils/config");
const { scanSecrets } = require("./secret-scanner");
const { auditDependencies } = require("./dependency-audit");
const { scanCode } = require("./code-scanner");
const { generateReport } = require("./reporter");
const { calculateScore } = require("./scorer");

async function run() {
  try {
    const token = core.getInput("github-token", { required: true });
    const configPath = core.getInput("config-path") || ".securityrc.json";
    const blockOnCritical = core.getInput("block-on-critical") === "true";
    const blockOnHigh = core.getInput("block-on-high") === "true";
    const octokit = github.getOctokit(token);
    const context = github.context;
    const owner = context.repo.owner;
    const repo = context.repo.repo;

    core.info(`Running security scan for ${owner}/${repo}`);

    const config = loadConfig(configPath, {
      blockOnCritical,
      blockOnHigh,
    });

    const results = {
      secrets: [],
      dependencies: [],
      code: [],
    };

    // Secret detection
    if (config.secretDetection !== false) {
      core.info("Scanning for secrets...");
      results.secrets = await scanSecrets(process.cwd(), config);
      core.info(`Found ${results.secrets.length} potential secret(s)`);
    }

    // Dependency audit
    if (config.dependencyAudit !== false) {
      core.info("Auditing dependencies...");
      results.dependencies = await auditDependencies(process.cwd(), config);
      core.info(`Found ${results.dependencies.length} vulnerable dependency(ies)`);
    }

    // Code scan
    if (config.codeScan !== false) {
      core.info("Scanning code for vulnerabilities...");
      results.code = await scanCode(process.cwd(), config);
      core.info(`Found ${results.code.length} code issue(s)`);
    }

    // Combine all findings
    const allFindings = [
      ...results.secrets,
      ...results.dependencies,
      ...results.code,
    ];

    // Calculate security score
    const score = calculateScore(allFindings);
    core.info(`Security score: ${score.grade} (${score.points}/100)`);

    // Generate reports
    const reports = generateReport(allFindings, score, config);
    core.info("Reports generated");

    // Upload SARIF if applicable
    if (reports.sarif && config.reportFormat?.includes("sarif")) {
      try {
        await octokit.rest.code_scanning.upload_sarif({
          owner,
          repo,
          commit_sha: context.sha,
          ref: context.ref,
          sarif: Buffer.from(reports.sarif).toString("base64"),
        });
        core.info("SARIF uploaded to GitHub Security tab");
      } catch (err) {
        core.warning(`Failed to upload SARIF: ${err.message}`);
      }
    }

    // Post comment on PR
    if (context.payload.pull_request && reports.markdown) {
      try {
        await octokit.rest.issues.createComment({
          owner,
          repo,
          issue_number: context.payload.pull_request.number,
          body: reports.markdown,
        });
      } catch (err) {
        core.warning(`Failed to post PR comment: ${err.message}`);
      }
    }

    // Set outputs
    core.setOutput("findings-count", allFindings.length.toString());
    core.setOutput("security-score", score.grade);
    core.setOutput("score-points", score.points.toString());
    core.setOutput("critical-count", allFindings.filter((f) => f.severity === "critical").length.toString());
    core.setOutput("high-count", allFindings.filter((f) => f.severity === "high").length.toString());

    // Check if we should block
    const criticals = allFindings.filter((f) => f.severity === "critical");
    const highs = allFindings.filter((f) => f.severity === "high");

    if (blockOnCritical && criticals.length > 0) {
      core.setFailed(`Found ${criticals.length} critical vulnerability(ies). Security scan failed.`);
    } else if (blockOnHigh && highs.length > 0) {
      core.setFailed(`Found ${highs.length} high vulnerability(ies). Security scan failed.`);
    }
  } catch (error) {
    core.setFailed(`Security scan failed: ${error.message}`);
  }
}

run();
