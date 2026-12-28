#!/usr/bin/env node

/**
 * Regression tests for the SAST analyzer CLI.
 *
 * Covers Bandit invocation flags required for machine-readable output.
 *
 * Run: node skills/clawsec-scanner/test/sast_analyzer.test.mjs
 */

import fs from "node:fs/promises";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { pass, fail, report, exitWithResults, createTempDir } from "./lib/test_harness.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SKILL_ROOT = path.resolve(__dirname, "..");
const SAST_SCRIPT = path.join(SKILL_ROOT, "scripts", "sast_analyzer.mjs");

/**
 * @param {string} filePath
 * @param {string} content
 */
async function writeExecutable(filePath, content) {
  await fs.writeFile(filePath, content, "utf8");
  await fs.chmod(filePath, 0o755);
}

/**
 * @param {string} cmd
 * @param {string[]} args
 * @param {{cwd?: string, env?: NodeJS.ProcessEnv}} [options]
 * @returns {Promise<{code: number, stdout: string, stderr: string}>}
 */
function runProcess(cmd, args, options = {}) {
  return new Promise((resolve, reject) => {
    const proc = spawn(cmd, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    proc.stdout.on("data", (chunk) => {
      stdout += String(chunk);
    });
    proc.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    proc.on("error", reject);
    proc.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

async function testBanditUsesQuietModeForJsonOutput() {
  const testName = "SAST analyzer: invokes Bandit with -q so progress output cannot corrupt JSON";

  const tmp = await createTempDir();
  try {
    const targetDir = path.join(tmp.path, "target");
    const binDir = path.join(tmp.path, "bin");
    const banditLogPath = path.join(tmp.path, "bandit.log");

    await fs.mkdir(targetDir, { recursive: true });
    await fs.mkdir(binDir, { recursive: true });
    await fs.writeFile(path.join(targetDir, "sample.py"), "import pickle\n", "utf8");

    await writeExecutable(
      path.join(binDir, "semgrep"),
      `#!/usr/bin/env node
process.stdout.write(JSON.stringify({ results: [] }));
`,
    );

    await writeExecutable(
      path.join(binDir, "bandit"),
      `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
fs.appendFileSync(process.env.CLAWSEC_TEST_BANDIT_LOG, JSON.stringify(args) + "\\n");
const quiet = args.includes("-q") || args.includes("--quiet");
const output = JSON.stringify({
  results: [
    {
      test_id: "B201",
      filename: "sample.py",
      line_number: 1,
      issue_text: "A possibly insecure use of pickle detected.",
      issue_severity: "HIGH",
      issue_confidence: "HIGH",
    },
  ],
});
process.stdout.write(quiet ? output : "Working..." + output);
process.exit(1);
`,
    );

    const result = await runProcess(
      "node",
      [SAST_SCRIPT, "--target", targetDir, "--format", "json"],
      {
        cwd: tmp.path,
        env: {
          ...process.env,
          PATH: `${binDir}:${process.env.PATH}`,
          CLAWSEC_TEST_BANDIT_LOG: banditLogPath,
        },
      },
    );

    if (result.code !== 0) {
      fail(testName, `sast_analyzer exited ${result.code}: ${result.stderr}`);
      return;
    }

    const reportJson = JSON.parse(result.stdout.trim());
    const banditArgs = JSON.parse((await fs.readFile(banditLogPath, "utf8")).trim());
    const hasBanditFinding = Array.isArray(reportJson.vulnerabilities)
      && reportJson.vulnerabilities.some((v) => v.id === "B201" && v.source === "sast" && v.severity === "high");
    const usesQuietFlag = banditArgs.includes("-q") || banditArgs.includes("--quiet");

    if (hasBanditFinding && usesQuietFlag) {
      pass(testName);
    } else {
      fail(
        testName,
        `Expected Bandit finding with quiet flag; args=${JSON.stringify(banditArgs)}, report=${result.stdout}`,
      );
    }
  } catch (error) {
    fail(testName, error);
  } finally {
    await tmp.cleanup();
  }
}

async function main() {
  await testBanditUsesQuietModeForJsonOutput();

  report();
  exitWithResults();
}

await main();
