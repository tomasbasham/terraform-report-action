const fs = require('fs');
const fsPromises = fs.promises;

/**
 * @typedef {'passed'|'failed'|'skipped'} CheckStatus
 * @typedef {Object<string, number>} IssueCount
 *
 * @typedef {Object} ModuleResult
 * @property {string} module - The module path
 * @property {CheckStatus} structure - The result of the structure check
 * @property {CheckStatus} formatting - The result of the formatting check
 * @property {CheckStatus} validation - The result of the validation check
 * @property {CheckStatus} linting - The result of the linting check
 * @property {CheckStatus} trivy - The result of the Trivy security scan
 * @property {number} trivy_issues - The number of Trivy issues found
 * @property {CheckStatus} snyk - The result of the Snyk security scan
 * @property {number} snyk_issues - The number of Snyk issues found
 */

/**
 * Read and parse results from a file. If the file does not exist or cannot be
 * read, it returns null. This allows the caller to handle missing results (e.g.
 * if a tool did not run) gracefully by treating it as a 'skipped' status.
 *
 * @param {string} path - The file path to read results from
 * @return {Promise<object|null>} The parsed results object, or null if the file is missing or unreadable
 */
const readResults = async (path) => {
  try {
    await fsPromises.access(path, fsPromises.constants.F_OK);
    const sarif = await fsPromises.readFile(path, 'utf8');
    return JSON.parse(sarif);
  } catch {
    return null;
  }
}

/**
 * Convert a file path from the SARIF results into a module path for use as an
 * aggregation key. This is done by normalising the file path, splitting it into
 * segments, and determining the module path based on the position of the module
 * directory in the path.
 *
 * Note: when moduleDir is '.', only the top-level directory segment is returned.
 * Nested paths under '.' will lose their subdirectory information.
 *
 * @param {string} filepath - The file path from the SARIF results
 * @param {string} moduleDir - The base directory for modules (e.g. 'modules')
 * @return {string|null} The module path for use as an aggregation key, or null if it cannot be determined
 */
const normalizeModulePath = (filepath, moduleDir) => {
  const segments = filepath.replace(/\\/g, '/').split('/').slice(0, -1);
  if (!segments.length) {
    return null;
  }

  return moduleDir === '.'
    ? segments[0]
    : segments[0] === moduleDir
      ? segments.join('/')
      : `${moduleDir}/${segments.join('/')}`;
};

/**
 * Strip the module directory prefix from a file path, returning a path relative
 * to that directory. Used to build URL query parameters for Security tab links.
 *
 * @param {string} filepath - The file path to strip the prefix from
 * @param {string} moduleDir - The base directory for modules (e.g. 'modules')
 * @return {string} The path relative to the module directory
 */
const relativeModulePath = (filepath, moduleDir) => {
  const normalized = filepath.replace(/\\/g, '/');
  return normalized.startsWith(moduleDir) ? normalized.slice(moduleDir.length + 1) : normalized;
};

/**
 * Process SARIF results to count the number of issues per module. It extracts
 * the file paths from the SARIF results, converts them to module paths relative
 * to the specified module directory, and counts how many issues are found for
 * each module.
 *
 * @param {object} sarif - The parsed SARIF results object
 * @param {string} moduleDir - The base directory for modules (e.g. 'modules')
 * @return {IssueCount} An object mapping module paths to issue counts
 */
const processSarif = (sarif, moduleDir) => {
  const results = sarif?.runs?.[0]?.results || [];
  return results.reduce((acc, { locations = [] }) => {
    const uri = locations[0]?.physicalLocation?.artifactLocation?.uri;
    const modulePath = uri && normalizeModulePath(uri, moduleDir);
    if (modulePath) {
      acc[modulePath] = (acc[modulePath] || 0) + 1;
    }
    return acc;
  }, {});
};

/**
 * Return an updated copy of the module result with tool results merged in.
 * The status is determined based on the number of issues found for that module:
 * if there are any issues, it's a 'failed' status; if there are no issues, it's
 * 'passed'; if the tool results are missing (null/undefined), it's 'skipped'.
 *
 * @param {ModuleResult} moduleResult - The module result object to extend
 * @param {string} toolName - The name of the tool (e.g. 'trivy', 'snyk')
 * @param {IssueCount|null|undefined} toolCounts - An object mapping module paths to issue counts, or null/undefined if the tool did not run
 * @return {ModuleResult} A new module result object with the tool results merged in
 */
const withToolResults = (moduleResult, toolName, toolCounts) => {
  const issueCount = toolCounts?.[moduleResult.module] || 0;
  return {
    ...moduleResult,
    [toolName]: toolCounts ? (issueCount === 0 ? 'passed' : 'failed') : 'skipped',
    [`${toolName}_issues`]: issueCount,
  };
};

const TRIVY_TOOL = 'trivy';
const SNYK_TOOL = 'snyk';

const STATUS_ICONS = { passed: '✅', failed: '❌', skipped: '⏭️' };

module.exports = async ({ context, github, core }) => {
  const moduleDir = process.env.MODULE_DIR;
  if (!moduleDir) {
    setFailed(core, 'MODULE_DIR environment variable is required');
    return;
  }

  // Read tftest results and initialize base results structure. We pivot the
  // results array into flat fields for merging with SARIF results.
  const tftestResults = await readResults('tftest-results.json') || [];
  /** @type {ModuleResult[]} */
  const baseResults = tftestResults.map(({ module, results = [] }) => {
    return results.reduce((acc, { check, status }) =>
      ({ ...acc, [check]: status }),
      { module, linting: 'skipped' }
    );
  });

  // Read and process SARIF results for Trivy and Snyk. The module path is
  // extracted from the file paths in the SARIF results and the number of issues
  // per module is counted. This allows us to determine the status for each tool
  // based on whether any issues were found for that module. If the SARIF file
  // is missing, we mark the tool as 'skipped' for all modules.
  const trivySarif = await readResults('trivy-results.sarif');
  const trivyResult = trivySarif && processSarif(trivySarif, moduleDir);

  const snykSarif = await readResults('snyk-results.sarif');
  const snykResult = snykSarif && processSarif(snykSarif, moduleDir);

  const results = baseResults
    .map(r => withToolResults(r, TRIVY_TOOL, trivyResult))
    .map(r => withToolResults(r, SNYK_TOOL, snykResult));

  // Build the markdown table for the comment. Each row represents a module and
  // its results across the different checks. For the Trivy and Snyk columns, if
  // there are any issues found (status 'failed'), we include a link to the
  // Security tab with a query to filter results for that specific module and
  // tool. We also include a summary below the table with the total number of
  // modules, how many passed, and how many failed. If there are any security
  // findings, we add a section with instructions to view the details in the
  // Security tab.

  const repoOwner = context.repo.owner;
  const repoName = context.repo.repo;
  const issueNumber = context.issue.number;

  const getStatusCell = (modulePath, status, issueCount, category) => {
    const icon = STATUS_ICONS[status] || '❓';
    const path = encodeURIComponent(relativeModulePath(modulePath, moduleDir));
    return status === 'failed' && issueCount > 0
      ? `${icon} [(${issueCount})](https://github.com/${repoOwner}/${repoName}/security/code-scanning?query=is%3Aopen+pr%3A${issueNumber}+tool%3A${category}+path%3A${path})`
      : icon;
  };

  const buildTableRow = ({ module: modulePath, structure, formatting, validation, linting, trivy, trivy_issues, snyk, snyk_issues }) => {
    const columns = [
      getStatusCell(modulePath, structure, 0, 'structure'),
      getStatusCell(modulePath, formatting, 0, 'formatting'),
      getStatusCell(modulePath, validation, 0, 'validation'),
      getStatusCell(modulePath, linting, 0, 'linting'),
      getStatusCell(modulePath, trivy, trivy_issues, TRIVY_TOOL),
      getStatusCell(modulePath, snyk, snyk_issues, SNYK_TOOL),
    ];
    return `| \`${modulePath}\` | ${columns.join(' | ')} |`;
  }

  const byName = (a, b) => a.module.localeCompare(b.module);

  const passedModules = results.filter(r =>
    r.structure === 'passed' &&
    r.formatting === 'passed' &&
    r.validation === 'passed' &&
    r.trivy === 'passed' &&
    (r.snyk === 'passed' || r.snyk === 'skipped')
  ).length;

  const hasSecurityFindings = results.some(r =>
    (r.trivy === 'failed' && r.trivy_issues > 0) ||
    (r.snyk === 'failed' && r.snyk_issues > 0)
  );

  const securitySection = hasSecurityFindings
    ? `\n\n### 🔍 Security Findings\n\nSecurity issues have been detected. Click the linked numbers in the trivy/Snyk columns above to view detailed findings in the [Security tab](https://github.com/${repoOwner}/${repoName}/security/code-scanning?query=is%3Aopen+pr%3A${issueNumber}).`
    : '';

  const output = `## Terraform Module Validation Results

| Module | Structure | Formatting | Validation | Linting | Trivy | Snyk |
|--------|-----------|------------|------------|---------|-------|------|
${results.sort(byName).map(buildTableRow).join('\n')}

**Summary:** modules: ${results.length}, passed: ${passedModules}, failed: ${results.length - passedModules}${securitySection}

<!-- terraform-validation-summary -->`;

  // Return the status overall status - if any module has a failure in core
  // categories, mark the check as failed.
  const hasFailed = results.some(r =>
    r.structure === 'failed' ||
    r.formatting === 'failed' ||
    r.validation === 'failed'
  );

  await reportResults({ github, repoOwner, repoName, issueNumber, output });
  if (hasFailed) {
    setFailed(core, 'One or more modules failed validation checks');
  }
};

/**
 * Set the action as failed with the provided message. If the core object is not
 * available (e.g. when running outside of GitHub Actions), it will log the
 * error message to the console instead.
 *
 * @param {import('@actions/core')} core - The GitHub Actions core module
 * @param {string} message - The failure message to set
 */
const setFailed = (core, message) => {
  if (core && typeof core.setFailed === 'function') {
    core.setFailed(message);
  } else {
    console.error(`Error: ${message}`);
  }
}

/**
 * Check for existing comment by this bot to update, otherwise create new
 * comment with results. This ensures we don't spam the PR with multiple
 * comments on each run.
 *
 * @param {Object} params
 * @param {import('@actions/github').GitHub} params.github - The GitHub client instance
 * @param {string} params.repoOwner - The repository owner
 * @param {string} params.repoName - The repository name
 * @param {number} params.issueNumber - The pull request number to comment on
 * @param {string} params.output - The markdown content to post in the comment
 */
const reportResults = async ({ github, repoOwner, repoName, issueNumber, output }) => {
  if (!github) {
    console.warn('GitHub client not available, skipping comment posting');
    console.log('Output:\n', output);
    return;
  }

  const { data: comments } = await github.rest.issues.listComments({
    owner: repoOwner,
    repo: repoName,
    issue_number: issueNumber,
  });

  const existingComment = comments.find(c =>
    c.user.type === 'Bot' && c.body.includes('<!-- terraform-validation-summary -->')
  );

  const commentParams = {
    owner: repoOwner,
    repo: repoName,
    body: output,
  };

  existingComment
    ? await github.rest.issues.updateComment({ ...commentParams, comment_id: existingComment.id })
    : await github.rest.issues.createComment({ ...commentParams, issue_number: issueNumber });
};
