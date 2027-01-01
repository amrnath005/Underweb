#!/usr/bin/env node
// bin/underweb-cli.js
// Zero-dependency Headless CLI Auditor for Underweb (v1.4.0).
// Supports single-file (--input) or batch-directory (--input-dir) HAR 1.2 / JSON auditing,
// optional baseline regression gating (--baseline), scope rules (--scope), hardening pack export
// (--format hardening --platform <target>), minimum score gating (--min-score),
// unified SARIF 2.1.0 / Markdown / JSON / summary output, and CI exit codes (0 pass, 1 fail, 2 usage error).

import fs from 'fs';
import path from 'path';
import { HarImporter } from '../src/security/har-importer.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { SarifGenerator } from '../src/security/sarif-generator.js';
import { SessionDiffEngine } from '../src/security/session-diff-engine.js';
import { HardeningPackGenerator } from '../src/security/hardening-pack-generator.js';
import { ComplianceMatrix } from '../src/security/compliance-matrix.js';
import { buildExecutiveMarkdown, buildPrCommentMarkdown } from '../src/ui/dashboard/panels/export-utils.js';

function parseArgs(argv) {
  const opts = {
    input: '',
    inputDir: '',
    baseline: '',
    scope: '',
    format: 'summary',
    platform: 'auto',
    output: '',
    failOn: 'HIGH',
    minScore: null,
    help: false
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--input' || arg === '-i') opts.input = argv[++i] || '';
    else if (arg === '--input-dir' || arg === '-d') opts.inputDir = argv[++i] || '';
    else if (arg === '--baseline' || arg === '-b') opts.baseline = argv[++i] || '';
    else if (arg === '--scope' || arg === '-s') opts.scope = argv[++i] || '';
    else if (arg === '--format' || arg === '-f') opts.format = String(argv[++i] || 'summary').toLowerCase();
    else if (arg === '--platform' || arg === '-p') opts.platform = String(argv[++i] || 'auto').toLowerCase();
    else if (arg === '--output' || arg === '-o') opts.output = argv[++i] || '';
    else if (arg === '--fail-on') opts.failOn = String(argv[++i] || 'HIGH').toUpperCase();
    else if (arg === '--min-score') {
      const parsed = Number(argv[++i]);
      opts.minScore = Number.isFinite(parsed) ? parsed : null;
    }
  }
  return opts;
}

function printHelp() {
  console.log(`Underweb Headless Passive CI Auditor (v1.4.0)

Usage:
  node bin/underweb-cli.js --input <file.har|snapshot.json> [options]
  node bin/underweb-cli.js --input-dir <folder> [options]

Options:
  -i, --input <path>      HAR 1.2 archive or Underweb session JSON snapshot
  -d, --input-dir <dir>   Batch-audit all .har / .json files inside a directory
  -b, --baseline <path>   Optional baseline HAR/JSON for regression gating (single-file mode)
  -s, --scope <rules>     Optional scope rules (e.g. "*.example.com,-staging.example.com")
  -f, --format <type>     Output format: summary | markdown | pr-comment | html | sarif | json | hardening (default: summary)
  -p, --platform <name>   Hardening target (auto | nginx | vercel | netlify | nextjs | express | django | fastapi | apache | caddy | cf-worker | ...)
  -o, --output <path>     Write formatted report to file instead of stdout
      --fail-on <level>   Fail threshold: CRITICAL | HIGH | MEDIUM | LOW | NONE (default: HIGH)
      --min-score <0-100> Optional minimum security score threshold for CI gating
  -h, --help              Show this help text
`);
}

function writeOrPrint(rendered, outputPath) {
  if (outputPath) {
    const outPath = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, rendered, 'utf8');
  } else {
    console.log(rendered);
  }
}

function auditSingleFile(filePath, scope) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const session = HarImporter.loadSession(raw);
  const cookies = Array.isArray(session?.runtime?.storage?.cookies) ? session.runtime.storage.cookies : [];
  const report = SecurityAnalyzer.analyze(session, cookies, { scopeRules: scope });
  return { filePath, session, report };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.input && !opts.inputDir)) {
    printHelp();
    process.exit(opts.help ? 0 : 2);
  }

  // Batch directory mode
  if (opts.inputDir) {
    const dir = path.resolve(opts.inputDir);
    const files = fs.readdirSync(dir)
      .filter(f => /\.(har|json)$/i.test(f))
      .sort()
      .map(f => path.join(dir, f));

    if (files.length === 0) {
      console.error(`No .har or .json files found in ${dir}`);
      process.exit(2);
    }

    const dedupe = new Map();
    const pages = [];
    let totalBugs = 0;
    let minObservedScore = null;

    for (const file of files) {
      const { session, report } = auditSingleFile(file, opts.scope);
      totalBugs += report.runtimeBugs?.stats?.totalBugs || 0;
      if (typeof report.score === 'number') {
        minObservedScore = minObservedScore === null ? report.score : Math.min(minObservedScore, report.score);
      }
      pages.push({
        file: path.basename(file),
        target: session.url || session.primaryDomain || path.basename(file),
        grade: report.grade,
        score: report.score,
        findingsCount: report.totalFindings,
        bugsCount: report.runtimeBugs?.stats?.totalBugs || 0
      });
      for (const f of (report.findings || [])) {
        const key = `${f.id}|${(f.affectedUrl || session.url || '').split('?')[0]}|${f.parameter || ''}|${f.line || 1}`;
        if (!dedupe.has(key)) dedupe.set(key, f);
      }
    }

    const allFindings = Array.from(dedupe.values());
    const gate = opts.failOn === 'NONE'
      ? { passed: true, exitCode: 0, threshold: 'NONE', counts: SarifGenerator.buildCiSummary(allFindings, { failOn: 'CRITICAL' }).counts, blockingFindings: [] }
      : SarifGenerator.buildCiSummary(allFindings, { failOn: opts.failOn });
    const scoreFailed = opts.minScore !== null && minObservedScore !== null && minObservedScore < opts.minScore;

    let rendered = '';
    if (opts.format === 'sarif') {
      rendered = SarifGenerator.serialize(allFindings, { targetUrl: pages[0]?.target || dir });
    } else if (opts.format === 'json') {
      rendered = JSON.stringify({ version: '1.4.0', mode: 'batch', pagesScanned: pages.length, totalBugs, minObservedScore, minScoreGate: opts.minScore, pages, gate, findings: allFindings }, null, 2);
    } else if (opts.format === 'markdown' || opts.format === 'md') {
      rendered = [
        `# Underweb Batch Audit Report (${pages.length} capture(s))`,
        '',
        '| Capture | Target | Grade | Score | Findings | Bugs |',
        '| :--- | :--- | :-: | :-: | :-: | :-: |',
        ...pages.map(p => `| \`${p.file}\` | ${p.target} | ${p.grade || 'N/A'} | ${p.score ?? '-'} | ${p.findingsCount} | ${p.bugsCount} |`),
        '',
        `**Unique Findings:** ${allFindings.length} (C:${gate.counts.critical} H:${gate.counts.high} M:${gate.counts.medium} L:${gate.counts.low} I:${gate.counts.info})`,
        `**Severity Gate (--fail-on ${gate.threshold}):** ${gate.passed ? 'PASS' : `FAIL (${gate.blockingFindings.length} blocking)`}`,
        ...(opts.minScore !== null ? [`**Min Score Gate (--min-score ${opts.minScore}):** ${scoreFailed ? `FAIL (min ${minObservedScore})` : `PASS (min ${minObservedScore ?? 'N/A'})`}`] : [])
      ].join('\n');
    } else {
      rendered = [
        `Underweb Batch Audit (v1.4.0) — ${pages.length} capture(s) in ${path.basename(dir)}`,
        ...pages.map(p => `  - ${p.file}: Grade ${p.grade || 'N/A'} (${p.score ?? '-'}) | ${p.findingsCount} findings | ${p.bugsCount} bugs`),
        `Unique Findings: ${allFindings.length} (C:${gate.counts.critical} H:${gate.counts.high} M:${gate.counts.medium} L:${gate.counts.low} I:${gate.counts.info}) | Total Bugs: ${totalBugs}`,
        `Severity Gate (--fail-on ${gate.threshold}): ${gate.passed ? 'PASS' : `FAIL (${gate.blockingFindings.length} blocking)`}`,
        ...(opts.minScore !== null ? [`Min Score Gate (--min-score ${opts.minScore}): ${scoreFailed ? `FAIL (min ${minObservedScore})` : `PASS (min ${minObservedScore ?? 'N/A'})`}`] : [])
      ].join('\n');
    }

    writeOrPrint(rendered, opts.output);
    process.exit((!gate.passed || scoreFailed) ? 1 : 0);
  }

  // Single-file mode
  const { session, report } = auditSingleFile(path.resolve(opts.input), opts.scope);
  let diff = null;
  if (opts.baseline) {
    const rawBase = fs.readFileSync(path.resolve(opts.baseline), 'utf8');
    const baseSession = HarImporter.loadSession(rawBase);
    diff = SessionDiffEngine.compare(session, baseSession, report);
  }

  const gate = opts.failOn === 'NONE'
    ? { passed: true, exitCode: 0, threshold: 'NONE', counts: SarifGenerator.buildCiSummary(report.findings, { failOn: 'CRITICAL' }).counts, blockingFindings: [] }
    : SarifGenerator.buildCiSummary(report.findings, { failOn: opts.failOn });
  const scoreFailed = opts.minScore !== null && typeof report.score === 'number' && report.score < opts.minScore;

  let rendered = '';
  if (opts.format === 'hardening') {
    const pack = HardeningPackGenerator.generate(report, report.detectedTechs || [], opts.platform);
    rendered = pack.content;
    writeOrPrint(rendered, opts.output);
    process.exit(0);
  } else if (opts.format === 'html') {
    rendered = ComplianceMatrix.exportHtmlDossier(report, report.detectedTechs || []);
  } else if (opts.format === 'pr-comment' || opts.format === 'pr') {
    rendered = buildPrCommentMarkdown(report, gate, diff);
  } else if (opts.format === 'sarif') {
    rendered = SarifGenerator.serialize(report.findings, { targetUrl: session.url });
  } else if (opts.format === 'markdown' || opts.format === 'md') {
    rendered = buildExecutiveMarkdown(session, report, report.detectedTechs || [], session.runtime?.apis || []);
  } else if (opts.format === 'json') {
    rendered = JSON.stringify({
      version: '1.4.0',
      target: session.url,
      grade: report.grade,
      score: report.score,
      findingsCount: report.totalFindings,
      runtimeBugs: report.runtimeBugs?.stats || {},
      scopeAudit: report.scopeAudit || null,
      gate,
      minScoreGate: opts.minScore !== null ? { threshold: opts.minScore, passed: !scoreFailed } : null,
      diff,
      findings: report.findings
    }, null, 2);
  } else {
    const lines = [
      `Underweb Passive Audit (v1.4.0) — ${session.primaryDomain || session.url || 'Target'}`,
      `Grade: ${report.grade || 'N/A'} (${report.score !== null ? `${report.score}/100` : report.assessmentState}) | Findings: ${report.totalFindings} (C:${gate.counts.critical} H:${gate.counts.high} M:${gate.counts.medium} L:${gate.counts.low} I:${gate.counts.info}) | Runtime Bugs: ${report.runtimeBugs?.stats?.totalBugs || 0}`,
      `Severity Gate (--fail-on ${gate.threshold}): ${gate.passed ? 'PASS' : `FAIL (${gate.blockingFindings.length} blocking)`}`
    ];
    if (opts.minScore !== null) {
      lines.push(`Min Score Gate (--min-score ${opts.minScore}): ${scoreFailed ? `FAIL (${report.score} < ${opts.minScore})` : `PASS (${report.score ?? 'N/A'})`}`);
    }
    if (diff) {
      lines.push(`Baseline Diff Gate: ${diff.gateStatus} (Score Delta: ${diff.scoreDelta > 0 ? '+' : ''}${diff.scoreDelta}, Header Regressions: ${diff.headerRegressions.length}, 5xx Delta: ${diff.bugDelta.http5xxDelta})`);
    }
    rendered = lines.join('\n');
  }

  writeOrPrint(rendered, opts.output);
  const diffFailed = !!(diff && diff.gateStatus === 'FAIL_REGRESSION' && opts.failOn !== 'NONE');
  process.exit((!gate.passed || diffFailed || scoreFailed) ? 1 : 0);
}

main();
