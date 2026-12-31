#!/usr/bin/env node
// bin/underweb-cli.js
// Zero-dependency Headless CLI Auditor for Underweb (v1.4.0).
// Accepts a HAR 1.2 capture or Underweb JSON snapshot, runs the passive SecurityAnalyzer pipeline,
// optionally diffs against a baseline snapshot, emits summary/Markdown/SARIF 2.1.0/JSON,
// and exits non-zero when CI threshold or regression gates fail.

import fs from 'fs';
import path from 'path';
import { HarImporter } from '../src/security/har-importer.js';
import { SecurityAnalyzer } from '../src/security/security-analyzer.js';
import { SarifGenerator } from '../src/security/sarif-generator.js';
import { SessionDiffEngine } from '../src/security/session-diff-engine.js';
import { buildExecutiveMarkdown } from '../src/ui/dashboard/panels/export-utils.js';

function parseArgs(argv) {
  const opts = {
    input: '',
    baseline: '',
    scope: '',
    format: 'summary',
    output: '',
    failOn: 'HIGH',
    help: false
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--input' || arg === '-i') opts.input = argv[++i] || '';
    else if (arg === '--baseline' || arg === '-b') opts.baseline = argv[++i] || '';
    else if (arg === '--scope' || arg === '-s') opts.scope = argv[++i] || '';
    else if (arg === '--format' || arg === '-f') opts.format = String(argv[++i] || 'summary').toLowerCase();
    else if (arg === '--output' || arg === '-o') opts.output = argv[++i] || '';
    else if (arg === '--fail-on') opts.failOn = String(argv[++i] || 'HIGH').toUpperCase();
  }
  return opts;
}

function printHelp() {
  console.log(`Underweb Headless Passive CI Auditor (v1.4.0)

Usage:
  node bin/underweb-cli.js --input <file.har|snapshot.json> [options]

Options:
  -i, --input <path>      HAR 1.2 archive or Underweb session JSON snapshot (required)
  -b, --baseline <path>   Optional baseline HAR/JSON for regression gating (SessionDiffEngine)
  -s, --scope <rules>     Optional scope rules (e.g. "*.example.com,-staging.example.com")
  -f, --format <type>     Output format: summary | markdown | sarif | json (default: summary)
  -o, --output <path>     Write formatted report to file instead of stdout only
      --fail-on <level>   Fail threshold: CRITICAL | HIGH | MEDIUM | LOW | NONE (default: HIGH)
  -h, --help              Show this help text
`);
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.input) {
    printHelp();
    process.exit(opts.help ? 0 : 2);
  }

  const rawInput = fs.readFileSync(path.resolve(opts.input), 'utf8');
  const session = HarImporter.loadSession(rawInput);
  const cookies = Array.isArray(session?.runtime?.storage?.cookies) ? session.runtime.storage.cookies : [];
  const report = SecurityAnalyzer.analyze(session, cookies, { rawScopeRules: opts.scope });

  let diff = null;
  if (opts.baseline) {
    const rawBase = fs.readFileSync(path.resolve(opts.baseline), 'utf8');
    const baseSession = HarImporter.loadSession(rawBase);
    diff = SessionDiffEngine.compare(session, baseSession, report);
  }

  const gate = opts.failOn === 'NONE'
    ? { passed: true, exitCode: 0, threshold: 'NONE', counts: SarifGenerator.buildCiSummary(report.findings, { failOn: 'CRITICAL' }).counts, blockingFindings: [] }
    : SarifGenerator.buildCiSummary(report.findings, { failOn: opts.failOn });

  let rendered = '';
  if (opts.format === 'sarif') {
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
      gate,
      diff,
      findings: report.findings
    }, null, 2);
  } else {
    const lines = [
      `Underweb Passive Audit (v1.4.0) — ${session.primaryDomain || session.url || 'Target'}`,
      `Grade: ${report.grade || 'N/A'} (${report.score !== null ? `${report.score}/100` : report.assessmentState}) | Findings: ${report.totalFindings} (C:${gate.counts.critical} H:${gate.counts.high} M:${gate.counts.medium} L:${gate.counts.low} I:${gate.counts.info}) | Runtime Bugs: ${report.runtimeBugs?.stats?.totalBugs || 0}`,
      `Severity Gate (--fail-on ${gate.threshold}): ${gate.passed ? 'PASS' : `FAIL (${gate.blockingFindings.length} blocking)`}`
    ];
    if (diff) {
      lines.push(`Baseline Diff Gate: ${diff.gateStatus} (Score Delta: ${diff.scoreDelta > 0 ? '+' : ''}${diff.scoreDelta}, Header Regressions: ${diff.headerRegressions.length}, 5xx Delta: ${diff.bugDelta.http5xxDelta})`);
    }
    rendered = lines.join('\n');
  }

  if (opts.output) {
    const outPath = path.resolve(opts.output);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, rendered, 'utf8');
  } else {
    console.log(rendered);
  }

  const diffFailed = !!(diff && diff.gateStatus === 'FAIL_REGRESSION' && opts.failOn !== 'NONE');
  process.exit((!gate.passed || diffFailed) ? 1 : 0);
}

main();
