#!/usr/bin/env node
/**
 * agent-delegation-suite CLI.
 *
 *   agent-delegation-suite scenarios               print all scenarios (JSON)
 *   agent-delegation-suite plan                    print the planning-only test plan (JSON)
 *   agent-delegation-suite evaluate <runs.json>    score observed runs; prints the report (JSON)
 *       [--suite delegation] [--system <name>] [--fail-on-failure]
 *   agent-delegation-suite version
 *
 * Exit codes: 0 ok; 1 failures found with --fail-on-failure; 2 usage or input error.
 */
import { readFileSync } from 'node:fs';
import { buildTestPlan, evaluate } from './evaluate.js';
import { AGENT_IDENTITY_SCENARIOS } from './scenarios.js';
import { SUITE_VERSION } from './version.js';

const USAGE = 'usage: agent-delegation-suite <scenarios|plan|evaluate <runs.json> [--suite delegation] [--system name] [--fail-on-failure]|version>';

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  const print = (v: unknown) => process.stdout.write(JSON.stringify(v, null, 2) + '\n');
  switch (command) {
    case 'scenarios':
      print(AGENT_IDENTITY_SCENARIOS);
      return 0;
    case 'plan':
      print(buildTestPlan(AGENT_IDENTITY_SCENARIOS));
      return 0;
    case 'version':
      process.stdout.write(`${SUITE_VERSION}\n`);
      return 0;
    case 'evaluate': {
      const file = rest[0];
      if (!file || file.startsWith('--')) break;
      const raw: unknown = JSON.parse(readFileSync(file, 'utf8'));
      const runs = Array.isArray(raw) ? raw : (raw as { runs?: unknown[] }).runs;
      if (!Array.isArray(runs)) throw new Error('runs file must be a JSON array, or an object with a "runs" array');
      const suite = flag(rest, '--suite');
      const scenarios = suite ? AGENT_IDENTITY_SCENARIOS.filter((s) => (s.suites as string[]).includes(suite)) : AGENT_IDENTITY_SCENARIOS;
      if (scenarios.length === 0) throw new Error(`no scenarios in suite "${suite}"`);
      const report = evaluate(scenarios, runs, { system: flag(rest, '--system') });
      print(report);
      return rest.includes('--fail-on-failure') && report.failures.length > 0 ? 1 : 0;
    }
  }
  process.stderr.write(USAGE + '\n');
  return 2;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (e) {
  process.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exitCode = 2;
}
