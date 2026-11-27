import { describe, it, expect } from 'vitest';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { allExports, scenariosFixture } from '../src/fixtures.js';
import { SecurityScenarioSchema, parseScenarioSuite } from '../src/schema.js';
import { SCENARIO_REGISTRY } from '../src/threat-control-map.js';

const root = path.resolve(__dirname, '..');
const exportsByPath = allExports();

describe('committed language-neutral exports', () => {
  for (const [rel, value] of Object.entries(exportsByPath)) {
    it(`${rel} matches the library (set UPDATE_FIXTURES=1 to regenerate)`, () => {
      const file = path.join(root, rel);
      const text = JSON.stringify(value, null, 2) + '\n';
      if (process.env.UPDATE_FIXTURES === '1') {
        mkdirSync(path.dirname(file), { recursive: true });
        writeFileSync(file, text);
      }
      expect(existsSync(file)).toBe(true);
      expect(readFileSync(file, 'utf8')).toBe(text);
    });
  }
});

describe('scenarios.json round-trips', () => {
  it('parses back into valid scenarios once the derived block is removed', () => {
    const raw = JSON.parse(JSON.stringify(scenariosFixture())) as { scenarios: Record<string, unknown>[] };
    const stripped = raw.scenarios.map(({ derived: _derived, ...s }) => s);
    expect(() => parseScenarioSuite(stripped, SCENARIO_REGISTRY)).not.toThrow();
  });

  it('carries derived outcomes equal to the declared expectations', () => {
    for (const s of scenariosFixture().scenarios) {
      expect(s.derived.enforcement, s.id).toBe(s.expected.enforcement);
      expect(s.derived.detection, s.id).toBe(s.expected.detection);
      expect(s.derived.evidence, s.id).toBe(s.expected.evidence);
    }
  });

  it('every scenario passes the structural schema', () => {
    for (const s of scenariosFixture().scenarios) {
      const { derived: _d, ...rest } = s;
      expect(SecurityScenarioSchema.safeParse(rest).success, s.id).toBe(true);
    }
  });
});
