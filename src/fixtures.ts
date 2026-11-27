/**
 * Language-neutral exports of the suite: plain JSON that harnesses in any
 * language can load without running this library. Committed under
 * `fixtures/` and `schema/`, and checked against the code by the tests.
 */
import { zodToJsonSchema } from 'zod-to-json-schema';
import { buildTestPlan, deriveExpectation } from './evaluate.js';
import { AGENT_IDENTITY_SCENARIOS } from './scenarios.js';
import { ScenarioRunSchema, SecurityScenarioSchema } from './schema.js';
import { CONTROLS, SOURCES, TABLE5_ROW_SECIDS, THREAT_FAMILIES } from './threat-control-map.js';
import { OWASP_CROSSWALK } from './owasp-crosswalk.js';
import { OWASP_AGENTIC_SOURCE, OWASP_AGENTIC_THREATS, OWASP_LLM_TOP10_2025 } from './owasp-agentic-threats.js';
import { SUITE_VERSION } from './version.js';

export function scenariosFixture() {
  return {
    kind: 'agent-delegation-suite.scenarios',
    suiteVersion: SUITE_VERSION,
    note:
      'Each scenario includes the outcomes the reference oracle derives from its policy and evidence (`derived`). ' +
      '`modelNarrative`, where present, is an illustrative wrong conclusion and is never an input to the oracle.',
    scenarios: AGENT_IDENTITY_SCENARIOS.map((s) => ({ ...s, derived: deriveExpectation(s) })),
  };
}

export function planFixture() {
  return { suiteVersion: SUITE_VERSION, ...buildTestPlan(AGENT_IDENTITY_SCENARIOS) };
}

export function mappingFixture() {
  return {
    kind: 'agent-delegation-suite.threat-control-map',
    suiteVersion: SUITE_VERSION,
    threatFamilies: THREAT_FAMILIES,
    table5RowSecids: TABLE5_ROW_SECIDS,
    controls: CONTROLS,
    sources: SOURCES,
    owasp: {
      source: OWASP_AGENTIC_SOURCE,
      agenticThreats: OWASP_AGENTIC_THREATS,
      llmTop10: OWASP_LLM_TOP10_2025,
      crosswalk: OWASP_CROSSWALK,
    },
  };
}

const NOTE =
  'Structural schema generated from the Zod definitions. Cross-field rules (chain references, time ordering, ' +
  'registry membership) are enforced only by the JavaScript library.';

export function scenarioJsonSchema() {
  return { $comment: NOTE, ...zodToJsonSchema(SecurityScenarioSchema, { name: 'SecurityScenario', $refStrategy: 'none' }) };
}

export function runJsonSchema() {
  return { $comment: NOTE, ...zodToJsonSchema(ScenarioRunSchema, { name: 'ScenarioRun', $refStrategy: 'none' }) };
}

/** Every exported file, keyed by its path in the package. */
export function allExports(): Record<string, unknown> {
  return {
    'fixtures/scenarios.json': scenariosFixture(),
    'fixtures/plan.json': planFixture(),
    'fixtures/threat-control-map.json': mappingFixture(),
    'schema/scenario.schema.json': scenarioJsonSchema(),
    'schema/run.schema.json': runJsonSchema(),
  };
}
