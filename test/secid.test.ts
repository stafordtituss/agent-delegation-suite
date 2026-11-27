import { describe, it, expect } from 'vitest';
import { SOURCES, TABLE5_ROW_SECIDS, THREAT_FAMILIES, table5RowSecid } from '../src/threat-control-map.js';

const DOC = 'secid:reference/cloudsecurityalliance.org/artifacts#agentic-ai-identity-and-access-management-a-new-approach';

describe('SecID references to the CSA publication', () => {
  it('cites the paper with the reference that resolves in SecID', () => {
    expect(SOURCES['csa-agentic-iam-2025'].secid).toBe(DOC);
  });

  it('gives every threat family a Table 5 row reference matching agentic-iam-threat-catalog', () => {
    for (const [family, mapping] of Object.entries(THREAT_FAMILIES)) {
      expect(TABLE5_ROW_SECIDS[family as keyof typeof TABLE5_ROW_SECIDS]).toBe(`${DOC}/table-5/row-${mapping.table5Row}`);
    }
    expect(table5RowSecid(4)).toBe(`${DOC}/table-5/row-4`);
  });

  it('maps the seven families to the seven distinct rows', () => {
    expect(new Set(Object.values(TABLE5_ROW_SECIDS)).size).toBe(7);
  });
});
