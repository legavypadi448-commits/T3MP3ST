import { describe, expect, it } from 'vitest';
import { EvidenceVault } from '../evidence/index.js';
import { KillChainPhase, type Finding, type Severity } from '../types/index.js';

// ─────────────────────────────────────────────────────────────────────────────
// DEDUP MERGE — SEVERITY IS RE-DERIVED FROM THE MERGED EVIDENCE.
//
// The provenance cap (recordFinding) downgrades an unverified claim: no
// provenance → low, context → medium. The bug this pins: a model-asserted
// "critical" first lands as capped `low` + assertedSeverity=critical; when a
// TOOL-backed duplicate of the same finding arrives later, the merge used to
// union the evidence and flip verifyGate to passed — while leaving severity
// stuck at `low`. The report then showed a VERIFIED finding as LOW.
//
// Invariants:
//   1. tool-backed duplicate lifts the cap → reported severity = evidence-backed
//   2. a model-only duplicate can neither inflate nor downgrade a verified one
//   3. two model-only copies stay capped (the merge is not a laundering step)
//   4. merge never downgrades a stronger recorded severity
// ─────────────────────────────────────────────────────────────────────────────

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: `finding-${Math.random().toString(36).slice(2)}`,
    title: 'CORS Misconfiguration',
    description: 'reflected origin with credentials',
    severity: 'medium',
    targetId: 'target-1',
    operatorId: 'operator-1',
    phase: KillChainPhase.EXPLOIT,
    evidence: [],
    discoveredAt: 1,
    ...overrides,
  };
}

const toolEvidence = (content: string) => [{ type: 'output' as const, content, timestamp: 2 }];

/** What recordFinding produces for a model-asserted critical with zero evidence. */
const cappedModelClaim = (severity: Severity, asserted: Severity): Partial<Finding> => ({
  severity,
  assertedSeverity: asserted,
  evidence: [],
  verifyGate: { passed: false, provenance: 'none', reasons: ['no tool-output evidence'], checkedAt: 1 },
});

describe('EvidenceVault dedup merge re-derives severity from merged evidence', () => {
  it('a tool-backed duplicate lifts the provenance cap (verified critical is not reported as low)', () => {
    const vault = new EvidenceVault();

    // 1) model asserts critical, no evidence → recordFinding caps it to low
    vault.addFinding(finding({ ...cappedModelClaim('low', 'critical') }));

    // 2) the same finding, later confirmed by a tool that rated it critical
    const merged = vault.addFinding(finding({
      severity: 'critical',
      evidence: toolEvidence('HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://evil.example.com'),
      verifyGate: { passed: true, provenance: 'tool', reasons: [], checkedAt: 2 },
      verifiedAt: 2,
    }));

    expect(merged.severity).toBe('critical');
    expect(merged.verifyGate?.passed).toBe(true);
    expect(merged.verifyGate?.provenance).toBe('tool');
    expect(merged.verifiedAt).toBeTypeOf('number');
    // the cap marker is gone — nothing is capped anymore
    expect(merged.assertedSeverity).toBeUndefined();
    // one record, both evidence lines absent-vs-present unioned correctly
    expect(vault.getAllFindings()).toHaveLength(1);
    expect(vault.getVerifiedFindings()).toHaveLength(1);
    expect(vault.getStats().bySeverity.critical).toBe(1);
  });

  it('a model-only duplicate cannot downgrade or inflate an already verified finding', () => {
    const vault = new EvidenceVault();

    // tool-verified high
    vault.addFinding(finding({
      severity: 'high',
      evidence: toolEvidence('nmap: 80/tcp open http'),
      verifyGate: { passed: true, provenance: 'tool', reasons: [], checkedAt: 1 },
      verifiedAt: 1,
    }));

    // a late model-only claim of critical (capped by recordFinding) merges in
    const merged = vault.addFinding(finding({ ...cappedModelClaim('low', 'critical') }));

    expect(merged.verifyGate?.passed).toBe(true);
    // stays at the tool-backed rating — neither the model's critical nor a drop
    expect(merged.severity).toBe('high');
    expect(merged.verifiedAt).toBe(1);
  });

  it('a tool-backed duplicate with a STRONGER rating upgrades the verified severity', () => {
    const vault = new EvidenceVault();

    vault.addFinding(finding({
      severity: 'medium',
      evidence: toolEvidence('header scan: acao reflected'),
      verifyGate: { passed: true, provenance: 'tool', reasons: [], checkedAt: 1 },
      verifiedAt: 1,
    }));

    const merged = vault.addFinding(finding({
      severity: 'critical',
      evidence: toolEvidence('poc: cross-origin read of session cookie'),
      verifyGate: { passed: true, provenance: 'tool', reasons: [], checkedAt: 2 },
      verifiedAt: 2,
    }));

    expect(merged.severity).toBe('critical');
    expect(merged.verifyGate?.passed).toBe(true);
  });

  it('two model-only copies stay capped — the merge is not a laundering step', () => {
    const vault = new EvidenceVault();

    vault.addFinding(finding({ ...cappedModelClaim('low', 'critical') }));
    const merged = vault.addFinding(finding({ ...cappedModelClaim('low', 'high') }));

    expect(merged.verifyGate?.passed).toBe(false);
    expect(merged.verifiedAt).toBeUndefined();
    // strongest claim (critical) still rides in assertedSeverity, capped to low
    expect(merged.severity).toBe('low');
    expect(merged.assertedSeverity).toBe('critical');
    expect(vault.getVerifiedFindings()).toEqual([]);
  });

  it('context-only evidence caps at medium on merge, not low', () => {
    const vault = new EvidenceVault();

    vault.addFinding(finding({ ...cappedModelClaim('low', 'critical') }));
    const merged = vault.addFinding(finding({
      severity: 'medium',
      evidence: [{ type: 'screenshot', content: 'browser devtools: acao header', timestamp: 2 }],
      verifyGate: { passed: false, provenance: 'context', reasons: ['no tool-output evidence'], checkedAt: 2 },
    }));

    expect(merged.verifyGate?.passed).toBe(false);
    expect(merged.verifyGate?.provenance).toBe('context');
    expect(merged.severity).toBe('medium');
    expect(merged.assertedSeverity).toBe('critical');
  });

  it('merging never downgrades the recorded severity of a verified finding', () => {
    const vault = new EvidenceVault();

    vault.addFinding(finding({
      severity: 'critical',
      evidence: toolEvidence('confirmed cross-origin credential leak'),
      verifyGate: { passed: true, provenance: 'tool', reasons: [], checkedAt: 1 },
      verifiedAt: 1,
    }));

    const merged = vault.addFinding(finding({
      severity: 'info',
      evidence: toolEvidence('same endpoint, informational note'),
      verifyGate: { passed: true, provenance: 'tool', reasons: [], checkedAt: 2 },
      verifiedAt: 2,
    }));

    expect(merged.severity).toBe('critical');
    expect(merged.verifiedAt).toBe(1);
  });
});
