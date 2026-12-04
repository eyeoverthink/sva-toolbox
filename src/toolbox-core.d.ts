export interface SecretFinding {
  start: number;
  end: number;
  type: string;
  value: string;
}

export class SealSession {
  readonly size: number;
  apply(text: string, findings?: SecretFinding[]): string;
  unseal(text: string, opts?: { json?: boolean }): string;
  audit(payload: string): { clean: boolean; leaks: string[] };
}

export function crc32(bytes: Uint8Array): number;
export function detectSecrets(text: string): SecretFinding[];
export function stripHidden(text: string): string;
export function scanInjection(text: string): {
  score: number;
  flags: string[];
  hiddenCount: number;
  suspicious: boolean;
};
export function buildPkzip(entries: Array<{ name: string; data: Uint8Array | string }>): Uint8Array;
export function parsePkzip(zipBytes: Uint8Array): Array<{ name: string; size: number; crc32: number; data: Uint8Array }>;

export interface AgentActionCard {
  id: string;
  agent: string;
  tool: string;
  summary: string;
  payload: string;
  recommended: 'approve' | 'block';
  reason: string;
  riskFlags: string[];
  leaks: SecretFinding[];
}

export class AgentApprovalQueue {
  constructor(cards?: AgentActionCard[]);
  current(): AgentActionCard | null;
  pendingCount(): number;
  decide(id: string, decision: 'approve' | 'block', feedback?: string): {
    id: string;
    tool: string;
    decision: 'approve' | 'block';
    recommended: 'approve' | 'block';
    matchedRecommendation: boolean;
    feedback: string;
    decidedAt: string;
  };
  history(): Array<ReturnType<AgentApprovalQueue['decide']>>;
}

export const DEFAULT_AGENT_CARDS: AgentActionCard[];
