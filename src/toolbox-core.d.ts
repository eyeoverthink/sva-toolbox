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
  /** Mint a signed SVA-ER/1 receipt over the decisions so far (one entry per decision). */
  receipt(opts?: { keypair?: Ed25519Keypair | null; seedHex?: string | null; agencyName?: string; missionId?: string; issuedAt?: string }): Promise<MintResult>;
}

export const DEFAULT_AGENT_CARDS: AgentActionCard[];

/** Card analysis used by the gate: block on injection markers, secret patterns or destructive-command patterns. */
export function analyzeAgentAction(action: { id: string; agent: string; tool: string; summary: string; payload: string }): AgentActionCard;
/** Names of the destructive / remote-code command rules that match (empty when none). */
export function detectDestructive(payload: string): string[];

export interface Ed25519Keypair {
  publicKeyHex: string;
  /** The private key as a 32-byte hex seed: keep it secret. */
  seedHex: string;
  fxId: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface SvaEr1Receipt {
  spec: 'sva-er/1';
  agency: { name: string; publicKey: string };
  statement: Record<string, unknown>;
  statementSig: string;
  entries: Array<Record<string, unknown>>;
}

export interface MintResult {
  receipt: SvaEr1Receipt;
  deliverable: string;
  opegEnvelope: Record<string, unknown>;
  publicKeyHex: string;
  fxId: string;
  keypair: Ed25519Keypair;
}

export interface VerifyResult {
  ok: boolean;
  outcome: 'verified' | 'integrity_only' | 'untrusted_signer' | 'verification_failed' | 'rejected_malformed';
  deliverable: 'verified' | 'verification_failed' | 'not_checked';
  clock: string;
  signer?: string;
  merkleEncoding?: 'rfc6962';
  trust?: 'pinned' | 'unpinned' | 'rejected';
  reason?: string;
}

export function canonicalJson(value: unknown): string;
export function sha256HexAsync(data: string | Uint8Array): Promise<string>;
export function isSmallOrderKey(pubHex: string): boolean;
export function generateEd25519KeypairAsync(): Promise<Ed25519Keypair>;
export function keypairFromSeedHexAsync(seedHex: string): Promise<Ed25519Keypair>;
export function mintSvaEr1Async(opts: {
  agencyName?: string;
  missionId?: string;
  rSan: Record<string, unknown>;
  events?: Array<{ kind?: string; ts?: string; actor?: string; data?: Record<string, unknown> }>;
  clockStatus?: 'attested' | 'drift' | 'unattested';
  issuedAt?: string;
  keypair?: Ed25519Keypair | null;
  seedHex?: string | null;
}): Promise<MintResult>;
export function verifySvaEr1Async(
  receipt: unknown,
  opts?: { deliverable?: string | object | null; expectedPublicKeys?: string | string[] | null; allowUnpinned?: boolean }
): Promise<VerifyResult>;
