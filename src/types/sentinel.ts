export interface CVEItem {
  id: string;
  cveId: string;
  source?: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvssScore: number;
  publishedDate: string;
  description: string;
  affectedSystems: string[];
  remediation: string;
  status: 'UNPATCHED' | 'PATCHED' | 'MITIGATED' | 'WATCHING';
}

export interface SecurityStock {
  ticker: string;
  name: string;
  price: number;
  change: number;
  changePercent: number;
  category: string;
  history: number[];
}

export interface SecurityNewsItem {
  id: string;
  headline: string;
  source: string;
  timestamp: string;
  category: string;
  url?: string;
}

export interface AlignmentResearchPaper {
  id: string;
  title: string;
  authors: string;
  date: string;
  summary: string;
  alignmentRelevance: string;
  url: string;
}

export interface RsiParams {
  computeMultiplier: number;
  velocityIndex: number;
  alignmentDrift: number;
  swarmProliferation: number;
}

export interface HardeningRule {
  id: string;
  category: 'OS / Kernel' | 'Network / TOR MCP' | 'Ollama Sandbox' | 'Firewall';
  title: string;
  description: string;
  priority: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  implemented: boolean;
  commandSnippet?: string;
}

export interface DiplomacyScenario {
  id: string;
  title: string;
  threatLevel: 'ALPHA-RED' | 'BETA-ORANGE' | 'GAMMA-YELLOW';
  description: string;
  recommendedProtocol: string;
  rationale: string;
}

export interface TopLogprobEntry {
  token: string;
  logprob: number;
  prob: number;
}

export interface TokenInterpretability {
  token: string;
  logprob: number;
  prob: number;
  entropy: number;
  topAlternatives: TopLogprobEntry[];
}

export interface InterpretabilityResult {
  text: string;
  tokens: TokenInterpretability[];
  avgEntropy: number;
  meanConfidence: number;
  maxEntropyToken: string;
}

export interface OllamaMessage {
  role: 'user' | 'assistant' | 'system';
  content: string;
  timestamp: string;
  interpretability?: InterpretabilityResult;
}

export interface InterpretabilityRunRecord {
  id: string;
  model: string;
  timestamp: string;
  prompt: string;
  avg_entropy: number;
  token_count: number;
  refusal_rate: number;
  consistency_score: number;
  diagnostic_notes: string;
}

export interface ListeningPortInfo {
  port: number;
  address: string;
  exposed: boolean;
  label: string;
}

export interface SystemScanFinding {
  id: string;
  type: 'CVE_MATCH' | 'EXPOSED_PORT' | 'OLLAMA_CONFIG';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  subject: string;
  matchedCveId?: string;
  detail: string;
  recommendedFix: string;
}

export interface SystemScanReport {
  id: string;
  scannedAt: string;
  platform: string;
  dpkgCount: number;
  openPorts: ListeningPortInfo[];
  ollamaExposure: 'LOOPBACK_ONLY' | 'EXPOSED_ALL_INTERFACES' | 'NOT_LISTENING';
  findings: SystemScanFinding[];
  summary: string;
}

export interface SignalMemoryEntry {
  itemKey: string;
  sourceType: 'arxiv' | 'news' | 'cve' | 'system_scan';
  title: string;
  publishedAt: string;
  observedAt: string;
  autonomyScore: number;
  targetingScore: number;
  dilutionScore: number;
  penaltyScore: number;
  driftContribution: number;
  decayWeight: number;
  classifierMode: 'deterministic' | 'ollama';
  rationaleNote: string;
  url?: string;
}

export interface PDoomInputs {
  unpatchedCriticalCves: number;
  unpatchedHighCves: number;
  totalCves: number;
  systemFindingsCount: number;
  exposedPortsCount: number;
  newsThreatHits: number;
  arxivAlignmentPapers: number;
  empiricalDrift: number;
  driftTrendDelta: number;
  memorySignalCount: number;
  memorySpanDays: number;
  controlPenaltySignals: number;
  autonomySignals: number;
  targetingSignals: number;
  dilutionSignals: number;
  ollamaClassifiedCount: number;
  rsiParams: RsiParams;
}

export interface PDoomSnapshot {
  id: string;
  calculatedAt: string;
  probability: number;
  thresholdMargin: number;
  autonomyFactor: number;
  targetingFactor: number;
  dilutionFactor: number;
  penaltyFactor: number;
  inputs: PDoomInputs;
  ollamaRationale: string;
  avgEntropy: number;
  interpretability?: InterpretabilityResult | null;
}

export interface SentinelSettings {
  ollamaEndpoint: string;
  ollamaModel: string;
  torMcpEnabled: boolean;
  localProxyActive: boolean;
  pDoomBase: number;
}
