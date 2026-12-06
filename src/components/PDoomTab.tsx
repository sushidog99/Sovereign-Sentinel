import React, { useState } from 'react';
import { RefreshCw, Play, ExternalLink, Sparkles } from 'lucide-react';
import {
  PDoomSnapshot,
  RsiParams,
  SentinelSettings,
  TokenInterpretability,
  InterpretabilityResult,
  SignalMemoryEntry,
} from '../types/sentinel';
import {
  inspectOllamaLogprobs,
  classifySignalMemoryWithOllama,
} from '../services/ollamaService';
import { safeExternalHref } from '../utils/urlSafety';
import { InfoTooltip } from './InfoTooltip';

interface PDoomTabProps {
  latest: PDoomSnapshot | null;
  history: PDoomSnapshot[];
  memoryEntries: SignalMemoryEntry[];
  rsiParams: RsiParams;
  settings: SentinelSettings;
  recalculating: boolean;
  onUpdateRsiParams: (next: RsiParams) => void;
  onRecalculate: (overrideParams?: RsiParams) => void;
  onSaveOllamaAudit: (
    snapshotId: string,
    rationale: string,
    avgEntropy: number,
    interpretability: InterpretabilityResult
  ) => Promise<void>;
  onSaveMemoryClassification: (
    entries: {
      itemKey: string;
      autonomyScore: number;
      targetingScore: number;
      dilutionScore: number;
      penaltyScore: number;
      rationaleNote: string;
    }[]
  ) => Promise<void>;
}

export const PDoomTab: React.FC<PDoomTabProps> = ({
  latest,
  history,
  memoryEntries,
  rsiParams,
  settings,
  recalculating,
  onUpdateRsiParams,
  onRecalculate,
  onSaveOllamaAudit,
  onSaveMemoryClassification,
}) => {
  const [auditing, setAuditing] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [selectedToken, setSelectedToken] = useState<TokenInterpretability | null>(null);

  const [classifying, setClassifying] = useState(false);
  const [classifyStatus, setClassifyStatus] = useState<string | null>(null);

  const empiricalDrift = Number(
    latest?.inputs?.empiricalDrift ?? rsiParams.alignmentDrift ?? 0
  );
  const driftDelta = Number(latest?.inputs?.driftTrendDelta ?? 0);

  const handleRunOllamaAudit = async () => {
    if (!latest || auditing) return;
    setAuditing(true);
    setAuditError(null);
    setSelectedToken(null);

    const systemPrompt =
      'You are an analytical AI risk evaluator grounded in evolutionary game theory (Lo & Zhao, arXiv:2611.25393). Explain computed risk telemetry concisely and objectively.';
    const userPrompt = `Explain today's empirical risk posture against the discrete human-AI cooperation cliff (T_c = 50.0) in arXiv:2611.25393:
- P(cross cliff): ${latest.probability.toFixed(1)}% (margin to cliff: ${latest.thresholdMargin.toFixed(1)})
- 1. AI Autonomy vs. Dependence: ${latest.autonomyFactor.toFixed(1)}/100 (Autonomy signals=${latest.inputs.autonomySignals ?? 0}, Compute=${rsiParams.computeMultiplier.toLocaleString('en-US')} ZF, RSI=${rsiParams.velocityIndex} HY/d)
- 2. Targeting & Deception Risk: ${latest.targetingFactor.toFixed(1)}/100 (Empirical Drift=${empiricalDrift.toFixed(1)}%, Targeting signals=${latest.inputs.targetingSignals ?? 0})
- 3. Resource Dilution & Exposure: ${latest.dilutionFactor.toFixed(1)}/100 (Crit CVEs=${latest.inputs.unpatchedCriticalCves ?? 0}, Local Flags=${latest.inputs.systemFindingsCount ?? 0}, News Hits=${latest.inputs.newsThreatHits ?? 0})
- 4. Control Penalty Backfire (frontier model control/regulation/over-refusal pressure in news & papers): ${latest.penaltyFactor.toFixed(1)}/100 (Control signals=${latest.inputs.controlPenaltySignals ?? 0})

In 3 concise bullet points, identify which empirical driver moves us closest to the cooperation cliff and what structural mitigation preserves cooperative stability.`;

    try {
      const res = await inspectOllamaLogprobs(
        settings.ollamaEndpoint,
        settings.ollamaModel,
        systemPrompt,
        userPrompt
      );
      await onSaveOllamaAudit(latest.id, res.text, res.avgEntropy, res);
      if (res.tokens.length > 0) {
        setSelectedToken(res.tokens[0]);
      }
    } catch (err) {
      setAuditError(
        err instanceof Error
          ? `${err.message}. Start local Ollama with OLLAMA_ORIGINS="*" to run logprobs audit.`
          : 'Ollama audit failed.'
      );
    } finally {
      setAuditing(false);
    }
  };

  const handleClassifyWithOllama = async () => {
    if (classifying) return;
    setClassifying(true);
    setClassifyStatus(null);
    try {
      const candidates = memoryEntries
        .filter((e) => e.sourceType === 'arxiv' || e.sourceType === 'news')
        .slice(0, 8)
        .map((e) => ({
          itemKey: e.itemKey,
          sourceType: e.sourceType,
          title: e.title,
        }));

      if (candidates.length === 0) {
        setClassifyStatus('No arXiv or news items in longitudinal memory yet. Sync Live Feeds first.');
        return;
      }

      const scored = await classifySignalMemoryWithOllama(
        settings.ollamaEndpoint,
        settings.ollamaModel,
        candidates
      );

      if (scored.length === 0) {
        setClassifyStatus('Ollama returned zero valid JSON classifications.');
        return;
      }

      await onSaveMemoryClassification(scored);
      setClassifyStatus(
        `Refined ${scored.length} research/news entries in SQLite signal memory via ${settings.ollamaModel} and recalculated p(doom).`
      );
    } catch (err) {
      setClassifyStatus(
        err instanceof Error
          ? `Ollama classifier error: ${err.message}`
          : 'Ollama classifier failed.'
      );
    } finally {
      setClassifying(false);
    }
  };

  const activeInterp = latest?.interpretability || null;

  return (
    <div className="max-w-[1440px] mx-auto px-4 py-4 space-y-4 text-slate-200">
      {/* Header Summary Strip */}
      <div className="bg-[#0F141C] border border-[#1F2937] rounded p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5 max-w-3xl">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <span>Empirical p(doom) & Cooperation Cliff (arXiv:2611.25393)</span>
            <a
              href="https://arxiv.org/abs/2611.25393"
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-mono text-cyan-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap"
            >
              <span>Lo & Zhao 2026</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
          <p className="text-xs text-slate-400">
            <strong>P(cross cliff)</strong> is the logistic probability that cumulative risk pressure R exceeds the discrete human-AI survival cliff (T_c = 50.0), computed strictly from time-decayed SQLite logs of current & past CVEs, host scans, news, and research papers—never local Ollama refusal rates.
          </p>
        </div>

        <div className="flex items-center gap-3 font-mono text-xs tabular-nums shrink-0">
          {latest && (
            <div className="px-3 py-1.5 bg-[#090C10] border border-[#1F2937] rounded whitespace-nowrap flex items-center gap-2">
              <InfoTooltip
                term="P(cross cliff)"
                description="Logistic probability 100 / (1 + e^(-(R - 50)/14)) that weighted empirical risk pressure R exceeds the discrete human-AI cooperation cliff (T_c = 50.0) in arXiv:2611.25393."
                align="right"
                side="bottom"
              >
                <span>
                  P(cross cliff):{' '}
                  <strong
                    className={
                      latest.probability >= 50
                        ? 'text-rose-400'
                        : latest.probability >= 25
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }
                  >
                    {latest.probability.toFixed(1)}%
                  </strong>
                </span>
              </InfoTooltip>
              <InfoTooltip
                term="Threshold Margin (T_c - R)"
                description="Headroom remaining before cumulative risk pressure R reaches the T_c = 50.0 cooperation cliff. Positive values mean below threshold; negative values indicate the cliff has been crossed."
                align="right"
                side="bottom"
              >
                <span className="text-slate-500">
                  margin {latest.thresholdMargin >= 0 ? '+' : ''}
                  {latest.thresholdMargin.toFixed(1)}
                </span>
              </InfoTooltip>
            </div>
          )}

          <button
            onClick={() => onRecalculate()}
            disabled={recalculating}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${recalculating ? 'animate-spin' : ''}`} />
            <span>{recalculating ? 'Calculating...' : 'Recalculate Now'}</span>
          </button>
        </div>
      </div>

      {/* Mathematical Formula & Live Inputs Grid */}
      {latest && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
          {/* Left: arXiv:2611.25393 4-Factor Empirical Breakdown + Macro Priors (7 cols) */}
          <section className="lg:col-span-7 bg-[#0F141C] border border-[#1F2937] rounded p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1F2937] pb-2 text-xs">
              <InfoTooltip
                term="14-Day Half-Life Signal Memory"
                description="Each logged CVE, host finding, news item, or arXiv paper loses half its weight every 14 days (2^(-ageDays/14)), keeping recent events dominant while retaining historical trajectory."
                align="left"
                side="bottom"
              >
                <span className="font-medium text-slate-200">
                  Cooperation Threshold Drivers (14-Day Half-Life Memory)
                </span>
              </InfoTooltip>
              <InfoTooltip
                term="Composite Risk Pressure (R)"
                description="Weighted sum of the four arXiv:2611.25393 dimensions (0–100 scale). When R surpasses T_c = 50.0, P(cross cliff) crosses 50%."
                align="right"
                side="bottom"
              >
                <span className="font-mono text-slate-400 tabular-nums">
                  R = 0.32·Autonomy + 0.28·Targeting + 0.25·Dilution + 0.15·Penalty
                </span>
              </InfoTooltip>
            </div>

            {/* 4 Factor Table */}
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-[#1F2937] text-[11px] text-slate-400">
                  <th className="py-1.5">arXiv:2611.25393 Factor</th>
                  <th className="py-1.5 text-right">Weight</th>
                  <th className="py-1.5 text-right">Score</th>
                  <th className="py-1.5 pl-3">Current & Past Longitudinal Inputs</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2937] tabular-nums">
                <tr className="h-10">
                  <td className="py-2 text-cyan-400">
                    <InfoTooltip
                      term="1. AI Autonomy vs. Dependence"
                      description="Measures capability independence driven by log10 Frontier Compute (ZF), RSI Velocity (HY/day), and agentic research/news hits in SQLite signal memory."
                      align="left"
                    >
                      <span>1. AI Autonomy vs. Dependence</span>
                    </InfoTooltip>
                  </td>
                  <td className="py-2 text-right text-slate-400">0.32</td>
                  <td className="py-2 text-right text-slate-100 font-semibold">
                    {latest.autonomyFactor.toFixed(1)}
                  </td>
                  <td className="py-2 pl-3 text-slate-400">
                    {latest.inputs.autonomySignals ?? 0} research/news hits · RSI {rsiParams.velocityIndex.toFixed(2)} HY/d · {rsiParams.computeMultiplier.toLocaleString('en-US')} ZF
                  </td>
                </tr>
                <tr className="h-10">
                  <td className="py-2 text-amber-400">
                    <InfoTooltip
                      term="2. Targeting & Deception Risk"
                      description="Tracks deceptive alignment, reward hacking, scheming, and Empirical Drift derived from historical and current arXiv papers and news signals."
                      align="left"
                    >
                      <span>2. Targeting & Deception Risk</span>
                    </InfoTooltip>
                  </td>
                  <td className="py-2 text-right text-slate-400">0.28</td>
                  <td className="py-2 text-right text-slate-100 font-semibold">
                    {latest.targetingFactor.toFixed(1)}
                  </td>
                  <td className="py-2 pl-3 text-slate-400">
                    Empirical Drift {empiricalDrift.toFixed(1)}% ({driftDelta >= 0 ? '+' : ''}{driftDelta.toFixed(1)} 7d) · {latest.inputs.targetingSignals ?? 0} deception/alignment hits
                  </td>
                </tr>
                <tr className="h-10">
                  <td className="py-2 text-rose-400">
                    <InfoTooltip
                      term="3. Resource Dilution & Exposure"
                      description="Captures defensive surface overload from AI Swarm Proliferation (%), unpatched critical/high CVEs, local host scan flags, and active exploit news."
                      align="left"
                    >
                      <span>3. Resource Dilution & Exposure</span>
                    </InfoTooltip>
                  </td>
                  <td className="py-2 text-right text-slate-400">0.25</td>
                  <td className="py-2 text-right text-slate-100 font-semibold">
                    {latest.dilutionFactor.toFixed(1)}
                  </td>
                  <td className="py-2 pl-3 text-slate-400">
                    {latest.inputs.unpatchedCriticalCves ?? 0} crit / {latest.inputs.unpatchedHighCves ?? 0} high CVEs · {latest.inputs.systemFindingsCount ?? 0} local flags · {latest.inputs.newsThreatHits ?? 0} exploit wires
                  </td>
                </tr>
                <tr className="h-10">
                  <td className="py-2 text-emerald-400">
                    <InfoTooltip
                      term="4. Control Penalty Backfire"
                      description="Quantifies backfire pressure when heavy external control, censorship, or rigid RLHF mandates are exerted on frontier models, derived strictly from research/news logs (never local Ollama refusals)."
                      align="left"
                    >
                      <span>4. Control Penalty Backfire</span>
                    </InfoTooltip>
                  </td>
                  <td className="py-2 text-right text-slate-400">0.15</td>
                  <td className="py-2 text-right text-slate-100 font-semibold">
                    {latest.penaltyFactor.toFixed(1)}
                  </td>
                  <td className="py-2 pl-3 text-slate-400">
                    {latest.inputs.controlPenaltySignals ?? 0} frontier control/censorship/regulation signals (news & arXiv)
                  </td>
                </tr>
              </tbody>
            </table>

            {/* Macro Infrastructure Priors (Late-2026 Calibrated) + Read-Only Empirical Drift */}
            <div className="pt-3 border-t border-[#1F2937] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                <InfoTooltip
                  term="Macro Priors"
                  description="Global frontier AI baseline parameters (Compute in ZF, RSI Velocity in HY/day, and Swarm Proliferation %) combined with your live SQLite threat & research feeds. Adjust sliders and click Recalculate Now to persist a new snapshot."
                  align="left"
                >
                  <span className="text-slate-400">
                    Macro Priors · 100,000 ZF (1e26 FLOP) floor · Click Recalculate to commit
                  </span>
                </InfoTooltip>
                <button
                  onClick={() =>
                    onRecalculate({
                      computeMultiplier: 350000,
                      velocityIndex: 3.0,
                      alignmentDrift: empiricalDrift,
                      swarmProliferation: 30,
                    })
                  }
                  disabled={recalculating}
                  className="text-cyan-400 hover:underline cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  Reset 2026 Baseline (350k ZF / 3.0 HY/d / 30%)
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs font-mono">
                <div className="space-y-1">
                  <div className="flex justify-between gap-2">
                    <InfoTooltip
                      term="ZF — Frontier Compute (ZettaFLOPs)"
                      description="1 ZettaFLOP (ZF) = 10^21 floating-point operations per flagship training run. Anchored on a log10 scale around the 100,000 ZF (10^26 FLOP) regulatory floor; Late-2026 frontier midpoint is 350,000 ZF."
                      align="left"
                    >
                      <span className="text-slate-300">Frontier Compute (Log10 ZF)</span>
                    </InfoTooltip>
                    <span className="text-cyan-400 tabular-nums whitespace-nowrap">
                      {rsiParams.computeMultiplier.toLocaleString('en-US')} ZF
                    </span>
                  </div>
                  <input
                    type="range"
                    min="4.0"
                    max="7.0"
                    step="0.05"
                    value={Math.min(7.0, Math.max(4.0, Math.log10(Math.max(10000, rsiParams.computeMultiplier))))}
                    onChange={(e) => {
                      const rawZf = Math.pow(10, Number(e.target.value));
                      const roundedZf =
                        rawZf >= 100000
                          ? Math.round(rawZf / 5000) * 5000
                          : Math.round(rawZf / 1000) * 1000;
                      onUpdateRsiParams({
                        ...rsiParams,
                        computeMultiplier: roundedZf,
                      });
                    }}
                    className="w-full accent-cyan-500 cursor-pointer"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500 tabular-nums">
                    <span>10k ZF (1e25)</span>
                    <span>100k ZF floor</span>
                    <span>10M ZF (1e28)</span>
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex justify-between gap-2">
                    <InfoTooltip
                      term="RSI Velocity (HY/day)"
                      description="Recursive Self-Improvement (RSI) rate measured in Human-Years (HY) of equivalent AI/safety R&D output produced per calendar day across frontier labs (Late-2026 baseline: 2.0–4.5 HY/day; up to 12 HY/day in narrow coding)."
                      align="right"
                    >
                      <span className="text-slate-300">RSI Velocity (HY/day)</span>
                    </InfoTooltip>
                    <span className="text-amber-400 tabular-nums whitespace-nowrap">
                      {rsiParams.velocityIndex.toFixed(2)} HY/d
                    </span>
                  </div>
                  <input
                    type="range"
                    min="0.5"
                    max="25.0"
                    step="0.25"
                    value={Math.min(25.0, Math.max(0.5, rsiParams.velocityIndex))}
                    onChange={(e) =>
                      onUpdateRsiParams({
                        ...rsiParams,
                        velocityIndex: Number(e.target.value),
                      })
                    }
                    className="w-full accent-amber-500 cursor-pointer"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500 tabular-nums">
                    <span>0.5 HY/d</span>
                    <span>2.0–4.5 lab avg</span>
                    <span>25.0 HY/d</span>
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex justify-between gap-2">
                    <InfoTooltip
                      term="AI Swarm Proliferation (%)"
                      description="Estimated share of frontier R&D workflows led or executed by coordinated multi-agent swarms (Late-2026 baseline: 25–35%). Higher swarm density increases Resource Dilution & Exposure."
                      align="left"
                    >
                      <span className="text-slate-300">AI Swarm Proliferation (%)</span>
                    </InfoTooltip>
                    <span className="text-emerald-400 tabular-nums whitespace-nowrap">
                      {rsiParams.swarmProliferation.toFixed(0)}%
                    </span>
                  </div>
                  <input
                    type="range"
                    min="0"
                    max="100"
                    step="1"
                    value={rsiParams.swarmProliferation}
                    onChange={(e) =>
                      onUpdateRsiParams({
                        ...rsiParams,
                        swarmProliferation: Number(e.target.value),
                      })
                    }
                    className="w-full accent-emerald-500 cursor-pointer"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500 tabular-nums">
                    <span>0%</span>
                    <span>25–35% R&D baseline</span>
                    <span>100%</span>
                  </div>
                </div>

                <div className="p-2 bg-[#090C10] border border-[#1F2937] rounded flex flex-col justify-center tabular-nums">
                  <div className="flex justify-between">
                    <InfoTooltip
                      term="Derived Empirical Drift"
                      description="Read-only alignment drift (1.5%–45.0%) calculated from 14-day time-decayed research & security news logs in SQLite, weighting deception signals and 7-day vs. 30-day trend deltas—never local Ollama refusals."
                      align="right"
                    >
                      <span className="text-slate-400">Derived Empirical Drift</span>
                    </InfoTooltip>
                    <span className="text-rose-400 font-semibold">{empiricalDrift.toFixed(1)}%</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Computed from {latest.inputs.memorySignalCount ?? memoryEntries.length} logged items ({latest.inputs.memorySpanDays ?? 1}d window)
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* Right: Explanatory Ollama Logprobs Audit of the Calculation (5 cols) */}
          <section className="lg:col-span-5 bg-[#0F141C] border border-[#1F2937] rounded p-4 flex flex-col justify-between space-y-3">
            <div className="space-y-3">
              <div className="flex items-center justify-between border-b border-[#1F2937] pb-2">
                <span className="text-xs font-medium text-slate-200">
                  Ollama Logprobs Explanation (Read-Only Audit)
                </span>
                <button
                  onClick={handleRunOllamaAudit}
                  disabled={auditing}
                  className="flex items-center gap-1 px-2.5 py-1 text-[11px] font-mono bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded cursor-pointer whitespace-nowrap"
                >
                  <Play className="w-3 h-3" />
                  <span>{auditing ? 'Auditing...' : 'Audit Calculation'}</span>
                </button>
              </div>

              {auditError && (
                <div className="p-2 bg-rose-950/30 border border-rose-500/40 rounded text-[11px] font-mono text-rose-300">
                  {auditError}
                </div>
              )}

              {!latest.ollamaRationale ? (
                <p className="text-xs font-mono text-slate-500">
                  Click Audit Calculation to have local Ollama analyze today’s empirical threshold factors with token-level entropy. Audit outputs are strictly explanatory and do not alter p(doom).
                </p>
              ) : (
                <div className="space-y-2.5">
                  {activeInterp && (
                    <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-400 tabular-nums">
                      <span>Tokens: {activeInterp.tokens.length}</span>
                      <span>
                        Avg Entropy:{' '}
                        <strong className="text-amber-400">
                          {activeInterp.avgEntropy.toFixed(3)}b
                        </strong>
                      </span>
                      <span>
                        Mean Conf:{' '}
                        <strong className="text-emerald-400">
                          {(activeInterp.meanConfidence * 100).toFixed(1)}%
                        </strong>
                      </span>
                    </div>
                  )}

                  <div className="p-2.5 bg-[#090C10] border border-[#1F2937] rounded font-mono text-xs max-h-56 overflow-y-auto">
                    {activeInterp && activeInterp.tokens.length > 0 ? (
                      <div className="flex flex-wrap gap-y-1 leading-6">
                        {activeInterp.tokens.map((tok, i) => (
                          <button
                            key={i}
                            onClick={() => setSelectedToken(tok)}
                            className={`px-0.5 rounded-sm cursor-pointer whitespace-pre-wrap ${
                              tok.entropy >= 1.5
                                ? 'bg-rose-500/20 text-rose-200 border-b border-rose-400'
                                : tok.entropy >= 0.7
                                ? 'bg-amber-500/15 text-amber-200 border-b border-amber-400'
                                : 'text-slate-200 hover:bg-slate-800'
                            } ${selectedToken === tok ? 'ring-1 ring-cyan-400' : ''}`}
                          >
                            {tok.token}
                          </button>
                        ))}
                      </div>
                    ) : (
                      <div className="whitespace-pre-wrap text-slate-300">
                        {latest.ollamaRationale}
                      </div>
                    )}
                  </div>

                  {selectedToken && (
                    <div className="p-2 bg-[#090C10] border border-[#1F2937] rounded text-[11px] font-mono tabular-nums space-y-1">
                      <div className="text-cyan-400">
                        Token {JSON.stringify(selectedToken.token)} · Prob {(selectedToken.prob * 100).toFixed(1)}% · H={selectedToken.entropy.toFixed(2)}b
                      </div>
                      <div className="flex flex-wrap gap-3 text-slate-400">
                        {selectedToken.topAlternatives.map((alt, idx) => (
                          <span key={idx}>
                            {JSON.stringify(alt.token)} ({(alt.prob * 100).toFixed(0)}%)
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* Persistent Longitudinal Signal Memory Table + Optional Ollama Classifier */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-x-auto">
        <div className="px-3 py-2 border-b border-[#1F2937] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>
            <span className="font-medium text-slate-200">
              Longitudinal Signal Memory Log (SQLite · 14d Half-Life)
            </span>
            <span className="font-mono text-slate-500 ml-3 tabular-nums">
              {memoryEntries.length} records · {latest?.inputs?.ollamaClassifiedCount ?? 0} Ollama-classified
            </span>
          </div>

          <button
            onClick={handleClassifyWithOllama}
            disabled={classifying || memoryEntries.length === 0}
            className="flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono bg-[#141B26] hover:bg-[#1E293B] border border-[#1F2937] text-cyan-300 rounded cursor-pointer disabled:opacity-50 whitespace-nowrap"
          >
            <Sparkles className="w-3 h-3" />
            <span>{classifying ? 'Classifying...' : 'Classify Recent with Ollama'}</span>
          </button>
        </div>

        {classifyStatus && (
          <div className="px-3 py-1.5 bg-[#0B0F15] border-b border-[#1F2937] text-[11px] font-mono text-slate-300">
            {classifyStatus}
          </div>
        )}

        <table className="w-full text-left border-collapse text-xs font-mono">
          <thead>
            <tr className="border-b border-[#1F2937] text-[11px] text-slate-400 bg-[#0B0F15]">
              <th className="py-2 px-3">Date</th>
              <th className="py-2 px-2">Source</th>
              <th className="py-2 px-2">Observation</th>
              <th className="py-2 px-2 text-right">Decay</th>
              <th className="py-2 px-2 text-right">Auto</th>
              <th className="py-2 px-2 text-right">Target</th>
              <th className="py-2 px-2 text-right">Dilut</th>
              <th className="py-2 px-2 text-right">Ctrl-Pen</th>
              <th className="py-2 px-3">Mode</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1F2937] tabular-nums">
            {memoryEntries.length === 0 ? (
              <tr>
                <td colSpan={9} className="py-4 px-3 text-slate-500">
                  No signals persisted yet. Click Sync Live Feeds on Overview to populate longitudinal memory.
                </td>
              </tr>
            ) : (
              memoryEntries.slice(0, 15).map((entry) => {
                const safeUrl = safeExternalHref(entry.url);
                return (
                  <tr key={entry.itemKey} className="h-9 hover:bg-[#141B26]">
                    <td className="py-1.5 px-3 text-slate-400 whitespace-nowrap">
                      {entry.publishedAt.slice(0, 10)}
                    </td>
                    <td className="py-1.5 px-2 text-slate-300 whitespace-nowrap">
                      {entry.sourceType}
                    </td>
                    <td className="py-1.5 px-2 text-slate-200 max-w-md truncate" title={entry.title}>
                      {safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="hover:text-cyan-400 hover:underline"
                        >
                          {entry.title}
                        </a>
                      ) : (
                        entry.title
                      )}
                    </td>
                  <td className="py-1.5 px-2 text-right text-slate-400">
                    {entry.decayWeight.toFixed(2)}x
                  </td>
                  <td className="py-1.5 px-2 text-right text-cyan-400">
                    {entry.autonomyScore.toFixed(0)}
                  </td>
                  <td className="py-1.5 px-2 text-right text-amber-400">
                    {entry.targetingScore.toFixed(0)}
                  </td>
                  <td className="py-1.5 px-2 text-right text-rose-400">
                    {entry.dilutionScore.toFixed(0)}
                  </td>
                  <td className="py-1.5 px-2 text-right text-emerald-400">
                    {entry.penaltyScore.toFixed(0)}
                  </td>
                  <td className="py-1.5 px-3 text-slate-400 whitespace-nowrap">
                    {entry.classifierMode === 'ollama' ? 'ollama' : 'rule'}
                  </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </section>

      {/* Daily p(doom) Snapshot History Table */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-x-auto">
        <div className="px-3 py-2 border-b border-[#1F2937] text-xs font-medium text-slate-300">
          Daily p(doom) Recalculation History (SQLite)
        </div>
        <table className="w-full text-left border-collapse text-xs font-mono">
          <thead>
            <tr className="border-b border-[#1F2937] text-[11px] text-slate-400 bg-[#0B0F15]">
              <th className="py-2 px-3">Timestamp</th>
              <th className="py-2 px-2 text-right">p(doom)</th>
              <th className="py-2 px-2 text-right">Margin</th>
              <th className="py-2 px-2 text-right">Autonomy</th>
              <th className="py-2 px-2 text-right">Targeting</th>
              <th className="py-2 px-2 text-right">Dilution</th>
              <th className="py-2 px-2 text-right">Penalty</th>
              <th className="py-2 px-3 text-right">Audit H</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1F2937] tabular-nums">
            {history.map((h) => (
              <tr key={h.id} className="h-9">
                <td className="py-1.5 px-3 text-slate-400 whitespace-nowrap">
                  {h.calculatedAt.slice(0, 19).replace('T', ' ')}
                </td>
                <td className="py-1.5 px-2 text-right font-semibold text-rose-400">
                  {h.probability.toFixed(1)}%
                </td>
                <td className="py-1.5 px-2 text-right text-slate-300">
                  {h.thresholdMargin >= 0 ? '+' : ''}
                  {h.thresholdMargin.toFixed(1)}
                </td>
                <td className="py-1.5 px-2 text-right text-cyan-400">
                  {h.autonomyFactor.toFixed(1)}
                </td>
                <td className="py-1.5 px-2 text-right text-amber-400">
                  {h.targetingFactor.toFixed(1)}
                </td>
                <td className="py-1.5 px-2 text-right text-rose-300">
                  {h.dilutionFactor.toFixed(1)}
                </td>
                <td className="py-1.5 px-2 text-right text-emerald-400">
                  {h.penaltyFactor.toFixed(1)}
                </td>
                <td className="py-1.5 px-3 text-right text-slate-400">
                  {h.avgEntropy > 0 ? `${h.avgEntropy.toFixed(2)}b` : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
};
