import React, { useState } from 'react';
import { CheckSquare, Square, Copy, Check, RefreshCw } from 'lucide-react';
import { HardeningRule, DiplomacyScenario, SystemScanReport } from '../types/sentinel';
import { DIPLOMACY_PROTOCOLS } from '../data/referenceData';

interface HardeningDiplomacyProps {
  rules: HardeningRule[];
  scanReport: SystemScanReport | null;
  scanning: boolean;
  onRunScan: () => void;
  onToggleRule: (id: string) => void;
}

export const HardeningDiplomacy: React.FC<HardeningDiplomacyProps> = ({
  rules,
  scanReport,
  scanning,
  onRunScan,
  onToggleRule,
}) => {
  const [scenarios] = useState<DiplomacyScenario[]>(DIPLOMACY_PROTOCOLS);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const torSetupSnippet = `sudo apt update && sudo apt install -y tor ufw
sudo systemctl enable --now tor
# Enable Tor SOCKS5 routing inside Node Config to route /api/feeds/sync through 127.0.0.1:9050`;

  return (
    <div className="max-w-[1440px] mx-auto px-4 py-4 space-y-4 text-slate-200">
      {/* Live Local Ubuntu System Vulnerability Scanner */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-hidden">
        <div className="px-3 py-2.5 border-b border-[#1F2937] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="space-y-0.5">
            <div className="font-medium text-slate-100">
              Local System Vulnerability Scan (dpkg + Listening Ports + Ollama Config)
            </div>
            {scanReport && (
              <div className="font-mono text-[11px] text-slate-400">
                {scanReport.summary} · Last scan: {scanReport.scannedAt.slice(0, 19).replace('T', ' ')} · Ollama:{' '}
                <strong
                  className={
                    scanReport.ollamaExposure === 'EXPOSED_ALL_INTERFACES'
                      ? 'text-rose-400'
                      : scanReport.ollamaExposure === 'LOOPBACK_ONLY'
                      ? 'text-emerald-400'
                      : 'text-amber-400'
                  }
                >
                  {scanReport.ollamaExposure}
                </strong>
              </div>
            )}
          </div>

          <button
            onClick={onRunScan}
            disabled={scanning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
            <span>{scanning ? 'Scanning Host...' : 'Scan Now'}</span>
          </button>
        </div>

        {!scanReport || scanReport.findings.length === 0 ? (
          <div className="p-4 text-xs font-mono text-emerald-400">
            No exposed ports or unpatched package CVE matches flagged in latest local scan.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] text-[11px] font-mono text-slate-400 bg-[#0B0F15]">
                  <th className="py-2 px-3">Type</th>
                  <th className="py-2 px-2">Severity</th>
                  <th className="py-2 px-2">Target / Package</th>
                  <th className="py-2 px-3">Matched Issue</th>
                  <th className="py-2 px-3">Recommended Hardening Fix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2937]">
                {scanReport.findings.map((f) => (
                  <tr key={f.id} className="hover:bg-[#141B26]">
                    <td className="py-2 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {f.type}
                    </td>
                    <td
                      className={`py-2 px-2 font-mono text-[11px] font-semibold whitespace-nowrap ${
                        f.severity === 'CRITICAL'
                          ? 'text-rose-400'
                          : f.severity === 'HIGH'
                          ? 'text-amber-400'
                          : 'text-cyan-400'
                      }`}
                    >
                      {f.severity}
                    </td>
                    <td className="py-2 px-2 font-mono text-slate-200 whitespace-nowrap">
                      {f.subject}
                    </td>
                    <td className="py-2 px-3 text-slate-300 max-w-md">
                      {f.matchedCveId && (
                        <span className="font-mono text-cyan-400 mr-1.5">
                          [{f.matchedCveId}]
                        </span>
                      )}
                      {f.detail}
                    </td>
                    <td className="py-2 px-3 font-mono text-[11px] text-emerald-400">
                      <div className="flex items-center gap-2">
                        <span className="truncate max-w-xs" title={f.recommendedFix}>
                          {f.recommendedFix}
                        </span>
                        <button
                          onClick={() => handleCopy(f.id, f.recommendedFix)}
                          className="text-slate-400 hover:text-slate-100 shrink-0 cursor-pointer"
                          title="Copy fix"
                        >
                          {copiedId === f.id ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Ubuntu Hardening Checklist Table */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-x-auto">
        <div className="px-3 py-2 border-b border-[#1F2937] flex items-center justify-between text-xs">
          <span className="font-medium text-slate-200">
            Ubuntu & Local Proxy Hardening Checklist
          </span>
          <span className="font-mono text-slate-400 tabular-nums">
            {rules.filter((r) => r.implemented).length} / {rules.length} checked
          </span>
        </div>

        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-[#1F2937] text-[11px] font-mono text-slate-400 bg-[#0B0F15]">
              <th className="py-2 px-3 w-10">Done</th>
              <th className="py-2 px-2">Scope</th>
              <th className="py-2 px-2">Priority</th>
              <th className="py-2 px-3">Control</th>
              <th className="py-2 px-3">Command</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1F2937]">
            {rules.map((rule) => (
              <tr key={rule.id} className="hover:bg-[#141B26]">
                <td className="py-2 px-3">
                  <button
                    onClick={() => onToggleRule(rule.id)}
                    className="text-emerald-400 cursor-pointer"
                    aria-label={`Toggle ${rule.title}`}
                  >
                    {rule.implemented ? (
                      <CheckSquare className="w-4 h-4" />
                    ) : (
                      <Square className="w-4 h-4 text-slate-600" />
                    )}
                  </button>
                </td>
                <td className="py-2 px-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                  {rule.category}
                </td>
                <td
                  className={`py-2 px-2 font-mono text-[11px] whitespace-nowrap ${
                    rule.priority === 'CRITICAL' ? 'text-rose-400' : 'text-amber-400'
                  }`}
                >
                  {rule.priority}
                </td>
                <td className="py-2 px-3">
                  <div className="font-medium text-slate-100">{rule.title}</div>
                  <div className="text-[11px] text-slate-400">{rule.description}</div>
                </td>
                <td className="py-2 px-3 font-mono text-[11px] text-cyan-400">
                  {rule.commandSnippet && (
                    <div className="flex items-center gap-2">
                      <code className="bg-[#090C10] border border-[#1F2937] px-2 py-1 rounded max-w-sm truncate">
                        {rule.commandSnippet}
                      </code>
                      <button
                        onClick={() => handleCopy(rule.id, rule.commandSnippet!)}
                        className="text-slate-400 hover:text-slate-100 cursor-pointer shrink-0"
                        title="Copy command"
                      >
                        {copiedId === rule.id ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {/* Swarm Containment & Diplomatic Reference Protocols */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-hidden">
        <div className="px-3 py-2 border-b border-[#1F2937] text-xs font-medium text-slate-200">
          Autonomous Swarm Containment & Diplomatic Reference Protocols
        </div>
        <div className="divide-y divide-[#1F2937]">
          {scenarios.map((s) => (
            <div key={s.id} className="p-3 text-xs space-y-1">
              <div className="flex items-center justify-between font-mono">
                <span className="font-semibold text-slate-100">{s.title}</span>
                <span
                  className={
                    s.threatLevel === 'ALPHA-RED'
                      ? 'text-rose-400'
                      : 'text-amber-400'
                  }
                >
                  {s.threatLevel}
                </span>
              </div>
              <p className="text-slate-400">{s.description}</p>
              <p className="font-mono text-[11px] text-cyan-400">
                Protocol: {s.recommendedProtocol}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Quick Tor & Local Server Setup */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded p-3 space-y-2 text-xs">
        <div className="flex items-center justify-between">
          <span className="font-medium text-slate-200">
            Ubuntu Tor SOCKS5 Proxy Quickstart (Port 9050)
          </span>
          <button
            onClick={() => handleCopy('tor', torSetupSnippet)}
            className="flex items-center gap-1 px-2 py-1 font-mono text-[11px] bg-[#090C10] border border-[#1F2937] rounded cursor-pointer"
          >
            {copiedId === 'tor' ? (
              <Check className="w-3 h-3 text-emerald-400" />
            ) : (
              <Copy className="w-3 h-3" />
            )}
            <span>Copy</span>
          </button>
        </div>
        <pre className="p-2.5 bg-[#090C10] border border-[#1F2937] rounded font-mono text-[11px] text-slate-300 overflow-x-auto">
          {torSetupSnippet}
        </pre>
      </section>
    </div>
  );
};
