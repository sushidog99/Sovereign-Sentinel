import React from 'react';
import { RefreshCw, ExternalLink } from 'lucide-react';
import {
  CVEItem,
  SecurityStock,
  SecurityNewsItem,
  AlignmentResearchPaper,
  SentinelSettings,
  SystemScanReport,
} from '../types/sentinel';
import { safeExternalHref } from '../utils/urlSafety';

interface DashboardOverviewProps {
  cves: CVEItem[];
  stocks: SecurityStock[];
  news: SecurityNewsItem[];
  research: AlignmentResearchPaper[];
  scanReport: SystemScanReport | null;
  pDoom: number;
  ollamaOnline: boolean;
  torAvailable: boolean;
  settings: SentinelSettings;
  syncing: boolean;
  syncMessage: string | null;
  lastSyncedAt: string | null;
  onSyncFeeds: () => void;
  onNavigate: (tab: string) => void;
  onAnalyzeInOllama: (prompt: string) => void;
}

export const DashboardOverview: React.FC<DashboardOverviewProps> = ({
  cves,
  stocks,
  news,
  research,
  scanReport,
  pDoom,
  ollamaOnline,
  torAvailable,
  settings,
  syncing,
  syncMessage,
  lastSyncedAt,
  onSyncFeeds,
  onNavigate,
  onAnalyzeInOllama,
}) => {
  const unpatchedCritical = cves.filter(
    (c) => c.severity === 'CRITICAL' && c.status === 'UNPATCHED'
  ).length;
  const localFindingsCount = scanReport?.findings.length ?? 0;

  return (
    <div className="max-w-[1440px] mx-auto px-4 py-4 space-y-4 text-slate-200">
      {/* Compact System Telemetry & Sync Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-3 py-2 bg-[#0F141C] border border-[#1F2937] rounded text-xs font-mono">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-400">
          <span>
            Ollama:{' '}
            <strong className={ollamaOnline ? 'text-emerald-400' : 'text-amber-400'}>
              {ollamaOnline ? `online (${settings.ollamaModel})` : 'offline'}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            SQLite CVEs: <strong className="text-slate-100 tabular-nums">{cves.length}</strong>
            {unpatchedCritical > 0 && (
              <span className="text-rose-400 ml-1 tabular-nums">({unpatchedCritical} crit)</span>
            )}
          </span>
          <span aria-hidden="true">·</span>
          <button onClick={() => onNavigate('hardening')} className="hover:underline cursor-pointer">
            Host Scan:{' '}
            <strong className={localFindingsCount > 0 ? 'text-amber-400 tabular-nums' : 'text-emerald-400 tabular-nums'}>
              {localFindingsCount} flagged
            </strong>
          </button>
          <span aria-hidden="true">·</span>
          <span>
            Tor:{' '}
            <strong className={settings.torMcpEnabled ? (torAvailable ? 'text-emerald-400' : 'text-rose-400') : 'text-slate-300'}>
              {settings.torMcpEnabled ? (torAvailable ? '9050 ready' : '9050 down') : 'direct PC'}
            </strong>
          </span>
          <span aria-hidden="true">·</span>
          <button
            onClick={() => onNavigate('pdoom')}
            className="hover:underline cursor-pointer"
          >
            p(doom):{' '}
            <strong className="text-rose-400 tabular-nums">{pDoom.toFixed(1)}%</strong>
          </button>
          {lastSyncedAt && (
            <>
              <span aria-hidden="true">·</span>
              <span className="text-slate-500">
                Synced {lastSyncedAt.slice(0, 16).replace('T', ' ')}
              </span>
            </>
          )}
        </div>

        <button
          onClick={onSyncFeeds}
          disabled={syncing}
          className="flex items-center gap-1.5 px-3 py-1 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-medium rounded transition-colors cursor-pointer whitespace-nowrap"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
          <span>{syncing ? 'Syncing Live Feeds...' : 'Sync Live Feeds'}</span>
        </button>
      </div>

      {syncMessage && (
        <div className="px-3 py-2 bg-[#0F141C] border border-[#1F2937] rounded text-xs font-mono text-slate-300">
          {syncMessage}
        </div>
      )}

      {/* Compact Stock Quotes Strip */}
      <section className="bg-[#0F141C] border border-[#1F2937] rounded">
        <div className="px-3 py-2 border-b border-[#1F2937] flex items-center justify-between text-xs">
          <span className="font-medium text-slate-300">Cybersecurity & Compute Equities</span>
          <span className="font-mono text-slate-500">Direct HTTPS · Yahoo / Nasdaq / Stooq</span>
        </div>

        {stocks.length === 0 ? (
          <div className="px-3 py-4 text-xs font-mono text-slate-500">
            No live equity quotes cached yet. Click Sync Live Feeds to fetch current prices.
          </div>
        ) : (
          <div className="grid grid-cols-2 sm:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x divide-[#1F2937]">
            {stocks.map((s) => (
              <div key={s.ticker} className="px-3 py-2.5 flex items-baseline justify-between gap-2 font-mono text-xs tabular-nums">
                <div>
                  <span className="font-semibold text-slate-100">{s.ticker}</span>
                  <span className="text-slate-500 ml-1.5 text-[11px]">{s.category}</span>
                </div>
                <div className="text-right">
                  <div className="text-slate-100 font-semibold">${s.price.toFixed(2)}</div>
                  <div className={s.change >= 0 ? 'text-emerald-400 text-[11px]' : 'text-rose-400 text-[11px]'}>
                    {s.change >= 0 ? '+' : ''}{s.changePercent.toFixed(2)}%
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Main Dense Data Split: CVEs Table (Left) + News & Papers (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section className="lg:col-span-7 bg-[#0F141C] border border-[#1F2937] rounded overflow-hidden">
          <div className="px-3 py-2 border-b border-[#1F2937] flex items-center justify-between text-xs">
            <span className="font-medium text-slate-200">Recent CISA KEV & NVD Vulnerabilities</span>
            <button
              onClick={() => onNavigate('cves')}
              className="font-mono text-cyan-400 hover:underline cursor-pointer"
            >
              Open Full DB ({cves.length})
            </button>
          </div>

          {cves.length === 0 ? (
            <div className="p-6 text-xs font-mono text-slate-500">
              Local SQLite table is empty. Click Sync Live Feeds to pull current CISA KEV and NIST NVD 2.0 vulnerabilities.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#1F2937] text-[11px] font-mono text-slate-400 bg-[#0B0F15]">
                    <th className="py-2 px-3 font-medium">CVE ID</th>
                    <th className="py-2 px-2 font-medium">Src</th>
                    <th className="py-2 px-2 font-medium text-right">CVSS</th>
                    <th className="py-2 px-2 font-medium">Published</th>
                    <th className="py-2 px-3 font-medium">Summary</th>
                    <th className="py-2 px-3 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1F2937]">
                  {cves.slice(0, 10).map((cve) => (
                    <tr key={cve.cveId} className="hover:bg-[#141B26] h-9">
                      <td className="py-1.5 px-3 font-mono font-medium text-cyan-400 whitespace-nowrap">
                        {cve.cveId}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {cve.source || 'LOCAL'}
                      </td>
                      <td
                        className={`py-1.5 px-2 font-mono text-right tabular-nums whitespace-nowrap ${
                          cve.cvssScore >= 9
                            ? 'text-rose-400 font-semibold'
                            : cve.cvssScore >= 7
                            ? 'text-amber-400'
                            : 'text-slate-300'
                        }`}
                      >
                        {cve.cvssScore.toFixed(1)}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                        {cve.publishedDate}
                      </td>
                      <td className="py-1.5 px-3 text-slate-200 max-w-xs truncate" title={cve.title}>
                        {cve.title}
                      </td>
                      <td className="py-1.5 px-3 text-right whitespace-nowrap">
                        <button
                          onClick={() =>
                            onAnalyzeInOllama(
                              `Triage ${cve.cveId} (${cve.title}, CVSS ${cve.cvssScore}). Provide local Ubuntu mitigation commands.`
                            )
                          }
                          className="font-mono text-[11px] text-cyan-400 hover:underline cursor-pointer"
                        >
                          Triage
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Right Stack: News Wire + arXiv Papers */}
        <div className="lg:col-span-5 space-y-4">
          <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-hidden">
            <div className="px-3 py-2 border-b border-[#1F2937] flex items-center justify-between text-xs">
              <span className="font-medium text-slate-200">Security News Wire</span>
              <span className="font-mono text-[11px] text-slate-500">CISA / HN</span>
            </div>

            {news.length === 0 ? (
              <div className="p-4 text-xs font-mono text-slate-500">
                No headlines synced yet.
              </div>
            ) : (
              <div className="divide-y divide-[#1F2937]">
                {news.slice(0, 5).map((item) => {
                  const safeUrl = safeExternalHref(item.url);
                  return (
                    <div key={item.id} className="px-3 py-2 hover:bg-[#141B26] text-xs space-y-0.5">
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                        <span>{item.source} · {item.category}</span>
                        <span className="tabular-nums">{item.timestamp}</span>
                      </div>
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-slate-200 leading-snug line-clamp-1">
                          {item.headline}
                        </span>
                        {safeUrl && (
                          <a
                            href={safeUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-slate-400 hover:text-cyan-400 shrink-0 mt-0.5"
                            aria-label="Open article"
                          >
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="bg-[#0F141C] border border-[#1F2937] rounded overflow-hidden">
            <div className="px-3 py-2 border-b border-[#1F2937] flex items-center justify-between text-xs">
              <span className="font-medium text-slate-200">Latest arXiv (cs.CR / cs.AI)</span>
              <span className="font-mono text-[11px] text-slate-500">arXiv API</span>
            </div>

            {research.length === 0 ? (
              <div className="p-4 text-xs font-mono text-slate-500">
                No papers synced yet.
              </div>
            ) : (
              <div className="divide-y divide-[#1F2937]">
                {research.slice(0, 5).map((p) => {
                  const safeUrl = safeExternalHref(p.url);
                  return (
                    <div key={p.id} className="px-3 py-2 hover:bg-[#141B26] text-xs space-y-0.5">
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                        <span className="truncate">{p.authors}</span>
                        <span className="shrink-0 tabular-nums">{p.date}</span>
                      </div>
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-slate-200 leading-snug line-clamp-1">
                          {p.title}
                        </span>
                        {safeUrl && (
                          <a
                            href={safeUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-slate-400 hover:text-cyan-400 shrink-0 mt-0.5"
                            aria-label="Open arXiv paper"
                          >
                            <ExternalLink className="w-3 h-3" />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
};
