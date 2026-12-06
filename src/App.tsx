import React, { useState, useEffect, useCallback } from 'react';
import { Navbar } from './components/Navbar';
import { DashboardOverview } from './components/DashboardOverview';
import { OllamaChat } from './components/OllamaChat';
import { CveExplorer } from './components/CveExplorer';
import { PDoomTab } from './components/PDoomTab';
import { HardeningDiplomacy } from './components/HardeningDiplomacy';
import { DEFAULT_HARDENING_RULES } from './data/referenceData';
import {
  CVEItem,
  SecurityStock,
  SecurityNewsItem,
  AlignmentResearchPaper,
  HardeningRule,
  RsiParams,
  SentinelSettings,
  InterpretabilityRunRecord,
  SystemScanReport,
  PDoomSnapshot,
  InterpretabilityResult,
  SignalMemoryEntry,
} from './types/sentinel';
import { checkOllamaStatus } from './services/ollamaService';
import { sanitizeOllamaEndpoint } from './utils/urlSafety';
import { X } from 'lucide-react';

const DEFAULT_RSI_PARAMS: RsiParams = {
  computeMultiplier: 350000,
  velocityIndex: 3.0,
  alignmentDrift: 4.0,
  swarmProliferation: 30,
};

const DEFAULT_SETTINGS: SentinelSettings = {
  ollamaEndpoint: 'http://localhost:11434',
  ollamaModel: 'qwen2.5:1.5b',
  torMcpEnabled: false,
  localProxyActive: true,
  pDoomBase: 14.2,
};

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [ollamaOnline, setOllamaOnline] = useState(false);
  const [torAvailable, setTorAvailable] = useState(false);
  const [pendingPrompt, setPendingPrompt] = useState<string | null>(null);
  const [showSettingsModal, setShowSettingsModal] = useState(false);

  const [cves, setCves] = useState<CVEItem[]>([]);
  const [stocks, setStocks] = useState<SecurityStock[]>([]);
  const [news, setNews] = useState<SecurityNewsItem[]>([]);
  const [research, setResearch] = useState<AlignmentResearchPaper[]>([]);
  const [interpretabilityHistory, setInterpretabilityHistory] = useState<
    InterpretabilityRunRecord[]
  >([]);
  const [scanReport, setScanReport] = useState<SystemScanReport | null>(null);
  const [pdoomLatest, setPdoomLatest] = useState<PDoomSnapshot | null>(null);
  const [pdoomHistory, setPdoomHistory] = useState<PDoomSnapshot[]>([]);
  const [memoryEntries, setMemoryEntries] = useState<SignalMemoryEntry[]>([]);
  const [rsiParams, setRsiParams] = useState<RsiParams>(DEFAULT_RSI_PARAMS);

  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [recalculating, setRecalculating] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);

  const [hardeningRules, setHardeningRules] = useState<HardeningRule[]>(() => {
    try {
      const saved = localStorage.getItem('sentinel_hardening');
      return saved ? JSON.parse(saved) : DEFAULT_HARDENING_RULES;
    } catch {
      return DEFAULT_HARDENING_RULES;
    }
  });

  const [settings, setSettings] = useState<SentinelSettings>(() => {
    try {
      const saved = localStorage.getItem('sentinel_settings');
      if (!saved) return DEFAULT_SETTINGS;
      const parsed = JSON.parse(saved);
      return {
        ...DEFAULT_SETTINGS,
        ...parsed,
        ollamaEndpoint: sanitizeOllamaEndpoint(parsed?.ollamaEndpoint),
      };
    } catch {
      return DEFAULT_SETTINGS;
    }
  });

  const loadFromSqlite = useCallback(async () => {
    try {
      const [healthRes, cvesRes, feedsRes, interpRes, scanRes, pdoomRes, memRes] =
        await Promise.all([
          fetch('/api/health'),
          fetch('/api/db/cves'),
          fetch('/api/db/feeds'),
          fetch('/api/db/interpretability'),
          fetch('/api/scan/latest'),
          fetch('/api/pdoom'),
          fetch('/api/memory'),
        ]);

      if (healthRes.ok) {
        const h = await healthRes.json();
        setTorAvailable(Boolean(h.torSocksAvailable));
      }
      if (cvesRes.ok) {
        const c = await cvesRes.json();
        setCves(Array.isArray(c.cves) ? c.cves : []);
      }
      if (feedsRes.ok) {
        const f = await feedsRes.json();
        setStocks(Array.isArray(f.stocks?.items) ? f.stocks.items : []);
        setNews(Array.isArray(f.news?.items) ? f.news.items : []);
        setResearch(Array.isArray(f.research?.items) ? f.research.items : []);
        setLastSyncedAt(
          f.news?.syncedAt || f.research?.syncedAt || f.stocks?.syncedAt || null
        );
      }
      if (interpRes.ok) {
        const r = await interpRes.json();
        setInterpretabilityHistory(Array.isArray(r.runs) ? r.runs : []);
      }
      if (scanRes.ok) {
        const s = await scanRes.json();
        setScanReport(s.scan || null);
      }
      if (pdoomRes.ok) {
        const p = await pdoomRes.json();
        setPdoomLatest(p.latest || null);
        setPdoomHistory(Array.isArray(p.history) ? p.history : []);
        if (p.rsiParams) {
          setRsiParams(p.rsiParams);
        }
      }
      if (memRes.ok) {
        const m = await memRes.json();
        setMemoryEntries(Array.isArray(m.entries) ? m.entries : []);
      }
    } catch {
      // Backend unreachable
    }
  }, []);

  useEffect(() => {
    loadFromSqlite();
  }, [loadFromSqlite]);

  useEffect(() => {
    localStorage.setItem('sentinel_hardening', JSON.stringify(hardeningRules));
  }, [hardeningRules]);

  useEffect(() => {
    localStorage.setItem('sentinel_settings', JSON.stringify(settings));
  }, [settings]);

  useEffect(() => {
    checkOllamaStatus(settings.ollamaEndpoint).then((res) => {
      setOllamaOnline(res.online);
    });
  }, [settings.ollamaEndpoint]);

  const handleSyncFeeds = async (nvdKeyword = '') => {
    setSyncing(true);
    setSyncMessage(null);
    try {
      const res = await fetch('/api/feeds/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          useTor: settings.torMcpEnabled,
          nvdKeyword,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setSyncMessage(data.error || 'Feed sync failed');
      } else {
        const s = data.summary || {};
        const parts = Object.entries(s).map(([k, v]: [string, any]) =>
          v.ok ? `${k}: ${v.count}` : `${k}: err (${v.error})`
        );
        setSyncMessage(
          `Synced (${data.torUsed ? 'via Tor 9050 · stocks direct HTTPS' : 'direct PC'}): ${parts.join(' · ')}`
        );
        await loadFromSqlite();
      }
    } catch (err) {
      setSyncMessage(err instanceof Error ? err.message : 'Sync request failed');
    } finally {
      setSyncing(false);
    }
  };

  const handleRunSystemScan = async () => {
    setScanning(true);
    try {
      const res = await fetch('/api/scan/run', { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setScanReport(data.scan || null);
        if (data.pdoom) {
          await loadFromSqlite();
        }
      }
    } finally {
      setScanning(false);
    }
  };

  const handleRecalculatePDoom = async (overrideParams?: RsiParams) => {
    setRecalculating(true);
    try {
      const targetParams = overrideParams || rsiParams;
      if (overrideParams) {
        setRsiParams(overrideParams);
      }
      const res = await fetch('/api/pdoom/recalculate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rsiParams: targetParams }),
      });
      if (res.ok) {
        const data = await res.json();
        setPdoomLatest(data.latest || null);
        setPdoomHistory(Array.isArray(data.history) ? data.history : []);
        if (data.latest?.inputs?.rsiParams) {
          setRsiParams(data.latest.inputs.rsiParams);
        }
      }
    } finally {
      setRecalculating(false);
    }
  };

  const handleSavePDoomAudit = async (
    snapshotId: string,
    rationale: string,
    avgEntropy: number,
    interpretability: InterpretabilityResult
  ) => {
    await fetch(`/api/pdoom/${encodeURIComponent(snapshotId)}/audit`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ollamaRationale: rationale,
        avgEntropy,
        interpretability,
      }),
    });
    await loadFromSqlite();
  };

  const handleSaveMemoryClassification = async (
    entries: {
      itemKey: string;
      autonomyScore: number;
      targetingScore: number;
      dilutionScore: number;
      penaltyScore: number;
      rationaleNote: string;
    }[]
  ) => {
    const res = await fetch('/api/memory/classify', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ entries }),
    });
    if (res.ok) {
      const data = await res.json();
      if (data.latest) setPdoomLatest(data.latest);
      if (Array.isArray(data.history)) setPdoomHistory(data.history);
      if (Array.isArray(data.entries)) setMemoryEntries(data.entries);
    }
  };

  const handleAddCves = async (items: Partial<CVEItem>[]) => {
    await fetch('/api/db/cves', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(items),
    });
    await loadFromSqlite();
  };

  const handleUpdateCveStatus = async (cveId: string, status: CVEItem['status']) => {
    await fetch(`/api/db/cves/${encodeURIComponent(cveId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    setCves((prev) =>
      prev.map((c) => (c.cveId === cveId ? { ...c, status } : c))
    );
  };

  const handleSaveInterpretabilityRun = async (run: {
    model: string;
    prompt: string;
    avgEntropy: number;
    tokenCount: number;
    refusalRate: number;
    consistencyScore: number;
    diagnosticNotes: string;
  }) => {
    await fetch('/api/db/interpretability', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(run),
    });
    await loadFromSqlite();
  };

  const handleAnalyzeInOllama = (prompt: string) => {
    setPendingPrompt(prompt);
    setActiveTab('ollama');
  };

  const pDoom = pdoomLatest?.probability ?? 14.2;

  return (
    <div className="min-h-screen bg-[#090C10] text-slate-200 flex flex-col font-sans">
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        onOpenSettings={() => setShowSettingsModal(true)}
      />

      <main className="flex-1 pb-12">
        {activeTab === 'dashboard' && (
          <DashboardOverview
            cves={cves}
            stocks={stocks}
            news={news}
            research={research}
            scanReport={scanReport}
            pDoom={pDoom}
            ollamaOnline={ollamaOnline}
            torAvailable={torAvailable}
            settings={settings}
            syncing={syncing}
            syncMessage={syncMessage}
            lastSyncedAt={lastSyncedAt}
            onSyncFeeds={() => handleSyncFeeds()}
            onNavigate={setActiveTab}
            onAnalyzeInOllama={handleAnalyzeInOllama}
          />
        )}

        {activeTab === 'cves' && (
          <CveExplorer
            cves={cves}
            syncing={syncing}
            onSyncWithKeyword={(kw) => handleSyncFeeds(kw)}
            onAddCves={handleAddCves}
            onUpdateStatus={handleUpdateCveStatus}
            onTriageInOllama={(cve) =>
              handleAnalyzeInOllama(
                `Triage ${cve.cveId} (${cve.title}, CVSS ${cve.cvssScore}). Provide local Ubuntu hardening commands.`
              )
            }
          />
        )}

        {activeTab === 'ollama' && (
          <OllamaChat
            settings={settings}
            onUpdateSettings={setSettings}
            pendingPrompt={pendingPrompt}
            onClearPendingPrompt={() => setPendingPrompt(null)}
            onStatusChange={setOllamaOnline}
            interpretabilityHistory={interpretabilityHistory}
            onSaveAuditRun={handleSaveInterpretabilityRun}
          />
        )}

        {activeTab === 'pdoom' && (
          <PDoomTab
            latest={pdoomLatest}
            history={pdoomHistory}
            memoryEntries={memoryEntries}
            rsiParams={rsiParams}
            settings={settings}
            recalculating={recalculating}
            onUpdateRsiParams={setRsiParams}
            onRecalculate={handleRecalculatePDoom}
            onSaveOllamaAudit={handleSavePDoomAudit}
            onSaveMemoryClassification={handleSaveMemoryClassification}
          />
        )}

        {activeTab === 'hardening' && (
          <HardeningDiplomacy
            rules={hardeningRules}
            scanReport={scanReport}
            scanning={scanning}
            onRunScan={handleRunSystemScan}
            onToggleRule={(id) =>
              setHardeningRules((prev) =>
                prev.map((r) =>
                  r.id === id ? { ...r, implemented: !r.implemented } : r
                )
              )
            }
          />
        )}
      </main>

      {/* Node Configuration Modal */}
      {showSettingsModal && (
        <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-4">
          <div className="bg-[#0F141C] border border-[#1F2937] rounded max-w-md w-full p-4 space-y-4 text-xs">
            <div className="flex items-center justify-between border-b border-[#1F2937] pb-2">
              <span className="font-mono font-semibold text-slate-100">
                Local Node Configuration
              </span>
              <button
                onClick={() => setShowSettingsModal(false)}
                className="text-slate-400 hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="font-mono text-slate-400">Ollama Endpoint</label>
                <input
                  type="url"
                  value={settings.ollamaEndpoint}
                  onChange={(e) =>
                    setSettings({ ...settings, ollamaEndpoint: e.target.value })
                  }
                  onBlur={(e) =>
                    setSettings({
                      ...settings,
                      ollamaEndpoint: sanitizeOllamaEndpoint(e.target.value),
                    })
                  }
                  className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 font-mono text-slate-100 mt-1"
                />
              </div>

              <div>
                <label className="font-mono text-slate-400">Default Model</label>
                <input
                  type="text"
                  value={settings.ollamaModel}
                  onChange={(e) =>
                    setSettings({ ...settings, ollamaModel: e.target.value })
                  }
                  className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 font-mono text-slate-100 mt-1"
                />
              </div>

              <label className="flex items-center justify-between p-2.5 bg-[#090C10] border border-[#1F2937] rounded cursor-pointer">
                <div>
                  <div className="font-mono font-medium text-slate-200">
                    Route Feed Sync via Tor (127.0.0.1:9050)
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {torAvailable
                      ? 'Tor SOCKS5 port 9050 detected locally.'
                      : 'Port 9050 not detected; start Tor before enabling.'}
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={settings.torMcpEnabled}
                  onChange={(e) =>
                    setSettings({ ...settings, torMcpEnabled: e.target.checked })
                  }
                  className="accent-cyan-500"
                />
              </label>
            </div>

            <div className="flex justify-end pt-2 border-t border-[#1F2937]">
              <button
                onClick={() => setShowSettingsModal(false)}
                className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-mono rounded cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
