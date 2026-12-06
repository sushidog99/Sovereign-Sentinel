import React, { useState } from 'react';
import { Search, Plus, Upload, Download, RefreshCw, X } from 'lucide-react';
import { CVEItem } from '../types/sentinel';

interface CveExplorerProps {
  cves: CVEItem[];
  syncing: boolean;
  onSyncWithKeyword: (keyword: string) => void;
  onAddCves: (items: Partial<CVEItem>[]) => void;
  onUpdateStatus: (cveId: string, status: CVEItem['status']) => void;
  onTriageInOllama: (cve: CVEItem) => void;
}

export const CveExplorer: React.FC<CveExplorerProps> = ({
  cves,
  syncing,
  onSyncWithKeyword,
  onAddCves,
  onUpdateStatus,
  onTriageInOllama,
}) => {
  const [search, setSearch] = useState('');
  const [nvdKeyword, setNvdKeyword] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [showAddModal, setShowAddModal] = useState(false);

  const [newCveId, setNewCveId] = useState('CVE-2026-');
  const [newTitle, setNewTitle] = useState('');
  const [newSeverity, setNewSeverity] = useState<CVEItem['severity']>('HIGH');
  const [newCvss, setNewCvss] = useState(8.0);
  const [newDesc, setNewDesc] = useState('');
  const [newRemediation, setNewRemediation] = useState('');

  const filteredCves = cves.filter((cve) => {
    const matchesSearch =
      cve.cveId.toLowerCase().includes(search.toLowerCase()) ||
      cve.title.toLowerCase().includes(search.toLowerCase()) ||
      cve.description.toLowerCase().includes(search.toLowerCase());
    const matchesSeverity =
      severityFilter === 'ALL' || cve.severity === severityFilter;
    return matchesSearch && matchesSeverity;
  });

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim() || !newCveId.trim()) return;
    onAddCves([
      {
        cveId: newCveId.trim(),
        source: 'MANUAL',
        title: newTitle.trim(),
        severity: newSeverity,
        cvssScore: Number(newCvss),
        publishedDate: new Date().toISOString().slice(0, 10),
        description: newDesc.trim(),
        affectedSystems: ['Manual Entry'],
        remediation: newRemediation.trim(),
        status: 'UNPATCHED',
      },
    ]);
    setShowAddModal(false);
    setNewTitle('');
    setNewDesc('');
    setNewRemediation('');
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const parsed = JSON.parse(event.target?.result as string);
        const list = Array.isArray(parsed) ? parsed : parsed?.cves || [];
        if (Array.isArray(list) && list.length > 0) {
          onAddCves(list);
        }
      } catch {
        // ignore invalid JSON
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="max-w-[1440px] mx-auto px-4 py-4 space-y-4 text-slate-200">
      {/* Compact Controls Header */}
      <div className="bg-[#0F141C] border border-[#1F2937] rounded p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={nvdKeyword}
            onChange={(e) => setNvdKeyword(e.target.value)}
            placeholder="NVD keyword (e.g. openssl, linux, ollama)"
            className="bg-[#090C10] border border-[#1F2937] rounded px-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 w-64 focus:outline-none focus:border-cyan-500"
          />
          <button
            onClick={() => onSyncWithKeyword(nvdKeyword)}
            disabled={syncing}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            <span>{syncing ? 'Querying NVD & KEV...' : 'Sync CISA KEV + NVD'}</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono bg-[#090C10] border border-[#1F2937] hover:border-slate-500 rounded cursor-pointer">
            <Upload className="w-3.5 h-3.5 text-slate-400" />
            <span>Import JSON</span>
            <input type="file" accept=".json" onChange={handleFileUpload} className="hidden" />
          </label>

          <a
            href="/api/db/export/sqlite"
            className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono bg-[#090C10] border border-[#1F2937] hover:border-slate-500 rounded text-slate-200"
          >
            <Download className="w-3.5 h-3.5 text-emerald-400" />
            <span>Export SQLite (.db)</span>
          </a>

          <a
            href="/api/db/export/json"
            className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono bg-[#090C10] border border-[#1F2937] hover:border-slate-500 rounded text-slate-200"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>JSON Dump</span>
          </a>

          <button
            onClick={() => setShowAddModal(true)}
            className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-mono bg-[#111827] border border-[#1F2937] hover:border-slate-500 rounded cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add</span>
          </button>
        </div>
      </div>

      {/* Local Search & Severity Filter */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="absolute left-3 top-2 w-3.5 h-3.5 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter SQLite records locally..."
            className="w-full bg-[#0F141C] border border-[#1F2937] rounded pl-8 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center gap-1 bg-[#0F141C] border border-[#1F2937] rounded p-0.5">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 text-[11px] font-mono rounded transition-colors cursor-pointer ${
                severityFilter === sev
                  ? 'bg-[#1F2937] text-slate-100 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Compact Data Table */}
      <div className="bg-[#0F141C] border border-[#1F2937] rounded overflow-x-auto">
        {filteredCves.length === 0 ? (
          <div className="p-6 text-xs font-mono text-slate-500">
            No CVEs found in sentinel.db. Use Sync CISA KEV + NVD above to populate real records.
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1F2937] text-[11px] font-mono text-slate-400 bg-[#0B0F15]">
                <th className="py-2 px-3 font-medium">CVE ID</th>
                <th className="py-2 px-2 font-medium">Source</th>
                <th className="py-2 px-2 font-medium">Severity</th>
                <th className="py-2 px-2 font-medium text-right">CVSS</th>
                <th className="py-2 px-2 font-medium">Published</th>
                <th className="py-2 px-3 font-medium">Title / Description</th>
                <th className="py-2 px-2 font-medium">Status</th>
                <th className="py-2 px-3 font-medium text-right">Ollama</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F2937]">
              {filteredCves.map((cve) => {
                const isExpanded = expandedId === cve.cveId;
                return (
                  <React.Fragment key={cve.cveId}>
                    <tr
                      onClick={() => setExpandedId(isExpanded ? null : cve.cveId)}
                      className="hover:bg-[#141B26] cursor-pointer h-9"
                    >
                      <td className="py-1.5 px-3 font-mono font-semibold text-cyan-400 whitespace-nowrap">
                        {cve.cveId}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {cve.source || 'LOCAL'}
                      </td>
                      <td
                        className={`py-1.5 px-2 font-mono text-[11px] font-semibold whitespace-nowrap ${
                          cve.severity === 'CRITICAL'
                            ? 'text-rose-400'
                            : cve.severity === 'HIGH'
                            ? 'text-amber-400'
                            : 'text-slate-300'
                        }`}
                      >
                        {cve.severity}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-right tabular-nums whitespace-nowrap">
                        {cve.cvssScore.toFixed(1)}
                      </td>
                      <td className="py-1.5 px-2 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                        {cve.publishedDate}
                      </td>
                      <td className="py-1.5 px-3 text-slate-200 max-w-md truncate">
                        {cve.title}
                      </td>
                      <td
                        className="py-1.5 px-2 whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <select
                          value={cve.status}
                          onChange={(e) =>
                            onUpdateStatus(cve.cveId, e.target.value as CVEItem['status'])
                          }
                          className="bg-[#090C10] border border-[#1F2937] rounded px-1.5 py-0.5 text-[11px] font-mono text-slate-200 focus:outline-none"
                        >
                          <option value="UNPATCHED">UNPATCHED</option>
                          <option value="MITIGATED">MITIGATED</option>
                          <option value="PATCHED">PATCHED</option>
                          <option value="WATCHING">WATCHING</option>
                        </select>
                      </td>
                      <td
                        className="py-1.5 px-3 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          onClick={() => onTriageInOllama(cve)}
                          className="font-mono text-[11px] text-cyan-400 hover:underline cursor-pointer"
                        >
                          Triage
                        </button>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-[#0B0F15]">
                        <td colSpan={8} className="px-4 py-3 text-xs space-y-2 border-t border-[#1F2937]">
                          <p className="text-slate-300 leading-relaxed">{cve.description}</p>
                          <div className="font-mono text-[11px] text-slate-400">
                            Affected: {cve.affectedSystems.join(', ') || 'See advisory'}
                          </div>
                          <div className="font-mono text-[11px] text-emerald-400">
                            Remediation: {cve.remediation}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Add Manual CVE Modal */}
      {showAddModal && (
        <div className="fixed inset-0 bg-black/75 z-50 flex items-center justify-center p-4">
          <div className="bg-[#0F141C] border border-[#1F2937] rounded max-w-lg w-full p-4 space-y-4">
            <div className="flex items-center justify-between border-b border-[#1F2937] pb-2">
              <h3 className="text-sm font-mono font-semibold text-slate-100">Add Local CVE Record</h3>
              <button onClick={() => setShowAddModal(false)} className="text-slate-400 hover:text-slate-100 cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreate} className="space-y-3 text-xs">
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="font-mono text-slate-400">CVE ID</label>
                  <input
                    type="text"
                    value={newCveId}
                    onChange={(e) => setNewCveId(e.target.value)}
                    required
                    className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 font-mono text-slate-100 mt-1"
                  />
                </div>
                <div>
                  <label className="font-mono text-slate-400">Severity</label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as CVEItem['severity'])}
                    className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 font-mono text-slate-100 mt-1"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
                <div>
                  <label className="font-mono text-slate-400">CVSS</label>
                  <input
                    type="number"
                    step="0.1"
                    min="0"
                    max="10"
                    value={newCvss}
                    onChange={(e) => setNewCvss(Number(e.target.value))}
                    required
                    className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 font-mono text-slate-100 mt-1"
                  />
                </div>
              </div>
              <div>
                <label className="font-mono text-slate-400">Title</label>
                <input
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  required
                  className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 text-slate-100 mt-1"
                />
              </div>
              <div>
                <label className="font-mono text-slate-400">Description</label>
                <textarea
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  rows={2}
                  className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 text-slate-100 mt-1"
                />
              </div>
              <div>
                <label className="font-mono text-slate-400">Remediation</label>
                <input
                  type="text"
                  value={newRemediation}
                  onChange={(e) => setNewRemediation(e.target.value)}
                  className="w-full bg-[#090C10] border border-[#1F2937] rounded px-2.5 py-1.5 text-slate-100 mt-1"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-[#1F2937]">
                <button type="button" onClick={() => setShowAddModal(false)} className="px-3 py-1.5 text-slate-400 cursor-pointer">
                  Cancel
                </button>
                <button type="submit" className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-mono cursor-pointer">
                  Save to SQLite
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
