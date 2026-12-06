import React, { useState } from 'react';
import { Menu, X } from 'lucide-react';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  onOpenSettings: () => void;
}

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Overview' },
  { id: 'cves', label: 'CVE Database' },
  { id: 'ollama', label: 'Ollama Shell' },
  { id: 'pdoom', label: 'p(doom)' },
  { id: 'hardening', label: 'Hardening & Scan' },
];

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  setActiveTab,
  onOpenSettings,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <header className="sticky top-0 z-40 bg-[#090C10] border-b border-[#1F2937]">
      <div className="max-w-[1440px] mx-auto px-4 h-12 flex items-center justify-between gap-8">
        <button
          onClick={() => setActiveTab('dashboard')}
          className="font-mono text-sm font-semibold tracking-tight text-slate-100 whitespace-nowrap shrink-0 cursor-pointer hover:text-cyan-400 transition-colors"
        >
          Sovereign Sentinel
        </button>

        <nav className="hidden lg:flex items-center gap-6">
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`text-xs font-medium whitespace-nowrap shrink-0 py-1 transition-colors cursor-pointer ${
                  isActive
                    ? 'text-cyan-400 border-b border-cyan-400'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={onOpenSettings}
            className="px-3 py-1.5 text-xs font-mono font-medium text-slate-200 bg-[#111827] border border-[#1F2937] hover:border-slate-500 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Node Config
          </button>

          <button
            onClick={() => setMobileOpen(!mobileOpen)}
            aria-label="Toggle navigation"
            className="lg:hidden p-1.5 border border-[#1F2937] text-slate-300 rounded"
          >
            {mobileOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <nav className="lg:hidden border-t border-[#1F2937] bg-[#0F141C] px-4 py-2 flex flex-wrap gap-2">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              onClick={() => {
                setActiveTab(item.id);
                setMobileOpen(false);
              }}
              className={`px-2.5 py-1 text-xs font-mono rounded border ${
                activeTab === item.id
                  ? 'border-cyan-400 text-cyan-400 bg-cyan-950/30'
                  : 'border-[#1F2937] text-slate-400'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>
      )}
    </header>
  );
};
