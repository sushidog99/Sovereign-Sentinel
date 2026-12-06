import React, { useState, useRef, useEffect, useId } from 'react';
import { Info } from 'lucide-react';

interface InfoTooltipProps {
  term: string;
  description: string;
  align?: 'left' | 'center' | 'right';
  side?: 'top' | 'bottom';
  children?: React.ReactNode;
}

export const InfoTooltip: React.FC<InfoTooltipProps> = ({
  term,
  description,
  align = 'center',
  side = 'top',
  children,
}) => {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLSpanElement>(null);
  const tooltipId = useId();

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent | TouchEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('touchstart', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('touchstart', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const positionClass =
    align === 'left'
      ? 'left-0'
      : align === 'right'
      ? 'right-0'
      : 'left-1/2 -translate-x-1/2';

  const verticalClass = side === 'bottom' ? 'top-full mt-2' : 'bottom-full mb-2';

  return (
    <span
      ref={containerRef}
      className="relative inline-flex items-center gap-1 align-middle"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      {children}
      <button
        type="button"
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        aria-label={`Explain ${term}`}
        aria-expanded={open}
        aria-describedby={open ? tooltipId : undefined}
        className="inline-flex items-center justify-center text-slate-500 hover:text-cyan-400 focus-visible:text-cyan-400 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-400 rounded-sm cursor-help transition-colors shrink-0"
      >
        <Info className="w-3.5 h-3.5" />
      </button>

      {open && (
        <div
          id={tooltipId}
          role="tooltip"
          className={`absolute ${verticalClass} z-50 w-72 max-w-[80vw] p-2.5 bg-[#090C10] border border-[#334155] rounded shadow-xl text-left font-sans text-[11px] leading-relaxed text-slate-200 whitespace-normal pointer-events-none ${positionClass}`}
        >
          <div className="font-mono font-semibold text-cyan-300 mb-0.5">{term}</div>
          <div className="text-slate-300">{description}</div>
        </div>
      )}
    </span>
  );
};
