import { useEffect, useMemo, useRef, useState } from "react";
import { Search } from "lucide-react";

export interface PaletteAction {
  id: string;
  group: string;
  label: string;
  hint?: string;
  run: () => void;
}

interface Props {
  open: boolean;
  actions: PaletteAction[];
  onClose: () => void;
}

export function CommandPalette({ open, actions, onClose }: Props) {
  const [query, setQuery] = useState("");
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.group.toLowerCase().includes(q) || (a.hint || "").toLowerCase().includes(q)
    );
  }, [actions, query]);

  const MAX_VISIBLE = 50;
  const visible = useMemo(() => filtered.slice(0, MAX_VISIBLE), [filtered]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setIdx(0);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  useEffect(() => {
    setIdx(0);
  }, [query]);

  if (!open) return null;

  function handleKeyDown(e: React.KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setIdx((i) => Math.min(Math.max(0, visible.length - 1), i + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setIdx((i) => Math.max(0, i - 1));
    } else if (e.key === "Enter" && visible[idx]) {
      e.preventDefault();
      visible[idx].run();
      onClose();
    }
  }

  return (
    <div
      className="fixed inset-0 bg-black/60 z-50 flex items-start justify-center pt-[12vh] px-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-lg border border-[#303642] bg-[#14161a] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="flex items-center gap-2 px-3 py-2 border-b border-[#232730]">
          <Search className="h-4 w-4 text-[#7e8796]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a site name, view, or command..."
            className="flex-1 bg-transparent text-[13px] text-[#f3f4f6] placeholder-[#6b7280] focus:outline-none"
          />
          <kbd className="font-mono text-[10.5px] px-1.5 py-0.5 rounded border border-[#2a2f38] text-[#7e8796]">ESC</kbd>
        </div>
        <div className="max-h-[340px] overflow-y-auto divide-y divide-[#1b1e24]">
          {visible.length === 0 ? (
            <div className="p-4 text-center text-[12px] text-[#7e8796]">No matching commands.</div>
          ) : (
            <>
              {visible.map((a, i) => (
                <button
                  key={a.id}
                  onMouseEnter={() => setIdx(i)}
                  onClick={() => {
                    a.run();
                    onClose();
                  }}
                  className={`w-full text-left px-3 py-2 flex items-center justify-between gap-3 text-[12.5px] ${
                    i === idx ? "bg-accent-soft text-[#f3f4f6]" : "text-[#d1d5db]"
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-mono text-[10.5px] uppercase text-[#7e8796] w-16 shrink-0">{a.group}</span>
                    <span className="truncate">{a.label}</span>
                  </div>
                  {a.hint && <span className="font-mono text-[11px] text-[#7e8796] shrink-0">{a.hint}</span>}
                </button>
              ))}
              {filtered.length > visible.length && (
                <div className="px-3 py-1.5 text-center font-mono text-[10.5px] text-[#7e8796] bg-[#101216]">
                  Showing {visible.length} of {filtered.length} matches — type to filter
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
