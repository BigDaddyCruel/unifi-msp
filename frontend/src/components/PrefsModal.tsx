import { RotateCcw, X } from "lucide-react";
import type { AccentTheme, UiPrefs } from "../types";

interface Props {
  open: boolean;
  prefs: UiPrefs;
  onUpdate: <K extends keyof UiPrefs>(key: K, value: UiPrefs[K]) => void;
  onReset: () => void;
  onClose: () => void;
}

const ACCENTS: Array<{ id: AccentTheme; label: string; swatch: string }> = [
  { id: "blue", label: "Steel Blue", swatch: "#3b82f6" },
  { id: "teal", label: "Muted Teal", swatch: "#0d9488" },
  { id: "amber", label: "Warm Amber", swatch: "#d97706" },
  { id: "neutral", label: "Monochrome", swatch: "#71717a" },
];

const SHORTCUTS = [
  ["Ctrl+K", "Open Command Palette"],
  ["Ctrl+B", "Toggle Site Folder Pane"],
  ["Ctrl+\\", "Toggle Inspector Reading Pane"],
  ["Ctrl+,", "Open Workbench Settings"],
  ["1 / 2 / 3 / 4 / 5 / 6", "Switch Views (Fleet / Connectors / Policies / Webhooks / Templates / Firmware)"],
  ["j / k or ↑ / ↓", "Move selection in Findings table"],
];

export function PrefsModal({ open, prefs, onUpdate, onReset, onClose }: Props) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 bg-black/60 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div
        className="w-full max-w-lg rounded-lg border border-[#303642] bg-[#14161a] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-4 py-2.5 border-b border-[#232730] flex items-center justify-between">
          <span className="text-[13px] font-semibold text-[#f3f4f6]">Workbench Preferences &amp; Shortcuts</span>
          <button onClick={onClose} className="text-[#8b93a0] hover:text-white p-0.5 rounded">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-4 space-y-4">
          {/* Single Accent Picker */}
          <div>
            <div className="text-[11px] font-mono uppercase text-[#7e8796] mb-1.5">Single Accent Color</div>
            <div className="grid grid-cols-4 gap-2">
              {ACCENTS.map((a) => (
                <button
                  key={a.id}
                  onClick={() => onUpdate("accent", a.id)}
                  className={`rounded-md border px-2 py-1.5 text-[12px] flex items-center gap-2 ${
                    prefs.accent === a.id
                      ? "border-accent bg-accent-soft text-[#f3f4f6]"
                      : "border-[#2a2f38] bg-[#101216] text-[#9ca3af] hover:text-white"
                  }`}
                >
                  <span className="h-3 w-3 rounded-sm shrink-0" style={{ backgroundColor: a.swatch }} />
                  <span className="truncate">{a.label}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Density & Inspector Dock */}
          <div className="grid grid-cols-2 gap-3">
            <div>
              <div className="text-[11px] font-mono uppercase text-[#7e8796] mb-1.5">Row Density</div>
              <div className="grid grid-cols-2 gap-1.5">
                {(["compact", "comfortable"] as const).map((d) => (
                  <button
                    key={d}
                    onClick={() => onUpdate("density", d)}
                    className={`rounded-md border px-2.5 py-1.5 text-[12px] capitalize ${
                      prefs.density === d
                        ? "border-accent bg-accent-soft text-[#f3f4f6]"
                        : "border-[#2a2f38] bg-[#101216] text-[#9ca3af]"
                    }`}
                  >
                    {d}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-mono uppercase text-[#7e8796] mb-1.5">Inspector Dock</div>
              <div className="grid grid-cols-2 gap-1.5">
                {(["bottom", "right"] as const).map((pos) => (
                  <button
                    key={pos}
                    onClick={() => onUpdate("inspectorPosition", pos)}
                    className={`rounded-md border px-2.5 py-1.5 text-[12px] capitalize ${
                      prefs.inspectorPosition === pos
                        ? "border-accent bg-accent-soft text-[#f3f4f6]"
                        : "border-[#2a2f38] bg-[#101216] text-[#9ca3af]"
                    }`}
                  >
                    {pos}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Panes Visibility */}
          <div>
            <div className="text-[11px] font-mono uppercase text-[#7e8796] mb-1.5">Visible Panes</div>
            <div className="grid grid-cols-2 gap-2 text-[12px] text-[#d1d5db]">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={prefs.showNavLabels}
                  onChange={(e) => onUpdate("showNavLabels", e.target.checked)}
                />
                Expand Activity Rail Labels
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={prefs.showSitePane}
                  onChange={(e) => onUpdate("showSitePane", e.target.checked)}
                />
                Site Folder Pane
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={prefs.showInspectorPane}
                  onChange={(e) => onUpdate("showInspectorPane", e.target.checked)}
                />
                Inspector Reading Pane
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={prefs.showStatusBar}
                  onChange={(e) => onUpdate("showStatusBar", e.target.checked)}
                />
                Bottom Status Bar
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={prefs.groupSitesByClient}
                  onChange={(e) => onUpdate("groupSitesByClient", e.target.checked)}
                />
                Group Sites by Client
              </label>
            </div>
          </div>

          {/* Shortcuts Cheat Sheet */}
          <div>
            <div className="text-[11px] font-mono uppercase text-[#7e8796] mb-1.5">Keyboard Shortcuts</div>
            <div className="rounded-md border border-[#232730] bg-[#0d0e11] divide-y divide-[#1b1e24]">
              {SHORTCUTS.map(([keys, desc]) => (
                <div key={keys} className="px-2.5 py-1.5 flex items-center justify-between text-[12px]">
                  <span className="text-[#9ca3af]">{desc}</span>
                  <kbd className="font-mono text-[11px] px-1.5 py-0.5 rounded border border-[#2a2f38] bg-[#16191f] text-[#e4e7ec]">
                    {keys}
                  </kbd>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="px-4 py-2.5 border-t border-[#232730] bg-[#121418] flex items-center justify-between">
          <button
            onClick={onReset}
            className="inline-flex items-center gap-1.5 text-[12px] text-[#8b93a0] hover:text-white"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset Defaults
          </button>
          <button onClick={onClose} className="rounded-md bg-accent px-3 py-1 text-[12px] font-medium text-white">
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
