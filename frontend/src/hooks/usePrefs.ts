import { useEffect, useState } from "react";
import type { UiPrefs } from "../types";

const PREFS_KEY = "netposture_ui_prefs_v1";

export const DEFAULT_PREFS: UiPrefs = {
  accent: "blue",
  density: "compact",
  inspectorPosition: "bottom",
  showNavLabels: false,
  showSitePane: true,
  showInspectorPane: true,
  showStatusBar: true,
  groupSitesByClient: true,
};

function loadPrefs(): UiPrefs {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (!raw) return DEFAULT_PREFS;
    return { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<UiPrefs>) };
  } catch {
    return DEFAULT_PREFS;
  }
}

export function usePrefs() {
  const [prefs, setPrefs] = useState<UiPrefs>(loadPrefs);

  useEffect(() => {
    document.documentElement.setAttribute("data-accent", prefs.accent);
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
    } catch {
      // ignore storage errors
    }
  }, [prefs]);

  function updatePref<K extends keyof UiPrefs>(key: K, value: UiPrefs[K]) {
    setPrefs((prev) => ({ ...prev, [key]: value }));
  }

  function resetPrefs() {
    setPrefs(DEFAULT_PREFS);
  }

  return { prefs, updatePref, resetPrefs };
}
