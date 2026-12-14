import { useEffect, useState } from "react";

export type Theme = "dark" | "light" | "system";
const KEY = "piratebrig.theme";
export function readTheme(): Theme {
  try {
    const value = localStorage.getItem(KEY);
    return value === "light" || value === "system" ? value : "dark";
  } catch { return "dark"; }
}
export function applyTheme(theme: Theme) {
  const dark = theme === "dark" || (theme === "system" && window.matchMedia?.("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}
export function ThemePicker() {
  const [theme, setTheme] = useState<Theme>(readTheme);
  useEffect(() => {
    const update = () => applyTheme(theme);
    update();
    const media = window.matchMedia?.("(prefers-color-scheme: dark)");
    media?.addEventListener("change", update);
    return () => media?.removeEventListener("change", update);
  }, [theme]);
  return <label className="theme-picker"><span>Appearance</span><select aria-label="Appearance" value={theme} onChange={event => {
    const next = event.target.value as Theme;
    setTheme(next);
    try { localStorage.setItem(KEY, next); } catch { /* Storage may be disabled. */ }
  }}><option value="dark">Dark</option><option value="light">Light</option><option value="system">System</option></select></label>;
}
