import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";
import "./portal.css";
import { applyTheme, readTheme } from "./theme";
applyTheme(readTheme());

if (import.meta.env.DEV && new URLSearchParams(location.search).has("preview")) {
  const { installPreview } = await import("./preview");
  installPreview();
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
