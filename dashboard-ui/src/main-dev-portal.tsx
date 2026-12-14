import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { DevPortalApp } from "@/app/app-dev-portal";
import "@/app/styles/globals.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <DevPortalApp />
  </StrictMode>,
);
