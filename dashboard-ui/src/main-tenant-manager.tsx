import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { TenantManagerApp } from "@/app/app-tenant-manager";
import "@/app/styles/globals.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <TenantManagerApp />
  </StrictMode>,
);
