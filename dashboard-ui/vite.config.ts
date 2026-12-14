import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath, URL } from "node:url";

const devPortal = process.env.VITE_DEV_PORTAL === "true";
const tenantManager = process.env.VITE_TENANT_MANAGER === "true";

const base = devPortal ? "/dashboard/" : tenantManager ? "/tenant-manager/" : "/";
const outDir = devPortal ? "dist-dev-portal" : tenantManager ? "dist-tenant-manager" : "dist";
const inputHtml = devPortal
  ? "./index-dev-portal.html"
  : tenantManager
    ? "./index-tenant-manager.html"
    : "./index.html";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  base,
  build: {
    outDir,
    emptyOutDir: true,
    rollupOptions: {
      input: fileURLToPath(new URL(inputHtml, import.meta.url)),
    },
  },
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
});
