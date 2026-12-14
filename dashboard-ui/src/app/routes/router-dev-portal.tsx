import { createBrowserRouter } from "react-router-dom";

import { DevPortalEditPage } from "@/pages/dev-portal/dev-portal-edit-page";
import { DevPortalGatePage } from "@/pages/dev-portal/dev-portal-gate-page";
import { DevPortalSetupPage } from "@/pages/dev-portal/dev-portal-setup-page";

export const devPortalRouter = createBrowserRouter(
  [
    { path: "/:clientId", element: <DevPortalGatePage /> },
    { path: "/:clientId/setup", element: <DevPortalSetupPage /> },
    { path: "/:clientId/edit", element: <DevPortalEditPage /> },
  ],
  { basename: import.meta.env.BASE_URL.replace(/\/$/, "") || "/dashboard" },
);
