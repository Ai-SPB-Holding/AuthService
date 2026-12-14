import { createBrowserRouter, Navigate } from "react-router-dom";

import {
  TenantManagerGate,
  TenantManagerLoginPage,
  TenantManagerShell,
} from "@/pages/tenant-manager/tenant-manager-pages";
import { InviteAcceptPage } from "@/pages/tenant-manager/invite-accept-page";
import { TenantManagerUsersPage } from "@/pages/tenant-manager/tenant-manager-users-page";

export const tenantManagerRouter = createBrowserRouter(
  [
    { path: "/login", element: <TenantManagerLoginPage /> },
    { path: "/invite/:token", element: <InviteAcceptPage /> },
    {
      path: "/",
      element: (
        <TenantManagerGate>
          <TenantManagerShell>
            <Navigate to="/users" replace />
          </TenantManagerShell>
        </TenantManagerGate>
      ),
    },
    {
      path: "/users",
      element: (
        <TenantManagerGate>
          <TenantManagerShell>
            <TenantManagerUsersPage />
          </TenantManagerShell>
        </TenantManagerGate>
      ),
    },
  ],
  { basename: import.meta.env.BASE_URL.replace(/\/$/, "") || "/tenant-manager" },
);
