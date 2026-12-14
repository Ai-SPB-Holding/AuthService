import { RouterProvider } from "react-router-dom";

import { AppQueryProvider } from "@/app/providers/query-provider";
import { I18nProvider } from "@/app/providers/i18n-provider";
import { ThemeProvider } from "@/app/providers/theme-provider";
import { tenantManagerRouter } from "@/app/routes/router-tenant-manager";

export function TenantManagerApp() {
  return (
    <AppQueryProvider>
      <I18nProvider>
        <ThemeProvider>
          <RouterProvider router={tenantManagerRouter} />
        </ThemeProvider>
      </I18nProvider>
    </AppQueryProvider>
  );
}
