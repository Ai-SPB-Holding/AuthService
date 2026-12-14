import { RouterProvider } from "react-router-dom";

import { AppQueryProvider } from "@/app/providers/query-provider";
import { ThemeProvider } from "@/app/providers/theme-provider";
import { devPortalRouter } from "@/app/routes/router-dev-portal";

export function DevPortalApp() {
  return (
    <AppQueryProvider>
      <ThemeProvider>
        <RouterProvider router={devPortalRouter} />
      </ThemeProvider>
    </AppQueryProvider>
  );
}
