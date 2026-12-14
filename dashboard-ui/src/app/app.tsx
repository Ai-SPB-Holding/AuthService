import { useEffect } from "react";
import { RouterProvider } from "react-router-dom";

import { AppQueryProvider } from "@/app/providers/query-provider";
import { I18nProvider } from "@/app/providers/i18n-provider";
import { ThemeProvider } from "@/app/providers/theme-provider";
import { useAuthStore } from "@/features/auth/auth-store";
import { router } from "@/app/routes/router";

function AuthBootstrap() {
  const bootstrap = useAuthStore((s) => s.bootstrap);
  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);
  return null;
}

export function App() {
  return (
    <AppQueryProvider>
      <I18nProvider>
        <ThemeProvider>
          <AuthBootstrap />
          <RouterProvider router={router} />
        </ThemeProvider>
      </I18nProvider>
    </AppQueryProvider>
  );
}
