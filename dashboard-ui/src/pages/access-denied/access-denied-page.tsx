import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import { useAuth } from "@/features/auth/use-auth";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";

export function AccessDeniedPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const { logout } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
      <Card className="max-w-md space-y-4 p-6">
        <h1 className="text-lg font-semibold">{t("accessDenied.title")}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-300">{t("accessDenied.description")}</p>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            onClick={() => {
              void logout();
              void navigate("/login", { replace: true });
            }}
          >
            {tCommon("actions.signOut")}
          </Button>
          <Button variant="ghost" onClick={() => navigate("/login", { replace: true })}>
            {tCommon("actions.back")}
          </Button>
        </div>
      </Card>
    </div>
  );
}
