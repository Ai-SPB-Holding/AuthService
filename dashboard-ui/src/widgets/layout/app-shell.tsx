import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Globe2,
  KeyRound,
  LayoutDashboard,
  Menu,
  Moon,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Users,
  Building2,
  X,
} from "lucide-react";

import { Button } from "@/shared/ui/button";
import { useThemeStore } from "@/features/theme/theme-store";
import { useAuth } from "@/features/auth/use-auth";
import { useAuthStore } from "@/features/auth/auth-store";
import { cn } from "@/shared/lib/cn";
import { LanguageSwitcher } from "@/shared/ui/language-switcher";

const baseNav = [
  { to: "/", labelKey: "nav.dashboard", icon: LayoutDashboard },
  { to: "/users", labelKey: "nav.users", icon: Users },
  { to: "/clients", labelKey: "nav.clients", icon: KeyRound },
  { to: "/tenants", labelKey: "nav.tenants", icon: Building2 },
  { to: "/dev-keys", labelKey: "nav.devKeys", icon: KeyRound },
  { to: "/roles", labelKey: "nav.roles", icon: Shield },
  { to: "/sessions", labelKey: "nav.sessions", icon: Activity },
  { to: "/audit", labelKey: "nav.audit", icon: ScrollText },
  { to: "/ip-traffic", labelKey: "nav.ipTraffic", icon: Globe2 },
  { to: "/security", labelKey: "nav.security", icon: ShieldAlert },
];

const settingsNavItem = { to: "/settings", labelKey: "nav.settings", icon: Settings };

type NavItem = (typeof baseNav)[number] | typeof settingsNavItem;

function SidebarNav({ items, onNavigate }: { items: NavItem[]; onNavigate?: () => void }) {
  const { t } = useTranslation("admin");
  return (
    <nav className="space-y-1">
      {items.map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          onClick={onNavigate}
          className={({ isActive }) =>
            cn(
              "flex min-h-11 items-center gap-2 rounded-md px-3 py-2 text-sm transition",
              isActive ? "bg-slate-200 dark:bg-slate-800" : "hover:bg-slate-100 dark:hover:bg-slate-800/70",
            )
          }
        >
          <item.icon size={16} aria-hidden />
          {t(item.labelKey)}
        </NavLink>
      ))}
    </nav>
  );
}

export function AppShell() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const accessLevel = useAuthStore((s) => s.accessLevel);
  const theme = useThemeStore((s) => s.theme);
  const toggleTheme = useThemeStore((s) => s.toggleTheme);
  const { logout } = useAuth();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const nav =
    accessLevel === "client_settings" ? [settingsNavItem] : [...baseNav, settingsNavItem];

  const closeMobileNav = () => setMobileNavOpen(false);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = prevOverflow;
    };
  }, [mobileNavOpen]);

  useEffect(() => {
    const mq = window.matchMedia("(min-width: 1024px)");
    const onChange = () => {
      if (mq.matches) setMobileNavOpen(false);
    };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeMobileNav();
    };
    if (!mobileNavOpen) return;
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [mobileNavOpen]);

  return (
    <div className="min-h-screen bg-slate-50/70 text-slate-900 dark:bg-slate-950/60 dark:text-slate-100">
      <div className="grid min-h-screen grid-cols-1 lg:grid-cols-[260px_1fr]">
        {mobileNavOpen && (
          <button
            type="button"
            className="fixed inset-0 z-30 bg-slate-900/50 backdrop-blur-[1px] lg:hidden"
            aria-label={t("shell.closeNavigation")}
            onClick={closeMobileNav}
          />
        )}

        <aside
          id="app-sidebar"
          className={cn(
            "border-r border-slate-200/90 bg-white/95 p-4 backdrop-blur-sm dark:border-slate-800/80 dark:bg-slate-900/95",
            "fixed inset-y-0 left-0 z-40 flex w-[min(280px,88vw)] max-w-[85vw] flex-col shadow-xl transition-transform duration-200 ease-out lg:static lg:z-auto lg:w-auto lg:max-w-none lg:translate-x-0 lg:shadow-none",
            mobileNavOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
          )}
          style={{
            paddingTop: "max(1rem, env(safe-area-inset-top))",
            paddingBottom: "max(1rem, env(safe-area-inset-bottom))",
            paddingLeft: "max(1rem, env(safe-area-inset-left))",
          }}
        >
          <div className="mb-4 flex items-center justify-between gap-2 lg:mb-6">
            <Link
              to="/"
              onClick={closeMobileNav}
              className="flex min-w-0 flex-1 items-center gap-3 rounded-md p-1 transition hover:bg-slate-100 dark:hover:bg-slate-800/70"
            >
              <img
                src="/icons.png"
                alt={t("shell.logoAlt")}
                className="brand-logo h-10 w-10 shrink-0 rounded-full object-cover"
              />
              <span className="truncate text-lg font-semibold">{t("shell.productName")}</span>
            </Link>
            <Button
              type="button"
              variant="ghost"
              className="shrink-0 px-2 lg:hidden"
              aria-label={t("shell.closeNavigation")}
              onClick={closeMobileNav}
            >
              <X size={20} />
            </Button>
          </div>
          <SidebarNav items={nav} onNavigate={closeMobileNav} />
        </aside>

        <main className="min-w-0">
          <header
            className={cn(
              "sticky top-0 flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/90 bg-white/85 px-4 py-3 backdrop-blur-sm dark:border-slate-800/80 dark:bg-slate-900/75 sm:px-6",
              mobileNavOpen ? "z-50" : "z-20",
            )}
            style={{ paddingTop: "max(0.75rem, env(safe-area-inset-top))" }}
          >
            <div className="flex min-w-0 flex-1 items-center gap-2">
              <Button
                type="button"
                variant="outline"
                className="shrink-0 gap-1.5 px-2.5 lg:hidden"
                aria-label={mobileNavOpen ? t("shell.closeNavigation") : t("shell.openNavigation")}
                aria-expanded={mobileNavOpen}
                aria-controls="app-sidebar"
                onClick={() => setMobileNavOpen((open) => !open)}
              >
                {mobileNavOpen ? <X size={18} aria-hidden /> : <Menu size={18} aria-hidden />}
                <span className="text-sm">{mobileNavOpen ? tCommon("actions.close") : t("shell.menu")}</span>
              </Button>
              <h1 className="truncate text-base font-semibold">{t("shell.header")}</h1>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <LanguageSwitcher compact />
              <Button variant="outline" className="px-2.5 sm:px-4" onClick={toggleTheme} aria-label={t("shell.toggleTheme")}>
                {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
              </Button>
              <Button variant="outline" className="px-3 sm:px-4" onClick={() => void logout()}>
                {tCommon("actions.logout")}
              </Button>
            </div>
          </header>
          <div className="p-4 sm:p-6">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
