export const endpoints = {
  auth: {
    login: "/auth/login",
    loginMfa: "/auth/login/mfa",
    refresh: "/auth/refresh",
    logout: "/auth/logout",
  },
  twoFactor: {
    setup: "/2fa/setup",
    verify: "/2fa/verify",
    disable: "/2fa/disable",
    /** Dashboard session (admin API audience). */
    adminSelf: {
      setup: "/admin/self/2fa/setup",
      verify: "/admin/self/2fa/verify",
      disable: "/admin/self/2fa/disable",
    },
  },
  /** Backend admin routes (Bearer + `admin` role). */
  admin: {
    dashboard: {
      stats: "/admin/dashboard/stats",
    },
    rbac: "/admin/rbac",
    tenantIds: {
      generate: "/admin/tenant-ids/generate",
    },
    tenants: {
      list: "/admin/tenants",
      create: "/admin/tenants",
      detail: (id: string) => `/admin/tenants/${id}`,
      managers: (id: string) => `/admin/tenants/${id}/managers`,
    },
    users: {
      list: "/admin/users",
      create: "/admin/users",
      detail: (id: string) => `/admin/users/${id}`,
      patch: (id: string) => `/admin/users/${id}`,
      update: (id: string) => `/admin/users/${id}`,
      remove: (id: string) => `/admin/users/${id}`,
      roles: (id: string) => `/admin/users/${id}/roles`,
      sendVerificationEmail: (id: string) => `/admin/users/${id}/send-verification-email`,
      verifyEmail: (id: string) => `/admin/users/${id}/verify-email`,
      resetEmailVerification: (id: string) => `/admin/users/${id}/reset-email-verification`,
    },
    clients: {
      list: "/admin/clients",
      create: "/admin/clients",
      detail: (id: string) => `/admin/clients/${id}`,
      tenants: (id: string) => `/admin/clients/${id}/tenants`,
      generateId: "/admin/clients/generate-id",
      export: "/admin/clients/export",
      exportOne: (id: string) => `/admin/clients/${id}/export`,
      import: "/admin/clients/import",
      devPortalKey: (id: string) => `/admin/clients/${id}/dev-portal-key`,
      /** Per-client TOTP (admin operations on a user). */
      userClient2fa: (clientRowId: string, userId: string) => `/admin/clients/${clientRowId}/users/${userId}/2fa`,
    },
    devPortalKeys: {
      list: "/admin/dev-portal-keys",
      create: "/admin/dev-portal-keys",
      revoke: (id: string) => `/admin/dev-portal-keys/${id}/revoke`,
      remove: (id: string) => `/admin/dev-portal-keys/${id}`,
    },
    roles: {
      permissions: (id: string) => `/admin/roles/${id}/permissions`,
    },
    auditLogs: "/admin/audit-logs",
    ipAccess: {
      stats: "/admin/ip-access/stats",
    },
    security: {
      blocked: "/admin/security/blocked",
      unblock: (id: string) => `/admin/security/blocked/${id}/unblock`,
      events: "/admin/security/events",
      whitelist: "/admin/security/whitelist",
      whitelistItem: (id: string) => `/admin/security/whitelist/${id}`,
      metrics: "/admin/security/metrics",
    },
    session: "/admin/session",
    sseTicket: "/admin/sse-ticket",
    settings: "/admin/settings",
    sessions: {
      list: "/admin/sessions",
      revoke: (id: string) => `/admin/sessions/${id}/revoke`,
    },
  },
};
