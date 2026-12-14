/** Portable OAuth client config for JSON export/import. */
export type ClientExportEntry = {
  tenant_id?: string;
  client_id: string;
  client_type: string;
  redirect_urls: string[];
  scopes: string;
  allow_user_registration: boolean;
  mfa_policy: string;
  allow_client_totp_enrollment: boolean;
  embedded_login_enabled: boolean;
  embedded_token_audience?: string | null;
  embedded_parent_origins: string[];
  embedded_protocol_v2: boolean;
  embedded_ui_theme?: unknown;
  token_endpoint_auth_method: string;
  grant_types: string[];
  response_types: string[];
  require_pkce: boolean;
  pkce_methods: string[];
  post_logout_redirect_uris: string[];
  embedded_flow_mode: string;
  client_jwks_uri?: string | null;
  client_jwks?: unknown;
  default_max_age_seconds?: number | null;
  use_v2_endpoints_only: boolean;
  access_ttl_seconds?: number | null;
  refresh_ttl_seconds?: number | null;
  user_schema: Array<{
    field_name: string;
    field_type: string;
    is_auth: boolean;
    is_required: boolean;
  }>;
  /** Import only — never present in export files from the server. */
  client_secret?: string;
};

export type ClientExportBundle = {
  version: number;
  exported_at: string;
  clients: ClientExportEntry[];
};

export type ImportClientsResponse = {
  ok: boolean;
  created: Array<{
    client_id: string;
    id: string;
    client_secret?: string;
  }>;
  errors: Array<{
    client_id: string;
    error: string;
  }>;
};
