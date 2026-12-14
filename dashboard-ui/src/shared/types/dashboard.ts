export type DashboardMinutePoint = {
  minute: string;
  count: number;
};

export type DashboardStats = {
  user_count: number;
  oauth_clients_count: number;
  roles_count: number;
  active_users_24h: number;
  logins_last_hour: number;
  auth_failures_last_hour: number;
  login_activity: DashboardMinutePoint[];
  error_activity: DashboardMinutePoint[];
};
