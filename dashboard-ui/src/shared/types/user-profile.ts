export type UserProfileFieldDef = {
  key: string;
  label: string;
  field_type: "string";
  required: boolean;
  visible: boolean;
  manager_fills: boolean;
};

export const DEFAULT_USER_PROFILE_SCHEMA: UserProfileFieldDef[] = [
  { key: "last_name", label: "Фамилия", field_type: "string", required: true, visible: true, manager_fills: true },
  { key: "first_name", label: "Имя", field_type: "string", required: true, visible: true, manager_fills: true },
  { key: "middle_name", label: "Отчество", field_type: "string", required: false, visible: true, manager_fills: true },
];

export function managerFillFields(schema: UserProfileFieldDef[]): UserProfileFieldDef[] {
  return schema.filter((f) => f.visible && f.manager_fills);
}

export function userFillFields(schema: UserProfileFieldDef[]): UserProfileFieldDef[] {
  return schema.filter((f) => f.visible && !f.manager_fills);
}

export function profileDisplayName(
  schema: UserProfileFieldDef[],
  data: Record<string, unknown> | null | undefined,
): string {
  if (!data) return "";
  const parts: string[] = [];
  for (const field of schema) {
    if (field.field_type !== "string") continue;
    const raw = data[field.key];
    if (typeof raw === "string" && raw.trim()) parts.push(raw.trim());
  }
  return parts.join(" ");
}

export function newProfileFieldKey(existing: UserProfileFieldDef[]): string {
  let i = 1;
  while (existing.some((f) => f.key === `field_${i}`)) i += 1;
  return `field_${i}`;
}
