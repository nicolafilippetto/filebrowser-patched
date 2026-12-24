interface AuditEvent {
  id: string;
  time: string;
  action: string;
  result: "ok" | "denied" | "blocked" | "failed";
  user?: string;
  ip?: string;
  path?: string;
  target?: string;
  share?: string;
  detail?: string;
}

interface AuditPage {
  enabled: boolean;
  retentionDays: number;
  events: AuditEvent[];
  next: string;
}
