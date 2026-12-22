export type TargetKind = "standard" | "cloudflare" | "internal";

export type CheckStatus =
  | "unchecked"
  | "ok"
  | "warning"
  | "critical"
  | "expired"
  | "error";

export interface CertSnapshot {
  checkedAt: string;
  status: CheckStatus;
  subject?: string;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
  daysRemaining?: number;
  serialNumber?: string;
  fingerprintSha256?: string;
  san: string[];
  chainVerified?: boolean;
  ctStatus?: string;
  errorMessage?: string;
}

export interface TargetEntry {
  id: string;
  fqdn: string;
  port: number;
  kind: TargetKind;
  ctOptIn: boolean;
  memo: string;
  latestSnapshot?: CertSnapshot;
  previousSnapshot?: CertSnapshot;
}

export interface TargetsStore {
  schemaVersion: number;
  targets: TargetEntry[];
  lastRunAt?: string;
}

export interface ManualProxySettings {
  host: string;
  port: number;
  username?: string;
  password?: string;
}

export interface AppSettings {
  schemaVersion: number;
  manualProxy?: ManualProxySettings;
  ctCacheRetentionDays: number;
}

export interface CorruptBackupInfo {
  originalPath: string;
  backupPath: string;
  reason: string;
}

export interface BootstrapInfo {
  dataDir: string;
  targetsStore: TargetsStore;
  settings: AppSettings;
  recoveryNotices: CorruptBackupInfo[];
}

export const TARGET_KIND_LABELS: Record<TargetKind, string> = {
  standard: "通常",
  cloudflare: "Cloudflare配下",
  internal: "内部",
};

export const CHECK_STATUS_LABELS: Record<CheckStatus, string> = {
  unchecked: "未チェック",
  ok: "正常",
  warning: "注意",
  critical: "期限間近",
  expired: "期限切れ",
  error: "エラー",
};
