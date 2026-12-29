export type TargetKind = "standard" | "cloudflare" | "internal";

export type ListSortKey =
  | "days_remaining"
  | "not_after"
  | "fqdn"
  | "kind"
  | "status";

export type SortDirection = "asc" | "desc";

export type CheckStatus =
  | "unchecked"
  | "ok"
  | "warning"
  | "critical"
  | "expired"
  | "error"
  | "direct_unreachable";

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
  ctResult?: CtLookupResult;
  ctStaleCacheFallback?: CtStaleCacheFallback;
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
}

export interface CtConsentByKind {
  internal: boolean;
  cloudflare: boolean;
}

export interface AppSettings {
  schemaVersion: number;
  manualProxy?: ManualProxySettings;
  proxyPasswordConfigured: boolean;
  ctCacheRetentionDays: number;
  timeoutSecs: number;
  maxConcurrency: number;
  ctMasterEnabled: boolean;
  ctConsentByKind: CtConsentByKind;
  listSortKey: ListSortKey;
  listSortDirection: SortDirection;
  groupByIssuer: boolean;
}

export type MigrationState = "not_needed" | "migrated" | "pending";

export interface ProxyPasswordMigrationStatus {
  state: MigrationState;
  errorMessage?: string;
}

export type ProxyPasswordUpdate =
  | { mode: "keep" }
  | { mode: "set"; password: string }
  | { mode: "clear" };

export interface SaveSettingsRequest {
  schemaVersion?: number;
  manualProxy?: ManualProxySettings;
  ctCacheRetentionDays: number;
  proxyPassword?: ProxyPasswordUpdate;
  timeoutSecs?: number;
  maxConcurrency?: number;
  ctMasterEnabled?: boolean;
  ctConsentByKind?: CtConsentByKind;
  listSortKey?: ListSortKey;
  listSortDirection?: SortDirection;
  groupByIssuer?: boolean;
}

export interface TargetResultEntry {
  targetId: string;
  latestSnapshot?: CertSnapshot;
  previousSnapshot?: CertSnapshot;
}

export interface CheckResultsSnapshot {
  lastRunAt?: string;
  results: TargetResultEntry[];
}

export interface TargetResultUpdate {
  targetId: string;
  snapshot: CertSnapshot;
}

export interface SaveResultsRequest {
  lastRunAt?: string;
  updates: TargetResultUpdate[];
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
  proxyPasswordMigration: ProxyPasswordMigrationStatus;
}

export interface TargetsLoadResponse {
  targetsStore: TargetsStore;
  recoveredFromCorrupt?: CorruptBackupInfo;
}

export interface SettingsLoadResponse {
  settings: AppSettings;
  recoveredFromCorrupt?: CorruptBackupInfo;
  proxyPasswordMigration: ProxyPasswordMigrationStatus;
}

export interface ResultsLoadResponse {
  results: CheckResultsSnapshot;
  recoveredFromCorrupt?: CorruptBackupInfo;
}

export interface ValidateTargetRequest {
  fqdn: string;
  port: string;
  editingId?: string;
}

export interface ValidateTargetResponse {
  ok: boolean;
  normalizedFqdn?: string;
  normalizedPort?: number;
  fqdnError?: string;
  portError?: string;
}

export type BulkImportInput =
  | { source: "text"; text: string }
  | { source: "bytes"; bytes: number[] };

export type BulkImportDuplicateKind = "in_input" | "existing";

export interface BulkImportDuplicateLine {
  lineNumber: number;
  raw: string;
  fqdn: string;
  port: number;
  kind: BulkImportDuplicateKind;
}

export interface BulkImportInvalidLine {
  lineNumber: number;
  raw: string;
  reason: string;
}

export interface BulkImportResult {
  imported: TargetEntry[];
  skippedEmptyLines: number;
  skippedCommentLines: number;
  duplicateInInputCount: number;
  duplicateExistingCount: number;
  duplicates: BulkImportDuplicateLine[];
  invalidLines: BulkImportInvalidLine[];
}

export interface BulkImportCommandResponse {
  result: BulkImportResult;
  targetsStore: TargetsStore;
}

export interface StartCheckRunRequest {
  runId: string;
  targetIds?: string[];
}

export interface CheckProgressEventPayload {
  runId: string;
  completed: number;
  total: number;
  targetId: string;
  cancelled: boolean;
  snapshot?: CertSnapshot;
  ctCompleted?: number;
  ctTotal?: number;
}

export interface CheckRunResult {
  runId: string;
  cancelled: boolean;
  startedAt: string;
  finishedAt: string;
  total: number;
  completedCount: number;
  updates: TargetResultUpdate[];
}

export const CHECK_PROGRESS_EVENT = "check:progress";

export const DEFAULT_APP_SETTINGS: AppSettings = {
  schemaVersion: 1,
  proxyPasswordConfigured: false,
  ctCacheRetentionDays: 7,
  timeoutSecs: 10,
  maxConcurrency: 10,
  ctMasterEnabled: false,
  ctConsentByKind: {
    internal: false,
    cloudflare: false,
  },
  listSortKey: "days_remaining",
  listSortDirection: "asc",
  groupByIssuer: false,
};

export const TARGET_KIND_LABELS: Record<TargetKind, string> = {
  standard: "通常",
  cloudflare: "Cloudflare配下",
  internal: "内部",
};

export const CHECK_STATUS_LABELS: Record<CheckStatus, string> = {
  unchecked: "未確認",
  ok: "正常",
  warning: "警告",
  critical: "危険",
  expired: "期限切れ",
  error: "取得失敗",
  direct_unreachable: "直接取得不可（CTのみ）",
};

export type CtStatus =
  | "not_checked"
  | "ok"
  | "no_records"
  | "no_valid_records"
  | "failed";

export interface CtCandidate {
  issuerName: string;
  issuerDisplay: string;
  serialNumber: string;
  san: string[];
  notBefore: string;
  notAfter: string;
  isValidNow: boolean;
  matchesDirectCert: boolean;
}

export interface CtIssuerGroup {
  issuerKey: string;
  issuerDisplay: string;
  candidates: CtCandidate[];
}

export interface CtRepresentative {
  candidate: CtCandidate;
  earlyExpiryWarning: boolean;
  earliestValidNotAfter?: string;
}

export interface CtCacheMetadata {
  fetchedAt: string;
  fromCache: boolean;
}

export interface CtLookupResult {
  status: CtStatus;
  candidates: CtCandidate[];
  issuerGroups: CtIssuerGroup[];
  representative?: CtRepresentative;
  directCertMatched?: boolean;
  excludedDirectCount: number;
  cacheMeta?: CtCacheMetadata;
  errorMessage?: string;
}

export interface CtStaleCacheFallback {
  fetchedAt: string;
  result: CtLookupResult;
}

export interface RefreshTargetCtRequest {
  targetId: string;
}

export type CtRefreshDeniedReason =
  | "standard_kind_not_allowed"
  | "master_disabled"
  | "target_opt_in_disabled"
  | "internal_consent_required";

export interface RefreshTargetCtResponse {
  targetId: string;
  eligible: boolean;
  deniedReason?: CtRefreshDeniedReason;
  deniedMessage?: string;
  ctResult: CtLookupResult;
  staleCacheFallback?: CtStaleCacheFallback;
  updatedSnapshot?: CertSnapshot;
}

export const CT_STATUS_LABELS: Record<CtStatus, string> = {
  not_checked: "未照合",
  ok: "照合済み",
  no_records: "記録なし",
  no_valid_records: "有効な発行記録なし",
  failed: "照合失敗",
};

export type CsvValueSource = "direct" | "ct_representative" | "none";

export interface CsvExportRow {
  fqdn: string;
  port: number;
  kind: string;
  status: string;
  daysRemaining?: number;
  notAfter?: string;
  issuer?: string;
  valueSource: CsvValueSource;
  ctStatus?: string;
  memo: string;
  checkedAt?: string;
}

export interface ExportCsvRequest {
  rows: CsvExportRow[];
  defaultFileName?: string;
}

export interface ExportCsvResponse {
  cancelled: boolean;
  savedPath?: string;
  rowCount: number;
}
