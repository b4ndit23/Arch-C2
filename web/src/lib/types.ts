// ARCH-C2 API/CLI shared types (contract mirrors docs/api.md + docs/cli.md).

export type Severity = "crit" | "warn" | "info" | "ok";

export interface Finding {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  fix: string;
  evidence: Record<string, unknown>;
}

export interface Envelope<T = unknown> {
  ok: boolean;
  command: string;
  version: string;
  generated_at: string;
  duration_ms: number;
  data: T | null;
  findings: Finding[];
  warnings: string[];
  error: { type: string; message: string } | null;
}

export interface HomePoint {
  lat: number;
  lon: number;
  label: string;
}

export interface Session {
  token: string;
  version: string;
  hostname: string;
  uptime_s: number;
}

export interface DiskUsage {
  mount: string;
  fstype?: string;
  fs?: string;
  total: number;
  used: number;
  free?: number;
  percent: number;
}

export interface CoreMetrics {
  cpu: { percent: number; per_core: number[] };
  memory: { total: number; used: number; available: number; percent: number };
  swap: { total: number; used: number; percent: number };
  load: { one: number; five: number; fifteen: number };
  net: { rx_bps: number; tx_bps: number; iface: string | null };
  disks: DiskUsage[];
  temp_c: number | null;
}

export interface MetricsSample extends CoreMetrics {
  ts: string;
}

export interface SystemBoardInfo {
  vendor: string | null;
  product: string | null;
  board: string | null;
  bios_version: string | null;
  bios_date: string | null;
}

export interface SystemSpecs {
  cpu_model: string | null;
  cpu_vendor: string | null;
  physical_cores: number | null;
  logical_threads: number | null;
  gpus: string[];
  board: SystemBoardInfo;
  disk_count: number | null;
  disk_total: number | null;
}

export interface UserSession {
  user: string;
  tty: string;
  login_at: string;
  remote: string | null;
}

export interface LoginAccount {
  name: string;
  home: string;
  shell: string;
  admin: boolean;
}

export interface SystemUsers {
  current: string;
  is_admin: boolean;
  admin_group: string;
  sessions: UserSession[];
  accounts: LoginAccount[];
  account_count: number;
  accounts_truncated: boolean;
}

export interface AudioDevice {
  name: string;
  description: string;
  volume_percent: number | null;
  mute: boolean;
}

export interface SystemAudio {
  available: boolean;
  server_name: string | null;
  server_version: string | null;
  default_sink: AudioDevice | null;
  default_source: AudioDevice | null;
  sink_count: number;
  source_count: number;
  pipewire: boolean;
  wireplumber: boolean;
}

export interface SystemBluetooth {
  powered: boolean;
  discoverable: boolean | null;
  connected: string[];
  connected_count: number;
  paired_count: number;
}

export interface FailedUnit {
  unit: string;
  scope: "system" | "user";
  description: string;
  sub?: string;
}

export interface BootService {
  unit: string;
  scope: "system" | "user";
  /** systemd active state: active, inactive, failed, … */
  state: string;
  description: string;
  memory_bytes: number | null;
}

/**
 * GET /api/services — `archctl services` data.
 * `boot` lists every enabled unit (system + user) with its current state and
 * cgroup memory charge, sorted by memory desc.
 */
export interface ServicesData {
  failed: FailedUnit[];
  timers: {
    unit: string;
    scope: "system" | "user";
    next: string | null;
    active: string;
    activates?: string | null;
  }[];
  boot: {
    units: BootService[];
    count: number;
    total_memory_bytes: number;
  };
  warnings?: string[];
}

export interface StatusData {
  host: {
    hostname: string;
    user: string;
    kernel: string;
    os: string;
    arch: string;
    uptime_s: number;
    timezone: string;
  };
  load: { one: number; five: number; fifteen: number; cores: number };
  cpu: { percent: number; per_core: number[]; model: string; temp_c: number | null };
  memory: { total: number; used: number; available: number; percent: number };
  swap: { total: number; used: number; percent: number };
  disks: DiskUsage[];
  net: { rx_bps: number; tx_bps: number; default_iface: string | null; vpn_active: boolean };
  services: { failed_system: number; failed_user: number; failed_units?: FailedUnit[] };
  packages: { installed: number; orphans: number; foreign: number };
  updates: { official: number | null; aur: number | null; checked_at: string } | null;
  hyprland: {
    running: boolean;
    monitors: number;
    workspaces: number;
    active_window: string | null;
    config_errors: number;
  };
  containers: { engine: string; running: number; total: number } | null;
  specs?: SystemSpecs;
  users?: SystemUsers;
  audio?: SystemAudio;
  bluetooth?: SystemBluetooth;
  health: { score: number; crit: number; warn: number; info: number };
}

export interface HealthData {
  score: number;
  counts: { crit: number; warn: number; info: number; ok: number };
  findings: Finding[];
}

export interface OverviewResponse {
  status: StatusData;
  health: HealthData;
  generated_at: string;
}

export interface PkgResult {
  name: string;
  version: string;
  repo?: string;
  installed?: boolean;
  installed_version?: string | null;
  description?: string;
  popularity?: number;
  votes?: number;
}

export interface PackagesSearchResponse {
  query: string;
  source: "official" | "aur";
  count: number;
  results: PkgResult[];
  truncated?: boolean;
  warnings: string[];
}

export interface PkgInfoData {
  name: string;
  installed: boolean;
  local: Record<string, string> | null;
  sync: Record<string, string> | null;
  depends: string[];
  optional_deps: string[];
  required_by: string[];
  files_count: number | null;
  description: string;
  url: string;
  size: { installed_bytes?: number; download_bytes?: number };
  update_available: boolean | null;
  warnings?: string[];
}

export interface PackageRow {
  name: string;
  version: string;
  description?: string;
}

export interface PackageListData {
  mode: "orphans" | "foreign" | "explicit" | "recent";
  count: number;
  packages: Array<PackageRow | { ts: string; action: string; name: string; version: string }>;
}

export interface Transaction {
  ts: string;
  action: string;
  packages: { name: string; version: string; action: string }[];
}

export interface UpdatePkg {
  name: string;
  current: string;
  new: string;
}

export interface UpdatesData {
  official: { count: number | null; packages: UpdatePkg[] };
  aur: { count: number | null; packages: UpdatePkg[] };
  last_sync: string | null;
  last_upgrade: string | null;
  reboot_required: boolean;
  pacnew: string[];
  checked_at: string;
}

export interface InstalledPackage {
  name: string;
  version: string;
  repo: string;
  bytes: number;
  explicit: boolean;
  groups: string[];
  cluster: string;
}

export interface PackageCluster {
  name: string;
  count: number;
  bytes: number;
  percent: number;
  packages: string[];
  truncated: boolean;
}

export interface InstalledTotals {
  count: number;
  total_bytes: number;
  explicit: number;
  dependency: number;
  official: number;
  foreign: number;
  third_party: number;
  cluster_count: number;
  repos: Record<string, number>;
}

export interface InstalledData {
  totals: InstalledTotals;
  clusters: PackageCluster[];
  installed: InstalledPackage[];
}

export interface PackageGraphNode {
  id: string;
  name: string;
  version: string;
  repo: string;
  bytes: number;
  explicit: boolean;
  cluster: string;
  /** Number of installed packages this node depends on. */
  depends: number;
  /** Number of installed packages that depend on this node. */
  required_by: number;
}

export interface PackageGraphEdge {
  source: string;
  target: string;
  kind: "depends";
}

export interface PackageGraphCluster {
  name: string;
  count: number;
  bytes: number;
}

export interface PackageGraphData {
  generated_at: string;
  nodes: PackageGraphNode[];
  edges: PackageGraphEdge[];
  counts: { nodes: number; edges: number; unresolved_deps: number; truncated: boolean };
  /** Cluster summary for the returned node set, sorted by count desc then name. */
  clusters: PackageGraphCluster[];
  focus: { name: string; depth: number } | null;
  warnings?: string[];
}

export interface AuditIssue {
  id: string;
  cve: string[];
  severity: string;
  type: string;
  affected: string | null;
  fixed: string | null;
  status: string;
  url: string;
}

export interface AuditFinding {
  package: string;
  installed: string;
  url: string;
  issues: AuditIssue[];
}

export interface AuditData {
  generated_at: string;
  available: boolean;
  note: string;
  feed: {
    url: string;
    source: string;
    fetched_at: string | null;
    last_modified: string | null;
    cache_age_s: number | null;
    ttl_s: number;
    entries: number;
  };
  counts: {
    checked: number;
    matched: number;
    affected_packages: number;
    issues: number;
    unfixed_packages: number;
    unfixed_issues: number;
    tracker_entries: number;
    uncomparable: number;
  };
  vulnerable: AuditFinding[];
  unfixed: AuditFinding[];
  links: { tracker: string; package: string; issue: string };
}

export interface PackagesOverview {
  updates: UpdatesData | null;
  orphans: PackageListData | null;
  foreign: PackageListData | null;
  recent: PackageListData | null;
  history: { count: number; transactions: Transaction[] } | null;
  installed: InstalledData | null;
  audit: AuditData | null;
  warnings: string[];
}

export interface JournalScopeInfo {
  bytes: number | null;
  available: boolean;
  dirs: string[];
  writable: boolean;
  file_count: number | null;
  file_bytes: number | null;
  archived_count: number | null;
  oldest_mtime: string | null;
  newest_mtime: string | null;
  boots: number | null;
}

export interface LogFileInfo {
  path: string;
  bytes: number;
  mtime: string | null;
}

export interface LogsSummary {
  dir: string;
  available: boolean;
  total_bytes: number | null;
  file_count: number | null;
  files: LogFileInfo[];
  archives: { count: number | null; bytes: number | null };
  unreadable: string[];
  truncated: boolean;
}

export interface JournalSuggestion {
  id: string;
  scope: string;
  label: string;
  command: string;
  requires_root: boolean;
  plan_only: boolean;
}

export interface JournalsData {
  system: JournalScopeInfo;
  user: JournalScopeInfo;
  logs: LogsSummary;
  suggestions: JournalSuggestion[];
}

export interface StorageData {
  disks: DiskUsage[];
  caches: Record<string, number>;
  journals?: JournalsData | null;
  top_dirs: { path: string; bytes: number; percent?: number }[] | null;
  big_files: { path: string; bytes: number }[] | null;
  scanned_at: string;
  deep: boolean;
  warnings?: string[];
}

export interface CleanupItem {
  id: string;
  label: string;
  bytes: number;
  safe: boolean;
  requires_root: boolean;
  path: string;
  command: string;
}

export interface CleanupPlanData {
  items: CleanupItem[];
  total_safe_bytes: number;
  total_root_bytes: number;
}

export interface CleanupRunData {
  dry_run: boolean;
  applied: { id: string; bytes_freed: number; ok: boolean; detail?: string }[];
  plan: CleanupPlanData;
}

export interface NetIface {
  name: string;
  state: string;
  type: string;
  addresses: string[];
  /** Uppercase MAC address from `ip -j addr`; null when the link has none or is loopback. */
  mac: string | null;
  /** Locally-administered bit (0x02 in the first octet) set: hallmark of a randomized/privacy MAC. Null when mac is null. */
  mac_randomized: boolean | null;
  /** Permanent (burned-in) MAC from `ethtool -P`; null when unknown/unsupported. */
  mac_permanent: string | null;
  /** Current mac equals mac_permanent; null when either is unknown. */
  mac_is_permanent: boolean | null;
  /** Active NetworkManager connection UUID (wireless interfaces only). */
  nm_uuid: string | null;
  /** NetworkManager `wifi.cloned-mac-address` policy for the active connection; null = unset (NM default). */
  mac_policy: string | null;
}

export type EgressKind = "vpn" | "physical" | "blocked" | "unknown";
export type DnsLeakKind = "vpn" | "physical" | "blocked" | "stub" | "unknown";
export type LeakDnsVerdict = "ok" | "leak" | "stub" | "unknown";
export type LeakVerdict = "ok" | "leak" | "blocked" | "vpn-off" | "unknown";

export interface LeakEgress {
  dev: string | null;
  src: string | null;
  kind: EgressKind;
  probe: string;
}

export interface LeakDnsServer {
  server: string;
  dev: string | null;
  kind: DnsLeakKind;
}

export interface LeakDns {
  kind: LeakDnsVerdict;
  servers: LeakDnsServer[];
}

/** VPN egress + DNS leak check derived from `ip route get` and resolvectl sections. */
export interface LeakCheck {
  vpn_active: boolean;
  egress: LeakEgress;
  dns: LeakDns;
  verdict: LeakVerdict;
}

export interface DnsLinkPosture {
  name: string;
  dns_over_tls: "yes" | "no" | "opportunistic" | null;
  dnssec: string | null;
}

/** Effective resolver posture from `resolvectl status` (Global section or the default-route link). */
export interface DnsPosture {
  available: boolean;
  /** Link whose values are the effective ones; null = Global section. */
  link: string | null;
  dns_over_tls: "yes" | "no" | "opportunistic" | null;
  /** Raw DNSSEC setting as resolved reports it, e.g. "no/unsupported", "yes", "allow-downgrade". */
  dnssec: string | null;
  links: DnsLinkPosture[];
}

export interface NetworkStatus {
  interfaces: NetIface[];
  default_iface: string | null;
  vpn: { active: boolean; iface: string | null; dns: string[]; endpoint_ip: string | null };
  dns: string[];
  dns_posture: DnsPosture;
  leak: LeakCheck;
  wifi: { connected: boolean; ssid: string | null; iface: string | null; signal: number | null };
  bluetooth: { powered: boolean; connected: { name: string; addr: string }[] };
  counts: { listening: number; established: number };
  rx_bps: number;
  tx_bps: number;
  warnings?: string[];
}

export interface GeoPoint {
  country?: string;
  region?: string;
  city?: string;
  lat: number;
  lon: number;
}

export interface ConnectionRow {
  proto: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  state: string;
  pid: number | null;
  process: string | null;
  direction: "in" | "out" | "listen" | "local";
  bytes_sent: number | null;
  bytes_received: number | null;
  rx_bps: number | null;
  tx_bps: number | null;
  geo?: GeoPoint | null;
}

export interface ConnectionsData {
  connections: ConnectionRow[];
  counts: { total: number; in: number; out: number; listen: number; local: number };
}

export interface Peer {
  key: string;
  label: string;
  lat: number;
  lon: number;
  count: number;
  kind: "in" | "out" | "listen" | "local";
  ports: string[];
}

export interface NetworkResponse {
  status: NetworkStatus;
  connections: ConnectionsData;
  peers: Peer[];
  /** Geo where traffic actually exits (public egress via ipinfo, local fallback); null when no VPN. */
  exit: HomePoint | null;
  unmapped_count: number;
  warnings: string[];
}

/** `network.speedtest` action result data (download/upload in Mbit/s). */
export interface SpeedtestData {
  download_mbps: number | null;
  upload_mbps: number | null;
  latency_ms: number | null;
  server: string;
  download_bytes: number;
  upload_bytes: number;
  duration_ms: number;
  checked_at: string;
}

export interface WifiNetwork {
  ssid: string;
  signal: number | null;
  security: string;
  rate?: string;
}

export interface WifiData {
  connected: boolean;
  ssid: string | null;
  iface: string | null;
  signal: number | null;
  networks: WifiNetwork[];
  warnings?: string[];
}

export interface BluetoothData {
  powered: boolean;
  devices: {
    name: string;
    addr: string;
    connected: boolean;
    paired: boolean;
    audio?: boolean;
    bredr_paired?: boolean | null;
  }[];
  warnings?: string[];
}

export interface BluetoothRepairData {
  ok: boolean;
  addr: string;
  error?: string;
  steps?: { argv: string[]; rc: number; error?: string }[];
  verified?: { bredr_paired: boolean | null; connected: boolean | null };
}

export type ExposureScope = "loopback" | "lan" | "wildcard" | "public";
export type PortRisk = "critical" | "service" | "registered" | "ephemeral";

export interface ListeningSocket {
  proto: string;
  addr: string;
  port: number;
  process: string | null;
  exposed: boolean;
  scope?: ExposureScope;
  risk?: PortRisk;
  critical?: boolean;
}

export interface ExposureData {
  scopes: string[];
  classes: string[];
  /** matrix[row][column] = listener count for scopes[row] × classes[column]. */
  matrix: number[][];
  counts: {
    loopback: number;
    lan: number;
    wildcard: number;
    public: number;
    total: number;
    exposed: number;
    critical: number;
  };
  class_counts: Record<PortRisk, number>;
  listeners: ListeningSocket[];
  firewall: { active: boolean | null; backend: string | null };
}

export interface CveIssue {
  id: string;
  cve: string[];
  severity: string;
  type?: string;
  affected?: string;
  fixed: string | null;
  status?: string;
  url: string;
}

export interface CvePackage {
  package: string;
  installed: string;
  url: string;
  issues: CveIssue[];
}

export interface CveData {
  available: boolean;
  offline: boolean;
  generated_at: string;
  note: string;
  note_aur?: string;
  feed: {
    url: string;
    source: "cache" | "stale-cache" | "unavailable" | string;
    available: boolean;
    cache_used: boolean;
    stale: boolean;
    fetched_at: string | null;
    last_modified: string | null;
    cache_age_s: number | null;
    ttl_s: number | null;
    entries: number;
  };
  counts: {
    checked: number;
    matched: number;
    vulnerable: number;
    vulnerable_issues: number;
    unfixed: number;
    unfixed_issues: number;
    tracker_entries: number;
    uncomparable: number;
  };
  vulnerable: CvePackage[];
  unfixed: CvePackage[];
  unfixed_total: number;
  links?: { tracker?: string };
}

export interface MacData {
  selinux: {
    available: boolean;
    enforcing: boolean | null;
    mode: string;
    source: string;
    detail: string;
  };
  apparmor: {
    available: boolean;
    enabled: boolean | null;
    enforcing: number | null;
    complain: number | null;
    profiles: number | null;
    source: string;
    detail: string;
  };
  active: boolean;
  note: string;
}

export interface SensitivePathIssue {
  code: string;
  severity: Severity;
  text: string;
  fix: string;
}

export interface SensitivePath {
  path: string;
  kind: string;
  expected: string;
  exists: boolean;
  is_dir?: boolean;
  mode: string | null;
  uid: number | null;
  gid: number | null;
  user: string | null;
  group: string | null;
  owner_ok: boolean | null;
  group_writable: boolean;
  world_writable: boolean;
  group_readable: boolean;
  world_readable: boolean;
  size: number | null;
  mtime: string | null;
  age_days: number | null;
  issues: SensitivePathIssue[];
  covered_by?: string | null;
}

export interface RcLintIssue {
  path: string;
  line: number;
  rule: string;
  severity: Severity;
  snippet: string;
  detail: string;
  fix: string;
}

export interface RcLintData {
  files_checked: number;
  files: { path: string; lines: number; truncated?: boolean }[];
  issues: RcLintIssue[];
  counts: { crit: number; warn: number };
  warnings?: string[];
}

export interface PathEnvIssue {
  path: string;
  severity: Severity;
  code: string;
  issue: string;
  fix: string;
}

export interface PathEnvEntry {
  path: string;
  exists: boolean;
  is_dir: boolean;
  mode: string | null;
  uid: number | null;
  user: string | null;
  writable: boolean;
  foreign_owner: boolean;
  issues: string[];
}

export interface PathEnvData {
  note: string;
  entries: PathEnvEntry[];
  issues: PathEnvIssue[];
  risky_vars: { name: string; present: boolean; severity: Severity; detail: string }[];
  risky_issues: { name: string; severity: Severity; detail: string }[];
}

export interface SensitiveData {
  note: string;
  checked: number;
  listed: number;
  paths: SensitivePath[];
  rc_lint: RcLintData;
  path_env: PathEnvData;
  counts: {
    listed: number;
    present: number;
    paths_with_issues: number;
    path_issues: number;
    rc_issues: number;
    path_env_issues: number;
    risky_vars: number;
  };
}

export interface HardeningCheck {
  key: string;
  value: string;
  expected: string;
  status: "ok" | "warn" | "crit" | "info";
  detail: string;
  fix: string;
  missing?: boolean;
}

export interface HardeningData {
  note: string;
  checks: HardeningCheck[];
  counts: { ok: number; warn: number; crit: number; info: number };
  ld_so_preload: { path: string; exists: boolean; entries: number; size: number };
  profile_d: { checked: number; world_writable: string[]; group_writable: string[] };
  suid: {
    available: boolean;
    count: number;
    suid: number;
    sgid: number;
    world_writable: string[];
    files: { path: string; mode: string }[];
    truncated: boolean;
    elapsed_ms: number;
    note: string;
  };
}

export interface SecurityData {
  score: number;
  counts: { crit: number; warn: number; info: number; ok: number };
  findings: Finding[];
  listening: ListeningSocket[];
  firewall: { active: boolean | null; backend: string | null; detail?: string };
  ssh: {
    active: boolean;
    port?: number | null;
    password_auth?: boolean | null;
    root_login?: boolean | null;
    authorized_keys?: number | null;
    perms_ok?: boolean | null;
  };
  vpn: { active: boolean; iface: string | null };
  updates: { pending: number | null };
  failed_logins: { count: number; recent?: string[] };
  exposure?: ExposureData;
  cve?: CveData;
  mac?: MacData;
  sensitive?: SensitiveData;
  hardening?: HardeningData;
  warnings?: string[];
}

export interface HyprMonitor {
  name: string;
  description: string;
  width: number;
  height: number;
  refresh_hz?: number;
  x: number;
  y: number;
  workspace: number | string | null;
  scale?: number;
}

export interface HyprWorkspace {
  id: number;
  name: string;
  monitor: string;
  windows: number;
}

export interface HyprBind {
  keys: string;
  mods: string;
  dispatcher: string;
  arg: string;
  line: number;
  opts?: string;
  editable?: boolean;
  editable_reason?: string | null;
  raw?: string;
}

export interface HyprWindowRule {
  raw: string;
  line: number;
  name?: string | null;
  match?: Record<string, unknown>;
  props?: Record<string, unknown>;
  /** True when the rule is a single parseable `hl.window_rule({...})` call editable by `windowrule set`. */
  editable?: boolean;
  editable_reason?: string | null;
}

export interface HyprClient {
  address: string;
  class: string;
  title: string;
  workspace: { id: number; name: string };
  floating: boolean;
  pinned: boolean;
  fullscreen: number;
  monitor: number;
  pid: number;
  x: number;
  y: number;
  width: number;
  height: number;
  mapped: boolean;
  has_rule: boolean | null;
  /** Config line numbers of the windowrules that match this client (empty when none/unknown). */
  rule_lines?: number[];
}

export interface HyprlandData {
  running: boolean;
  instance: string | null;
  monitors: HyprMonitor[];
  workspaces: HyprWorkspace[];
  active_window: { class: string; title: string; workspace?: number | string } | null;
  clients_count: number;
  clients: HyprClient[];
  config: {
    path: string;
    exists: boolean;
    mtime: string | null;
    size?: number;
    binds: HyprBind[];
    windowrules: HyprWindowRule[];
    exec_once: string[];
    env: string[];
  };
  errors: string[];
  warnings?: string[];
}

export interface HyprVerifyData {
  path: string;
  ok: boolean;
  exit_code: number;
  output: string;
  errors: string[];
}

export interface HyprReloadData {
  reloaded: boolean;
  inherited_errors: string[];
}

export interface HyprLiveProp {
  live: boolean;
  note: string | null;
}

export interface HyprApplyInfo {
  live: boolean | null;
  requested?: string[];
  notes?: string[];
  note?: string;
  reload_required?: boolean;
  reloaded?: boolean;
  reload_note?: string;
  float?: HyprLiveProp;
  pin?: HyprLiveProp;
  center?: HyprLiveProp;
  size?: HyprLiveProp;
  opacity?: HyprLiveProp;
}

export interface HyprRuleSummary {
  name: string | null;
  line: number | null;
  match: Record<string, unknown>;
  props: Record<string, unknown>;
  raw: string | null;
}

export interface HyprWindowRuleAddData {
  ok: boolean;
  error: string | null;
  file: string;
  backup: string | null;
  verified: boolean;
  changed: boolean;
  verify_errors: string[];
  applied: HyprApplyInfo | null;
  rule?: HyprRuleSummary;
  proposed_rule?: HyprRuleSummary;
  client?: HyprClient;
}

export interface HyprWindowRuleSetData {
  ok: boolean;
  error: string | null;
  file: string;
  backup: string | null;
  verified: boolean;
  changed: boolean;
  verify_errors: string[];
  applied: HyprApplyInfo | null;
  line: number;
  expect_raw?: string;
  current_raw?: string;
  stale?: boolean;
  before?: HyprRuleSummary;
  after?: HyprRuleSummary;
  edited?: boolean;
  editable?: boolean;
  editable_reason?: string | null;
}

export interface HyprBindBeforeAfter {
  mods?: string;
  keys?: string;
  dispatcher?: string;
  arg?: string;
  opts?: string;
  raw?: string;
}

export interface HyprBindSetData {
  ok: boolean;
  error: string | null;
  file: string;
  backup: string | null;
  verified: boolean;
  changed: boolean;
  verify_errors: string[];
  applied: HyprApplyInfo | null;
  line: number;
  expect_raw?: string;
  current_raw?: string;
  stale?: boolean;
  raw?: string;
  before?: HyprBindBeforeAfter;
  after?: HyprBindBeforeAfter;
}

export interface ContainersData {
  engines: { name: string; running: boolean; version?: string | null }[];
  containers: {
    engine: string;
    id: string;
    name: string;
    image: string;
    state: string;
    status: string;
    ports: string;
    created?: string;
  }[];
  warnings?: string[];
}

export type ContainerControlOp = "start" | "stop" | "restart" | "pause" | "unpause";

/** Data returned in result.data by `containers.control` (argv-only allowlisted op). */
export interface ContainerControlData {
  ok: boolean;
  engine: string;
  container: { id: string; name: string; state_before?: string } | null;
  op: ContainerControlOp;
  exit_code: number | null;
  output: string;
  stderr?: string;
  error: string | null;
  state_after?: string | null;
}

export interface RoutineDef {
  id: string;
  name: string;
  description: string;
  schedule: string;
  command: string[];
  save_report: boolean;
  keep: number;
}

export interface RoutineReport {
  routine: string;
  id: string;
  name?: string;
  saved_at: string;
  ok: boolean;
  score: number | null;
  counts?: { crit: number; warn: number; info: number; ok: number };
  summary: string;
  findings: Finding[];
  path: string;
  data?: unknown;
}

export interface CronJob {
  id: string;
  name: string;
  schedule: string;
  script?: string;
  no_agent?: boolean;
  enabled?: boolean;
  last_run?: string | null;
  next_run?: string | null;
  state?: string | null;
  /** Hermes cron store that owns the job: "default", a host profile name, or "pod:<name>". */
  profile?: string;
  /** False for pod cron stores (their gateway runs inside the container): the host cannot toggle them. */
  togglable?: boolean;
}

/** Data returned in result.data by `cron.toggle`. */
export interface CronToggleData {
  ok: boolean;
  id: string;
  paused: boolean;
  changed: boolean;
  output: string;
  exit_code?: number | null;
  stderr?: string;
  profile?: string;
}

export interface RoutinesResponse {
  routines: RoutineDef[];
  reports: RoutineReport[];
  cron: {
    jobs: CronJob[];
    available: boolean;
    source: string;
    warnings: string[];
  };
  warnings: string[];
}

export interface ActionResult<T = unknown> {
  ok: boolean;
  result: Envelope<T>;
}
