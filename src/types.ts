export interface AppInfo {
  version: string;
  base_dir: string;
  geoip_dir: string;
  db_path: string;
  cpu_threads: number;
}

export interface ProjectInfo {
  id: number;
  name: string;
  created_at: number;
  updated_at: number;
  total_requests: number;
  total_bytes: number;
  min_ts: number;
  max_ts: number;
  file_count: number;
}

export interface ImportHistoryRow {
  id: number;
  project_id: number;
  file_name: string;
  file_size: number;
  parsed_lines: number;
  skipped_lines: number;
  min_ts: number;
  max_ts: number;
  imported_at: number;
  duration_ms: number;
}

export interface AnalyticsFilter {
  project_id: number;
  start_ts: number | null;
  end_ts: number | null;
  bot_mode: "all" | "human" | "bot";
  country: string | null;
  status_class: string | null;
  method: string | null;
  search: string | null;
}

export interface OverviewMetrics {
  total_requests: number;
  unique_visitors: number;
  total_bytes: number;
  cache_hits: number;
  cache_rate: number;
  error_4xx: number;
  error_5xx: number;
  error_rate: number;
  bot_requests: number;
  bot_share: number;
  security_hits: number;
  min_ts: number;
  max_ts: number;
  avg_rps: number;
  peak_rpm: number;
}

export interface TimePoint {
  ts: number;
  requests: number;
  unique_visitors: number;
  bytes: number;
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  bot_requests: number;
  security_hits: number;
}

export interface KeyCount {
  key: string;
  requests: number;
  bytes: number;
}

export interface EntityRow {
  key: string;
  label: string;
  extra: string;
  requests: number;
  bytes: number;
  err_4xx: number;
  err_5xx: number;
  cache_hits: number;
}

export interface IpStatRow {
  ip: string;
  requests: number;
  bytes: number;
  peak_rpm: number;
  err_4xx: number;
  err_5xx: number;
  security_hits: number;
  is_bot: boolean;
  bot_name: string;
  country_code: string;
  country_name: string;
  city_name: string;
  asn: number;
  as_org: string;
  top_ua: string;
  first_seen: number;
  last_seen: number;
}

export interface SecurityCategoryRow {
  category: string;
  requests: number;
}

export interface SecurityTimePoint {
  ts: number;
  requests: number;
}

export interface SecuritySampleRow {
  bucket_ts: number;
  category: string;
  requests: number;
  sample_ip: string;
  sample_path: string;
  sample_status: number;
  sample_ua: string;
  country_code: string;
}

export interface CountryOption {
  code: string;
  name: string;
  requests: number;
}

export interface VisitorTimePoint {
  ts: number;
  unique_visitors: number;
}

export interface DashboardResponse {
  overview: OverviewMetrics;
  granularity: "minute" | "hour" | "day";
  timeseries: TimePoint[];
  visitor_granularity: "hour" | "day";
  visitor_timeseries: VisitorTimePoint[];
  status_classes: KeyCount[];
  status_codes: EntityRow[];
  methods: KeyCount[];
  protocols: EntityRow[];
  vhosts: EntityRow[];
  countries: EntityRow[];
  cities: EntityRow[];
  asns: EntityRow[];
  paths: EntityRow[];
  error_paths: EntityRow[];
  content_types: EntityRow[];
  referers: EntityRow[];
  referer_urls: EntityRow[];
  browsers: EntityRow[];
  oses: EntityRow[];
  devices: EntityRow[];
  user_agents: EntityRow[];
  bots: EntityRow[];
  bot_categories: EntityRow[];
  security_categories: SecurityCategoryRow[];
  security_timeseries: SecurityTimePoint[];
  security_samples: SecuritySampleRow[];
  top_ips: IpStatRow[];
  suspicious_ips: IpStatRow[];
  available_countries: CountryOption[];
  available_methods: string[];
}

export interface IngestProgressEvent {
  project_id: number;
  stage: "scanning" | "parsing" | "saving" | "done" | "cancelled" | "error";
  current_file: string;
  file_index: number;
  total_files: number;
  bytes_read: number;
  total_bytes: number;
  percent: number;
  parsed_lines: number;
  skipped_lines: number;
  lines_per_sec: number;
  elapsed_ms: number;
}

export interface IngestSummary {
  project_id: number;
  files_processed: number;
  parsed_lines: number;
  skipped_lines: number;
  total_bytes_served: number;
  duration_ms: number;
  cancelled: boolean;
  warnings: string[];
}

export interface GeoDbFileInfo {
  loaded: boolean;
  file_path: string;
  file_size: number;
  database_type: string;
  build_epoch: number;
  description: string;
}

export interface GeoIpStatus {
  geoip_dir: string;
  city: GeoDbFileInfo;
  asn: GeoDbFileInfo;
}

export interface GeoUpdateProgress {
  stage: string;
  message: string;
  percent: number;
}

export type NavTab =
  | "traffic"
  | "geography"
  | "content"
  | "security"
  | "import"
  | "geoip";
