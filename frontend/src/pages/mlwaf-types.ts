// ML-WAF 共享类型定义

export interface MLWAFConfig {
  enabled: boolean;
  auto_train_enabled: boolean;
  train_interval_hours: number;
  min_samples_for_train: number;
  ai_review_threshold: number;
  pow_easy_threshold: number;
  pow_medium_threshold: number;
  pow_hard_threshold: number;
  pow_extreme_threshold: number;
  pow_whitelist_minutes: number;
  trust_retention_days: number;
  log_retention_days: number;
  max_log_count: number;
  lgb_weight: number;
  if_weight: number;
  lr_weight: number;
  dynamic_threshold_enabled: boolean;
  dynamic_easy_min: number;
  dynamic_easy_max: number;
  dynamic_medium_min: number;
  dynamic_medium_max: number;
  dynamic_hard_min: number;
  dynamic_hard_max: number;
  dynamic_extreme_min: number;
  dynamic_extreme_max: number;
  current_easy_threshold: number;
  current_medium_threshold: number;
  current_hard_threshold: number;
  current_extreme_threshold: number;
  last_threshold_adjust_at?: string;
  attack_rate_last_1h: number;
  challenge_pass_rate: number;
  avg_pow_time_easy: number;
  avg_pow_time_medium: number;
  avg_pow_time_hard: number;
  avg_pow_time_extreme: number;
  pow_time_anomaly_rate: number;
}

export interface ModelStatus {
  lgb_loaded: boolean;
  if_loaded: boolean;
  lr_loaded: boolean;
  scaler_loaded: boolean;
  model_version: string | null;
  last_trained_at: string | null;
  training_samples: number;
  feature_count: number;
}

export interface TrainResult {
  success: boolean;
  message: string;
  model_version?: string;
  metrics?: Record<string, number>;
}

export interface HealthStatus {
  status: string;
  models_loaded?: boolean;
  error?: string;
}

export interface MLDetectionLog {
  id: number;
  created_at: string;
  site_id: number;
  site_domain: string;
  ray_id: string;
  source_ip: string;
  source_country: string;
  method: string;
  path: string;
  query_string: string;
  risk_score: number;
  lgb_score: number;
  if_score: number;
  lr_score: number;
  decision: string;
  challenge_level?: string;
  challenge_status?: string;
  challenge_time_ms?: number;
  challenge_passed?: boolean;
  inference_time_ms: number;
  ai_review_status: string;
  ai_analysis: string;
  human_label: string;
  converted_to_rule: boolean;
}

export interface DetectionStats {
  total: number;
  block: number;
  challenge: number;
  review: number;
  allow: number;
  pending: number;
  reviewed: number;
  reviewing: number;
  failed: number;
}

export interface TrainingDataStats {
  total: number;
  attack_samples: number;
  normal_samples: number;
  high_quality_samples: number;
  used_in_training: number;
  unused_in_training: number;
  sources: {
    attack_logs: number;
    traffic_logs: number;
    ml_detection: number;
    ai_review: number;
    human_label: number;
    pow_verified: number;
  };
}

export interface TrainingChart {
  name: string;
  available: boolean;
  url: string | null;
  description: string;
}

export const DEFAULT_CONFIG: MLWAFConfig = {
  enabled: false,
  auto_train_enabled: false,
  train_interval_hours: 24,
  min_samples_for_train: 1000,
  ai_review_threshold: 60,
  pow_easy_threshold: 40,
  pow_medium_threshold: 50,
  pow_hard_threshold: 60,
  pow_extreme_threshold: 95,
  pow_whitelist_minutes: 30,
  trust_retention_days: 30,
  log_retention_days: 7,
  max_log_count: 100000,
  lgb_weight: 0.5,
  if_weight: 0.3,
  lr_weight: 0.2,
  dynamic_threshold_enabled: false,
  dynamic_easy_min: 30,
  dynamic_easy_max: 50,
  dynamic_medium_min: 45,
  dynamic_medium_max: 65,
  dynamic_hard_min: 55,
  dynamic_hard_max: 80,
  dynamic_extreme_min: 85,
  dynamic_extreme_max: 99,
  current_easy_threshold: 40,
  current_medium_threshold: 50,
  current_hard_threshold: 60,
  current_extreme_threshold: 95,
  attack_rate_last_1h: 0,
  challenge_pass_rate: 0,
  avg_pow_time_easy: 0,
  avg_pow_time_medium: 0,
  avg_pow_time_hard: 0,
  avg_pow_time_extreme: 0,
  pow_time_anomaly_rate: 0,
};

// 工具函数
export const formatRayId = (rayId?: string) => {
  const v = (rayId || '').trim();
  if (!v) return '-';
  if (v.length <= 16) return v;
  return `${v.slice(0, 10)}...${v.slice(-6)}`;
};

export const getChallengeLevelLabel = (level?: string) => {
  switch (level) {
    case 'easy': return '简单';
    case 'medium': return '中等';
    case 'hard': return '困难';
    case 'extreme': return '终极';
    default: return '';
  }
};
