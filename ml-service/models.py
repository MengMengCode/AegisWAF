"""
AegisWAF ML Service - 数据模型定义
"""

from typing import Optional, Dict, Any
from pydantic import BaseModel


class PredictRequest(BaseModel):
    """预测请求"""
    site_id: int
    client_ip: str
    method: str
    path: str
    query_string: Optional[str] = ""
    headers: Optional[Dict[str, str]] = {}
    body: Optional[str] = ""
    response_status: Optional[int] = 200
    response_time_ms: Optional[float] = 0
    request_size: Optional[int] = 0
    ip_request_count_1min: Optional[int] = 0
    ip_request_count_5min: Optional[int] = 0
    ip_block_count_24h: Optional[int] = 0
    # GeoIP 信息（由后端提供）
    ip_country: Optional[str] = ""  # ISO 国家代码，如 "CN", "RU", "US"
    # 时间信息（由后端提供）
    request_hour_utc: Optional[int] = None  # 请求时间的小时（UTC）
    client_timezone_offset: Optional[float] = None  # 客户端时区偏移（小时）


class PredictResponse(BaseModel):
    """预测响应"""
    risk_score: float
    lgb_score: float
    if_score: float
    lr_score: float
    need_ai_review: bool
    decision: str
    features: Dict[str, float]


class TrainRequest(BaseModel):
    """训练请求"""
    force: bool = False


class TrainResponse(BaseModel):
    """训练响应"""
    success: bool
    message: str
    model_version: Optional[str] = None
    metrics: Optional[Dict[str, Any]] = None


class ModelStatus(BaseModel):
    """模型状态"""
    lgb_loaded: bool
    if_loaded: bool
    lr_loaded: bool
    scaler_loaded: bool
    model_version: Optional[str]
    last_trained_at: Optional[str]
    training_samples: int
    feature_count: int


class MLConfig(BaseModel):
    """ML 配置"""
    enabled: bool = False
    auto_train_enabled: bool = False
    train_interval_hours: int = 24
    min_samples_for_train: int = 1000
    ai_review_threshold: float = 60.0
    block_threshold: float = 85.0
    challenge_threshold: float = 70.0
    lgb_weight: float = 0.5
    if_weight: float = 0.3
    lr_weight: float = 0.2
