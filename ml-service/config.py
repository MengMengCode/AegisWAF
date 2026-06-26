"""
AegisWAF ML Service - 配置
"""

import os
import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any, List

import redis
import joblib
import lightgbm as lgb
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from models import MLConfig

logger = logging.getLogger(__name__)

# ============== 目录配置 ==============
MODEL_DIR = Path("/app/models")
MODEL_DIR.mkdir(parents=True, exist_ok=True)

CHARTS_DIR = Path("/app/models/charts")
CHARTS_DIR.mkdir(parents=True, exist_ok=True)

# ============== 数据库配置 ==============
DB_CONFIG = {
    "host": os.getenv("MYSQL_HOST", "mysql"),
    "port": int(os.getenv("MYSQL_PORT", 3306)),
    "user": os.getenv("MYSQL_USER", "aegiswaf"),
    "password": os.getenv("MYSQL_PASSWORD", "aegiswaf123"),
    "database": os.getenv("MYSQL_DATABASE", "aegiswaf"),
}

REDIS_CONFIG = {
    "host": os.getenv("REDIS_HOST", "redis"),
    "port": int(os.getenv("REDIS_PORT", 6379)),
    "password": os.getenv("REDIS_PASSWORD", ""),
    "db": 0,
}

# ============== 全局模型变量 ==============
lgb_model: Optional[lgb.Booster] = None
if_model: Optional[IsolationForest] = None
lr_model: Optional[LogisticRegression] = None
scaler: Optional[StandardScaler] = None
model_version: Optional[str] = None
last_trained_at: Optional[datetime] = None
ml_config = MLConfig()

# 训练状态
training_in_progress: bool = False
training_start_time: Optional[datetime] = None
training_error: Optional[str] = None


def get_redis_client():
    """获取 Redis 客户端"""
    return redis.Redis(**REDIS_CONFIG)


def save_config_to_redis():
    """保存配置到 Redis"""
    try:
        r = get_redis_client()
        r.set("ml_config", ml_config.json())
    except Exception as e:
        logger.warning(f"保存配置到 Redis 失败: {e}")


def load_config_from_redis():
    """从 Redis 加载配置"""
    global ml_config
    try:
        r = get_redis_client()
        data = r.get("ml_config")
        if data:
            ml_config = MLConfig.parse_raw(data)
            logger.info("从 Redis 加载配置成功")
    except Exception as e:
        logger.warning(f"从 Redis 加载配置失败: {e}")


def load_models():
    """加载已保存的模型"""
    global lgb_model, if_model, lr_model, scaler, model_version, last_trained_at
    
    try:
        lgb_path = MODEL_DIR / "lgb_model.txt"
        if lgb_path.exists():
            lgb_model = lgb.Booster(model_file=str(lgb_path))
            logger.info("LightGBM 模型加载成功")
        
        if_path = MODEL_DIR / "if_model.pkl"
        if if_path.exists():
            if_model = joblib.load(if_path)
            logger.info("Isolation Forest 模型加载成功")
        
        lr_path = MODEL_DIR / "lr_model.pkl"
        if lr_path.exists():
            lr_model = joblib.load(lr_path)
            logger.info("Logistic Regression 模型加载成功")
        
        scaler_path = MODEL_DIR / "scaler.pkl"
        if scaler_path.exists():
            scaler = joblib.load(scaler_path)
            logger.info("Scaler 加载成功")
        
        meta_path = MODEL_DIR / "model_meta.json"
        if meta_path.exists():
            with open(meta_path) as f:
                meta = json.load(f)
                model_version = meta.get("version")
                if meta.get("trained_at"):
                    last_trained_at = datetime.fromisoformat(meta["trained_at"])
                logger.info(f"模型版本: {model_version}")
                
    except Exception as e:
        logger.error(f"加载模型失败: {e}")


def save_model_meta(version: str, samples: int, metrics: Dict):
    """保存模型元信息"""
    from features import get_feature_names
    meta = {
        "version": version,
        "trained_at": datetime.now().isoformat(),
        "samples": samples,
        "metrics": metrics,
        "feature_names": get_feature_names()
    }
    with open(MODEL_DIR / "model_meta.json", "w") as f:
        json.dump(meta, f, indent=2)
