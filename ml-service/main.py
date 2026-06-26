"""
AegisWAF ML Service - 机器学习引擎
支持 LightGBM、Isolation Forest、Logistic Regression 三层模型
"""

import os
import io
import re
import base64
import json
import math
import hashlib
import logging
import pickle
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import Response
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score, roc_curve, confusion_matrix
from sklearn.manifold import TSNE
import lightgbm as lgb
import joblib
import mysql.connector
import redis
from apscheduler.schedulers.background import BackgroundScheduler

# 可视化库（使用非交互式后端）
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

# 设置中文字体
plt.rcParams['font.sans-serif'] = ['DejaVu Sans', 'Arial Unicode MS', 'SimHei']
plt.rcParams['axes.unicode_minus'] = False

# 配置日志
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = FastAPI(title="AegisWAF ML Service", version="1.0.0")

# ============== 配置 ==============
MODEL_DIR = Path("/app/models")
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# 图表保存目录
CHARTS_DIR = Path("/app/models/charts")
CHARTS_DIR.mkdir(parents=True, exist_ok=True)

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

# ============== 数据模型 ==============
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
    # 历史统计（可由调用方提供或内部计算）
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
    risk_score: float  # 最终风险分 0-100
    lgb_score: float   # LightGBM 分数
    if_score: float    # Isolation Forest 异常分
    lr_score: float    # Logistic Regression 分数
    need_ai_review: bool  # 是否需要 AI 审查
    decision: str      # block / challenge / allow / review
    features: Dict[str, float]  # 提取的特征

class TrainRequest(BaseModel):
    """训练请求"""
    force: bool = False  # 强制训练（忽略时间间隔）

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
    ai_review_threshold: float = 60.0  # 风险分超过此值触发 AI 审查
    block_threshold: float = 85.0      # 风险分超过此值直接拦截
    challenge_threshold: float = 70.0  # 风险分超过此值触发挑战
    lgb_weight: float = 0.5
    if_weight: float = 0.3
    lr_weight: float = 0.2

# ============== 全局变量 ==============
lgb_model: Optional[lgb.Booster] = None
if_model: Optional[IsolationForest] = None
lr_model: Optional[LogisticRegression] = None
scaler: Optional[StandardScaler] = None
model_version: Optional[str] = None
last_trained_at: Optional[datetime] = None
training_samples_count: int = 0
ml_config = MLConfig()

# 训练状态
training_in_progress: bool = False
training_start_time: Optional[datetime] = None
training_error: Optional[str] = None

# 调度器
scheduler = BackgroundScheduler()


# ============== Referer-IP 合理性分析 ==============
class RefererIPAnalyzer:
    """Referer 与 IP 地理位置合理性分析器"""
    
    SEARCH_ENGINE_GEO_MAP = {
        "yandex": ("Yandex", {"RU", "BY", "KZ", "UA", "UZ", "KG", "TJ", "AM", "AZ", "GE", "MD"}, 0.9),
        "baidu": ("Baidu", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.85),
        "sogou": ("Sogou", {"CN", "HK", "MO", "TW"}, 0.9),
        "360": ("360搜索", {"CN"}, 0.9),
        "so.com": ("360搜索", {"CN"}, 0.9),
        "sm.cn": ("神马搜索", {"CN"}, 0.9),
        "naver": ("Naver", {"KR"}, 0.9),
        "daum": ("Daum", {"KR"}, 0.9),
        "yahoo.co.jp": ("Yahoo Japan", {"JP"}, 0.85),
        "seznam": ("Seznam", {"CZ", "SK"}, 0.9),
        "google": ("Google", None, 0.3),
        "bing": ("Bing", None, 0.3),
        "duckduckgo": ("DuckDuckGo", None, 0.2),
        "yahoo": ("Yahoo", None, 0.3),
        "ecosia": ("Ecosia", None, 0.2),
    }
    
    SOCIAL_MEDIA_GEO_MAP = {
        "vk.com": ("VKontakte", {"RU", "BY", "KZ", "UA", "UZ"}, 0.85),
        "ok.ru": ("Odnoklassniki", {"RU", "BY", "KZ", "UA"}, 0.9),
        "mail.ru": ("Mail.ru", {"RU", "BY", "KZ", "UA"}, 0.85),
        "weibo": ("微博", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.85),
        "zhihu": ("知乎", {"CN", "HK", "MO", "TW"}, 0.9),
        "douban": ("豆瓣", {"CN"}, 0.9),
        "bilibili": ("哔哩哔哩", {"CN", "HK", "MO", "TW", "JP"}, 0.8),
        "xiaohongshu": ("小红书", {"CN", "HK", "MO", "TW"}, 0.9),
        "tieba.baidu": ("百度贴吧", {"CN"}, 0.9),
        "qq.com": ("QQ", {"CN", "HK", "MO", "TW"}, 0.85),
        "wechat": ("微信", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.8),
        "weixin": ("微信", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.8),
        "line.me": ("LINE", {"JP", "TW", "TH", "ID"}, 0.8),
        "ameblo": ("Ameba", {"JP"}, 0.9),
        "mixi": ("mixi", {"JP"}, 0.95),
        "kakao": ("Kakao", {"KR"}, 0.9),
        "facebook": ("Facebook", None, 0.2),
        "twitter": ("Twitter/X", None, 0.2),
        "x.com": ("Twitter/X", None, 0.2),
        "instagram": ("Instagram", None, 0.2),
        "linkedin": ("LinkedIn", None, 0.2),
        "reddit": ("Reddit", None, 0.2),
        "pinterest": ("Pinterest", None, 0.2),
        "tiktok": ("TikTok", None, 0.2),
        "youtube": ("YouTube", None, 0.2),
        "telegram": ("Telegram", None, 0.2),
        "whatsapp": ("WhatsApp", None, 0.2),
    }
    
    REGIONAL_SITES_GEO_MAP = {
        "habr.com": ("Habr", {"RU", "BY", "KZ", "UA"}, 0.85),
        "pikabu.ru": ("Pikabu", {"RU"}, 0.9),
        "livejournal.com": ("LiveJournal", {"RU", "BY", "UA"}, 0.7),
        "csdn.net": ("CSDN", {"CN"}, 0.9),
        "cnblogs.com": ("博客园", {"CN"}, 0.9),
        "jianshu.com": ("简书", {"CN"}, 0.9),
        "oschina.net": ("开源中国", {"CN"}, 0.9),
        "v2ex.com": ("V2EX", {"CN", "HK", "TW", "SG"}, 0.8),
        "juejin.cn": ("掘金", {"CN"}, 0.9),
        "segmentfault.com": ("SegmentFault", {"CN"}, 0.9),
        "gitee.com": ("Gitee", {"CN"}, 0.85),
        "taobao.com": ("淘宝", {"CN"}, 0.95),
        "jd.com": ("京东", {"CN"}, 0.95),
        "tmall.com": ("天猫", {"CN"}, 0.95),
        "alipay.com": ("支付宝", {"CN"}, 0.95),
        "qiita.com": ("Qiita", {"JP"}, 0.9),
        "zenn.dev": ("Zenn", {"JP"}, 0.9),
        "rakuten.co.jp": ("乐天", {"JP"}, 0.95),
        "tistory.com": ("Tistory", {"KR"}, 0.9),
        "velog.io": ("Velog", {"KR"}, 0.85),
        "heise.de": ("Heise", {"DE", "AT", "CH"}, 0.85),
        "developpez.com": ("Developpez", {"FR", "BE", "CH", "CA"}, 0.8),
    }
    
    SANCTIONED_COUNTRIES = {"RU", "BY", "IR", "KP", "SY", "CU"}
    
    @classmethod
    def parse_referer(cls, referer):
        if not referer:
            return None
        try:
            parsed = urlparse(referer)
            domain = parsed.netloc.lower()
            if not domain:
                return None
            if domain.startswith("www."):
                domain = domain[4:]
            
            for pattern, (name, countries, weight) in cls.SEARCH_ENGINE_GEO_MAP.items():
                if pattern in domain:
                    return {"domain": domain, "source_name": name, "source_type": "search_engine", "expected_countries": countries, "geo_weight": weight}
            
            for pattern, (name, countries, weight) in cls.SOCIAL_MEDIA_GEO_MAP.items():
                if pattern in domain:
                    return {"domain": domain, "source_name": name, "source_type": "social_media", "expected_countries": countries, "geo_weight": weight}
            
            for pattern, (name, countries, weight) in cls.REGIONAL_SITES_GEO_MAP.items():
                if pattern in domain:
                    return {"domain": domain, "source_name": name, "source_type": "regional_site", "expected_countries": countries, "geo_weight": weight}
            
            return {"domain": domain, "source_name": "Unknown", "source_type": "unknown", "expected_countries": None, "geo_weight": 0.0}
        except Exception:
            return None
    
    @classmethod
    def calculate_referer_ip_mismatch_score(cls, referer, ip_country):
        result = {
            "referer_ip_mismatch": 0.0,
            "referer_geo_weight": 0.0,
            "referer_is_regional": 0.0,
            "referer_from_sanctioned": 0.0,
            "ip_in_sanctioned": 0.0,
        }
        
        if ip_country and ip_country.upper() in cls.SANCTIONED_COUNTRIES:
            result["ip_in_sanctioned"] = 1.0
        
        referer_info = cls.parse_referer(referer)
        if not referer_info:
            return result
        
        result["referer_geo_weight"] = referer_info["geo_weight"]
        
        if referer_info["expected_countries"] is not None:
            result["referer_is_regional"] = 1.0
            if referer_info["expected_countries"] & cls.SANCTIONED_COUNTRIES:
                result["referer_from_sanctioned"] = 1.0
        
        if referer_info["expected_countries"] is not None and ip_country:
            ip_country_upper = ip_country.upper()
            if ip_country_upper not in referer_info["expected_countries"]:
                result["referer_ip_mismatch"] = referer_info["geo_weight"]
        
        return result



# ============== User-Agent 合理性检测 ==============
class UserAgentAnalyzer:
    """User-Agent 与 IP 地理位置合理性分析器"""
    
    COUNTRY_LANGUAGE_MAP = {
        "CN": {"zh", "zh-cn", "zh-hans"}, "TW": {"zh", "zh-tw", "zh-hant"},
        "HK": {"zh", "zh-hk", "zh-hant", "en"}, "JP": {"ja"}, "KR": {"ko"},
        "RU": {"ru"}, "BY": {"ru", "be"}, "UA": {"uk", "ru"},
        "DE": {"de"}, "FR": {"fr"}, "ES": {"es"}, "IT": {"it"}, "PT": {"pt"},
        "US": {"en"}, "GB": {"en"}, "CA": {"en", "fr"}, "AU": {"en"},
        "BR": {"pt"}, "IN": {"hi", "en"}, "SA": {"ar"}, "IL": {"he", "ar"},
    }
    
    COUNTRY_TIMEZONE_MAP = {
        "CN": (8, 8), "TW": (8, 8), "HK": (8, 8), "JP": (9, 9), "KR": (9, 9),
        "RU": (2, 12), "DE": (1, 2), "FR": (1, 2), "GB": (0, 1),
        "US": (-10, -5), "CA": (-8, -4), "AU": (8, 11), "IN": (5.5, 5.5),
    }
    
    BOT_PATTERNS = [
        r"bot", r"crawler", r"spider", r"scraper", r"curl", r"wget", r"python",
        r"java", r"perl", r"headless", r"phantom", r"selenium", r"puppeteer",
    ]
    
    BROWSER_VERSION_RANGES = {
        "chrome": (90, 130), "firefox": (90, 130), "safari": (14, 18),
        "edge": (90, 130), "opera": (80, 115),
    }
    
    @classmethod
    def parse_user_agent(cls, ua):
        result = {"browser": None, "browser_version": None, "os": None, "is_mobile": False, "is_bot": False}
        if not ua:
            return result
        ua_lower = ua.lower()
        for pattern in cls.BOT_PATTERNS:
            if re.search(pattern, ua_lower):
                result["is_bot"] = True
                break
        result["is_mobile"] = any(p in ua_lower for p in ["mobile", "android", "iphone", "ipad"])
        for pattern, browser in [(r"chrome/(\d+)", "chrome"), (r"firefox/(\d+)", "firefox"), (r"safari/(\d+)", "safari"), (r"edg/(\d+)", "edge")]:
            match = re.search(pattern, ua_lower)
            if match:
                result["browser"] = browser
                try:
                    result["browser_version"] = int(match.group(1))
                except:
                    pass
                break
        return result
    
    @classmethod
    def parse_accept_language(cls, accept_lang):
        if not accept_lang:
            return []
        return [part.split(";")[0].strip().lower() for part in accept_lang.split(",") if part.strip()]
    
    @classmethod
    def check_language_ip_consistency(cls, languages, ip_country):
        if not languages or not ip_country:
            return 0.0
        expected_langs = cls.COUNTRY_LANGUAGE_MAP.get(ip_country.upper(), set())
        if not expected_langs:
            return 0.0
        user_lang_set = set()
        for lang in languages:
            user_lang_set.add(lang)
            if "-" in lang:
                user_lang_set.add(lang.split("-")[0])
        return 0.0 if user_lang_set & expected_langs else 1.0
    
    @classmethod
    def check_browser_version_validity(cls, browser, version):
        if not browser or not version:
            return 0.0
        version_range = cls.BROWSER_VERSION_RANGES.get(browser)
        if not version_range:
            return 0.0
        min_ver, max_ver = version_range
        if min_ver <= version <= max_ver:
            return 0.0
        elif version < min_ver - 20 or version > max_ver + 10:
            return 1.0
        return 0.5
    
    @classmethod
    def check_timezone_ip_consistency(cls, timezone_offset, ip_country):
        if timezone_offset is None or not ip_country:
            return 0.0
        expected_range = cls.COUNTRY_TIMEZONE_MAP.get(ip_country.upper())
        if not expected_range:
            return 0.0
        min_tz, max_tz = expected_range
        if min_tz - 1 <= timezone_offset <= max_tz + 1:
            return 0.0
        elif min_tz - 2 <= timezone_offset <= max_tz + 2:
            return 0.5
        return 1.0
    
    @classmethod
    def check_late_night_access(cls, hour, ip_country):
        if hour is None or not ip_country:
            return 0.0
        tz_range = cls.COUNTRY_TIMEZONE_MAP.get(ip_country.upper())
        if not tz_range:
            return 0.0
        avg_tz = (tz_range[0] + tz_range[1]) / 2
        local_hour = (hour + avg_tz) % 24
        if 1 <= local_hour <= 5:
            return 1.0
        elif local_hour < 1 or (5 < local_hour <= 6):
            return 0.5
        return 0.0
    
    @classmethod
    def analyze(cls, ua, accept_language, ip_country, request_hour_utc=None, timezone_offset=None):
        result = {
            "ua_is_bot": 0.0, "ua_language_mismatch": 0.0, "ua_timezone_mismatch": 0.0,
            "ua_version_anomaly": 0.0, "ua_late_night_access": 0.0, "ua_is_mobile": 0.0, "ua_ip_risk_score": 0.0,
        }
        ua_info = cls.parse_user_agent(ua)
        result["ua_is_bot"] = 1.0 if ua_info["is_bot"] else 0.0
        result["ua_is_mobile"] = 1.0 if ua_info["is_mobile"] else 0.0
        if ua_info["browser"] and ua_info["browser_version"]:
            result["ua_version_anomaly"] = cls.check_browser_version_validity(ua_info["browser"], ua_info["browser_version"])
        languages = cls.parse_accept_language(accept_language)
        result["ua_language_mismatch"] = cls.check_language_ip_consistency(languages, ip_country)
        if timezone_offset is not None:
            result["ua_timezone_mismatch"] = cls.check_timezone_ip_consistency(timezone_offset, ip_country)
        if request_hour_utc is not None:
            result["ua_late_night_access"] = cls.check_late_night_access(request_hour_utc, ip_country)
        result["ua_ip_risk_score"] = (
            result["ua_is_bot"] * 0.3 + result["ua_language_mismatch"] * 0.25 +
            result["ua_timezone_mismatch"] * 0.2 + result["ua_version_anomaly"] * 0.15 +
            result["ua_late_night_access"] * 0.1
        )
        return result

# ============== 特征提取 ==============
class FeatureExtractor:
    """特征提取器"""
    
    SPECIAL_CHARS = set("'\"<>(){}[]|&;$`\\!@#%^*=~")
    SQL_KEYWORDS = {"select", "union", "insert", "update", "delete", "drop", "exec", "execute", "xp_", "sp_"}
    XSS_PATTERNS = {"<script", "javascript:", "onerror", "onload", "onclick", "eval(", "document."}
    
    @staticmethod
    def calc_entropy(s: str) -> float:
        """计算字符串熵"""
        if not s:
            return 0.0
        prob = [float(s.count(c)) / len(s) for c in set(s)]
        return -sum(p * math.log2(p) for p in prob if p > 0)
    
    @staticmethod
    def calc_special_char_ratio(s: str) -> float:
        """计算特殊字符比例"""
        if not s:
            return 0.0
        count = sum(1 for c in s if c in FeatureExtractor.SPECIAL_CHARS)
        return count / len(s)
    
    @staticmethod
    def count_sql_keywords(s: str) -> int:
        """统计 SQL 关键词数量"""
        lower = s.lower()
        return sum(1 for kw in FeatureExtractor.SQL_KEYWORDS if kw in lower)
    
    @staticmethod
    def count_xss_patterns(s: str) -> int:
        """统计 XSS 模式数量"""
        lower = s.lower()
        return sum(1 for p in FeatureExtractor.XSS_PATTERNS if p in lower)
    
    @staticmethod
    def extract(req: PredictRequest) -> Dict[str, float]:
        """提取特征"""
        features = {}
        
        # 基础特征
        features["method_is_get"] = 1.0 if req.method.upper() == "GET" else 0.0
        features["method_is_post"] = 1.0 if req.method.upper() == "POST" else 0.0
        features["method_is_put"] = 1.0 if req.method.upper() == "PUT" else 0.0
        features["method_is_delete"] = 1.0 if req.method.upper() == "DELETE" else 0.0
        
        # 路径特征
        features["path_length"] = float(len(req.path))
        features["path_depth"] = float(req.path.count("/"))
        features["path_entropy"] = FeatureExtractor.calc_entropy(req.path)
        features["path_special_ratio"] = FeatureExtractor.calc_special_char_ratio(req.path)
        features["path_has_extension"] = 1.0 if "." in req.path.split("/")[-1] else 0.0
        
        # Query String 特征
        qs = req.query_string or ""
        features["qs_length"] = float(len(qs))
        features["qs_param_count"] = float(qs.count("&") + 1) if qs else 0.0
        features["qs_entropy"] = FeatureExtractor.calc_entropy(qs)
        features["qs_special_ratio"] = FeatureExtractor.calc_special_char_ratio(qs)
        features["qs_sql_keywords"] = float(FeatureExtractor.count_sql_keywords(qs))
        features["qs_xss_patterns"] = float(FeatureExtractor.count_xss_patterns(qs))
        
        # Body 特征
        body = req.body or ""
        features["body_length"] = float(len(body))
        features["body_entropy"] = FeatureExtractor.calc_entropy(body[:1000])
        features["body_special_ratio"] = FeatureExtractor.calc_special_char_ratio(body[:1000])
        features["body_sql_keywords"] = float(FeatureExtractor.count_sql_keywords(body))
        features["body_xss_patterns"] = float(FeatureExtractor.count_xss_patterns(body))
        
        # Headers 特征
        headers = req.headers or {}
        features["header_count"] = float(len(headers))
        ua = headers.get("User-Agent", headers.get("user-agent", ""))
        features["ua_length"] = float(len(ua))
        features["ua_entropy"] = FeatureExtractor.calc_entropy(ua)
        features["has_referer"] = 1.0 if "Referer" in headers or "referer" in headers else 0.0
        features["has_cookie"] = 1.0 if "Cookie" in headers or "cookie" in headers else 0.0
        
        # ============== Referer-IP 合理性特征 ==============
        referer = headers.get("Referer", headers.get("referer", ""))
        ip_country = getattr(req, 'ip_country', '') or ""
        
        referer_ip_features = RefererIPAnalyzer.calculate_referer_ip_mismatch_score(referer, ip_country)
        features["referer_ip_mismatch"] = referer_ip_features["referer_ip_mismatch"]
        features["referer_geo_weight"] = referer_ip_features["referer_geo_weight"]
        features["referer_is_regional"] = referer_ip_features["referer_is_regional"]
        features["referer_from_sanctioned"] = referer_ip_features["referer_from_sanctioned"]
        features["ip_in_sanctioned"] = referer_ip_features["ip_in_sanctioned"]
        
        # ============== User-Agent 合理性特征 ==============
        accept_language = headers.get("Accept-Language", headers.get("accept-language", ""))
        request_hour_utc = getattr(req, 'request_hour_utc', None)
        client_timezone_offset = getattr(req, 'client_timezone_offset', None)
        
        ua_features = UserAgentAnalyzer.analyze(
            ua=ua,
            accept_language=accept_language,
            ip_country=ip_country,
            request_hour_utc=request_hour_utc,
            timezone_offset=client_timezone_offset
        )
        features["ua_is_bot"] = ua_features["ua_is_bot"]
        features["ua_language_mismatch"] = ua_features["ua_language_mismatch"]
        features["ua_timezone_mismatch"] = ua_features["ua_timezone_mismatch"]
        features["ua_version_anomaly"] = ua_features["ua_version_anomaly"]
        features["ua_late_night_access"] = ua_features["ua_late_night_access"]
        features["ua_is_mobile"] = ua_features["ua_is_mobile"]
        features["ua_ip_risk_score"] = ua_features["ua_ip_risk_score"]
        
        # 响应特征
        features["response_status"] = float(req.response_status or 200)
        features["response_time_ms"] = float(req.response_time_ms or 0)
        features["request_size"] = float(req.request_size or 0)
        
        # IP 行为统计
        features["ip_req_1min"] = float(req.ip_request_count_1min or 0)
        features["ip_req_5min"] = float(req.ip_request_count_5min or 0)
        features["ip_block_24h"] = float(req.ip_block_count_24h or 0)
        
        # 组合特征
        payload = f"{req.path}{qs}{body}"
        features["total_payload_length"] = float(len(payload))
        features["total_sql_keywords"] = features["qs_sql_keywords"] + features["body_sql_keywords"]
        features["total_xss_patterns"] = features["qs_xss_patterns"] + features["body_xss_patterns"]
        features["avg_entropy"] = (features["path_entropy"] + features["qs_entropy"] + features["body_entropy"]) / 3
        
        # Referer-IP 组合风险特征
        features["referer_ip_risk_combo"] = (
            features["referer_ip_mismatch"] * 0.6 +
            features["referer_from_sanctioned"] * features["ip_in_sanctioned"] * 0.4
        )
        
        return features

# ============== 模型管理 ==============
def get_feature_names() -> List[str]:
    """获取特征名列表（保持顺序一致）"""
    return [
        "method_is_get", "method_is_post", "method_is_put", "method_is_delete",
        "path_length", "path_depth", "path_entropy", "path_special_ratio", "path_has_extension",
        "qs_length", "qs_param_count", "qs_entropy", "qs_special_ratio", "qs_sql_keywords", "qs_xss_patterns",
        "body_length", "body_entropy", "body_special_ratio", "body_sql_keywords", "body_xss_patterns",
        "header_count", "ua_length", "ua_entropy", "has_referer", "has_cookie",
        # Referer-IP 合理性特征
        "referer_ip_mismatch", "referer_geo_weight", "referer_is_regional",
        "referer_from_sanctioned", "ip_in_sanctioned",
        # User-Agent 合理性特征
        "ua_is_bot", "ua_language_mismatch", "ua_timezone_mismatch",
        "ua_version_anomaly", "ua_late_night_access", "ua_is_mobile", "ua_ip_risk_score",
        # 响应特征
        "response_status", "response_time_ms", "request_size",
        "ip_req_1min", "ip_req_5min", "ip_block_24h",
        "total_payload_length", "total_sql_keywords", "total_xss_patterns", "avg_entropy",
        # Referer-IP 组合风险特征
        "referer_ip_risk_combo"
    ]

def features_to_array(features: Dict[str, float]) -> np.ndarray:
    """将特征字典转为数组"""
    names = get_feature_names()
    return np.array([[features.get(n, 0.0) for n in names]])

def load_models():
    """加载已保存的模型"""
    global lgb_model, if_model, lr_model, scaler, model_version, last_trained_at, training_samples_count
    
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
                training_samples_count = meta.get("samples", 0)
                if meta.get("trained_at"):
                    last_trained_at = datetime.fromisoformat(meta["trained_at"])
                logger.info(f"模型版本: {model_version}, 训练样本: {training_samples_count}")
                
    except Exception as e:
        logger.error(f"加载模型失败: {e}")

def save_model_meta(version: str, samples: int, metrics: Dict):
    """保存模型元信息"""
    meta = {
        "version": version,
        "trained_at": datetime.now().isoformat(),
        "samples": samples,
        "metrics": metrics,
        "feature_names": get_feature_names()
    }
    with open(MODEL_DIR / "model_meta.json", "w") as f:
        json.dump(meta, f, indent=2)

# ============== 数据库操作 ==============
def get_db_connection():
    """获取数据库连接"""
    return mysql.connector.connect(**DB_CONFIG)

def auto_sample_normal_traffic(target_count: int = 500) -> int:
    """
    自动从 traffic_logs 表随机采样正常流量到 ml_training_samples 表
    
    采样策略：
    1. 只采样响应码 200-299 的请求（成功响应）
    2. 排除已被 AI 标记为攻击的请求
    3. 排除已存在于训练样本中的请求
    4. 随机采样，保证多样性
    
    Args:
        target_count: 目标采样数量
        
    Returns:
        实际采样数量
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor(dictionary=True)
        
        # 获取当前正常样本数量
        cursor.execute("""
            SELECT COUNT(*) as cnt FROM ml_training_samples WHERE label = 'normal'
        """)
        current_normal = cursor.fetchone()['cnt']
        
        # 获取当前攻击样本数量
        cursor.execute("""
            SELECT COUNT(*) as cnt FROM ml_training_samples WHERE label = 'attack'
        """)
        current_attack = cursor.fetchone()['cnt']
        
        # 计算需要采样的数量
        # 目标：正常样本数量至少是攻击样本的 5 倍，或者达到 target_count
        min_normal_needed = max(current_attack * 5, target_count)
        samples_to_add = max(0, min_normal_needed - current_normal)
        
        if samples_to_add == 0:
            logger.info(f"[自动采样] 正常样本充足 ({current_normal})，无需采样")
            return 0
        
        # 限制单次采样数量
        samples_to_add = min(samples_to_add, 1000)
        
        logger.info(f"[自动采样] 当前攻击样本: {current_attack}, 正常样本: {current_normal}, 计划采样: {samples_to_add}")
        
        # 获取已存在的 traffic_log source_id
        cursor.execute("""
            SELECT source_id FROM ml_training_samples WHERE source_type = 'traffic_log'
        """)
        existing_ids = set(row['source_id'] for row in cursor.fetchall())
        
        # 从 traffic_logs 随机采样正常流量
        # 条件：响应码 200-299，无 AI 攻击标记，不在已采样列表中
        query = """
            SELECT 
                id, site_id, site_domain, ray_id, source_ip, source_country,
                request_method, request_path, request_query, request_headers, request_body
            FROM traffic_logs
            WHERE response_code >= 200 AND response_code < 300
            AND (ai_analysis IS NULL OR ai_analysis = '' OR ai_analysis NOT LIKE '%attack%')
        """
        
        if existing_ids:
            # 排除已存在的
            query += f" AND id NOT IN ({','.join(map(str, existing_ids))})"
        
        query += f" ORDER BY RAND() LIMIT {samples_to_add}"
        
        cursor.execute(query)
        logs = cursor.fetchall()
        
        if not logs:
            logger.info("[自动采样] 没有可采样的正常流量")
            return 0
        
        # 批量插入到 ml_training_samples
        insert_query = """
            INSERT INTO ml_training_samples 
            (source_type, source_id, site_id, site_domain, ray_id, source_ip, source_country,
             method, path, query_string, request_headers, request_body, 
             label, is_high_quality, label_source, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
        """
        
        inserted = 0
        for log in logs:
            try:
                cursor.execute(insert_query, (
                    'traffic_log',
                    log['id'],
                    log.get('site_id', 0),
                    log.get('site_domain', ''),
                    log.get('ray_id', ''),
                    log.get('source_ip', ''),
                    log.get('source_country', ''),
                    log.get('request_method', 'GET'),
                    log.get('request_path', '/'),
                    log.get('request_query', ''),
                    log.get('request_headers', '{}'),
                    log.get('request_body', ''),
                    'normal',
                    False,  # is_high_quality
                    'auto'  # label_source
                ))
                inserted += 1
            except Exception as e:
                logger.warning(f"[自动采样] 插入样本失败: {e}")
                continue
        
        conn.commit()
        logger.info(f"[自动采样] 成功采样 {inserted} 条正常流量")
        return inserted
        
    except Exception as e:
        logger.error(f"[自动采样] 采样失败: {e}")
        return 0
    finally:
        conn.close()

def mark_training_samples_used(model_version: str):
    """标记 ml_training_samples 表中未训练的样本为已训练"""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        # 标记所有未训练的样本为已训练
        update_query = """
        UPDATE ml_training_samples 
        SET used_in_training = 1, 
            training_version = %s,
            last_trained_at = NOW()
        WHERE used_in_training = 0
        """
        cursor.execute(update_query, (model_version,))
        updated_count = cursor.rowcount
        conn.commit()
        logger.info(f"[训练后标记] 标记了 {updated_count} 条样本为已训练，版本: {model_version}")
    except Exception as e:
        logger.error(f"[训练后标记] 标记训练样本失败: {e}")
        raise
    finally:
        conn.close()

def get_training_data() -> pd.DataFrame:
    """
    从 ml_training_samples 表获取训练数据
    只使用经过筛选的训练样本集，不从原始日志表获取
    """
    conn = get_db_connection()
    
    try:
        # 从 ml_training_samples 表获取所有样本
        query = """
        SELECT 
            id,
            site_id,
            source_ip as client_ip,
            method,
            path,
            query_string,
            request_headers,
            request_body,
            label,
            is_high_quality,
            label_source,
            source_type
        FROM ml_training_samples
        ORDER BY created_at DESC
        """
        df = pd.read_sql(query, conn)
        
        if len(df) == 0:
            logger.warning("ml_training_samples 表中没有训练数据！")
            return pd.DataFrame()
        
        # 转换标签为数值
        df['is_attack'] = df['label'].apply(lambda x: 1 if x == 'attack' else 0)
        
        # 根据来源和质量设置样本权重
        def get_weight(row):
            # 高质量样本（人工标注、AI确认）权重更高
            if row['is_high_quality']:
                if row['label_source'] == 'human':
                    return 3.0  # 人工标注最高权重
                elif row['label_source'] == 'ai':
                    return 2.5  # AI确认次高权重
                elif row['label_source'] == 'pow':
                    return 2.0  # POW验证
                else:
                    return 1.5
            else:
                # 普通样本
                if row['source_type'] == 'attack_log':
                    return 1.0  # 规则匹配的攻击
                elif row['source_type'] == 'traffic_log':
                    return 0.5  # 正常流量
                else:
                    return 1.0
        
        df['sample_weight'] = df.apply(get_weight, axis=1)
        df['source'] = df['source_type']
        
        # 统计汇总
        attack_count = df[df['is_attack'] == 1].shape[0]
        normal_count = df[df['is_attack'] == 0].shape[0]
        high_quality_count = df[df['is_high_quality'] == True].shape[0]
        
        logger.info(f"[训练数据] 从 ml_training_samples 表获取: {len(df)} 条")
        logger.info(f"[训练数据汇总] 攻击: {attack_count}, 正常: {normal_count}, 高质量: {high_quality_count}")
        
        # 按来源统计
        source_stats = df.groupby('source_type').size().to_dict()
        logger.info(f"[训练数据来源] {source_stats}")
        
        return df
        
    finally:
        conn.close()

def prepare_features(df: pd.DataFrame) -> tuple:
    """准备训练特征，返回 (特征数组, 标签数组, 权重数组, 来源数组)"""
    features_list = []
    labels = []
    weights = []
    sources = []
    
    for _, row in df.iterrows():
        try:
            headers = {}
            if row.get("request_headers"):
                try:
                    raw_headers = json.loads(row["request_headers"]) if isinstance(row["request_headers"], str) else row["request_headers"]
                    # 将列表值转换为字符串（数据库存的是数组格式）
                    for k, v in raw_headers.items():
                        if isinstance(v, list):
                            headers[k] = v[0] if v else ""
                        else:
                            headers[k] = str(v) if v else ""
                except:
                    pass
            
            # 处理 NaN 值
            response_status = row.get("response_status", 200)
            if pd.isna(response_status):
                response_status = 200
            response_time_ms = row.get("response_time_ms", 0)
            if pd.isna(response_time_ms):
                response_time_ms = 0
            
            req = PredictRequest(
                site_id=int(row.get("site_id", 0) or 0),
                client_ip=str(row.get("client_ip", "") or ""),
                method=str(row.get("method", "GET") or "GET"),
                path=str(row.get("path", "/") or "/"),
                query_string=str(row.get("query_string", "") or ""),
                headers=headers,
                body=str(row.get("request_body", "") or ""),
                response_status=int(response_status),
                response_time_ms=float(response_time_ms),
            )
            
            features = FeatureExtractor.extract(req)
            features_list.append([features.get(n, 0.0) for n in get_feature_names()])
            labels.append(row.get("is_attack", 0))
            # 获取样本权重，默认为 1.0
            weight = row.get("sample_weight", 1.0)
            if pd.isna(weight):
                weight = 1.0
            weights.append(float(weight))
            # 记录来源
            sources.append(row.get("source", "unknown"))
        except Exception as e:
            logger.warning(f"处理样本失败: {e}")
            continue
    
    return np.array(features_list), np.array(labels), np.array(weights), np.array(sources)

# ============== 训练历史记录 ==============
def save_training_history(version: str, total_samples: int, attack_samples: int, 
                          normal_samples: int, high_quality_samples: int,
                          metrics: Dict[str, Any], duration: int) -> int:
    """保存训练历史记录到数据库"""
    import json
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        
        # 提取指标
        lgb_auc = metrics.get("lgb_auc", 0) or 0
        if_corr = metrics.get("if_correlation", 0) or 0
        lr_auc = metrics.get("lr_auc", 0) or 0
        final_auc = metrics.get("final_auc", 0) or 0
        source_stats = json.dumps(metrics.get("training_sources", {}))
        
        # 注意：GORM 生成的字段名是 snake_case
        query = """
        INSERT INTO ml_training_histories 
        (created_at, model_version, total_samples, attack_samples, normal_samples, 
         high_quality_samples, lgbauc, ifauc, lrauc, final_auc, source_stats, 
         status, message, duration)
        VALUES (NOW(), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'success', '训练完成', %s)
        """
        cursor.execute(query, (version, total_samples, attack_samples, normal_samples,
                               high_quality_samples, lgb_auc, if_corr, lr_auc, final_auc,
                               source_stats, duration))
        conn.commit()
        history_id = cursor.lastrowid
        cursor.close()
        logger.info(f"[训练历史] 成功保存训练记录 ID={history_id}, version={version}")
        return history_id
    except Exception as e:
        logger.error(f"保存训练历史失败: {e}")
        import traceback
        traceback.print_exc()
        raise
    finally:
        conn.close()

def auto_evaluate_model(model_version: str, training_history_id: int = None):
    """
    训练完成后自动执行模型评分
    使用训练样本集中的已标注数据进行评估，对比 ML 预测与真实标签
    """
    import json
    conn = get_db_connection()
    try:
        cursor = conn.cursor(dictionary=True)
        
        logger.info(f"[自动评分] 开始评分，model_version={model_version}, training_history_id={training_history_id}")
        
        # 从训练样本集获取已标注的攻击样本（真实攻击）
        attack_query = """
        SELECT id, source_ip, method, path, query_string, request_headers, request_body, label
        FROM ml_training_samples
        WHERE label = 'attack'
        ORDER BY RAND() LIMIT 15
        """
        cursor.execute(attack_query)
        attack_samples = cursor.fetchall()
        logger.info(f"[自动评分] 获取到 {len(attack_samples)} 个攻击样本")
        
        # 从训练样本集获取已标注的正常样本（真实正常）
        normal_query = """
        SELECT id, source_ip, method, path, query_string, request_headers, request_body, label
        FROM ml_training_samples
        WHERE label = 'normal'
        ORDER BY RAND() LIMIT 15
        """
        cursor.execute(normal_query)
        normal_samples = cursor.fetchall()
        logger.info(f"[自动评分] 获取到 {len(normal_samples)} 个正常样本")
        
        all_samples = attack_samples + normal_samples
        
        if len(all_samples) < 5:
            logger.info("[自动评分] 样本不足（<5），跳过评分")
            return
        
        # 使用当前模型对样本进行预测
        results = []
        # 混淆矩阵统计
        tp = 0  # 真阳性：真实攻击，ML判定攻击
        fp = 0  # 假阳性：真实正常，ML判定攻击
        tn = 0  # 真阴性：真实正常，ML判定正常
        fn = 0  # 假阴性：真实攻击，ML判定正常
        
        threshold = 50  # ML 判定阈值
        
        for sample in all_samples:
            true_label = sample.get("label", "normal")
            is_true_attack = true_label == "attack"
            
            # 使用模型预测
            try:
                headers = {}
                if sample.get("request_headers"):
                    try:
                        headers = json.loads(sample["request_headers"])
                    except:
                        pass
                
                req = PredictRequest(
                    site_id=0,
                    client_ip=sample.get("source_ip", ""),
                    method=sample.get("method", "GET"),
                    path=sample.get("path", "/"),
                    query_string=sample.get("query_string", ""),
                    headers=headers,
                    body=sample.get("request_body", "")
                )
                pred_result = predict(req)
                ml_score = pred_result.risk_score
            except Exception as e:
                logger.warning(f"[自动评分] 预测样本 {sample['id']} 失败: {e}")
                ml_score = 25.0  # 默认低分
            
            is_ml_attack = ml_score >= threshold
            
            # 更新混淆矩阵
            if is_true_attack and is_ml_attack:
                tp += 1
            elif is_true_attack and not is_ml_attack:
                fn += 1
            elif not is_true_attack and is_ml_attack:
                fp += 1
            else:
                tn += 1
            
            results.append({
                "id": sample["id"],
                "ml_score": round(ml_score, 2),
                "ml_decision": "attack" if is_ml_attack else "normal",
                "true_label": true_label,
                "correct": is_true_attack == is_ml_attack,
                "method": sample.get("method", ""),
                "path": sample.get("path", "")[:100]
            })
        
        # 计算评估指标
        total = len(results)
        accuracy = (tp + tn) / total if total > 0 else 0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
        
        logger.info(f"[自动评分] 混淆矩阵: TP={tp}, FP={fp}, TN={tn}, FN={fn}")
        logger.info(f"[自动评分] 准确率={accuracy:.2%}, 精确率={precision:.2%}, 召回率={recall:.2%}, F1={f1:.2%}")
        
        # 保存评分记录
        eval_query = """
        INSERT INTO ml_model_evaluations
        (created_at, training_history_id, model_version, low_count, high_count, threshold,
         total_samples, agreement_rate, ml_attack_ai_attack, ml_attack_ai_normal,
         ml_normal_ai_attack, ml_normal_ai_normal, `precision`, recall, f1_score,
         results, status, message)
        VALUES (NOW(), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'success', %s)
        """
        message = f"自动评分完成: 准确率{accuracy:.1%}, 精确率{precision:.1%}, 召回率{recall:.1%}"
        cursor.execute(eval_query, (
            training_history_id, model_version, 
            len(normal_samples), len(attack_samples), threshold,
            total, accuracy, tp, fn, fp, tn, 
            precision, recall, f1,
            json.dumps(results), message
        ))
        eval_id = cursor.lastrowid
        logger.info(f"[自动评分] 保存评分记录 ID={eval_id}")
        
        # 更新训练历史的评分状态
        if training_history_id:
            cursor.execute("""
                UPDATE ml_training_histories 
                SET evaluation_done = 1, evaluation_at = NOW() 
                WHERE id = %s
            """, (training_history_id,))
            logger.info(f"[自动评分] 更新训练历史 ID={training_history_id} 的评分状态")
        
        conn.commit()
        cursor.close()
        
        logger.info(f"[自动评分] 完成，共评分 {total} 个样本（TP:{tp}, FP:{fp}, TN:{tn}, FN:{fn}）")
        
    except Exception as e:
        logger.error(f"自动评分失败: {e}")
        import traceback
        traceback.print_exc()
        raise
    finally:
        conn.close()

# ============== 训练逻辑 ==============
def train_models(force: bool = False) -> Dict[str, Any]:
    """训练所有模型，支持样本权重"""
    global lgb_model, if_model, lr_model, scaler, model_version, last_trained_at, training_samples_count
    global training_in_progress, training_start_time, training_error
    
    # 检查是否已在训练中
    if training_in_progress:
        return {"success": False, "message": "训练正在进行中，请稍后再试"}
    
    # 设置训练状态
    training_in_progress = True
    training_start_time = datetime.now()
    training_error = None
    
    try:
        # 检查是否需要训练
        if not force and last_trained_at:
            hours_since_train = (datetime.now() - last_trained_at).total_seconds() / 3600
            if hours_since_train < ml_config.train_interval_hours:
                training_in_progress = False
                return {"success": False, "message": f"距离上次训练仅 {hours_since_train:.1f} 小时"}
        
        logger.info("开始训练模型...")
        
        # 自动采样正常流量（训练前补充正常样本）
        sampled = auto_sample_normal_traffic(target_count=500)
        if sampled > 0:
            logger.info(f"[训练前采样] 自动采样了 {sampled} 条正常流量")
    
        # 获取数据
        df = get_training_data()
        if len(df) < ml_config.min_samples_for_train:
            return {"success": False, "message": f"样本数不足: {len(df)} < {ml_config.min_samples_for_train}"}
        
        # 准备特征（包含权重和来源）
        X, y, sample_weights, sources = prepare_features(df)
        if len(X) < ml_config.min_samples_for_train:
            return {"success": False, "message": f"有效样本不足: {len(X)}"}
        
        logger.info(f"训练样本: {len(X)}, 正样本: {sum(y)}, 负样本: {len(y) - sum(y)}")
        logger.info(f"样本权重范围: {sample_weights.min():.2f} ~ {sample_weights.max():.2f}, 平均: {sample_weights.mean():.2f}")
        
        # 检查是否两类样本都有
        if sum(y) == 0 or sum(y) == len(y):
            return {"success": False, "message": f"样本类别单一，需要同时有攻击样本和正常样本"}
        
        # 划分数据集（保留权重和来源）
        try:
            X_train, X_test, y_train, y_test, w_train, w_test, s_train, s_test = train_test_split(
                X, y, sample_weights, sources, test_size=0.2, random_state=42, stratify=y
            )
        except Exception as e:
            # 如果 stratify 失败，不使用分层采样
            X_train, X_test, y_train, y_test, w_train, w_test, s_train, s_test = train_test_split(
                X, y, sample_weights, sources, test_size=0.2, random_state=42
            )
        
        # 标准化
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        metrics = {}
        
        # 记录训练数据来源统计
        if 'source' in df.columns:
            source_stats = df.groupby('source').size().to_dict()
            metrics['training_sources'] = source_stats
        
        # 1. 训练 LightGBM（使用样本权重，包含所有样本）
        # LightGBM 是监督学习，可以利用弱标签提升泛化能力
        logger.info("训练 LightGBM（带样本权重）...")
        lgb_train = lgb.Dataset(X_train, label=y_train, weight=w_train, feature_name=get_feature_names())
        lgb_valid = lgb.Dataset(X_test, label=y_test, weight=w_test, reference=lgb_train)
    
        lgb_params = {
            'objective': 'binary',
            'metric': 'auc',
            'boosting_type': 'gbdt',
            'num_leaves': 31,
            'learning_rate': 0.05,
            'feature_fraction': 0.9,
            'bagging_fraction': 0.8,
            'bagging_freq': 5,
            'verbose': -1,
            'is_unbalance': True,
        }
        
        lgb_model = lgb.train(
            lgb_params,
            lgb_train,
            num_boost_round=200,
            valid_sets=[lgb_valid],
            callbacks=[lgb.early_stopping(stopping_rounds=20), lgb.log_evaluation(period=0)]
        )
        
        lgb_pred = lgb_model.predict(X_test)
        # 处理测试集可能只有一个类别的情况
        if len(np.unique(y_test)) > 1:
            metrics["lgb_auc"] = roc_auc_score(y_test, lgb_pred)
            logger.info(f"LightGBM AUC: {metrics['lgb_auc']:.4f}")
        else:
            metrics["lgb_auc"] = 0.0
            logger.warning("测试集只有一个类别，跳过 AUC 计算")
        
        # 2. 训练 Isolation Forest（仅使用高置信度的正常样本）
        # 关键：不使用 POW 通过但无规则拦截的样本训练 IF，防止"人工注入"污染正常基线
        # 如果攻击者手工通过 POW 且绕过规则，IF 会判定其偏离正常基线（高异常分），从而拦截
        logger.info("训练 Isolation Forest...")
        
        # 筛选高置信度正常样本：
        # 1. traffic_logs (普通正常流量)
        # 2. ml_human_normal (人工标注正常)
        # 3. ai_approved_whitelist (人工确认白名单)
        # 排除：ml_challenge_passed, ml_decision_allow 等弱标签
        high_confidence_normal_sources = ['traffic_logs', 'ml_human_normal', 'ai_approved_whitelist']
        
        # 创建布尔掩码
        # s_train 是 numpy array，需要用 numpy 的方式检查
        normal_source_mask = np.isin(s_train, high_confidence_normal_sources)
        normal_label_mask = y_train == 0
        
        # 取交集：既是标签为0，又是高置信度来源
        final_normal_mask = normal_source_mask & normal_label_mask
        
        X_normal = X_train[final_normal_mask]
        w_normal = w_train[final_normal_mask]
        
        logger.info(f"Isolation Forest 训练样本数: {len(X_normal)} (从 {sum(normal_label_mask)} 个负样本中筛选)")
        
        if len(X_normal) > 100:
            # 根据权重进行采样（权重高的样本更可能被选中）
            if len(X_normal) > 5000:
                # 按权重采样，保留高质量样本
                sample_probs = w_normal / w_normal.sum()
                sample_indices = np.random.choice(len(X_normal), size=5000, replace=False, p=sample_probs)
                X_normal_sampled = X_normal[sample_indices]
            else:
                X_normal_sampled = X_normal
            
            if_model = IsolationForest(
                n_estimators=100,
                contamination=0.1,
                random_state=42,
                n_jobs=-1
            )
            if_model.fit(X_normal_sampled)
            
            if_pred = if_model.decision_function(X_test)
            # 转换为异常分数（越高越异常）
            if_scores = -if_pred
            if_scores_normalized = (if_scores - if_scores.min()) / (if_scores.max() - if_scores.min() + 1e-10)
            metrics["if_correlation"] = np.corrcoef(if_scores_normalized, y_test)[0, 1]
            logger.info(f"Isolation Forest 相关性: {metrics['if_correlation']:.4f}")
        
        # 3. 训练 Logistic Regression（融合层，使用样本权重）
        logger.info("训练 Logistic Regression 融合层（带样本权重）...")
        
        # 准备融合特征
        lgb_train_pred = lgb_model.predict(X_train)
        if_train_pred = -if_model.decision_function(X_train) if if_model else np.zeros(len(X_train))
        
        fusion_train = np.column_stack([lgb_train_pred, if_train_pred, X_train_scaled])
        fusion_test = np.column_stack([lgb_pred, -if_model.decision_function(X_test) if if_model else np.zeros(len(X_test)), X_test_scaled])
        
        lr_model = LogisticRegression(
            C=1.0,
            class_weight='balanced',
            max_iter=1000,
            random_state=42
        )
        # 使用样本权重训练 LR
        lr_model.fit(fusion_train, y_train, sample_weight=w_train)
        
        lr_pred = lr_model.predict_proba(fusion_test)[:, 1]
        if len(np.unique(y_test)) > 1:
            metrics["lr_auc"] = roc_auc_score(y_test, lr_pred)
            logger.info(f"Logistic Regression AUC: {metrics['lr_auc']:.4f}")
        else:
            metrics["lr_auc"] = 0.0
        
        # 最终融合分数
        final_scores = (
            ml_config.lgb_weight * lgb_pred + 
            ml_config.if_weight * ((-if_model.decision_function(X_test) - (-if_model.decision_function(X_test)).min()) / 
                                   ((-if_model.decision_function(X_test)).max() - (-if_model.decision_function(X_test)).min() + 1e-10)) +
            ml_config.lr_weight * lr_pred
        )
        if len(np.unique(y_test)) > 1:
            metrics["final_auc"] = roc_auc_score(y_test, final_scores)
            logger.info(f"融合模型 AUC: {metrics['final_auc']:.4f}")
        else:
            metrics["final_auc"] = 0.0
        
        # 统计高质量样本数量（人工标注 + AI确认）
        high_quality_samples = 0
        if 'source' in df.columns:
            high_quality_sources = ['ml_human_attack', 'ml_human_normal', 'ai_approved_block', 'ai_approved_whitelist']
            high_quality_samples = df[df['source'].isin(high_quality_sources)].shape[0]
        metrics['high_quality_samples'] = high_quality_samples
        metrics['total_samples'] = len(X)
        
        # 保存模型
        version = datetime.now().strftime("%Y%m%d_%H%M%S")
        lgb_model.save_model(str(MODEL_DIR / "lgb_model.txt"))
        joblib.dump(if_model, MODEL_DIR / "if_model.pkl")
        joblib.dump(lr_model, MODEL_DIR / "lr_model.pkl")
        joblib.dump(scaler, MODEL_DIR / "scaler.pkl")
        save_model_meta(version, len(X), metrics)
        
        model_version = version
        last_trained_at = datetime.now()
        training_samples_count = len(X)
        
        logger.info(f"模型训练完成，版本: {version}, 高质量样本: {high_quality_samples}/{len(X)}")
        
        # ========== 生成训练可视化图表 ==========
        try:
            if_pred_raw = -if_model.decision_function(X_test) if if_model else np.zeros(len(X_test))
            generate_training_charts(X_test, y_test, lgb_pred, if_pred_raw, lr_pred, final_scores, get_feature_names())
        except Exception as e:
            logger.warning(f"生成可视化图表失败: {e}")
        
        # ========== 训练后清理旧的普通流量日志，节省空间 ==========
        try:
            with get_db_connection() as cleanup_conn:
                # 删除30天前的普通流量日志（保留有价值的数据：attack_logs, ml_detection_logs, ai_auto_review_items关联的日志）
                cleanup_query = """
                DELETE FROM traffic_logs 
                WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY)
                  AND response_code BETWEEN 200 AND 299
                  AND id NOT IN (
                      SELECT DISTINCT example_log_id FROM ai_auto_review_items WHERE example_log_id IS NOT NULL
                  )
                """
                cursor = cleanup_conn.cursor()
                cursor.execute(cleanup_query)
                deleted_count = cursor.rowcount
                cleanup_conn.commit()
                logger.info(f"[训练后清理] 删除了 {deleted_count} 条30天前的普通流量日志")
        except Exception as e:
            logger.warning(f"[训练后清理] 清理旧流量日志失败: {e}")
        
        # ========== 标记 ml_training_samples 表中的样本为已训练 ==========
        try:
            mark_training_samples_used(version)
        except Exception as e:
            logger.warning(f"[训练后标记] 标记训练样本失败: {e}")
        
        # ========== 保存训练历史记录 ==========
        training_history_id = None
        try:
            training_history_id = save_training_history(
                version=version,
                total_samples=len(X),
                attack_samples=int(sum(y)),
                normal_samples=int(len(y) - sum(y)),
                high_quality_samples=high_quality_samples,
                metrics=metrics,
                duration=int((datetime.now() - training_start_time).total_seconds() * 1000)
            )
            logger.info(f"[训练历史] 已保存训练记录 ID={training_history_id}")
        except Exception as e:
            logger.warning(f"[训练历史] 保存训练记录失败: {e}")
        
        # ========== 训练完成后自动执行模型评分 ==========
        try:
            logger.info("[自动评分] 开始执行模型评分...")
            auto_evaluate_model(version, training_history_id)
        except Exception as e:
            logger.warning(f"[自动评分] 执行失败: {e}")
        
        return {
            "success": True,
            "message": f"训练完成，使用 {len(X)} 样本（含 {high_quality_samples} 高质量样本）",
            "model_version": version,
            "metrics": metrics
        }
    except Exception as e:
        training_error = str(e)
        logger.error(f"训练失败: {e}")
        return {"success": False, "message": f"训练失败: {e}"}
    finally:
        training_in_progress = False

# ============== 预测逻辑 ==============
def predict(req: PredictRequest) -> PredictResponse:
    """执行预测"""
    # 提取特征
    features = FeatureExtractor.extract(req)
    X = features_to_array(features)
    
    # 默认分数
    lgb_score = 0.5
    if_score = 0.5
    lr_score = 0.5
    
    # LightGBM 预测
    if lgb_model:
        lgb_score = float(lgb_model.predict(X)[0])
    
    # Isolation Forest 预测
    if if_model:
        if_raw = -if_model.decision_function(X)[0]
        # 归一化到 0-1
        if_score = max(0, min(1, (if_raw + 0.5)))  # 简单归一化
    
    # Logistic Regression 预测
    if lr_model and scaler:
        X_scaled = scaler.transform(X)
        fusion_features = np.column_stack([[lgb_score], [if_raw if if_model else 0], X_scaled])
        lr_score = float(lr_model.predict_proba(fusion_features)[0, 1])
    
    # 融合最终分数
    risk_score = (
        ml_config.lgb_weight * lgb_score * 100 +
        ml_config.if_weight * if_score * 100 +
        ml_config.lr_weight * lr_score * 100
    )
    risk_score = max(0, min(100, risk_score))
    
    # 决策
    need_ai_review = risk_score >= ml_config.ai_review_threshold
    
    if risk_score >= ml_config.block_threshold:
        decision = "block"
    elif risk_score >= ml_config.challenge_threshold:
        decision = "challenge"
    elif risk_score >= ml_config.ai_review_threshold:
        decision = "review"
    else:
        decision = "allow"
    
    return PredictResponse(
        risk_score=round(risk_score, 2),
        lgb_score=round(lgb_score * 100, 2),
        if_score=round(if_score * 100, 2),
        lr_score=round(lr_score * 100, 2),
        need_ai_review=need_ai_review,
        decision=decision,
        features=features
    )

# ============== API 路由 ==============
@app.on_event("startup")
async def startup_event():
    """启动时加载模型和配置"""
    load_models()
    load_config_from_redis()
    
    # 启动定时训练
    if ml_config.auto_train_enabled:
        start_auto_train_scheduler()
    
    logger.info("ML Service 启动完成")

@app.get("/health")
async def health():
    """健康检查"""
    return {"status": "ok", "models_loaded": lgb_model is not None}

@app.get("/train/status")
async def get_training_status():
    """获取训练状态"""
    return {
        "training": training_in_progress,
        "start_time": training_start_time.isoformat() if training_start_time else None,
        "error": training_error,
        "elapsed_seconds": (datetime.now() - training_start_time).total_seconds() if training_in_progress and training_start_time else None
    }

@app.get("/status", response_model=ModelStatus)
async def get_status():
    """获取模型状态"""
    return ModelStatus(
        lgb_loaded=lgb_model is not None,
        if_loaded=if_model is not None,
        lr_loaded=lr_model is not None,
        scaler_loaded=scaler is not None,
        model_version=model_version,
        last_trained_at=last_trained_at.isoformat() if last_trained_at else None,
        training_samples=training_samples_count,
        feature_count=len(get_feature_names())
    )

@app.get("/config", response_model=MLConfig)
async def get_config():
    """获取配置"""
    return ml_config

@app.put("/config")
async def update_config(config: MLConfig):
    """更新配置"""
    global ml_config
    ml_config = config
    save_config_to_redis()
    
    # 更新定时任务
    if config.auto_train_enabled:
        start_auto_train_scheduler()
    else:
        stop_auto_train_scheduler()
    
    return {"success": True}

@app.post("/predict", response_model=PredictResponse)
async def api_predict(req: PredictRequest):
    """预测接口"""
    if not ml_config.enabled:
        raise HTTPException(status_code=400, detail="ML 服务未启用")
    
    return predict(req)

@app.post("/predict/batch")
async def api_predict_batch(requests: List[PredictRequest]):
    """批量预测"""
    if not ml_config.enabled:
        raise HTTPException(status_code=400, detail="ML 服务未启用")
    
    return [predict(req) for req in requests]

@app.post("/train", response_model=TrainResponse)
async def api_train(req: TrainRequest, background_tasks: BackgroundTasks):
    """触发训练"""
    result = train_models(force=req.force)
    return TrainResponse(**result)

@app.post("/train/async")
async def api_train_async(req: TrainRequest, background_tasks: BackgroundTasks):
    """异步训练"""
    background_tasks.add_task(train_models, req.force)
    return {"success": True, "message": "训练任务已提交"}

@app.get("/train/stats")
async def get_training_stats():
    """获取训练数据统计信息 - 从 ml_training_samples 表获取"""
    conn = get_db_connection()
    stats = {
        "sources": {},
        "total": 0,
        "attack_samples": 0,
        "normal_samples": 0,
        "high_quality_samples": 0,
    }
    
    try:
        cursor = conn.cursor(dictionary=True)
        
        # 总数
        cursor.execute("SELECT COUNT(*) as cnt FROM ml_training_samples")
        result = cursor.fetchone()
        stats["total"] = result["cnt"] if result else 0
        
        # 攻击样本
        cursor.execute("SELECT COUNT(*) as cnt FROM ml_training_samples WHERE label = 'attack'")
        result = cursor.fetchone()
        stats["attack_samples"] = result["cnt"] if result else 0
        
        # 正常样本
        cursor.execute("SELECT COUNT(*) as cnt FROM ml_training_samples WHERE label = 'normal'")
        result = cursor.fetchone()
        stats["normal_samples"] = result["cnt"] if result else 0
        
        # 高质量样本
        cursor.execute("SELECT COUNT(*) as cnt FROM ml_training_samples WHERE is_high_quality = 1")
        result = cursor.fetchone()
        stats["high_quality_samples"] = result["cnt"] if result else 0
        
        # 按来源统计
        cursor.execute("""
            SELECT source_type, COUNT(*) as cnt 
            FROM ml_training_samples 
            GROUP BY source_type
        """)
        for row in cursor.fetchall():
            stats["sources"][row["source_type"]] = row["cnt"]
        
        cursor.close()
        
    except Exception as e:
        logger.error(f"获取训练数据统计失败: {e}")
        stats["error"] = str(e)
    finally:
        conn.close()
    
    return stats

# ============== Redis 配置存储 ==============
def get_redis_client():
    """获取 Redis 客户端"""
    return redis.Redis(**REDIS_CONFIG)

def save_config_to_redis():
    """保存配置到 Redis"""
    try:
        r = get_redis_client()
        r.set("ml_config", ml_config.model_dump_json())
    except Exception as e:
        logger.error(f"保存配置到 Redis 失败: {e}")

def load_config_from_redis():
    """从 Redis 加载配置"""
    global ml_config
    try:
        r = get_redis_client()
        data = r.get("ml_config")
        if data:
            ml_config = MLConfig.model_validate_json(data)
            logger.info(f"从 Redis 加载配置: enabled={ml_config.enabled}")
    except Exception as e:
        logger.error(f"从 Redis 加载配置失败: {e}")

# ============== 训练可视化 ==============
def generate_training_charts(X_test, y_test, lgb_pred, if_pred, lr_pred, final_scores, feature_names):
    """生成训练可视化图表"""
    try:
        # 确保目录存在
        CHARTS_DIR.mkdir(parents=True, exist_ok=True)
        
        # 1. ROC 曲线
        generate_roc_curve(y_test, lgb_pred, if_pred, lr_pred, final_scores)
        
        # 2. 混淆矩阵
        generate_confusion_matrix(y_test, final_scores)
        
        # 3. 特征重要性
        generate_feature_importance(feature_names)
        
        # 4. 样本分布 (t-SNE)
        generate_sample_distribution(X_test, y_test, lgb_pred)
        
        # 5. 分数分布
        generate_score_distribution(y_test, final_scores)
        
        logger.info("训练可视化图表生成完成")
        
    except Exception as e:
        logger.error(f"生成可视化图表失败: {e}")

def generate_roc_curve(y_test, lgb_pred, if_pred, lr_pred, final_scores):
    """生成 ROC 曲线"""
    try:
        fig, ax = plt.subplots(figsize=(10, 8))
        
        # LightGBM ROC
        fpr_lgb, tpr_lgb, _ = roc_curve(y_test, lgb_pred)
        auc_lgb = roc_auc_score(y_test, lgb_pred)
        ax.plot(fpr_lgb, tpr_lgb, label=f'LightGBM (AUC = {auc_lgb:.3f})', linewidth=2)
        
        # Isolation Forest ROC
        if_normalized = (if_pred - if_pred.min()) / (if_pred.max() - if_pred.min() + 1e-10)
        fpr_if, tpr_if, _ = roc_curve(y_test, if_normalized)
        auc_if = roc_auc_score(y_test, if_normalized)
        ax.plot(fpr_if, tpr_if, label=f'Isolation Forest (AUC = {auc_if:.3f})', linewidth=2)
        
        # Logistic Regression ROC
        fpr_lr, tpr_lr, _ = roc_curve(y_test, lr_pred)
        auc_lr = roc_auc_score(y_test, lr_pred)
        ax.plot(fpr_lr, tpr_lr, label=f'Logistic Regression (AUC = {auc_lr:.3f})', linewidth=2)
        
        # 融合模型 ROC
        fpr_final, tpr_final, _ = roc_curve(y_test, final_scores)
        auc_final = roc_auc_score(y_test, final_scores)
        ax.plot(fpr_final, tpr_final, label=f'Ensemble (AUC = {auc_final:.3f})', linewidth=3, color='red')
        
        # 对角线
        ax.plot([0, 1], [0, 1], 'k--', linewidth=1, label='Random')
        
        ax.set_xlabel('False Positive Rate', fontsize=12)
        ax.set_ylabel('True Positive Rate', fontsize=12)
        ax.set_title('ROC Curve - Model Performance', fontsize=14, fontweight='bold')
        ax.legend(loc='lower right', fontsize=10)
        ax.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / 'roc_curve.png', dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("ROC 曲线生成完成")
    except Exception as e:
        logger.error(f"生成 ROC 曲线失败: {e}")

def generate_confusion_matrix(y_test, final_scores):
    """生成混淆矩阵"""
    try:
        # 使用 0.5 作为阈值
        y_pred = (final_scores >= 0.5).astype(int)
        cm = confusion_matrix(y_test, y_pred)
        
        fig, ax = plt.subplots(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax,
                    xticklabels=['Normal', 'Attack'],
                    yticklabels=['Normal', 'Attack'])
        ax.set_xlabel('Predicted', fontsize=12)
        ax.set_ylabel('Actual', fontsize=12)
        ax.set_title('Confusion Matrix', fontsize=14, fontweight='bold')
        
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / 'confusion_matrix.png', dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("混淆矩阵生成完成")
    except Exception as e:
        logger.error(f"生成混淆矩阵失败: {e}")

def generate_feature_importance(feature_names):
    """生成特征重要性图"""
    global lgb_model
    try:
        if lgb_model is None:
            return
        
        importance = lgb_model.feature_importance(importance_type='gain')
        
        # 创建 DataFrame 并排序
        importance_df = pd.DataFrame({
            'feature': feature_names,
            'importance': importance
        }).sort_values('importance', ascending=True)
        
        # 只显示前 20 个
        importance_df = importance_df.tail(20)
        
        fig, ax = plt.subplots(figsize=(10, 8))
        colors = plt.cm.RdYlGn(np.linspace(0.2, 0.8, len(importance_df)))
        ax.barh(importance_df['feature'], importance_df['importance'], color=colors)
        ax.set_xlabel('Importance (Gain)', fontsize=12)
        ax.set_title('Feature Importance - Top 20', fontsize=14, fontweight='bold')
        ax.grid(True, alpha=0.3, axis='x')
        
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / 'feature_importance.png', dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("特征重要性图生成完成")
    except Exception as e:
        logger.error(f"生成特征重要性图失败: {e}")

def generate_sample_distribution(X_test, y_test, lgb_pred):
    """生成样本分布图 (t-SNE 降维)"""
    try:
        # 限制样本数量以加快计算
        max_samples = 1000
        if len(X_test) > max_samples:
            indices = np.random.choice(len(X_test), max_samples, replace=False)
            X_sample = X_test[indices]
            y_sample = y_test[indices]
            pred_sample = lgb_pred[indices]
        else:
            X_sample = X_test
            y_sample = y_test
            pred_sample = lgb_pred
        
        # t-SNE 降维
        tsne = TSNE(n_components=2, random_state=42, perplexity=min(30, len(X_sample)-1))
        X_embedded = tsne.fit_transform(X_sample)
        
        fig, axes = plt.subplots(1, 2, figsize=(14, 6))
        
        # 左图：按真实标签着色
        scatter1 = axes[0].scatter(X_embedded[:, 0], X_embedded[:, 1], 
                                   c=y_sample, cmap='RdYlGn_r', alpha=0.6, s=30)
        axes[0].set_title('Sample Distribution (True Labels)', fontsize=12, fontweight='bold')
        axes[0].set_xlabel('t-SNE Dimension 1')
        axes[0].set_ylabel('t-SNE Dimension 2')
        cbar1 = plt.colorbar(scatter1, ax=axes[0])
        cbar1.set_label('Attack (1) / Normal (0)')
        
        # 右图：按预测分数着色
        scatter2 = axes[1].scatter(X_embedded[:, 0], X_embedded[:, 1], 
                                   c=pred_sample, cmap='RdYlGn_r', alpha=0.6, s=30)
        axes[1].set_title('Sample Distribution (Predicted Scores)', fontsize=12, fontweight='bold')
        axes[1].set_xlabel('t-SNE Dimension 1')
        axes[1].set_ylabel('t-SNE Dimension 2')
        cbar2 = plt.colorbar(scatter2, ax=axes[1])
        cbar2.set_label('Risk Score')
        
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / 'sample_distribution.png', dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("样本分布图生成完成")
    except Exception as e:
        logger.error(f"生成样本分布图失败: {e}")

def generate_score_distribution(y_test, final_scores):
    """生成分数分布图"""
    try:
        fig, ax = plt.subplots(figsize=(10, 6))
        
        # 分开正常和攻击样本
        normal_scores = final_scores[y_test == 0]
        attack_scores = final_scores[y_test == 1]
        
        # 绘制直方图
        ax.hist(normal_scores, bins=50, alpha=0.6, label='Normal', color='green', density=True)
        ax.hist(attack_scores, bins=50, alpha=0.6, label='Attack', color='red', density=True)
        
        # 添加阈值线
        ax.axvline(x=0.5, color='black', linestyle='--', linewidth=2, label='Threshold (0.5)')
        
        ax.set_xlabel('Risk Score', fontsize=12)
        ax.set_ylabel('Density', fontsize=12)
        ax.set_title('Score Distribution by Class', fontsize=14, fontweight='bold')
        ax.legend(fontsize=10)
        ax.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / 'score_distribution.png', dpi=150, bbox_inches='tight')
        plt.close()
        logger.info("分数分布图生成完成")
    except Exception as e:
        logger.error(f"生成分数分布图失败: {e}")

# ============== 图表 API ==============
@app.get("/charts/{chart_name}")
async def get_chart(chart_name: str):
    """获取训练图表"""
    valid_charts = ['roc_curve', 'confusion_matrix', 'feature_importance', 'sample_distribution', 'score_distribution']
    
    if chart_name not in valid_charts:
        raise HTTPException(status_code=404, detail=f"图表不存在，可用图表: {valid_charts}")
    
    chart_path = CHARTS_DIR / f"{chart_name}.png"
    if not chart_path.exists():
        raise HTTPException(status_code=404, detail="图表尚未生成，请先训练模型")
    
    with open(chart_path, "rb") as f:
        return Response(content=f.read(), media_type="image/png")

@app.get("/charts")
async def list_charts():
    """列出所有可用图表"""
    charts = []
    chart_names = ['roc_curve', 'confusion_matrix', 'feature_importance', 'sample_distribution', 'score_distribution']
    
    for name in chart_names:
        chart_path = CHARTS_DIR / f"{name}.png"
        charts.append({
            "name": name,
            "available": chart_path.exists(),
            "url": f"/charts/{name}" if chart_path.exists() else None,
            "description": {
                'roc_curve': 'ROC 曲线 - 模型性能评估',
                'confusion_matrix': '混淆矩阵 - 分类准确性',
                'feature_importance': '特征重要性 - 关键特征分析',
                'sample_distribution': '样本分布 - t-SNE 降维可视化',
                'score_distribution': '分数分布 - 正常/攻击样本分数对比'
            }.get(name, name)
        })
    
    return {"charts": charts}

# ============== 模型评分 ==============
class ModelEvaluationRequest(BaseModel):
    """模型评分请求"""
    low_score_count: int = 10   # 低分样本数量
    high_score_count: int = 10  # 高分样本数量
    score_threshold: float = 50.0  # 分数阈值

class EvaluationSample(BaseModel):
    """评分样本"""
    id: int
    ray_id: str
    source_ip: str
    method: str
    path: str
    query_string: Optional[str] = ""
    ml_score: float
    ml_decision: str
    ai_score: Optional[float] = None
    ai_should_block: Optional[bool] = None
    ai_attack_type: Optional[str] = None
    ai_reason: Optional[str] = None
    agreement: Optional[bool] = None  # ML 和 AI 是否一致

class ModelEvaluationResult(BaseModel):
    """模型评分结果"""
    total_samples: int
    low_score_samples: List[EvaluationSample]
    high_score_samples: List[EvaluationSample]
    metrics: Dict[str, Any]
    evaluation_time: str

@app.get("/evaluate/samples")
async def get_evaluation_samples(
    low_count: int = 10,
    high_count: int = 10,
    threshold: float = 50.0
):
    """
    获取待评分的样本
    从 ml_detection_logs 表随机抽取未被 AI 研判过的样本
    """
    conn = get_db_connection()
    
    try:
        cursor = conn.cursor(dictionary=True)
        
        # 获取低分样本 (risk_score < threshold)
        low_query = """
        SELECT id, ray_id, source_ip, source_country, method, path, query_string,
               request_headers, request_body, risk_score, lgb_score, if_score, lr_score, decision
        FROM ml_detection_logs
        WHERE ai_review_status = '' OR ai_review_status IS NULL
          AND risk_score < %s
          AND risk_score > 0
        ORDER BY RAND()
        LIMIT %s
        """
        cursor.execute(low_query, (threshold, low_count))
        low_samples = cursor.fetchall()
        
        # 获取高分样本 (risk_score >= threshold)
        high_query = """
        SELECT id, ray_id, source_ip, source_country, method, path, query_string,
               request_headers, request_body, risk_score, lgb_score, if_score, lr_score, decision
        FROM ml_detection_logs
        WHERE ai_review_status = '' OR ai_review_status IS NULL
          AND risk_score >= %s
        ORDER BY RAND()
        LIMIT %s
        """
        cursor.execute(high_query, (threshold, high_count))
        high_samples = cursor.fetchall()
        
        cursor.close()
        
        # 转换为响应格式
        def format_sample(row):
            return {
                "id": row["id"],
                "ray_id": row["ray_id"] or "",
                "source_ip": row["source_ip"] or "",
                "source_country": row.get("source_country", ""),
                "method": row["method"] or "GET",
                "path": row["path"] or "/",
                "query_string": row["query_string"] or "",
                "request_headers": row.get("request_headers", "{}"),
                "request_body": row.get("request_body", ""),
                "ml_score": round(row["risk_score"], 2),
                "lgb_score": round(row.get("lgb_score", 0), 2),
                "if_score": round(row.get("if_score", 0), 2),
                "lr_score": round(row.get("lr_score", 0), 2),
                "ml_decision": row["decision"] or "allow",
            }
        
        return {
            "low_score_samples": [format_sample(s) for s in low_samples],
            "high_score_samples": [format_sample(s) for s in high_samples],
            "threshold": threshold,
            "total_available": {
                "low": len(low_samples),
                "high": len(high_samples)
            }
        }
        
    except Exception as e:
        logger.error(f"获取评分样本失败: {e}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.post("/evaluate/calculate")
async def calculate_evaluation_metrics(results: List[Dict[str, Any]]):
    """
    计算评分指标
    接收 AI 研判结果，计算 ML 和 AI 的一致性指标
    """
    if not results:
        return {"error": "没有评分结果"}
    
    # 统计指标
    total = len(results)
    agreements = 0
    ml_attack_ai_attack = 0  # ML 认为攻击，AI 也认为攻击 (True Positive)
    ml_attack_ai_normal = 0  # ML 认为攻击，AI 认为正常 (False Positive)
    ml_normal_ai_attack = 0  # ML 认为正常，AI 认为攻击 (False Negative - 漏检)
    ml_normal_ai_normal = 0  # ML 认为正常，AI 也认为正常 (True Negative)
    
    low_score_details = []
    high_score_details = []
    
    for r in results:
        ml_score = r.get("ml_score", 0)
        ml_is_attack = ml_score >= 50  # ML 认为是攻击
        ai_should_block = r.get("ai_should_block", False)
        
        # 判断一致性
        agreement = ml_is_attack == ai_should_block
        if agreement:
            agreements += 1
        
        # 分类统计
        if ml_is_attack and ai_should_block:
            ml_attack_ai_attack += 1
        elif ml_is_attack and not ai_should_block:
            ml_attack_ai_normal += 1
        elif not ml_is_attack and ai_should_block:
            ml_normal_ai_attack += 1
        else:
            ml_normal_ai_normal += 1
        
        # 记录详情
        detail = {
            "id": r.get("id"),
            "ml_score": ml_score,
            "ai_score": r.get("ai_score", 0),
            "ml_decision": "attack" if ml_is_attack else "normal",
            "ai_decision": "attack" if ai_should_block else "normal",
            "agreement": agreement,
            "ai_reason": r.get("ai_reason", "")[:100]
        }
        
        if ml_score < 50:
            low_score_details.append(detail)
        else:
            high_score_details.append(detail)
    
    # 计算指标
    accuracy = agreements / total if total > 0 else 0
    
    # 以 AI 为真实标签计算 ML 的精确率和召回率
    # Precision = TP / (TP + FP)
    precision = ml_attack_ai_attack / (ml_attack_ai_attack + ml_attack_ai_normal) if (ml_attack_ai_attack + ml_attack_ai_normal) > 0 else 0
    # Recall = TP / (TP + FN)
    recall = ml_attack_ai_attack / (ml_attack_ai_attack + ml_normal_ai_attack) if (ml_attack_ai_attack + ml_normal_ai_attack) > 0 else 0
    # F1 Score
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    
    return {
        "total_samples": total,
        "metrics": {
            "accuracy": round(accuracy * 100, 2),  # ML 与 AI 一致率
            "precision": round(precision * 100, 2),  # ML 精确率（以 AI 为准）
            "recall": round(recall * 100, 2),  # ML 召回率（以 AI 为准）
            "f1_score": round(f1 * 100, 2),
            "confusion_matrix": {
                "ml_attack_ai_attack": ml_attack_ai_attack,  # 真阳性
                "ml_attack_ai_normal": ml_attack_ai_normal,  # 假阳性（误报）
                "ml_normal_ai_attack": ml_normal_ai_attack,  # 假阴性（漏检）
                "ml_normal_ai_normal": ml_normal_ai_normal,  # 真阴性
            }
        },
        "low_score_details": low_score_details,
        "high_score_details": high_score_details,
        "summary": {
            "false_positives": ml_attack_ai_normal,  # 误报数
            "false_negatives": ml_normal_ai_attack,  # 漏检数
            "agreement_rate": f"{round(accuracy * 100, 1)}%"
        }
    }


# ============== 定时训练 ==============
def check_and_train_if_needed():
    """检查是否需要训练，如果上次训练时间超过间隔则立即训练"""
    global last_trained_at
    
    if last_trained_at is None:
        logger.info("[自动训练] 没有上次训练记录，立即触发训练")
        train_models(force=False)
        return
    
    hours_since_last_train = (datetime.now() - last_trained_at).total_seconds() / 3600
    if hours_since_last_train >= ml_config.train_interval_hours:
        logger.info(f"[自动训练] 距上次训练已过 {hours_since_last_train:.1f} 小时，超过间隔 {ml_config.train_interval_hours} 小时，立即触发训练")
        train_models(force=False)
    else:
        logger.info(f"[自动训练] 距上次训练 {hours_since_last_train:.1f} 小时，未到间隔时间")

def start_auto_train_scheduler():
    """启动自动训练调度"""
    global scheduler
    
    # 移除旧任务
    try:
        scheduler.remove_job("auto_train")
    except:
        pass
    
    # 添加新任务
    scheduler.add_job(
        train_models,
        'interval',
        hours=ml_config.train_interval_hours,
        id="auto_train",
        kwargs={"force": False}
    )
    
    if not scheduler.running:
        scheduler.start()
    
    logger.info(f"自动训练已启动，间隔: {ml_config.train_interval_hours} 小时")
    
    # 启动时检查是否需要立即训练（在后台线程执行，避免阻塞启动）
    import threading
    threading.Thread(target=check_and_train_if_needed, daemon=True).start()

def stop_auto_train_scheduler():
    """停止自动训练调度"""
    try:
        scheduler.remove_job("auto_train")
        logger.info("自动训练已停止")
    except:
        pass

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
