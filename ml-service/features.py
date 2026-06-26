"""
AegisWAF ML Service - 特征提取
"""

import math
import re
from typing import Dict, List, Set, Optional
from urllib.parse import urlparse
import numpy as np
from models import PredictRequest


# ============== Referer-IP 合理性检测 ==============
class RefererIPAnalyzer:
    """
    Referer 与 IP 地理位置合理性分析器
    
    核心思路：
    1. 识别 Referer 来源（搜索引擎、社交媒体、特定网站）
    2. 根据来源判断预期的访问者地理位置
    3. 与实际 IP 地理位置对比，计算合理性分数
    """
    
    # 搜索引擎与其主要用户地区的映射
    # 格式: domain_pattern -> (name, expected_countries, weight)
    # weight: 该来源的可信度权重，用于计算最终分数
    SEARCH_ENGINE_GEO_MAP = {
        # 俄罗斯搜索引擎
        "yandex": ("Yandex", {"RU", "BY", "KZ", "UA", "UZ", "KG", "TJ", "AM", "AZ", "GE", "MD"}, 0.9),
        # 中国搜索引擎
        "baidu": ("Baidu", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.85),
        "sogou": ("Sogou", {"CN", "HK", "MO", "TW"}, 0.9),
        "360": ("360搜索", {"CN"}, 0.9),
        "so.com": ("360搜索", {"CN"}, 0.9),
        "sm.cn": ("神马搜索", {"CN"}, 0.9),
        # 韩国搜索引擎
        "naver": ("Naver", {"KR"}, 0.9),
        "daum": ("Daum", {"KR"}, 0.9),
        # 日本搜索引擎
        "yahoo.co.jp": ("Yahoo Japan", {"JP"}, 0.85),
        # 捷克搜索引擎
        "seznam": ("Seznam", {"CZ", "SK"}, 0.9),
        # 全球搜索引擎（地区限制较松）
        "google": ("Google", None, 0.3),  # None 表示全球，不做地区限制
        "bing": ("Bing", None, 0.3),
        "duckduckgo": ("DuckDuckGo", None, 0.2),
        "yahoo": ("Yahoo", None, 0.3),
        "ecosia": ("Ecosia", None, 0.2),
    }
    
    # 社交媒体与其主要用户地区的映射
    SOCIAL_MEDIA_GEO_MAP = {
        # 俄罗斯社交媒体
        "vk.com": ("VKontakte", {"RU", "BY", "KZ", "UA", "UZ"}, 0.85),
        "ok.ru": ("Odnoklassniki", {"RU", "BY", "KZ", "UA"}, 0.9),
        "mail.ru": ("Mail.ru", {"RU", "BY", "KZ", "UA"}, 0.85),
        # 中国社交媒体
        "weibo": ("微博", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.85),
        "zhihu": ("知乎", {"CN", "HK", "MO", "TW"}, 0.9),
        "douban": ("豆瓣", {"CN"}, 0.9),
        "bilibili": ("哔哩哔哩", {"CN", "HK", "MO", "TW", "JP"}, 0.8),
        "xiaohongshu": ("小红书", {"CN", "HK", "MO", "TW"}, 0.9),
        "tieba.baidu": ("百度贴吧", {"CN"}, 0.9),
        "qq.com": ("QQ", {"CN", "HK", "MO", "TW"}, 0.85),
        "wechat": ("微信", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.8),
        "weixin": ("微信", {"CN", "HK", "MO", "TW", "SG", "MY"}, 0.8),
        # 日本社交媒体
        "line.me": ("LINE", {"JP", "TW", "TH", "ID"}, 0.8),
        "ameblo": ("Ameba", {"JP"}, 0.9),
        "mixi": ("mixi", {"JP"}, 0.95),
        # 韩国社交媒体
        "kakao": ("Kakao", {"KR"}, 0.9),
        # 全球社交媒体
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
    
    # 地区性网站/论坛
    REGIONAL_SITES_GEO_MAP = {
        # 俄罗斯
        "habr.com": ("Habr", {"RU", "BY", "KZ", "UA"}, 0.85),
        "pikabu.ru": ("Pikabu", {"RU"}, 0.9),
        "livejournal.com": ("LiveJournal", {"RU", "BY", "UA"}, 0.7),
        # 中国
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
        # 日本
        "qiita.com": ("Qiita", {"JP"}, 0.9),
        "zenn.dev": ("Zenn", {"JP"}, 0.9),
        "rakuten.co.jp": ("乐天", {"JP"}, 0.95),
        "yahoo.co.jp": ("Yahoo Japan", {"JP"}, 0.9),
        # 韩国
        "tistory.com": ("Tistory", {"KR"}, 0.9),
        "velog.io": ("Velog", {"KR"}, 0.85),
        # 德国
        "heise.de": ("Heise", {"DE", "AT", "CH"}, 0.85),
        # 法国
        "developpez.com": ("Developpez", {"FR", "BE", "CH", "CA"}, 0.8),
    }
    
    # 被封锁/受限国家列表（这些国家的用户不太可能使用某些服务）
    SANCTIONED_COUNTRIES = {"RU", "BY", "IR", "KP", "SY", "CU"}
    
    @classmethod
    def parse_referer(cls, referer: str) -> Optional[Dict]:
        """
        解析 Referer，返回来源信息
        
        Returns:
            {
                "domain": "yandex.ru",
                "source_name": "Yandex",
                "source_type": "search_engine" | "social_media" | "regional_site" | "unknown",
                "expected_countries": {"RU", "BY", ...} or None,
                "geo_weight": 0.9
            }
        """
        if not referer:
            return None
        
        try:
            parsed = urlparse(referer)
            domain = parsed.netloc.lower()
            if not domain:
                return None
            
            # 移除 www. 前缀
            if domain.startswith("www."):
                domain = domain[4:]
            
            # 检查搜索引擎
            for pattern, (name, countries, weight) in cls.SEARCH_ENGINE_GEO_MAP.items():
                if pattern in domain:
                    return {
                        "domain": domain,
                        "source_name": name,
                        "source_type": "search_engine",
                        "expected_countries": countries,
                        "geo_weight": weight
                    }
            
            # 检查社交媒体
            for pattern, (name, countries, weight) in cls.SOCIAL_MEDIA_GEO_MAP.items():
                if pattern in domain:
                    return {
                        "domain": domain,
                        "source_name": name,
                        "source_type": "social_media",
                        "expected_countries": countries,
                        "geo_weight": weight
                    }
            
            # 检查地区性网站
            for pattern, (name, countries, weight) in cls.REGIONAL_SITES_GEO_MAP.items():
                if pattern in domain:
                    return {
                        "domain": domain,
                        "source_name": name,
                        "source_type": "regional_site",
                        "expected_countries": countries,
                        "geo_weight": weight
                    }
            
            # 未知来源
            return {
                "domain": domain,
                "source_name": "Unknown",
                "source_type": "unknown",
                "expected_countries": None,
                "geo_weight": 0.0
            }
            
        except Exception:
            return None
    
    @classmethod
    def calculate_referer_ip_mismatch_score(cls, referer: str, ip_country: str) -> Dict[str, float]:
        """
        计算 Referer 与 IP 地理位置的不匹配分数
        
        Args:
            referer: HTTP Referer 头
            ip_country: IP 所属国家代码（ISO 2字母）
        
        Returns:
            {
                "referer_ip_mismatch": 0.0-1.0,  # 不匹配程度，越高越可疑
                "referer_geo_weight": 0.0-1.0,   # 该 Referer 的地理限制权重
                "referer_is_regional": 0.0/1.0,  # 是否为地区性来源
                "referer_from_sanctioned": 0.0/1.0,  # 来源是否为受限地区服务
                "ip_in_sanctioned": 0.0/1.0,     # IP 是否在受限地区
            }
        """
        result = {
            "referer_ip_mismatch": 0.0,
            "referer_geo_weight": 0.0,
            "referer_is_regional": 0.0,
            "referer_from_sanctioned": 0.0,
            "ip_in_sanctioned": 0.0,
        }
        
        # 检查 IP 是否在受限地区
        if ip_country and ip_country.upper() in cls.SANCTIONED_COUNTRIES:
            result["ip_in_sanctioned"] = 1.0
        
        # 解析 Referer
        referer_info = cls.parse_referer(referer)
        if not referer_info:
            return result
        
        result["referer_geo_weight"] = referer_info["geo_weight"]
        
        # 检查是否为地区性来源
        if referer_info["expected_countries"] is not None:
            result["referer_is_regional"] = 1.0
            
            # 检查来源是否为受限地区服务
            if referer_info["expected_countries"] & cls.SANCTIONED_COUNTRIES:
                result["referer_from_sanctioned"] = 1.0
        
        # 计算不匹配分数
        if referer_info["expected_countries"] is not None and ip_country:
            ip_country_upper = ip_country.upper()
            
            if ip_country_upper not in referer_info["expected_countries"]:
                # IP 不在预期地区，计算不匹配分数
                # 分数 = 地理权重（来源的地区限制强度）
                result["referer_ip_mismatch"] = referer_info["geo_weight"]
        
        return result


# ============== User-Agent 合理性检测 ==============
class UserAgentAnalyzer:
    """
    User-Agent 与 IP 地理位置合理性分析器
    
    核心思路：
    1. 解析 User-Agent 中的浏览器语言、时区信息
    2. 根据 IP 地理位置判断预期的语言和时区
    3. 检测 User-Agent 的真实性（是否为伪造）
    4. 检测凌晨访问时间的异常
    """
    
    # 国家代码 -> 主要语言代码映射
    COUNTRY_LANGUAGE_MAP = {
        # 东亚
        "CN": {"zh", "zh-cn", "zh-hans"},
        "TW": {"zh", "zh-tw", "zh-hant"},
        "HK": {"zh", "zh-hk", "zh-hant", "en"},
        "MO": {"zh", "zh-mo", "pt"},
        "JP": {"ja"},
        "KR": {"ko"},
        # 东南亚
        "SG": {"en", "zh", "ms", "ta"},
        "MY": {"ms", "en", "zh"},
        "TH": {"th"},
        "VN": {"vi"},
        "ID": {"id"},
        "PH": {"en", "tl", "fil"},
        # 俄罗斯及独联体
        "RU": {"ru"},
        "BY": {"ru", "be"},
        "UA": {"uk", "ru"},
        "KZ": {"kk", "ru"},
        "UZ": {"uz", "ru"},
        # 欧洲
        "DE": {"de"},
        "FR": {"fr"},
        "ES": {"es"},
        "IT": {"it"},
        "PT": {"pt"},
        "NL": {"nl"},
        "PL": {"pl"},
        "CZ": {"cs"},
        "SK": {"sk"},
        "AT": {"de"},
        "CH": {"de", "fr", "it"},
        "BE": {"nl", "fr", "de"},
        "SE": {"sv"},
        "NO": {"no", "nb", "nn"},
        "DK": {"da"},
        "FI": {"fi", "sv"},
        "GR": {"el"},
        "TR": {"tr"},
        "RO": {"ro"},
        "HU": {"hu"},
        "BG": {"bg"},
        # 英语国家
        "US": {"en"},
        "GB": {"en"},
        "CA": {"en", "fr"},
        "AU": {"en"},
        "NZ": {"en"},
        "IE": {"en", "ga"},
        # 中东
        "SA": {"ar"},
        "AE": {"ar", "en"},
        "IL": {"he", "ar"},
        "IR": {"fa"},
        # 南美
        "BR": {"pt"},
        "AR": {"es"},
        "MX": {"es"},
        "CO": {"es"},
        "CL": {"es"},
        # 非洲
        "ZA": {"en", "af", "zu"},
        "EG": {"ar"},
        "NG": {"en"},
        # 南亚
        "IN": {"hi", "en", "bn", "te", "mr", "ta"},
        "PK": {"ur", "en"},
        "BD": {"bn"},
    }
    
    # 国家代码 -> UTC 时区偏移范围 (min_offset, max_offset) 小时
    COUNTRY_TIMEZONE_MAP = {
        # 东亚
        "CN": (8, 8),      # UTC+8
        "TW": (8, 8),
        "HK": (8, 8),
        "MO": (8, 8),
        "JP": (9, 9),      # UTC+9
        "KR": (9, 9),
        # 东南亚
        "SG": (8, 8),
        "MY": (8, 8),
        "TH": (7, 7),
        "VN": (7, 7),
        "ID": (7, 9),      # 跨多个时区
        "PH": (8, 8),
        # 俄罗斯（跨多个时区）
        "RU": (2, 12),
        "BY": (3, 3),
        "UA": (2, 3),
        "KZ": (5, 6),
        # 欧洲（大部分 UTC+0 到 UTC+3）
        "DE": (1, 2),
        "FR": (1, 2),
        "ES": (1, 2),
        "IT": (1, 2),
        "PT": (0, 1),
        "NL": (1, 2),
        "PL": (1, 2),
        "CZ": (1, 2),
        "SK": (1, 2),
        "AT": (1, 2),
        "CH": (1, 2),
        "BE": (1, 2),
        "SE": (1, 2),
        "NO": (1, 2),
        "DK": (1, 2),
        "FI": (2, 3),
        "GR": (2, 3),
        "TR": (3, 3),
        "RO": (2, 3),
        "HU": (1, 2),
        "BG": (2, 3),
        "GB": (0, 1),
        "IE": (0, 1),
        # 美洲
        "US": (-10, -5),   # 夏威夷到东部
        "CA": (-8, -4),
        "MX": (-8, -6),
        "BR": (-5, -3),
        "AR": (-3, -3),
        # 大洋洲
        "AU": (8, 11),
        "NZ": (12, 13),
        # 中东
        "SA": (3, 3),
        "AE": (4, 4),
        "IL": (2, 3),
        "IR": (3.5, 4.5),
        # 南亚
        "IN": (5.5, 5.5),
        "PK": (5, 5),
        "BD": (6, 6),
    }
    
    # 已知的爬虫/机器人 User-Agent 特征
    BOT_PATTERNS = [
        r"bot", r"crawler", r"spider", r"scraper", r"curl", r"wget", r"python",
        r"java", r"perl", r"ruby", r"php", r"go-http", r"axios", r"node-fetch",
        r"headless", r"phantom", r"selenium", r"puppeteer", r"playwright",
        r"httpclient", r"okhttp", r"apache-http", r"libwww", r"lwp",
    ]
    
    # 常见浏览器版本范围（用于检测过时或伪造的 UA）
    # 格式: browser_name -> (min_version, max_version)
    BROWSER_VERSION_RANGES = {
        "chrome": (90, 130),    # Chrome 90-130 是合理范围
        "firefox": (90, 130),
        "safari": (14, 18),
        "edge": (90, 130),
        "opera": (80, 115),
    }
    
    @classmethod
    def parse_user_agent(cls, ua: str) -> Dict:
        """
        解析 User-Agent，提取浏览器、版本、操作系统、语言等信息
        """
        result = {
            "browser": None,
            "browser_version": None,
            "os": None,
            "is_mobile": False,
            "is_bot": False,
            "languages": [],
            "timezone_offset": None,
        }
        
        if not ua:
            return result
        
        ua_lower = ua.lower()
        
        # 检测是否为机器人
        for pattern in cls.BOT_PATTERNS:
            if re.search(pattern, ua_lower):
                result["is_bot"] = True
                break
        
        # 检测移动设备
        mobile_patterns = ["mobile", "android", "iphone", "ipad", "ipod", "windows phone"]
        result["is_mobile"] = any(p in ua_lower for p in mobile_patterns)
        
        # 解析浏览器和版本
        browser_patterns = [
            (r"chrome/(\d+)", "chrome"),
            (r"firefox/(\d+)", "firefox"),
            (r"safari/(\d+)", "safari"),
            (r"edg/(\d+)", "edge"),
            (r"edge/(\d+)", "edge"),
            (r"opr/(\d+)", "opera"),
            (r"opera/(\d+)", "opera"),
        ]
        
        for pattern, browser in browser_patterns:
            match = re.search(pattern, ua_lower)
            if match:
                result["browser"] = browser
                try:
                    result["browser_version"] = int(match.group(1))
                except:
                    pass
                break
        
        # 解析操作系统
        if "windows" in ua_lower:
            result["os"] = "windows"
        elif "mac os" in ua_lower or "macintosh" in ua_lower:
            result["os"] = "macos"
        elif "linux" in ua_lower:
            result["os"] = "linux"
        elif "android" in ua_lower:
            result["os"] = "android"
        elif "iphone" in ua_lower or "ipad" in ua_lower:
            result["os"] = "ios"
        
        return result
    
    @classmethod
    def parse_accept_language(cls, accept_lang: str) -> List[str]:
        """
        解析 Accept-Language 头，返回语言代码列表
        例如: "zh-CN,zh;q=0.9,en;q=0.8" -> ["zh-cn", "zh", "en"]
        """
        if not accept_lang:
            return []
        
        languages = []
        parts = accept_lang.split(",")
        for part in parts:
            # 移除质量因子
            lang = part.split(";")[0].strip().lower()
            if lang:
                languages.append(lang)
        
        return languages
    
    @classmethod
    def check_language_ip_consistency(cls, languages: List[str], ip_country: str) -> float:
        """
        检查语言与 IP 地区的一致性
        
        Returns:
            0.0 - 完全一致
            0.5 - 部分一致（有一些匹配）
            1.0 - 完全不一致
        """
        if not languages or not ip_country:
            return 0.0  # 无法判断，默认一致
        
        ip_country_upper = ip_country.upper()
        expected_langs = cls.COUNTRY_LANGUAGE_MAP.get(ip_country_upper, set())
        
        if not expected_langs:
            return 0.0  # 未知国家，无法判断
        
        # 检查用户语言是否与预期语言有交集
        user_lang_set = set()
        for lang in languages:
            # 处理语言代码，如 "zh-CN" -> "zh-cn", "zh"
            user_lang_set.add(lang)
            if "-" in lang:
                user_lang_set.add(lang.split("-")[0])
        
        # 计算交集
        intersection = user_lang_set & expected_langs
        
        if intersection:
            return 0.0  # 有匹配，一致
        else:
            return 1.0  # 完全不匹配
    
    @classmethod
    def check_browser_version_validity(cls, browser: str, version: int) -> float:
        """
        检查浏览器版本是否在合理范围内
        
        Returns:
            0.0 - 版本合理
            0.5 - 版本略旧但可接受
            1.0 - 版本异常（过旧或过新，可能伪造）
        """
        if not browser or not version:
            return 0.0
        
        version_range = cls.BROWSER_VERSION_RANGES.get(browser)
        if not version_range:
            return 0.0
        
        min_ver, max_ver = version_range
        
        if min_ver <= version <= max_ver:
            return 0.0  # 正常范围
        elif version < min_ver - 20:
            return 1.0  # 版本过旧，可能是伪造或非常老的设备
        elif version > max_ver + 10:
            return 1.0  # 版本过新，可能是伪造
        else:
            return 0.5  # 略微异常
    
    @classmethod
    def check_timezone_ip_consistency(cls, timezone_offset: float, ip_country: str) -> float:
        """
        检查时区与 IP 地区的一致性
        
        Args:
            timezone_offset: 时区偏移（小时），如 +8 表示 UTC+8
            ip_country: IP 所属国家代码
        
        Returns:
            0.0 - 一致
            0.5 - 略有偏差（可能是夏令时）
            1.0 - 完全不一致
        """
        if timezone_offset is None or not ip_country:
            return 0.0
        
        ip_country_upper = ip_country.upper()
        expected_range = cls.COUNTRY_TIMEZONE_MAP.get(ip_country_upper)
        
        if not expected_range:
            return 0.0  # 未知国家
        
        min_tz, max_tz = expected_range
        
        # 考虑夏令时，允许 ±1 小时的偏差
        if min_tz - 1 <= timezone_offset <= max_tz + 1:
            return 0.0  # 一致
        elif min_tz - 2 <= timezone_offset <= max_tz + 2:
            return 0.5  # 略有偏差
        else:
            return 1.0  # 完全不一致
    
    @classmethod
    def check_late_night_access(cls, hour: int, ip_country: str) -> float:
        """
        检查是否为凌晨访问（当地时间 1:00-5:00）
        
        Args:
            hour: 请求时间的小时（UTC）
            ip_country: IP 所属国家代码
        
        Returns:
            0.0 - 正常时间
            0.5 - 深夜但不是最可疑时段
            1.0 - 凌晨 1-5 点，最可疑时段
        """
        if hour is None or not ip_country:
            return 0.0
        
        ip_country_upper = ip_country.upper()
        tz_range = cls.COUNTRY_TIMEZONE_MAP.get(ip_country_upper)
        
        if not tz_range:
            return 0.0
        
        # 使用时区范围的中间值
        avg_tz = (tz_range[0] + tz_range[1]) / 2
        
        # 计算当地时间
        local_hour = (hour + avg_tz) % 24
        
        # 凌晨 1-5 点最可疑
        if 1 <= local_hour <= 5:
            return 1.0
        # 深夜 0-1 点或 5-6 点次可疑
        elif local_hour < 1 or (5 < local_hour <= 6):
            return 0.5
        else:
            return 0.0
    
    @classmethod
    def analyze(cls, ua: str, accept_language: str, ip_country: str, 
                request_hour_utc: int = None, timezone_offset: float = None) -> Dict[str, float]:
        """
        综合分析 User-Agent 与 IP 的合理性
        
        Returns:
            {
                "ua_is_bot": 0.0/1.0,
                "ua_language_mismatch": 0.0-1.0,
                "ua_timezone_mismatch": 0.0-1.0,
                "ua_version_anomaly": 0.0-1.0,
                "ua_late_night_access": 0.0-1.0,
                "ua_is_mobile": 0.0/1.0,
                "ua_ip_risk_score": 0.0-1.0,  # 综合风险分
            }
        """
        result = {
            "ua_is_bot": 0.0,
            "ua_language_mismatch": 0.0,
            "ua_timezone_mismatch": 0.0,
            "ua_version_anomaly": 0.0,
            "ua_late_night_access": 0.0,
            "ua_is_mobile": 0.0,
            "ua_ip_risk_score": 0.0,
        }
        
        # 解析 User-Agent
        ua_info = cls.parse_user_agent(ua)
        
        # 机器人检测
        result["ua_is_bot"] = 1.0 if ua_info["is_bot"] else 0.0
        result["ua_is_mobile"] = 1.0 if ua_info["is_mobile"] else 0.0
        
        # 浏览器版本检测
        if ua_info["browser"] and ua_info["browser_version"]:
            result["ua_version_anomaly"] = cls.check_browser_version_validity(
                ua_info["browser"], ua_info["browser_version"]
            )
        
        # 语言一致性检测
        languages = cls.parse_accept_language(accept_language)
        result["ua_language_mismatch"] = cls.check_language_ip_consistency(languages, ip_country)
        
        # 时区一致性检测
        if timezone_offset is not None:
            result["ua_timezone_mismatch"] = cls.check_timezone_ip_consistency(
                timezone_offset, ip_country
            )
        
        # 凌晨访问检测
        if request_hour_utc is not None:
            result["ua_late_night_access"] = cls.check_late_night_access(
                request_hour_utc, ip_country
            )
        
        # 计算综合风险分
        # 权重：机器人(0.3) + 语言不匹配(0.25) + 时区不匹配(0.2) + 版本异常(0.15) + 凌晨访问(0.1)
        result["ua_ip_risk_score"] = (
            result["ua_is_bot"] * 0.3 +
            result["ua_language_mismatch"] * 0.25 +
            result["ua_timezone_mismatch"] * 0.2 +
            result["ua_version_anomaly"] * 0.15 +
            result["ua_late_night_access"] * 0.1
        )
        
        return result


class FeatureExtractor:
    """特征提取器"""
    
    SPECIAL_CHARS = set("'\"<>(){}[]|&;\\!@#%^*=~")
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
        # 如果来自地区性来源但 IP 不匹配，且 IP 在受限地区，风险更高
        features["referer_ip_risk_combo"] = (
            features["referer_ip_mismatch"] * 0.6 +
            features["referer_from_sanctioned"] * features["ip_in_sanctioned"] * 0.4
        )
        
        return features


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
