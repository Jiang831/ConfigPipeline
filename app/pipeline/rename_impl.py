# -*- coding: utf-8 -*-
import re
import sys
import json
import time
import socket
import ipaddress
import urllib.request
import urllib.parse
import urllib.error


# =========================================================
# Quicker 输入变量
# =========================================================

NODES_RAW = r""""""

# 本地整理相关
ENABLE_RENAME_RAW = r""""""
ENABLE_REGION_RECOGNITION_RAW = r""""""
ENABLE_SERVER_ASSIST_RAW = r""""""
NAME_TEMPLATE_RAW = r""""""
KEEP_PROTOCOL_TAG_RAW = r""""""
DEDUP_MODE_RAW = r""""""
COPY_TO_CLIPBOARD_RAW = r""""""
DEBUG_MODE_RAW = r""""""

# 外部归属增强相关
ENABLE_EXTERNAL_LOOKUP_RAW = r""""""
EXTERNAL_LOOKUP_MODE_RAW = r""""""  # 关闭 / IP归属地
ONLY_LOOKUP_UNKNOWN_RAW = r""""""
ALLOW_OVERRIDE_LOCAL_REGION_RAW = r""""""
LOOKUP_TIMEOUT_RAW = r""""""
MAX_LOOKUP_COUNT_RAW = r""""""


# =========================================================
# 默认值
# =========================================================

DEFAULT_ENABLE_RENAME = True
DEFAULT_ENABLE_REGION_RECOGNITION = True
DEFAULT_ENABLE_SERVER_ASSIST = True
DEFAULT_NAME_TEMPLATE = "地区优先"
DEFAULT_KEEP_PROTOCOL_TAG = True
DEFAULT_DEDUP_MODE = "自动追加序号"
DEFAULT_COPY_TO_CLIPBOARD = True
DEFAULT_DEBUG_MODE = False

DEFAULT_ENABLE_EXTERNAL_LOOKUP = False
DEFAULT_EXTERNAL_LOOKUP_MODE = "IP归属地"
DEFAULT_ONLY_LOOKUP_UNKNOWN = True
DEFAULT_ALLOW_OVERRIDE_LOCAL_REGION = False
DEFAULT_LOOKUP_TIMEOUT = 5
DEFAULT_MAX_LOOKUP_COUNT = 20


# =========================================================
# 通用工具
# =========================================================

def parse_bool(value, default=False):
    s = str(value or "").strip().lower()
    if s == "":
        return default
    return s in {"1", "true", "yes", "y", "on", "开", "是", "启用", "开启"}

def parse_int(value, default=0, min_value=None, max_value=None):
    try:
        n = int(str(value or "").strip())
    except Exception:
        n = default
    if min_value is not None and n < min_value:
        n = min_value
    if max_value is not None and n > max_value:
        n = max_value
    return n

def normalize_text(s):
    return (s or "").replace("\r\n", "\n").replace("\r", "\n")

def has_meaningful_text(s):
    return bool(re.sub(r"\s+", "", s or ""))

def safe_strip_quotes(s):
    if s is None:
        return ""
    s = s.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s

def debug_print(enabled, msg):
    if enabled:
        print(msg, file=sys.stderr)

def fullwidth_bar(text):
    return (text or "").replace("|", "｜")

def compact_spaces(text):
    return re.sub(r"\s+", " ", (text or "")).strip()

def sanitize_name_output(text):
    text = fullwidth_bar(compact_spaces(text))
    text = re.sub(r"[\\/]+", "-", text)
    text = re.sub(r"\s*｜\s*", "｜", text)
    text = re.sub(r"[ ]{2,}", " ", text)
    return text.strip(" ｜-")

def norm_protocol(tp):
    s = (tp or "").strip().lower()
    mapping = {
        "ss": "SS",
        "ssr": "SSR",
        "vmess": "VMess",
        "vless": "VLESS",
        "trojan": "Trojan",
        "anytls": "AnyTLS",
        "nexo": "Nexo",
        "mieru": "Mieru",
        "sudoku": "Sudoku",
        "hysteria2": "Hysteria2",
        "hysteria": "Hysteria",
        "tuic": "TUIC",
        "socks5": "SOCKS5",
        "http": "HTTP",
        "wireguard": "WireGuard",
    }
    return mapping.get(s, tp.strip() if tp else "")

def is_ip_address(value):
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False

def map_country_name_to_cn(name_or_code):
    if not name_or_code:
        return None
    s = str(name_or_code).strip().lower()

    mapping = {
        "hk": "香港", "hkg": "香港", "hong kong": "香港", "hongkong": "香港", "香港": "香港",
        "jp": "日本", "jpn": "日本", "japan": "日本", "日本": "日本",
        "sg": "新加坡", "sgp": "新加坡", "singapore": "新加坡", "新加坡": "新加坡",
        "tw": "台湾", "twn": "台湾", "taiwan": "台湾", "台湾": "台湾", "台灣": "台湾", "中国台湾": "台湾",
        "us": "美国", "usa": "美国", "united states": "美国", "united states of america": "美国", "美国": "美国", "美國": "美国",
        "kr": "韩国", "kor": "韩国", "korea": "韩国", "south korea": "韩国", "republic of korea": "韩国", "韩国": "韩国", "韓國": "韩国",
        "uk": "英国", "gb": "英国", "gbr": "英国", "united kingdom": "英国", "great britain": "英国", "england": "英国", "英国": "英国", "英國": "英国",
        "de": "德国", "deu": "德国", "germany": "德国", "德国": "德国", "德國": "德国",
        "fr": "法国", "fra": "法国", "france": "法国", "法国": "法国", "法國": "法国",
        "ca": "加拿大", "can": "加拿大", "canada": "加拿大", "加拿大": "加拿大",
        "au": "澳大利亚", "aus": "澳大利亚", "australia": "澳大利亚", "澳洲": "澳大利亚", "澳大利亚": "澳大利亚",
        "nl": "荷兰", "nld": "荷兰", "netherlands": "荷兰", "荷兰": "荷兰", "荷蘭": "荷兰",
        "ru": "俄罗斯", "rus": "俄罗斯", "russia": "俄罗斯", "russian federation": "俄罗斯", "俄罗斯": "俄罗斯", "俄羅斯": "俄罗斯",
        "in": "印度", "ind": "印度", "india": "印度", "印度": "印度",
        "ae": "阿联酋", "are": "阿联酋", "uae": "阿联酋", "united arab emirates": "阿联酋", "阿联酋": "阿联酋", "阿聯酋": "阿联酋",
        "tr": "土耳其", "tur": "土耳其", "turkey": "土耳其", "türkiye": "土耳其", "turkiye": "土耳其", "土耳其": "土耳其",
        "ar": "阿根廷", "arg": "阿根廷", "argentina": "阿根廷", "阿根廷": "阿根廷",
        "br": "巴西", "bra": "巴西", "brazil": "巴西", "巴西": "巴西",
        "my": "马来西亚", "mys": "马来西亚", "malaysia": "马来西亚", "马来西亚": "马来西亚", "馬來西亞": "马来西亚",
        "th": "泰国", "tha": "泰国", "thailand": "泰国", "泰国": "泰国", "泰國": "泰国",
        "vn": "越南", "vnm": "越南", "vietnam": "越南", "viet nam": "越南", "越南": "越南",
        "ph": "菲律宾", "phl": "菲律宾", "philippines": "菲律宾", "菲律宾": "菲律宾", "菲律賓": "菲律宾",
        "id": "印度尼西亚", "idn": "印度尼西亚", "indonesia": "印度尼西亚", "印尼": "印度尼西亚", "印度尼西亚": "印度尼西亚",
        "za": "南非", "zaf": "南非", "south africa": "南非", "南非": "南非",
        "ng": "尼日利亚", "nga": "尼日利亚", "nigeria": "尼日利亚", "尼日利亚": "尼日利亚", "尼日利亞": "尼日利亚",
        "it": "意大利", "ita": "意大利", "italy": "意大利", "意大利": "意大利", "義大利": "意大利",
        "es": "西班牙", "esp": "西班牙", "spain": "西班牙", "西班牙": "西班牙",
        "ch": "瑞士", "che": "瑞士", "switzerland": "瑞士", "瑞士": "瑞士",
        "se": "瑞典", "swe": "瑞典", "sweden": "瑞典", "瑞典": "瑞典",
        "no": "挪威", "nor": "挪威", "norway": "挪威", "挪威": "挪威",
        "fi": "芬兰", "fin": "芬兰", "finland": "芬兰", "芬兰": "芬兰", "芬蘭": "芬兰",
        "ie": "爱尔兰", "irl": "爱尔兰", "ireland": "爱尔兰", "爱尔兰": "爱尔兰", "愛爾蘭": "爱尔兰",
        "pl": "波兰", "pol": "波兰", "poland": "波兰", "波兰": "波兰", "波蘭": "波兰",
        "at": "奥地利", "aut": "奥地利", "austria": "奥地利", "奥地利": "奥地利", "奧地利": "奥地利",
        "be": "比利时", "bel": "比利时", "belgium": "比利时", "比利时": "比利时", "比利時": "比利时",
        "lu": "卢森堡", "lux": "卢森堡", "luxembourg": "卢森堡", "卢森堡": "卢森堡", "盧森堡": "卢森堡",
        "pt": "葡萄牙", "prt": "葡萄牙", "portugal": "葡萄牙", "葡萄牙": "葡萄牙",
        "cz": "捷克", "cze": "捷克", "czechia": "捷克", "czech republic": "捷克", "捷克": "捷克",
        "ua": "乌克兰", "ukr": "乌克兰", "ukraine": "乌克兰", "乌克兰": "乌克兰", "烏克蘭": "乌克兰",
        "il": "以色列", "isr": "以色列", "israel": "以色列", "以色列": "以色列",
        "sa": "沙特阿拉伯", "sau": "沙特阿拉伯", "saudi arabia": "沙特阿拉伯", "沙特": "沙特阿拉伯", "沙特阿拉伯": "沙特阿拉伯",
        "nz": "新西兰", "nzl": "新西兰", "new zealand": "新西兰", "新西兰": "新西兰", "新西蘭": "新西兰",
        "mx": "墨西哥", "mex": "墨西哥", "mexico": "墨西哥", "墨西哥": "墨西哥",
        "cl": "智利", "chl": "智利", "chile": "智利", "智利": "智利",
        "co": "哥伦比亚", "col": "哥伦比亚", "colombia": "哥伦比亚", "哥伦比亚": "哥伦比亚", "哥倫比亞": "哥伦比亚",
        "mo": "澳门", "mac": "澳门", "macao": "澳门", "macau": "澳门", "澳门": "澳门", "澳門": "澳门",
        "eu": "欧洲", "europe": "欧洲", "european union": "欧洲", "欧洲": "欧洲", "欧盟": "欧洲",
        "aq": "南极洲", "ata": "南极洲", "antarctica": "南极洲", "南极": "南极洲", "南极洲": "南极洲",
    }
    return mapping.get(s)

def safe_json_loads(text):
    try:
        return json.loads(text)
    except Exception:
        return None


# =========================================================
# 地区识别（本地规则）
# =========================================================

REGION_PATTERNS = [
    (r"(香港|(?<![a-z0-9])(?:hk|hkg)(?![a-z])|hong[\s\-]?kong)", "香港"),
    (r"(日本|(?<![a-z0-9])(?:jp|jpn)(?![a-z])|japan|tokyo|osaka)", "日本"),
    (r"(新加坡|(?<![a-z0-9])(?:sg|sgp)(?![a-z])|singapore)", "新加坡"),
    (r"(台湾|台灣|(?<![a-z0-9])(?:tw|twn)(?![a-z])|taiwan|taipei)", "台湾"),
    (r"(美国|美國|(?<![a-z0-9])(?:us|usa)(?![a-z])|united[\s\-]?states|los[\s\-]?angeles|san[\s\-]?jose|new[\s\-]?york|seattle|chicago|dallas|miami|silicon[\s\-]?valley|ashburn)", "美国"),
    (r"(韩国|韓國|(?<![a-z0-9])(?:kr|kor)(?![a-z])|korea|seoul)", "韩国"),
    (r"(英国|英國|(?<![a-z0-9])(?:uk|gb|gbr)(?![a-z])|united[\s\-]?kingdom|britain|london)", "英国"),
    (r"(德国|德國|(?<![a-z0-9])(?:de|deu)(?![a-z])|germany|frankfurt)", "德国"),
    (r"(法国|法國|(?<![a-z0-9])(?:fr|fra)(?![a-z])|france|paris)", "法国"),
    (r"(加拿大|(?<![a-z0-9])(?:ca|can)(?![a-z])|canada|toronto|vancouver|montreal)", "加拿大"),
    (r"(澳大利亚|澳洲|(?<![a-z0-9])(?:au|aus)(?![a-z])|australia|sydney|melbourne)", "澳大利亚"),
    (r"(荷兰|荷蘭|(?<![a-z0-9])(?:nl|nld)(?![a-z])|netherlands|amsterdam)", "荷兰"),
    (r"(俄罗斯|俄羅斯|(?<![a-z0-9])(?:ru|rus)(?![a-z])|russia|moscow)", "俄罗斯"),
    (r"(印度(?!尼西亚)|(?<![a-z0-9])ind(?![a-z0-9])|india|mumbai|delhi|chennai|bangalore)", "印度"),
    (r"(阿联酋|阿聯酋|迪拜|(?<![a-z0-9])(?:ae|are|uae)(?![a-z])|united[\s\-]?arab[\s\-]?emirates|dubai|abu[\s\-]?dhabi)", "阿联酋"),
    (r"(土耳其|(?<![a-z0-9])tur(?![a-z0-9])|turkey|türkiye|turkiye|istanbul)", "土耳其"),
    (r"(阿根廷|(?<![a-z0-9])arg(?![a-z0-9])|argentina|buenos[\s\-]?aires)", "阿根廷"),
    (r"(巴西|(?<![a-z0-9])(?:br|bra)(?![a-z])|brazil|sao[\s\-]?paulo|são[\s\-]?paulo)", "巴西"),
    (r"(马来西亚|馬來西亞|马来|吉隆坡|(?<![a-z0-9])(?:my|mys)(?![a-z])|malaysia|kuala[\s\-]?lumpur)", "马来西亚"),
    (r"(泰国|泰國|曼谷|(?<![a-z0-9])(?:th|tha)(?![a-z])|thailand|bangkok)", "泰国"),
    (r"(越南|(?<![a-z0-9])(?:vn|vnm)(?![a-z])|viet[\s\-]?nam|vietnam|ho[\s\-]?chi[\s\-]?minh|hanoi)", "越南"),
    (r"(菲律宾|菲律賓|马尼拉|(?<![a-z0-9])(?:ph|phl)(?![a-z])|philippines|manila)", "菲律宾"),
    (r"(印度尼西亚|印尼|雅加达|(?<![a-z0-9])idn(?![a-z0-9])|indonesia|jakarta)", "印度尼西亚"),
    (r"(南非|(?<![a-z0-9])(?:za|zaf)(?![a-z])|south[\s\-]?africa|johannesburg|cape[\s\-]?town)", "南非"),
    (r"(尼日利亚|尼日利亞|(?<![a-z0-9])(?:ng|nga)(?![a-z])|nigeria|lagos)", "尼日利亚"),
    (r"(意大利|義大利|(?<![a-z0-9])ita(?![a-z0-9])|italy|milan|rome)", "意大利"),
    (r"(西班牙|(?<![a-z0-9])(?:es|esp)(?![a-z])|spain|madrid|barcelona)", "西班牙"),
    (r"(瑞士|(?<![a-z0-9])(?:ch|che)(?![a-z])|switzerland|zurich|zürich|geneva)", "瑞士"),
    (r"(瑞典|(?<![a-z0-9])(?:se|swe)(?![a-z])|sweden|stockholm)", "瑞典"),
    (r"(挪威|(?<![a-z0-9])nor(?![a-z0-9])|norway|oslo)", "挪威"),
    (r"(芬兰|芬蘭|(?<![a-z0-9])(?:fi|fin)(?![a-z])|finland|helsinki)", "芬兰"),
    (r"(爱尔兰|愛爾蘭|(?<![a-z0-9])(?:ie|irl)(?![a-z])|ireland|dublin)", "爱尔兰"),
    (r"(波兰|波蘭|(?<![a-z0-9])(?:pl|pol)(?![a-z])|poland|warsaw)", "波兰"),
    (r"(奥地利|奧地利|(?<![a-z0-9])aut(?![a-z0-9])|austria|vienna)", "奥地利"),
    (r"(比利时|比利時|(?<![a-z0-9])(?:be|bel)(?![a-z])|belgium|brussels)", "比利时"),
    (r"(卢森堡|盧森堡|(?<![a-z0-9])(?:lu|lux)(?![a-z])|luxembourg)", "卢森堡"),
    (r"(葡萄牙|(?<![a-z0-9])(?:pt|prt)(?![a-z])|portugal|lisbon)", "葡萄牙"),
    (r"(捷克|(?<![a-z0-9])(?:cz|cze)(?![a-z])|czechia|czech[\s\-]?republic|prague)", "捷克"),
    (r"(乌克兰|烏克蘭|(?<![a-z0-9])(?:ua|ukr)(?![a-z])|ukraine|kyiv|kiev)", "乌克兰"),
    (r"(以色列|(?<![a-z0-9])(?:il|isr)(?![a-z])|israel|tel[\s\-]?aviv)", "以色列"),
    (r"(沙特阿拉伯|沙特|(?<![a-z0-9])(?:sa|sau)(?![a-z])|saudi[\s\-]?arabia|riyadh)", "沙特阿拉伯"),
    (r"(新西兰|新西蘭|(?<![a-z0-9])(?:nz|nzl)(?![a-z])|new[\s\-]?zealand|auckland)", "新西兰"),
    (r"(墨西哥|(?<![a-z0-9])(?:mx|mex)(?![a-z])|mexico)", "墨西哥"),
    (r"(智利|(?<![a-z0-9])(?:cl|chl)(?![a-z])|chile|santiago)", "智利"),
    (r"(哥伦比亚|哥倫比亞|(?<![a-z0-9])col(?![a-z0-9])|colombia|bogota)", "哥伦比亚"),
    (r"(澳门|澳門|(?<![a-z0-9])mo(?![a-z])|macau|macao)", "澳门"),
    (r"(欧洲|欧盟|(?<![a-z0-9])eu(?![a-z])|europe|european)", "欧洲"),
    (r"(南极洲|南极|(?<![a-z0-9])(?:aq|ata)(?![a-z])|antarctica)", "南极洲"),
]

def infer_region_from_text(text):
    s = (text or "").strip().lower()
    if not s:
        return None
    for pattern, region in REGION_PATTERNS:
        if re.search(pattern, s, re.IGNORECASE):
            return region
    return None

def infer_region(name, server, enable_name_region, enable_server_region):
    if enable_name_region:
        r = infer_region_from_text(name)
        if r:
            return r, "name"

    if enable_server_region:
        r = infer_region_from_text(server)
        if r:
            return r, "server"

    return None, None


# =========================================================
# 名称拆解
# =========================================================

def normalize_source_prefix(prefix):
    prefix = compact_spaces(prefix)
    prefix = re.sub(r"[@:]+$", "", prefix)
    prefix = re.sub(r"[-_]+$", "", prefix)
    return prefix.strip()

def shorten_source_prefix(prefix):
    """
    例如：
    JMS-1342059 -> JMS
    ABC_xyz-001 -> ABC
    """
    s = normalize_source_prefix(prefix)
    if not s:
        return None
    m = re.match(r"([A-Za-z]+)", s)
    if m:
        return m.group(1).upper()
    return s

def parse_group_code(code):
    """
    识别类似：
    c39s1    -> ("C39", "01")
    c39s801  -> ("C39", "801")
    s12      -> (None, "12")
    """
    if not code:
        return None, None

    m = re.match(r"(?i)^([a-z]+)?(\d+)[\-_]?s(\d+)$", code.strip())
    if m:
        group_prefix = (m.group(1) or "").upper()
        group_num = m.group(2)
        index_num = m.group(3)
        group_name = f"{group_prefix}{group_num}" if group_prefix else group_num
        return group_name, index_num.zfill(2) if index_num.isdigit() and len(index_num) < 3 else index_num

    m = re.match(r"(?i)^([a-z]+)(\d+)$", code.strip())
    if m:
        return m.group(1).upper(), m.group(2).zfill(2) if len(m.group(2)) < 3 else m.group(2)

    return None, None

def infer_source_and_index_from_name_and_server(name, server):
    raw_name = (name or "").strip()
    raw_server = (server or "").strip()

    source_prefix = None
    group_name = None
    index_name = None

    # 场景 1：JMS-1342059@c39s1.portablesubmarines.com:20386
    m = re.match(r"^\s*([^@]+)@([a-zA-Z0-9\-_]+)", raw_name)
    if m:
        source_prefix = shorten_source_prefix(m.group(1))
        group_name, index_name = parse_group_code(m.group(2))
        if source_prefix or group_name or index_name:
            return source_prefix, group_name, index_name

    # 场景 2：name 里直接有 c39s1 / hk01 / jp02
    m = re.search(r"(?i)\b([a-z]+\d+s\d+)\b", raw_name)
    if m:
        group_name, index_name = parse_group_code(m.group(1))
        if group_name or index_name:
            return None, group_name, index_name

    m = re.search(r"(?i)\b([a-z]+\d+)\b", raw_name)
    if m:
        maybe = m.group(1)
        g, idx = parse_group_code(maybe)
        if g or idx:
            return None, g, idx

    # 场景 3：server 主机名首段
    host = raw_server.split(":")[0].strip().lower()
    if host:
        first_label = host.split(".")[0]
        g, idx = parse_group_code(first_label)
        if g or idx:
            return None, g, idx

    # 场景 4：原 name 尾部纯数字
    m = re.search(r"(\d{1,3})\s*$", raw_name)
    if m:
        idx = m.group(1).zfill(2) if len(m.group(1)) < 3 else m.group(1)
        return None, None, idx

    return None, None, None


# =========================================================
# 名称清洗
# =========================================================

NOISE_PATTERNS = [
    r"(?i)\b(?:https?|vmess|vless|trojan|ss)://\S+",
    r"(?i)\b(?:udp|tcp)\b",
    r"(?i)\b(?:tls|reality|ws|grpc|h2|httpupgrade)\b",
]

def clean_original_name(name):
    s = (name or "").strip()
    s = safe_strip_quotes(s)
    for p in NOISE_PATTERNS:
        s = re.sub(p, " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


# =========================================================
# 外部查询增强
# =========================================================

LOW_CONFIDENCE_ORG_KEYWORDS = [
    "cloudflare", "akamai", "fastly", "cdn", "edge", "anycast"
]

def is_low_confidence_org(org_text):
    s = (org_text or "").lower()
    return any(k in s for k in LOW_CONFIDENCE_ORG_KEYWORDS)

def http_get_json(url, timeout=5, headers=None):
    req = urllib.request.Request(
        url,
        headers=headers or {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) QuickerNodeRenamer/1.0"
        }
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        encoding = resp.headers.get_content_charset() or "utf-8"
        text = raw.decode(encoding, errors="replace")
        return safe_json_loads(text)

def resolve_server_to_ip(server):
    host = (server or "").split(":")[0].strip()
    if not host:
        return None

    if is_ip_address(host):
        return host

    try:
        return socket.gethostbyname(host)
    except Exception:
        return None

def query_ip_region_ipwhois(ip, timeout=5):
    """
    使用 ipwho.is
    """
    try:
        url = f"https://ipwho.is/{urllib.parse.quote(ip)}"
        data = http_get_json(url, timeout=timeout)
        if not isinstance(data, dict):
            return None
        if data.get("success") is False:
            return None

        country_name = map_country_name_to_cn(data.get("country") or data.get("country_code"))
        connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}

        org = connection.get("org") or connection.get("isp") or data.get("org")
        asn = connection.get("asn")
        city = data.get("city")
        region = data.get("region")

        result = {
            "provider": "ipwho.is",
            "ip": ip,
            "country": country_name,
            "country_code": data.get("country_code"),
            "city": city,
            "region": region,
            "org": org,
            "asn": asn,
            "confidence": "low" if is_low_confidence_org(org) else "medium",
        }
        return result
    except Exception:
        return None

def query_ip_region_countryis(ip, timeout=5):
    """
    使用 country.is
    该接口更轻量，字段较少，适合作为回退。
    """
    try:
        url = f"https://api.country.is/{urllib.parse.quote(ip)}"
        data = http_get_json(url, timeout=timeout)
        if not isinstance(data, dict):
            return None

        country_name = map_country_name_to_cn(data.get("country") or data.get("country_code"))
        result = {
            "provider": "country.is",
            "ip": data.get("ip") or ip,
            "country": country_name,
            "country_code": data.get("country"),
            "city": data.get("city"),
            "region": data.get("region"),
            "org": data.get("asn"),
            "asn": data.get("asn"),
            "confidence": "low",
        }
        return result
    except Exception:
        return None

def query_ip_region(ip, timeout=5):
    """
    主查询 + 回退查询
    """
    result = query_ip_region_ipwhois(ip, timeout=timeout)
    if result and result.get("country"):
        return result

    result = query_ip_region_countryis(ip, timeout=timeout)
    if result and result.get("country"):
        return result

    return None

def external_region_lookup(server, timeout=5, server_cache=None, ip_cache=None, debug_mode=False):
    server_cache = server_cache if server_cache is not None else {}
    ip_cache = ip_cache if ip_cache is not None else {}

    server_key = (server or "").strip()
    if not server_key:
        return None

    if server_key in server_cache:
        return server_cache[server_key]

    resolved_ip = resolve_server_to_ip(server_key)
    if not resolved_ip:
        server_cache[server_key] = None
        return None

    if resolved_ip in ip_cache:
        result = dict(ip_cache[resolved_ip]) if ip_cache[resolved_ip] else None
        if result:
            result["resolved_ip"] = resolved_ip
        server_cache[server_key] = result
        return result

    result = query_ip_region(resolved_ip, timeout=timeout)
    if result:
        result["resolved_ip"] = resolved_ip

    ip_cache[resolved_ip] = dict(result) if result else None
    server_cache[server_key] = dict(result) if result else None

    debug_print(
        debug_mode,
        f"[LOOKUP] server={server_key!r} -> ip={resolved_ip!r} -> result={result!r}"
    )
    return result


# =========================================================
# 命名生成
# =========================================================

def build_name(region, source_prefix, group_name, index_name, protocol, template_name, keep_protocol_tag):
    parts = []

    source_block = ""
    if source_prefix and group_name:
        source_block = f"{source_prefix} {group_name}"
    elif source_prefix:
        source_block = source_prefix
    elif group_name:
        source_block = group_name

    idx = index_name or ""
    template_name = (template_name or "").strip() or DEFAULT_NAME_TEMPLATE

    if template_name == "来源优先":
        if source_block and idx:
            parts = [source_block, idx]
        elif source_block:
            parts = [source_block]
        elif idx:
            parts = ["节点", idx]
        else:
            parts = ["节点"]

    elif template_name == "混合模板":
        if region:
            parts.append(region)
        if source_prefix:
            parts.append(source_prefix)
        elif group_name:
            parts.append(group_name)
        if idx:
            parts.append(idx)
        if not parts:
            parts = ["节点"]

    else:
        # 默认：地区优先
        if region:
            if idx:
                parts = [region, idx]
            else:
                parts = [region]
        else:
            if source_block and idx:
                parts = [source_block, idx]
            elif source_block:
                parts = [source_block]
            elif idx:
                parts = ["节点", idx]
            else:
                parts = ["节点"]

    if keep_protocol_tag and protocol:
        parts.append(protocol)

    return sanitize_name_output("｜".join([p for p in parts if p]))


# =========================================================
# 去重
# =========================================================

def dedup_name(base_name, protocol, server, dedup_mode, used_counter):
    if base_name not in used_counter:
        used_counter[base_name] = 1
        return base_name, False

    used_counter[base_name] += 1
    duplicate_index = used_counter[base_name]

    if dedup_mode == "自动追加server尾号":
        host = (server or "").split(":")[0].strip()
        tail = host.split(".")[0] if host else ""
        tail = sanitize_name_output(tail)
        if tail:
            candidate = sanitize_name_output(f"{base_name}｜{tail}")
            if candidate not in used_counter:
                used_counter[candidate] = 1
                return candidate, True

    elif dedup_mode == "自动追加协议标签":
        if protocol:
            candidate = sanitize_name_output(f"{base_name}｜{protocol}")
            if candidate not in used_counter:
                used_counter[candidate] = 1
                return candidate, True

    candidate = sanitize_name_output(f"{base_name}｜{duplicate_index}")
    while candidate in used_counter:
        duplicate_index += 1
        candidate = sanitize_name_output(f"{base_name}｜{duplicate_index}")
    used_counter[candidate] = 1
    return candidate, True


# =========================================================
# 节点解析
# =========================================================

def split_node_blocks(text):
    lines = text.split("\n")
    blocks = []
    current = []
    started = False

    for line in lines:
        if re.match(r"^\s*-\s+", line):
            if current:
                blocks.append("\n".join(current))
                current = []
            current.append(line)
            started = True
        else:
            if started and current:
                current.append(line)
            else:
                current.append(line)

    if current:
        if not started:
            return [text]
        blocks.append("\n".join(current))
    return blocks

def extract_field(block, field_name):
    m = re.search(
        rf'(?is)(["\']?{re.escape(field_name)}["\']?\s*:\s*)"([^"\n\r]*?)"',
        block
    )
    if m:
        return m.group(2)

    m = re.search(
        rf"(?is)([\"']?{re.escape(field_name)}[\"']?\s*:\s*)'([^'\n\r]*?)'",
        block
    )
    if m:
        return m.group(2)

    m = re.search(
        rf'(?is)(["\']?{re.escape(field_name)}["\']?\s*:\s*)([^,\n\r}}]+)',
        block
    )
    if m:
        return m.group(2).strip()

    return None

def replace_name_in_block(block, new_name):
    pattern = re.compile(r'(?is)(["\']?name["\']?\s*:\s*)"([^"\n\r]*?)"')
    if pattern.search(block):
        return pattern.sub(lambda m: f'{m.group(1)}"{new_name}"', block, count=1)

    pattern = re.compile(r"(?is)([\"']?name[\"']?\s*:\s*)'([^'\n\r]*?)'")
    if pattern.search(block):
        return pattern.sub(lambda m: f"{m.group(1)}'{new_name}'", block, count=1)

    pattern = re.compile(r'(?is)(["\']?name["\']?\s*:\s*)([^,\n\r}}]+)')
    if pattern.search(block):
        return pattern.sub(lambda m: f'{m.group(1)}"{new_name}"', block, count=1)

    return block


# =========================================================
# 剪贴板
# =========================================================

def copy_to_clipboard(text):
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
        root.destroy()
        return True
    except Exception:
        return False


# =========================================================
# 主逻辑
# =========================================================

def main():
    enable_rename = parse_bool(ENABLE_RENAME_RAW, DEFAULT_ENABLE_RENAME)
    enable_region_recognition = parse_bool(ENABLE_REGION_RECOGNITION_RAW, DEFAULT_ENABLE_REGION_RECOGNITION)
    enable_server_assist = parse_bool(ENABLE_SERVER_ASSIST_RAW, DEFAULT_ENABLE_SERVER_ASSIST)
    keep_protocol_tag = parse_bool(KEEP_PROTOCOL_TAG_RAW, DEFAULT_KEEP_PROTOCOL_TAG)
    copy_result = parse_bool(COPY_TO_CLIPBOARD_RAW, DEFAULT_COPY_TO_CLIPBOARD)
    debug_mode = parse_bool(DEBUG_MODE_RAW, DEFAULT_DEBUG_MODE)

    enable_external_lookup = parse_bool(ENABLE_EXTERNAL_LOOKUP_RAW, DEFAULT_ENABLE_EXTERNAL_LOOKUP)
    only_lookup_unknown = parse_bool(ONLY_LOOKUP_UNKNOWN_RAW, DEFAULT_ONLY_LOOKUP_UNKNOWN)
    allow_override_local_region = parse_bool(ALLOW_OVERRIDE_LOCAL_REGION_RAW, DEFAULT_ALLOW_OVERRIDE_LOCAL_REGION)
    lookup_timeout = parse_int(LOOKUP_TIMEOUT_RAW, DEFAULT_LOOKUP_TIMEOUT, min_value=1, max_value=20)
    max_lookup_count = parse_int(MAX_LOOKUP_COUNT_RAW, DEFAULT_MAX_LOOKUP_COUNT, min_value=1, max_value=500)

    lookup_mode = (EXTERNAL_LOOKUP_MODE_RAW or "").strip() or DEFAULT_EXTERNAL_LOOKUP_MODE
    name_template = (NAME_TEMPLATE_RAW or "").strip() or DEFAULT_NAME_TEMPLATE
    dedup_mode = (DEDUP_MODE_RAW or "").strip() or DEFAULT_DEDUP_MODE

    raw_text = normalize_text(NODES_RAW)

    if not has_meaningful_text(raw_text):
        raise ValueError("quicker变量「节点原文」无有效内容。")

    if not enable_rename:
        print(raw_text)
        return 0

    if lookup_mode == "关闭":
        enable_external_lookup = False

    blocks = split_node_blocks(raw_text)
    result_blocks = []
    used_names = {}

    server_lookup_cache = {}
    ip_lookup_cache = {}

    stats = {
        "blocks_total": 0,
        "node_total": 0,
        "renamed": 0,
        "region_from_name": 0,
        "region_from_server": 0,
        "region_from_external": 0,
        "region_external_override": 0,
        "region_conflict": 0,
        "region_unknown": 0,
        "deduped": 0,
        "skipped": 0,
        "lookup_attempted": 0,
        "lookup_success": 0,
        "lookup_low_confidence": 0,
        "lookup_cache_hit_server": 0,
        "lookup_cache_hit_ip": 0,
    }

    looked_up_count = 0

    for block in blocks:
        stats["blocks_total"] += 1

        name = extract_field(block, "name")
        tp = extract_field(block, "type")
        server = extract_field(block, "server")
        port = extract_field(block, "port")

        if name is None and tp is None and server is None:
            result_blocks.append(block)
            stats["skipped"] += 1
            continue

        stats["node_total"] += 1

        original_name = clean_original_name(name or "")
        protocol = norm_protocol(tp or "")

        region, region_source = infer_region(
            original_name,
            server or "",
            enable_region_recognition,
            enable_region_recognition and enable_server_assist
        )

        if region_source == "name":
            stats["region_from_name"] += 1
        elif region_source == "server":
            stats["region_from_server"] += 1

        source_prefix, group_name, index_name = infer_source_and_index_from_name_and_server(
            original_name,
            server or ""
        )

        # =========================
        # 外部增强
        # =========================
        external_region_info = None
        should_lookup = False

        if enable_external_lookup and lookup_mode == "IP归属地":
            if looked_up_count < max_lookup_count:
                if only_lookup_unknown:
                    if not region:
                        should_lookup = True
                else:
                    should_lookup = True

        if should_lookup:
            server_key = (server or "").strip()
            resolved_ip = resolve_server_to_ip(server_key) if server_key else None

            if server_key in server_lookup_cache:
                stats["lookup_cache_hit_server"] += 1
            elif resolved_ip and resolved_ip in ip_lookup_cache:
                stats["lookup_cache_hit_ip"] += 1

            stats["lookup_attempted"] += 1
            looked_up_count += 1

            external_region_info = external_region_lookup(
                server=server or "",
                timeout=lookup_timeout,
                server_cache=server_lookup_cache,
                ip_cache=ip_lookup_cache,
                debug_mode=debug_mode,
            )

            if external_region_info and external_region_info.get("country"):
                stats["lookup_success"] += 1
                if external_region_info.get("confidence") == "low":
                    stats["lookup_low_confidence"] += 1

                external_region = external_region_info.get("country")
                external_confidence = external_region_info.get("confidence") or "low"

                if not region:
                    region = external_region
                    region_source = "external"
                    stats["region_from_external"] += 1
                else:
                    if region != external_region:
                        stats["region_conflict"] += 1
                        if allow_override_local_region and external_confidence != "low":
                            region = external_region
                            region_source = "external_override"
                            stats["region_external_override"] += 1

        if not region:
            stats["region_unknown"] += 1

        new_name = build_name(
            region=region,
            source_prefix=source_prefix,
            group_name=group_name,
            index_name=index_name,
            protocol=protocol,
            template_name=name_template,
            keep_protocol_tag=keep_protocol_tag
        )

        if new_name in {"节点", "节点｜" + protocol if protocol else "节点"} and original_name:
            fallback = sanitize_name_output(original_name)
            if keep_protocol_tag and protocol and protocol not in fallback:
                fallback = sanitize_name_output(f"{fallback}｜{protocol}")
            new_name = fallback

        final_name, was_deduped = dedup_name(
            base_name=new_name,
            protocol=protocol,
            server=server or "",
            dedup_mode=dedup_mode,
            used_counter=used_names
        )
        if was_deduped:
            stats["deduped"] += 1

        if final_name != (name or ""):
            stats["renamed"] += 1

        debug_print(
            debug_mode,
            f"[NODE] 原名={name!r} | 协议={protocol!r} | server={server!r} | port={port!r} "
            f"| 地区={region!r}({region_source}) | 来源={source_prefix!r} | 组={group_name!r} | 序号={index_name!r} "
            f"| 外查={external_region_info!r} | 新名={final_name!r}"
        )

        new_block = replace_name_in_block(block, final_name)
        result_blocks.append(new_block)

        # 轻微节流，避免连续请求过快
        if should_lookup:
            time.sleep(0.15)

    output_text = "\n".join(result_blocks)

    if copy_result:
        copied = copy_to_clipboard(output_text)
        debug_print(debug_mode, f"[CLIPBOARD] 写入剪贴板：{'成功' if copied else '失败'}")

    print(output_text)

    summary = (
        f"\n\n"
        f"────────  节点整理摘要  ────────\n"
        f"共解析 {stats['node_total']} 个节点，重命名 {stats['renamed']} 个，"
        f"地区识别成功 {stats['region_from_name'] + stats['region_from_server'] + stats['region_from_external'] + stats['region_external_override']} 个，"
        f"其中 name 识别 {stats['region_from_name']} 个，"
        f"server 辅助识别 {stats['region_from_server']} 个，"
        f"外部补充识别 {stats['region_from_external']} 个，"
        f"外部覆盖 {stats['region_external_override']} 个，"
        f"地区冲突 {stats['region_conflict']} 个，"
        f"地区未识别 {stats['region_unknown']} 个，"
        f"自动去重 {stats['deduped']} 个。\n"
        f"外部查询：尝试 {stats['lookup_attempted']} 个，成功 {stats['lookup_success']} 个，"
        f"低置信度 {stats['lookup_low_confidence']} 个，"
        f"server 缓存命中 {stats['lookup_cache_hit_server']} 个，"
        f"IP 缓存命中 {stats['lookup_cache_hit_ip']} 个。"
    )
    print(summary, file=sys.stderr)

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as e:
        print(f"执行失败：{e}", file=sys.stderr)
        raise
