#!/usr/bin/env python3
"""NGA 用户发言监控 -> 钉钉机器人推送.

通过环境变量注入敏感信息：
  NGA_COOKIES      完整的 Cookie 请求头字符串
  DINGTALK_WEBHOOK 钉钉机器人 Webhook 地址（含 access_token）
  DINGTALK_SECRET  钉钉机器人加签密钥（SEC 开头）

可选环境变量：
  NGA_AUTHOR_ID    被监控用户 UID，默认 150058
  STATE_FILE       状态文件路径，默认 state.json
  NGA_HOSTS        自定义域名，逗号分隔，默认 ngabbs.com,bbs.nga.cn,nga.178.com
  DRY_RUN          设为 1 时不真正推送钉钉，仅打印
  PUSH_RECENT      设为 N>0 时推送最近 N 条（手动模式，不影响增量基线）；
                   设为 0 或未设置时为增量模式（只推新发言）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html as html_mod
import json
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from bs4 import BeautifulSoup

# 中国法定节假日判断（用于跳过 A 股休市日）
try:
    from chinese_calendar import is_holiday as _cn_is_holiday
except ImportError:  # 未安装时降级：只按周一至周五判断
    _cn_is_holiday = None

CN_TZ = timezone(timedelta(hours=8))

AUTHOR_ID = os.getenv("NGA_AUTHOR_ID") or "150058"
COOKIES = os.getenv("NGA_COOKIES", "").strip()
WEBHOOK = os.getenv("DINGTALK_WEBHOOK", "").strip()
SECRET = os.getenv("DINGTALK_SECRET", "").strip()
STATE_FILE = Path(os.getenv("STATE_FILE", "state.json"))
DRY_RUN = os.getenv("DRY_RUN", "") == "1"
# 默认不逐条拉取精确发帖时间（会额外发起请求，容易触发 NGA 限流）
FETCH_POST_TIME = os.getenv("FETCH_POST_TIME", "") == "1"
HOSTS = [h.strip() for h in os.getenv("NGA_HOSTS", "ngabbs.com,bbs.nga.cn,nga.178.com").split(",") if h.strip()]
try:
    PUSH_RECENT = max(0, int(os.getenv("PUSH_RECENT", "0") or 0))
except ValueError:
    PUSH_RECENT = 0

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

MAX_SEEN = 500          # 状态文件最多保留的 pid 数量
MAX_POSTS_PER_MSG = 8   # 单条钉钉消息最多包含的发言数
MAX_CONTENT_LEN = 1200  # 单条发言正文最大字符数

SESSION = requests.Session()
SESSION.headers.update(
    {
        "User-Agent": UA,
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
)
if COOKIES:
    # 允许直接粘贴浏览器复制的完整 Cookie 字符串
    SESSION.headers["Cookie"] = COOKIES


# --------------------------------------------------------------------------- #
# 钉钉
# --------------------------------------------------------------------------- #
def _signed_webhook() -> str:
    """生成带 timestamp + sign 的钉钉 Webhook URL。"""
    ts = str(int(time.time() * 1000))
    string_to_sign = f"{ts}\n{SECRET}"
    hmac_code = hmac.new(SECRET.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
    sign = urllib.parse.quote_plus(base64.b64encode(hmac_code))
    sep = "&" if "?" in WEBHOOK else "?"
    return f"{WEBHOOK}{sep}timestamp={ts}&sign={sign}"


def send_dingtalk(text: str) -> bool:
    """推送钉钉文本消息，返回是否成功。"""
    if DRY_RUN:
        print("[DRY_RUN] 钉钉消息内容：\n" + text)
        return True
    if not WEBHOOK or not SECRET:
        print("[ERROR] 缺少 DINGTALK_WEBHOOK 或 DINGTALK_SECRET", file=sys.stderr)
        return False

    url = _signed_webhook()
    payload = {"msgtype": "text", "text": {"content": text}}
    try:
        resp = SESSION.post(url, json=payload, timeout=15, headers={"Content-Type": "application/json"})
        data = resp.json()
        if data.get("errcode") == 0:
            print(f"[OK] 钉钉推送成功 ({len(text)} 字符)")
            return True
        print(f"[ERROR] 钉钉返回错误: {data}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] 钉钉推送失败: {exc}", file=sys.stderr)
    return False


# --------------------------------------------------------------------------- #
# NGA 抓取
# --------------------------------------------------------------------------- #
def _fetch_html(url: str, retries: int = 2) -> str | None:
    for attempt in range(retries + 1):
        try:
            resp = SESSION.get(url, timeout=25)
            if resp.status_code != 200:
                print(f"[WARN] HTTP {resp.status_code} (第 {attempt + 1} 次): {url}", file=sys.stderr)
                time.sleep(2 ** attempt)
                continue
            raw = resp.content
            # NGA 经典页面为 GB18030；若声明 UTF-8 则按 UTF-8 解码
            ctype = resp.headers.get("Content-Type", "").lower()
            if "utf-8" in ctype or "utf8" in ctype:
                return raw.decode("utf-8", errors="replace")
            return raw.decode("gb18030", errors="replace")
        except Exception as exc:  # noqa: BLE001
            print(f"[WARN] 请求失败 (第 {attempt + 1} 次) {url}: {exc}", file=sys.stderr)
            time.sleep(2 ** attempt)
    return None


def _check_error(html: str) -> str | None:
    """返回错误描述，正常则返回 None。"""
    m = re.search(r"msgcodestart-->(.*?)<!--msgcodeend", html)
    if m:
        code = m.group(1).strip()
        msg = re.search(r"msginfostart-->(.*?)<!--msginfoend", html)
        text = msg.group(1).strip() if msg else ""
        return f"NGA 错误 {code}: {text}"
    if "你必须登录" in html or "请先登录" in html or "登录已过期" in html:
        return "NGA 登录态失效"
    return None


def fetch_posts(hosts: list[str] | None = None) -> list[dict[str, Any]]:
    """抓取用户发言列表，返回按 pid 倒序的帖子列表。"""
    hosts = hosts or HOSTS
    # 注意：NGA 对查询串顺序敏感，保持与浏览器一致的参数顺序更稳定
    path = f"/thread.php?authorid={AUTHOR_ID}&searchpost=1&fid=0"

    # 对 2048「服务器忙」按秒重试（NGA 社区契约建议），再轮换域名
    login_failed = False
    for host in hosts:
        url = f"https://{host}{path}"
        print(f"[INFO] 抓取 {url}")
        for attempt in range(5):
            candidate = _fetch_html(url, retries=0)
            if candidate is None:
                time.sleep(1)
                continue
            err = _check_error(candidate)
            if err:
                print(f"[WARN] {host} 第{attempt + 1}次: {err}", file=sys.stderr)
                if "登录态失效" in err:
                    login_failed = True
                # 2048 是临时限流，继续重试；登录失效则直接跳出
                if "登录态失效" in err:
                    break
                time.sleep(1)
                continue
            if "postcontent" in candidate and "topicrow" in candidate:
                print(f"[OK] {host} 返回有效页面")
                posts = parse_posts(candidate)
                # 批量注入每条发言的精确时间
                times = fetch_post_times_bulk([host] + [h for h in hosts if h != host])
                for p in posts:
                    if p["pid"] in times:
                        p["time"] = times[p["pid"]]
                return posts
            print(f"[WARN] {host} 页面无有效数据", file=sys.stderr)
            break

    if login_failed:
        raise RuntimeError("NGA 登录态失效")
    raise RuntimeError("所有 NGA 域名均抓取失败（疑似被限流）")


def parse_posts(html: str) -> list[dict[str, Any]]:
    """从用户发言页 HTML 中解析出逐条发言。"""
    soup = BeautifulSoup(html, "html.parser")
    posts: list[dict[str, Any]] = []
    seen: set[str] = set()

    for span in soup.find_all("span", id=re.compile(r"^postcontent\d+_\d+$")):
        m = re.match(r"postcontent(\d+)_(\d+)", span["id"])
        if not m:
            continue
        tid, pid = m.group(1), m.group(2)
        if pid in seen:
            continue
        seen.add(pid)

        row = span.find_parent("tr")
        thread_title = ""
        forum = ""
        if row:
            topic = row.select_one("a.topic")
            if topic:
                thread_title = topic.get_text(strip=True)
            titleadd = row.select_one("span.titleadd2")
            if titleadd:
                forum = titleadd.get_text(" ", strip=True)

        content_html = span.decode_contents()
        content_text = html_to_text(content_html)

        posts.append(
            {
                "pid": pid,
                "tid": tid,
                "url": f"https://ngabbs.com/read.php?tid={tid}&pid={pid}",
                "thread": thread_title,
                "forum": forum,
                "content": content_text,
            }
        )

    # 页面按时间倒序，同时用 pid 兜底排序（NGA pid 全局递增）
    posts.sort(key=lambda p: int(p["pid"]), reverse=True)
    print(f"[INFO] 解析到 {len(posts)} 条发言")
    return posts


def fetch_post_times_bulk(hosts: list[str] | None = None) -> dict[str, str]:
    """通过 JSON 接口一次获取所有回复的精确时间，返回 {pid: 'MM-DD HH:MM'}。

    NGA 的 thread.php?__output=12 把回复嵌套在 result.__T[].__P[] 中，
    每条含 postdate（Unix 秒）。一次请求即可拿到全部，比逐条请求高效且不易被封。
    """
    hosts = hosts or HOSTS[:2]
    path = f"/thread.php?searchpost=1&authorid={AUTHOR_ID}&__output=12&page=1"
    result: dict[str, str] = {}
    for host in hosts:
        for attempt in range(5):
            try:
                resp = SESSION.get(f"https://{host}{path}", timeout=20)
                txt = resp.text.strip()
                if resp.status_code != 200 or not txt.startswith("{"):
                    time.sleep(1)
                    continue
                data = json.loads(txt)
                if data.get("code") != 0:
                    time.sleep(1)
                    continue
                topics = data.get("result", {}).get("__T", [])
                if isinstance(topics, dict):
                    topics = list(topics.values())
                for topic in topics:
                    if not isinstance(topic, dict):
                        continue
                    posts = topic.get("__P", [])
                    if isinstance(posts, dict):
                        posts = [v for v in posts.values() if isinstance(v, dict)]
                    for p in posts:
                        if not isinstance(p, dict):
                            continue
                        pid = str(p.get("pid") or "")
                        ts = p.get("postdate")
                        if pid and ts and str(ts).isdigit():
                            result[pid] = datetime.fromtimestamp(int(ts), CN_TZ).strftime("%m-%d %H:%M")
                if result:
                    print(f"[INFO] 批量获取到 {len(result)} 条发言时间")
                    return result
            except Exception as exc:  # noqa: BLE001
                print(f"[WARN] 批量时间获取失败: {exc}", file=sys.stderr)
            time.sleep(1)
    return result


def fetch_post_time(post: dict[str, Any], hosts: list[str] | None = None) -> str:
    """按 PID 获取该条回复的精确发布时间（北京时间字符串）。"""
    hosts = hosts or HOSTS[:2]
    path = f"/read.php?tid={post['tid']}&pid={post['pid']}"
    for host in hosts:
        html = _fetch_html(f"https://{host}{path}", retries=0)
        if not html:
            continue
        err = _check_error(html)
        if err:
            continue
        soup = BeautifulSoup(html, "html.parser")
        date_el = soup.find("span", id=re.compile(r"^postdate\d+$"))
        if date_el:
            text = date_el.get_text(strip=True)
            # 页面时间已是北京时间
            try:
                return datetime.strptime(text, "%Y-%m-%d %H:%M").strftime("%m-%d %H:%M")
            except ValueError:
                return text
        # 兜底：从 JS 里读取 unix 时间戳
        m = re.search(r"postArg\.proc\([^;]*?,\s*'?(1\d{9})'?,", html)
        if m:
            return datetime.fromtimestamp(int(m.group(1)), CN_TZ).strftime("%m-%d %H:%M")
    return "时间未知"


# --------------------------------------------------------------------------- #
# BBCode / HTML 清洗
# --------------------------------------------------------------------------- #
def html_to_text(fragment: str) -> str:
    """把 NGA 的 BBCode + HTML 片段转换为钉钉可读的纯文本。"""
    s = html_mod.unescape(fragment)
    s = re.sub(r"<br\s*/?>", "\n", s, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)

    # 先清理 uid/pid 与格式标记，否则引用里会残留标签
    s = re.sub(r"\[uid=\d+\](.*?)\[/uid\]", r"\1", s, flags=re.I | re.S)
    s = re.sub(r"\[pid=[^\]]*\](.*?)\[/pid\]", r"\1", s, flags=re.I | re.S)
    s = re.sub(r"\[/?(?:b|i|u|del|s|color|size|align|list|\*|indent|code|hide|fold|postbg|table|tr|td)\b[^\]]*\]", "", s, flags=re.I)

    # 引用：保留摘要，避免刷屏；去掉 "Reply Post by ... (时间):" 前缀
    def _quote(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1)).strip()
        inner = re.sub(r"^Reply Post by .*?\(\d{4}-\d\d-\d\d \d\d:\d\d\):\s*", "", inner, flags=re.I)
        inner = inner.strip()
        return f"「引用：{inner[:60]}…」" if len(inner) > 60 else f"「引用：{inner}」"

    s = re.sub(r"\[quote\](.*?)\[/quote\]", _quote, s, flags=re.S | re.I)
    s = re.sub(r"\[img\][^\[]*\[/img\]", "[图片]", s, flags=re.I | re.S)
    s = re.sub(r"\[url=[^\]]*\](.*?)\[/url\]", r"\1", s, flags=re.I | re.S)
    s = re.sub(r"\[url\](.*?)\[/url\]", r"\1", s, flags=re.I | re.S)
    s = re.sub(r"\[s:ac:[^\]]*\]", "", s)  # NGA 表情
    s = re.sub(r"\[[a-zA-Z][^\]]{0,40}\]", "", s)  # 其余未知标签
    s = re.sub(r"[ \t]+\n", "\n", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    s = s.strip()
    if len(s) > MAX_CONTENT_LEN:
        s = s[:MAX_CONTENT_LEN] + "\n……（内容过长已截断）"
    return s


# --------------------------------------------------------------------------- #
# 状态管理
# --------------------------------------------------------------------------- #
def load_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {"seen_pids": [], "initialized": False}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("state 不是对象")
        data.setdefault("seen_pids", [])
        data.setdefault("initialized", False)
        data.setdefault("recent_cache", [])
        return data
    except Exception as exc:  # noqa: BLE001
        print(f"[WARN] 状态文件读取失败，将重新初始化: {exc}", file=sys.stderr)
        return {"seen_pids": [], "initialized": False}


def save_state(state: dict[str, Any]) -> None:
    state["seen_pids"] = list(dict.fromkeys(state["seen_pids"]))[:MAX_SEEN]
    state["last_check"] = datetime.now(CN_TZ).isoformat(timespec="seconds")
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def update_cache(state: dict[str, Any], posts: list[dict[str, Any]], keep: int = 20) -> None:
    """缓存最近 N 条发言全文，供手动推送在被限流时兜底。"""
    now = datetime.now(CN_TZ).strftime("%m-%d %H:%M")
    cache = []
    for p in posts[:keep]:
        cache.append({
            "pid": p["pid"], "tid": p["tid"], "thread": p.get("thread", ""),
            "forum": p.get("forum", ""), "content": p.get("content", ""),
            "url": p.get("url", ""), "time": p.get("time", now),
        })
    state["recent_cache"] = cache
    state["cache_time"] = now


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #
def build_message(
    posts: list[dict[str, Any]],
    author: str = "-阿狼-",
    title: str = "【NGA 发言监控】",
    limit: int | None = None,
    start_index: int = 1,
    footer: str = "",
) -> str:
    """构造钉钉文本消息。limit=None 表示不截断。"""
    now_dt = datetime.now(CN_TZ)
    now = now_dt.strftime("%Y-%m-%d %H:%M")
    shown = posts if limit is None else posts[:limit]
    lines = [f"{title}{author} (UID {AUTHOR_ID})", f"检查时间：{now}  共 {len(shown)} 条", ""]
    for i, post in enumerate(shown, start_index):
        when = fetch_post_time(post) if FETCH_POST_TIME else post.get("time", now_dt.strftime("%H:%M"))
        lines.append(f"{i}. [{when}] {post['thread'] or '主题回复'}")
        if post["forum"]:
            lines.append(f"   版面：{post['forum']}")
        lines.append(f"   {post['content'] or '（无正文）'}")
        lines.append(f"   {post['url']}")
        lines.append("")
    if limit is not None and len(posts) > limit:
        lines.append(f"……另有 {len(posts) - limit} 条未展示，请前往页面查看")
    if footer:
        lines.append(footer)
    return "\n".join(lines).strip()


def push_recent_mode(state: dict[str, Any]) -> int:
    """手动模式：推送最近 PUSH_RECENT 条发言（不影响增量基线）。"""
    print(f"[INFO] 手动模式：推送最近 {PUSH_RECENT} 条发言")
    posts = None
    try:
        posts = fetch_posts()
        update_cache(state, posts, keep=max(PUSH_RECENT, 20))
        save_state(state)
        print("[INFO] 实时抓取成功，已更新缓存")
    except RuntimeError as exc:
        msg = str(exc)
        print(f"[WARN] 实时抓取失败: {msg}", file=sys.stderr)
        if "登录态失效" in msg:
            send_dingtalk(f"【NGA 手动推送失败】{msg}\nCookie 可能已过期，请更新 NGA_COOKIES Secret。")
            return 1

    # 实时抓取失败则用缓存兜底
    if posts:
        source = "实时抓取"
        recent = posts[:PUSH_RECENT]
    else:
        cached = state.get("recent_cache", [])
        if not cached:
            send_dingtalk("【NGA 手动推送失败】实时抓取被限流，且暂无缓存内容。\n请稍后再试或更新 Cookie。")
            return 1
        source = f"缓存（抓取于 {state.get('cache_time', '未知')}）"
        recent = cached[:PUSH_RECENT]
        print(f"[INFO] 使用缓存 {len(recent)} 条")

    if not recent:
        send_dingtalk("【NGA 手动推送】没有可推送的发言。")
        return 0

    footer = f"数据来源：{source}。此消息为手动触发，不影响自动增量推送。"
    ok = True
    # 分批发送，每批最多 MAX_POSTS_PER_MSG 条，避免钉钉消息过长
    total_batches = (len(recent) + MAX_POSTS_PER_MSG - 1) // MAX_POSTS_PER_MSG
    for batch_idx in range(total_batches):
        chunk = recent[batch_idx * MAX_POSTS_PER_MSG:(batch_idx + 1) * MAX_POSTS_PER_MSG]
        title = "【NGA 最近发言】"
        if total_batches > 1:
            title = f"【NGA 最近发言 {batch_idx + 1}/{total_batches}】"
        batch_footer = footer
        if batch_idx == total_batches - 1:
            batch_footer += " 本批为最后一批。"
        msg = build_message(chunk, title=title, limit=None, start_index=batch_idx * MAX_POSTS_PER_MSG + 1, footer=batch_footer)
        if not send_dingtalk(msg):
            ok = False
    return 0 if ok else 1


def is_trading_day(d: datetime | None = None) -> tuple[bool, str]:
    """判断是否为 A 股交易日，返回 (是否交易日, 原因)。

    规则：周一至周五，且非中国法定节假日。
    库数据超出支持年份时，降级为仅按周末判断，并返回告警原因。
    """
    d = d or datetime.now(CN_TZ)
    if d.weekday() >= 5:  # 5=周六 6=周日
        return False, "周末"
    if _cn_is_holiday is None:
        return True, "节假日库未安装，仅按周末判断"
    try:
        if _cn_is_holiday(d.date()):
            return False, "法定节假日"
    except NotImplementedError:
        # 库不支持该年份（如 2028+），降级处理并提示升级
        return True, f"⚠️ 节假日库不支持 {d.year} 年，本次仅按周末判断，请升级 chinese-calendar"
    except Exception as exc:  # noqa: BLE001
        return True, f"⚠️ 节假日判断异常({exc})，本次仅按周末判断"
    return True, "交易日"


def is_trading_time(d: datetime | None = None) -> bool:
    """是否处于 A 股交易时段（北京时间 09:15-11:30 或 13:00-15:30）。"""
    d = d or datetime.now(CN_TZ)
    t = d.hour * 60 + d.minute
    morning = 9 * 60 + 15 <= t <= 11 * 60 + 30
    afternoon = 13 * 60 <= t <= 15 * 60 + 30
    return morning or afternoon


def main() -> int:
    missing = [n for n, v in (("NGA_COOKIES", COOKIES), ("DINGTALK_WEBHOOK", WEBHOOK), ("DINGTALK_SECRET", SECRET)) if not v]
    if missing and not DRY_RUN:
        print("[ERROR] 缺少环境变量: " + ", ".join(missing), file=sys.stderr)
        return 2

    state = load_state()

    # ---------- 手动模式：推送最近 N 条（不受节假日限制） ----------
    if PUSH_RECENT > 0:
        return push_recent_mode(state)

    # 定时模式：法定节假日跳过（A 股休市）
    trading, reason = is_trading_day()
    if not trading:
        now = datetime.now(CN_TZ).strftime("%Y-%m-%d %A")
        print(f"[INFO] {now} 为{reason}，A 股休市，跳过本次抓取")
        return 0
    # 精确时间窗口：cron 用简单写法可能覆盖整点，这里再过滤一次
    if not is_trading_time():
        now = datetime.now(CN_TZ).strftime("%H:%M")
        print(f"[INFO] 当前 {now} 不在交易时段（09:15-11:30 / 13:00-15:30），跳过")
        return 0
    # 节假日库降级时提醒一次（按年份去重，避免每 5 分钟刷屏）
    if reason.startswith("⚠️"):
        year = datetime.now(CN_TZ).year
        if state.get("holiday_warn_year") != year:
            send_dingtalk(f"【NGA 监控提醒】{reason}\n节假日判断可能不准确，请升级依赖后重新部署。")
            state["holiday_warn_year"] = year
            save_state(state)

    # GitHub Actions 定时运行可能因高峰延迟而排队，避免短时间内重复执行
    last_check = state.get("last_check")
    if last_check:
        try:
            last_dt = datetime.fromisoformat(last_check)
            if datetime.now(CN_TZ) - last_dt < timedelta(minutes=4):
                print("[INFO] 距上次检查不足 4 分钟，跳过本次运行")
                return 0
        except ValueError:
            pass

    try:
        posts = fetch_posts()
    except RuntimeError as exc:
        msg = str(exc)
        print(f"[ERROR] {msg}", file=sys.stderr)
        # 登录态失效需要立即告知用户；限流/503 属临时情况，静默跳过，
        # 避免每 5 分钟向钉钉刷告警。连续失败会通过状态文件累计计数。
        if "登录态失效" in msg:
            send_dingtalk(f"【NGA 监控告警】{msg}\nCookie 可能已过期，请更新 NGA_COOKIES Secret。")
            return 1
        fails = state.get("consecutive_failures", 0) + 1
        state["consecutive_failures"] = fails
        save_state(state)
        if fails == 6:  # 约 30 分钟持续失败才提醒一次
            send_dingtalk("【NGA 监控提醒】已连续 30 分钟无法抓取（疑似被 NGA 限流），本次跳过。")
        return 0  # 不视为工作流失败

    current_pids = [p["pid"] for p in posts]
    update_cache(state, posts)

    if not state["initialized"]:
        state["seen_pids"] = current_pids
        state["initialized"] = True
        save_state(state)
        print("[INFO] 首次运行：已记录现有发言作为基线，不推送历史内容")
        send_dingtalk(f"【NGA 发言监控已启动】\n监控用户：-阿狼- (UID {AUTHOR_ID})\n基线记录 {len(current_pids)} 条发言，后续仅推送新增内容。")
        return 0

    old_seen = set(state["seen_pids"])
    new_posts = [p for p in posts if p["pid"] not in old_seen]

    state["seen_pids"] = current_pids + state["seen_pids"]
    save_state(state)

    # 抓取成功即清零连续失败计数
    if state.get("consecutive_failures"):
        state["consecutive_failures"] = 0
        save_state(state)

    if not new_posts:
        print("[INFO] 无新增发言")
        return 0

    print(f"[INFO] 发现 {len(new_posts)} 条新发言")
    message = build_message(new_posts, title="【NGA 发言监控】", limit=MAX_POSTS_PER_MSG)
    ok = send_dingtalk(message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
