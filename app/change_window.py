"""变更窗口（升级方案 3.3）：审批单可指定每日执行窗口。

口径：
- 窗口为本机本地时间 HH:MM 起止，每日重复；end <= start 表示跨零点
  （如 22:00–06:00）；start == end 不合法（无法区分全天与零长）。
- 窗内（含起点、不含终点）才可批准执行；窗外批准被拒绝，审批单
  保留 pending 不自动执行、不自动删除，提示下个窗口开启时间，
  管理员可改期（改窗口时段或清除窗口）。
- 错过窗口：窗口设定（或改期）之后已有一个完整窗口结束仍未执行，
  状态标 missed，工作台提示改期或等下个窗口；下个窗口开启后仍可
  批准（每日重复窗口），不强制改期。
- 有窗口的挂单不走普通 pending 过期（approval_expire_minutes），
  否则夜里挂单等窗口必然先过期；无窗口单行为完全不变。
纯时间逻辑无 DB 依赖，供 approvals / scheduler / 测试共用。
"""
from datetime import datetime, timedelta

_FMT = "%Y-%m-%d %H:%M:%S"


def parse_hhmm(value) -> tuple[int, int] | None:
    """'HH:MM' -> (h, m)；空返回 None；格式非法抛 ValueError（中文）。"""
    text = str(value or "").strip()
    if not text:
        return None
    parts = text.split(":")
    if len(parts) != 2:
        raise ValueError(f"变更窗口时间格式不正确：{text}（应为 HH:MM，如 00:00）")
    try:
        hour, minute = int(parts[0]), int(parts[1])
    except ValueError:
        raise ValueError(
            f"变更窗口时间格式不正确：{text}（应为 HH:MM，如 00:00）") from None
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"变更窗口时间超出范围：{text}（00:00–23:59）")
    return hour, minute


def validate_window(window_start, window_end) -> tuple[str, str]:
    """校验并归一化窗口起止，返回 ('HH:MM', 'HH:MM') 或 ('', '')。

    两者须同时填或同时空；相等不合法。非法抛 ValueError（中文）。
    """
    start = parse_hhmm(window_start)
    end = parse_hhmm(window_end)
    if (start is None) != (end is None):
        raise ValueError("变更窗口起止时间须同时填写（或同时留空表示不限窗口）")
    if start is None:
        return "", ""
    if start == end:
        raise ValueError(
            "变更窗口起止时间不能相同；跨零点请写如 22:00–06:00，"
            "不限窗口请留空")
    return (f"{start[0]:02d}:{start[1]:02d}",
            f"{end[0]:02d}:{end[1]:02d}")


def _at(day: datetime, hhmm: tuple[int, int]) -> datetime:
    return day.replace(hour=hhmm[0], minute=hhmm[1], second=0, microsecond=0)


def window_interval_containing(window_start: str, window_end: str,
                               now: datetime):
    """now 所在窗口区间 (start_dt, end_dt)；窗外返回 None。"""
    start = parse_hhmm(window_start)
    end = parse_hhmm(window_end)
    if start is None or end is None:
        return None
    crosses = end <= start
    for offset in (0, -1):
        day = now + timedelta(days=offset)
        begin = _at(day, start)
        finish = _at(day, end) + (timedelta(days=1) if crosses
                                  else timedelta(0))
        if begin <= now < finish:
            return begin, finish
    return None


def next_window_interval(window_start: str, window_end: str,
                         now: datetime):
    """当前或下一个窗口区间：窗内返回当前区间，窗外返回下个区间。"""
    current = window_interval_containing(window_start, window_end, now)
    if current:
        return current
    start = parse_hhmm(window_start)
    end = parse_hhmm(window_end)
    crosses = end <= start
    for offset in (0, 1):
        day = now + timedelta(days=offset)
        begin = _at(day, start)
        if begin > now:
            finish = _at(day, end) + (timedelta(days=1) if crosses
                                      else timedelta(0))
            return begin, finish
    raise AssertionError("unreachable")  # 每日窗口必有下一次


def _parse_dt(text) -> datetime | None:
    text = str(text or "").strip()
    if not text:
        return None
    for fmt in (_FMT, "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def window_state(window_start: str, window_end: str, window_set_at: str = "",
                 now: datetime | None = None) -> dict:
    """窗口状态结构（审批卡/批准校验/提醒共用）。

    state: none（不限窗口）| open（窗内可批准）| waiting（窗外等开启）|
    missed（已错过至少一个完整窗口且当前窗外，保留挂单提示改期）。
    """
    now = now or datetime.now()
    if not (window_start and window_end):
        return {"has_window": False, "state": "none", "window_start": "",
                "window_end": "", "crosses_midnight": False,
                "in_window": True, "current_window_start": "",
                "current_window_end": "", "next_window_start": "",
                "next_window_end": "", "window_set_at": "", "label": "不限窗口"}
    start, end = validate_window(window_start, window_end)
    crosses = parse_hhmm(end) <= parse_hhmm(start)
    current = window_interval_containing(start, end, now)
    nxt = next_window_interval(start, end, now)
    missed = False
    if not current:
        anchor = _parse_dt(window_set_at)
        if anchor is not None:
            # 设定后第一个窗口区间的结束时刻 <= now => 已完整错过一窗。
            # 若设定时正窗内，该窗即第一个区间；窗外则下个区间。
            first = next_window_interval(start, end, anchor)
            # 锚点恰在窗口内但设定动作本身不算错过，须等该窗结束
            if first[1] <= now:
                missed = True
    state = "open" if current else ("missed" if missed else "waiting")
    label = (f"变更窗口 {start}–{end}"
             + ("（跨零点）" if crosses else "")
             + "（本机本地时间）")
    if state == "open":
        label += f"，窗口已开启，{current[1].strftime('%m-%d %H:%M')} 关闭"
    elif state == "missed":
        label += (f"，已错过上一窗口（保留挂单未自动执行），"
                  f"下个窗口 {nxt[0].strftime('%m-%d %H:%M')} 开启，"
                  "可等窗口或改期")
    else:
        label += f"，下个窗口 {nxt[0].strftime('%m-%d %H:%M')} 开启"
    return {
        "has_window": True, "state": state,
        "window_start": start, "window_end": end,
        "crosses_midnight": crosses,
        "in_window": bool(current),
        "current_window_start": current[0].strftime(_FMT) if current else "",
        "current_window_end": current[1].strftime(_FMT) if current else "",
        "next_window_start": nxt[0].strftime(_FMT),
        "next_window_end": nxt[1].strftime(_FMT),
        "window_set_at": window_set_at or "",
        "label": label,
    }
