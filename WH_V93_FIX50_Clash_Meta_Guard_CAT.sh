cat <<'WH_V93_CLASH_META' | bash -s -- "$@"
set -e
exec python3 - "$@" <<'WH_V93_CLASH_META_PY'
import ast
import re

PATCH_MARK = b"# V93_FIX50_CLASH_META_BACKEND_V1\n"
PATCH_END = b"# V93_FIX50_CLASH_META_BACKEND_V1_END\n"
BUILD_MARK = b"# FIX50 response boundary and request isolation\n"
RETRY_MARK = b"# V93_RETRY_SHIELD_FIX36\n"
REQ_ROUTER = "_v50_clash_backend_path"


def one(nodes, label):
    matches = list(nodes)
    if len(matches) != 1:
        raise ValueError("守卫源码未唯一定位 {}，检测到 {} 处".format(label, len(matches)))
    return matches[0]


def named(node, name):
    return isinstance(node, ast.Name) and node.id == name


def methods(tree):
    handler_cls = one(
        (node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Handler"),
        "Handler",
    )
    proxy = one(
        (node for node in handler_cls.body if isinstance(node, ast.FunctionDef) and node.name == "proxy_backend"),
        "Handler.proxy_backend",
    )
    prefetch = one(
        (node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_v36_fetch"),
        "预取函数",
    )
    return ((proxy, "self"), (prefetch, "handler"))


def request_argument(function, receiver):
    calls = (
        node for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and named(node.func.value, "connection")
        and node.func.attr == "request"
        and len(node.args) == 2
        and isinstance(node.args[0], ast.Attribute)
        and named(node.args[0].value, receiver)
        and node.args[0].attr == "command"
        and any(item.arg == "headers" and named(item.value, "headers") for item in node.keywords)
    )
    return one(calls, function.name + " 的上游请求").args[1]


def main_entry(tree):
    return one(
        (node for node in tree.body if isinstance(node, ast.If)
         and "__name__" in ast.dump(node.test) and "__main__" in ast.dump(node.test)),
        "启动入口",
    )


def verify_patch(source):
    if source.count(RUNTIME) != 1 or source.count(PATCH_MARK) != 1 or source.count(PATCH_END) != 1:
        raise ValueError("Clash Meta 补丁标记不完整")
    tree = ast.parse(source)
    main_entry(tree)
    for function, receiver in methods(tree):
        node = request_argument(function, receiver)
        if not (isinstance(node, ast.Call) and named(node.func, REQ_ROUTER) and not node.keywords
                and len(node.args) == 3 and all(named(arg, want) for arg, want in
                                               zip(node.args, (receiver, "raw_path", "headers")))):
            raise ValueError("Clash Meta 上游入口未完整接入：" + function.name)


def patch_guard(source):
    if BUILD_MARK not in source or RETRY_MARK not in source:
        raise ValueError("需要已安装 FIX50 的 WHMCS 订阅守卫")
    # Decode conservatively, without changing the on-disk source formatting.
    if not re.search(br"""["']X-WHMCS-Guard-Build["']\s*,\s*["']FIX50["']""", source):
        raise ValueError("守卫缺少 FIX50 的健康响应")
    if PATCH_MARK in source or PATCH_END in source:
        verify_patch(source)
        return source

    tree = ast.parse(source)
    lines = source.splitlines(True)
    for function, receiver in methods(tree):
        arg = request_argument(function, receiver)
        if not named(arg, "raw_path"):
            raise ValueError("已有其他 URL 转发改动：" + function.name)
        row, pos = arg.lineno - 1, arg.col_offset
        old = b"raw_path"
        if lines[row][pos:pos + len(old)] != old:
            raise ValueError("上游路径定位失败：" + function.name)
        new = ("{}({}, raw_path, headers)".format(REQ_ROUTER, receiver)).encode("ascii")
        lines[row] = lines[row][:pos] + new + lines[row][pos + len(old):]

    index = main_entry(tree).lineno - 1
    lines[index:index] = [b"\n" + RUNTIME + b"\n"]
    updated = b"".join(lines)
    verify_patch(updated)
    compile(updated, "<guard>", "exec")
    return updated


RUNTIME = r'''# V93_FIX50_CLASH_META_BACKEND_V1
import re as _v50_clash_re
from urllib.parse import parse_qsl as _v50_clash_query, urlsplit as _v50_clash_split

_V50_CLASH_META_UA = _v50_clash_re.compile(
    r"(?:^|[\s(])(?:clash[._ -]?meta(?:[._ -]?for[._ -]?android)?|mihomo|clashforwindows)(?=$|[/\s;)])",
    _v50_clash_re.I,
)
_V50_CLASH_COMPAT_UA = _v50_clash_re.compile(
    r"pass-?wall|openwrt|luci|libcurl|^clash\.meta/alpha-smart-|(?:^|[\s/(])(?:curl|wget|aria2)(?:[/\s)]|$)",
    _v50_clash_re.I,
)
_V50_CLASH_AUTO_PATHS = frozenset((
    "/modules/servers/V2raySocks/osubscribe.php",
    "/modules/servers/V2raySocks/subscribe/index.php",
))


def _v50_clash_backend_path(handler, raw_path, outgoing_headers):
    if handler.command not in ("GET", "HEAD"):
        return raw_path

    original = ""
    if handler.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        candidate = handler.headers.get("X-Original-UA") or ""
        if "\r" not in candidate and "\n" not in candidate:
            original = candidate.strip()

    ua = original or outgoing_headers.get("User-Agent", "").strip()
    if not _V50_CLASH_META_UA.search(ua) or _V50_CLASH_COMPAT_UA.search(ua):
        return raw_path

    if original:
        outgoing_headers["User-Agent"] = original

    # Change only the upstream Auto selector. All admission and accounting
    # still use the original URI. The same selector is used on every fetch.
    parsed = _v50_clash_split(raw_path)
    if parsed.path not in _V50_CLASH_AUTO_PATHS or parsed.netloc or parsed.scheme or parsed.fragment:
        return raw_path

    for key, _ in _v50_clash_query(parsed.query.replace(";", "&"), keep_blank_values=True):
        key = key.strip().lower()
        if key in ("client", "format") or key.startswith(("client[", "format[")):
            return raw_path
    if "?" not in raw_path:
        return raw_path + "?client=clash"
    return raw_path + ("" if raw_path.endswith(("?", "&")) else "&") + "client=clash"


_V50_CLASH_PREVIOUS_END_HEADERS = Handler.end_headers


def _v50_clash_end_headers(handler):
    if getattr(handler, "_v36_status", None) == 204 and handler.path.partition("?")[0] == "/health":
        handler.send_header("X-WHMCS-Guard-Clash-Meta", "1")
    return _V50_CLASH_PREVIOUS_END_HEADERS(handler)


Handler.end_headers = _v50_clash_end_headers
# V93_FIX50_CLASH_META_BACKEND_V1_END
'''.encode('utf-8')

import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import time

SERVICE = "whmcs-sub-guard.service"
ENV_FILE = Path("/etc/whmcs-sub-monitor.env")
LOCK_FILE = "/run/whmcs-menu-brief.lock"
BACKUPS = Path("/root")
BACKUP_PREFIX = "whmcs-fix50-clash-meta-backup-"
PENDING = BACKUPS / ".whmcs-fix50-clash-meta-pending.json"
FIX50_PENDING = BACKUPS / ".whmcs-fix50-pending.json"
MANIFEST = "clash-meta-backup.json"
HEALTH_HEADER = "X-WHMCS-Guard-Clash-Meta"


def settings():
    environment = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and key in ("WHMCS_V93_GUARD_FILE", "WHMCS_GUARD_PORT"):
            parts = shlex.split(value, comments=True)
            if len(parts) == 1:
                environment[key] = parts[0]
    guard = Path(environment.get("WHMCS_V93_GUARD_FILE", "/root/whmcs_sub_guard.py"))
    if not guard.is_absolute() or ".." in guard.parts:
        raise ValueError("守卫源码路径异常")
    port = int(environment.get("WHMCS_GUARD_PORT", "19010"))
    if not 1 <= port <= 65535:
        raise ValueError("守卫端口异常")
    return guard, port


def regular(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("需要普通文件：" + str(path))
    return path.read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sync_dir(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, preserve=None):
    fd, temp = tempfile.mkstemp(prefix=".whmcs-clash-meta-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            if preserve is not None:
                info = preserve.stat()
                os.fchown(stream.fileno(), info.st_uid, info.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
                for name in os.listxattr(str(preserve)):
                    os.setxattr(temp, name, os.getxattr(str(preserve), name))
            os.fsync(stream.fileno())
        os.replace(temp, str(path))
        sync_dir(path.parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def systemctl(action):
    subprocess.check_call(["systemctl", action, SERVICE], timeout=45)


def service_state():
    output = subprocess.check_output(
        ["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", SERVICE],
        timeout=8, universal_newlines=True,
    )
    values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if values.get("LoadState") != "loaded":
        raise ValueError("找不到已加载的守卫服务：" + SERVICE)
    state = values.get("ActiveState")
    if state not in ("active", "inactive", "failed"):
        raise ValueError("守卫服务处于切换状态，请稍后再运行")
    return state


def health_response(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/health")
        response = conn.getresponse()
        if response.status != 204 or response.getheader("X-WHMCS-Guard-Build") != "FIX50":
            return None
        return response.getheader(HEALTH_HEADER) == "1"
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def wait_health(port, patched):
    for _ in range(15):
        if health_response(port) is patched and service_state() == "active":
            return
        time.sleep(1)
    raise RuntimeError("FIX50 回环健康检查未确认")


def backup_json(backup, journal):
    atomic(backup / MANIFEST, json.dumps(journal, ensure_ascii=False).encode("utf-8"))


def load_backup(backup, guard):
    backup = backup.resolve(strict=True)
    info = backup.stat()
    if (not backup.is_dir() or not backup.name.startswith(BACKUP_PREFIX)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("需要本补丁生成的私有备份目录")
    journal = json.loads(regular(backup / MANIFEST).decode("utf-8"))
    if journal.get("format") != "WH-FIX50-Clash-Meta-1" or journal.get("guard") != str(guard):
        raise ValueError("备份与当前守卫路径不匹配")
    original = regular(backup / "guard.py.before")
    if digest(original) != journal["before"]:
        raise ValueError("备份文件校验失败")
    return original, journal


def mark_pending(backup, active, manage_service):
    if PENDING.exists() or PENDING.is_symlink():
        raise ValueError("存在未完成的 Clash Meta 更新，请执行 --recover")
    record = {"backup": str(backup), "active": active, "manage_service": manage_service}
    atomic(PENDING, json.dumps(record).encode("utf-8"))


def clear_pending():
    PENDING.unlink()
    sync_dir(PENDING.parent)


def recover(guard, port):
    record = json.loads(regular(PENDING).decode("utf-8"))
    backup = Path(record["backup"])
    original, journal = load_backup(backup, guard)
    current = digest(regular(guard))
    if current not in (journal["before"], journal["after"]):
        raise ValueError("守卫已被其他更新修改，无法安全覆盖")
    if current != journal["before"]:
        atomic(guard, original, preserve=guard)
    if regular(guard) != original:
        raise RuntimeError("回滚后的守卫源码校验失败")
    if record["manage_service"]:
        if record["active"]:
            systemctl("restart")
            wait_health(port, PATCH_MARK in original)
        else:
            systemctl("stop")
            if service_state() == "active":
                raise RuntimeError("服务状态尚未恢复")
    clear_pending()
    print("已恢复更新前的守卫源码。")


def install(guard, port, previous, updated, active, start):
    if regular(guard) != previous:
        raise ValueError("预检后守卫源码发生变化")

    if previous == updated:
        if active and health_response(port) is not True:
            systemctl("restart")
            wait_health(port, True)
        elif not active and start:
            try:
                systemctl("start")
                wait_health(port, True)
            except BaseException:
                systemctl("stop")
                raise
        print("Clash Meta 守卫修复已安装。")
        return

    backup = Path(tempfile.mkdtemp(prefix=BACKUP_PREFIX, dir=str(BACKUPS)))
    atomic(backup / "guard.py.before", previous)
    backup_json(backup, {
        "format": "WH-FIX50-Clash-Meta-1",
        "guard": str(guard),
        "before": digest(previous),
        "after": digest(updated),
    })
    sync_dir(backup.parent)
    if regular(guard) != previous:
        raise ValueError("备份期间守卫源码发生变化")
    mark_pending(backup, active, active or start)
    print("守卫备份 " + str(backup), flush=True)
    try:
        if regular(guard) != previous:
            raise ValueError("写入前守卫源码发生变化")
        atomic(guard, updated, preserve=guard)
        if regular(guard) != updated:
            raise RuntimeError("写入后的守卫源码校验失败")
        if active or start:
            systemctl("restart" if active else "start")
            wait_health(port, True)
        clear_pending()
    except BaseException:
        try:
            recover(guard, port)
        except Exception as error:
            print("自动回滚未确认，请用 --recover 恢复。" + str(error), file=sys.stderr)
        raise
    if active or start:
        print("Clash Meta 守卫修复完成，FIX50 本机健康检查通过。")
    else:
        print("修复源码已写入。守卫当前未运行，可用 --start 启动并检查。")
    print("需要回滚时执行同一脚本并加 --rollback " + str(backup))


def manual_rollback(backup, guard, port):
    _, journal = load_backup(backup, guard)
    if digest(regular(guard)) != journal["after"]:
        raise ValueError("该备份与当前运行文件不匹配")
    active = service_state() == "active"
    mark_pending(backup.resolve(strict=True), active, active)
    recover(guard, port)


def check(guard, port):
    current = regular(guard)
    updated = patch_guard(current)
    state = service_state()
    if state == "active" and health_response(port) is None:
        raise RuntimeError("当前守卫 /health 未确认 FIX50，请检查服务状态")
    message = "已安装" if current == updated else "可安装"
    print("FIX50 守卫只读预检通过。Clash Meta 修复{}，服务状态 {}。".format(message, state))


def main():
    parser = argparse.ArgumentParser(description="WHMCS FIX50 Clash Meta 守卫转发修复")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="只读预检")
    mode.add_argument("--start", action="store_true", help="安装并启动守卫，核验回环健康接口")
    mode.add_argument("--rollback", type=Path, metavar="BACKUP", help="按指定备份回滚")
    mode.add_argument("--recover", action="store_true", help="恢复未完成的更新事务")
    args = parser.parse_args()

    guard, port = settings()
    if args.check:
        if FIX50_PENDING.exists() or FIX50_PENDING.is_symlink():
            raise ValueError("存在未完成的原 FIX50 更新，请先处理其恢复事务")
        check(guard, port)
        return

    if os.geteuid() != 0:
        raise ValueError("请以 root 执行")
    fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        if FIX50_PENDING.exists() or FIX50_PENDING.is_symlink():
            raise ValueError("存在未完成的原 FIX50 更新，请先处理其恢复事务")
        if args.recover:
            recover(guard, port)
            return
        if PENDING.exists() or PENDING.is_symlink():
            raise ValueError("存在未完成的 Clash Meta 更新，请执行 --recover")
        if args.rollback:
            manual_rollback(args.rollback, guard, port)
            return
        active = service_state() == "active"
        if active and health_response(port) is None:
            raise RuntimeError("当前守卫 /health 未确认 FIX50，请检查服务状态")
        current = regular(guard)
        install(guard, port, current, patch_guard(current), active, args.start)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, SyntaxError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print("Clash Meta 守卫修复未完成。" + str(error), file=sys.stderr)
        sys.exit(1)

WH_V93_CLASH_META_PY
WH_V93_CLASH_META
