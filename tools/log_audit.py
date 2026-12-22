#!/usr/bin/env python3
"""Read Investigator logs in a local browser, or export a standalone HTML snapshot."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
import webbrowser


ASSETS = Path(__file__).with_name("log_audit")
TASK_NAME = re.compile(r"task_([1-9][0-9]*)\.jsonl\Z")
FENCE = re.compile(r"^(`{3,}|~{3,})(.*)$")
FIELD = re.compile(r"^(?:# )?([A-Za-z][A-Za-z0-9_ .()/+-]*):[ \t]*(.*)$")


def parse_blocks(content, protocol=False, depth=0):
    """Parse display structure, without interpreting evidence as execution state."""
    if depth > 20:
        return [{"type": "text", "text": content}]
    try:
        value = read_json(content.strip())
        if isinstance(value, (dict, list)):
            return [{"type": "json", "value": value}]
    except ValueError:
        pass
    lines, blocks, index = content.splitlines(), [], 0

    def field(line):
        return FIELD.match(line) if "\t" not in line and not re.match(r"^[A-Za-z]:[\\/]", line) else None

    def boundary(line):
        return (not line.strip() or FENCE.match(line) or line.startswith("#") or
                ("\t" in line and not line.startswith((" ", "\t"))) or field(line))

    while index < len(lines):
        line = lines[index]
        if not line.strip() or (protocol and line.startswith("# has_more:")):
            index += 1
            continue
        fence = FENCE.match(line)
        if fence:
            token, language = fence.groups()
            end = index + 1
            while end < len(lines):
                close = FENCE.match(lines[end])
                if close and close[1][0] == token[0] and len(close[1]) >= len(token) and not close[2].strip():
                    break
                end += 1
            text = "\n".join(lines[index + 1:end])
            children = (parse_blocks(text, depth=depth + 1) if language.strip().lower() in ("", "text", "tsv", "json")
                        else [{"type": "text", "text": text}])
            blocks.append({"type": "container", "language": language.strip(), "blocks": children,
                           "unclosed": end == len(lines)})
            index = end + 1
            continue
        if "\t" in line and not line.startswith((" ", "\t")):
            headers, rows = line.split("\t"), []
            index += 1
            while index < len(lines) and lines[index].strip():
                row = lines[index]
                if FENCE.match(row) or row.startswith("#") or field(row):
                    break
                rows.append(row.split("\t"))
                index += 1
            blocks.append({"type": "table", "headers": headers, "rows": rows,
                           "ragged_rows": [i + 1 for i, row in enumerate(rows) if len(row) != len(headers)]})
            continue
        match = field(line)
        if match:
            if not match[2] and index + 1 < len(lines) and FENCE.match(lines[index + 1]):
                blocks.append({"type": "heading", "text": match[1]})
                index += 1
                continue
            entries = []
            while index < len(lines) and (match := field(lines[index])):
                if protocol and lines[index].startswith("# has_more:"):
                    break
                entries.append({"name": match[1], "value": match[2]})
                index += 1
            blocks.append({"type": "fields", "entries": entries})
            continue
        heading = re.match(r"^#{1,6}\s+(.+)$", line)
        if heading:
            blocks.append({"type": "heading", "text": heading[1]})
            index += 1
            continue
        text_lines = [line]
        index += 1
        while index < len(lines) and not boundary(lines[index]):
            text_lines.append(lines[index])
            index += 1
        if len(text_lines) > 1 and any(part.startswith((" ", "\t")) for part in text_lines):
            roots, stack = [], []
            for part in text_lines:
                expanded = part.expandtabs(4)
                indent = len(expanded) - len(expanded.lstrip())
                node = {"text": expanded.strip(), "children": []}
                while stack and indent <= stack[-1][0]:
                    stack.pop()
                (stack[-1][1]["children"] if stack else roots).append(node)
                stack.append((indent, node))
            blocks.append({"type": "tree", "nodes": roots})
        else:
            blocks.append({"type": "text", "text": "\n".join(text_lines)})
    return blocks


def parse_receipt(content):
    status, more = receipt_markers(content)
    lines = content.splitlines()
    index = 1 if status != "unknown" else 0
    details = []
    if index < len(lines) and lines[index].startswith("# details:"):
        inline = lines[index][len("# details:"):].lstrip()
        if inline:
            details.append(inline)
        index += 1
        fence = FENCE.match(lines[index]) if index < len(lines) else None
        if fence and not inline:
            token = fence[1]
            index += 1
            while index < len(lines):
                close = FENCE.match(lines[index])
                if close and close[1][0] == token[0] and len(close[1]) >= len(token) and not close[2].strip():
                    index += 1
                    break
                details.append(lines[index])
                index += 1
        else:
            while index < len(lines) and lines[index].strip():
                if lines[index].startswith("#") or FENCE.match(lines[index]) or FIELD.match(lines[index]):
                    break
                details.append(lines[index])
                index += 1
    return {"status": status, "has_more": more, "details": "\n".join(details),
            "blocks": parse_blocks("\n".join(lines[index:]), protocol=True)}


def input_sections(content):
    """Split platform background sections only outside evidence fences."""
    sections, title, lines, fence = [], "背景正文", [], None
    for line in content.splitlines():
        marker = FENCE.match(line)
        if marker:
            token, suffix = marker.groups()
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence) and not suffix.strip():
                fence = None
        heading = re.match(r"^## (.+)$", line) if fence is None and marker is None else None
        if heading:
            if lines:
                sections.append({"title": title, "content": "\n".join(lines)})
            title, lines = heading[1], []
        else:
            lines.append(line)
    if lines:
        sections.append({"title": title, "content": "\n".join(lines)})
    return sections


def host_timezone(content):
    """Read the baseline identity field, using the same blocks as the viewer."""
    def identity_value(blocks):
        for block in blocks:
            if block["type"] == "container":
                if not block["unclosed"]:
                    value = identity_value(block["blocks"])
                    if value:
                        return value
            elif block["type"] == "table" and block["headers"] == ["field", "value"]:
                for row in block["rows"]:
                    if len(row) == 2 and row[0] == "timezone":
                        return row[1]
            elif block["type"] == "fields":
                for entry in block["entries"]:
                    if entry["name"] == "timezone":
                        return entry["value"]
        return None

    for section in input_sections(content):
        if section["title"] != "Host baseline":
            continue
        identity = []
        in_identity = False
        for block in parse_blocks(section["content"]):
            if block["type"] == "heading":
                if in_identity:
                    break
                in_identity = block["text"] == "Host identity"
            elif in_identity:
                identity.append(block)
        value = identity_value(identity)
        if value and re.fullmatch(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)+|UTC", value):
            return value
    return None


def receipt_markers(content):
    """Evidence inside fenced blocks cannot supply protocol markers."""
    status_match = re.match(r"\A# status: (ok|limited|failed)(?:\r?\n|\Z)", content)
    more = False
    fence = None
    for line in content.splitlines():
        marker = re.match(r"^(`{3,}|~{3,})(.*)$", line)
        if marker:
            token, suffix = marker.groups()
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence) and not suffix.strip():
                fence = None
        elif fence is None and line.startswith("# has_more:"):
            more = True
    return status_match.group(1) if status_match else "unknown", more


def check_record(record):
    if not isinstance(record, dict):
        raise ValueError("记录必须是 JSON 对象")
    if not isinstance(record.get("time"), str) or not isinstance(record.get("event"), str):
        raise ValueError("time、event 必须是字符串")
    data = record.get("data")
    if not isinstance(data, dict):
        raise ValueError("data 必须是对象")
    kind = record["event"]
    if kind in ("llm_request", "llm_response"):
        if type(data.get("llm_call_number")) is not int or data["llm_call_number"] < 1:
            raise ValueError("llm_call_number 必须是正整数")
    if kind == "llm_response":
        for field in ("content", "reasoning", "finish_reason"):
            if field in data and not isinstance(data[field], str):
                raise ValueError(f"{field} 必须是字符串")
        for field in ("tool_calls", "tool_results"):
            if not isinstance(data.get(field, []), list):
                raise ValueError(f"{field} 必须是数组")
            for item in data.get(field, []):
                fields = ("id", "name", "arguments") if field == "tool_calls" else ("tool_call_id", "content")
                if not isinstance(item, dict) or any(not isinstance(item.get(k), str) for k in fields):
                    raise ValueError(f"{field} 的每项必须包含字符串字段 {', '.join(fields)}")
        if "input_tokens" in data and (type(data["input_tokens"]) is not int or data["input_tokens"] < 0):
            raise ValueError("input_tokens 必须是非负整数")


def reject_constant(value):
    raise ValueError(f"非标准 JSON 常量 {value}")


def read_json(value):
    return json.loads(value, parse_constant=reject_constant)


def load_logs(source):
    source = source.expanduser().resolve()
    if source.is_file():
        if not TASK_NAME.fullmatch(source.name):
            raise ValueError("输入文件须命名为 task_<id>.jsonl")
        files = [source]
        logs = source.parent.parent if source.parent.name == "tasks" else source.parent
    elif source.is_dir():
        logs = source / "logs" if (source / "logs").is_dir() else source
        if logs.name == "tasks":
            task_dir, logs = logs, logs.parent
        else:
            task_dir = logs / "tasks" if (logs / "tasks").is_dir() else logs
        files = sorted((f for f in task_dir.glob("task_*.jsonl") if TASK_NAME.fullmatch(f.name)),
                       key=lambda f: int(TASK_NAME.fullmatch(f.name).group(1)))
    else:
        raise ValueError(f"路径不存在：{source}")
    if not files:
        raise ValueError(f"没有找到 task_<id>.jsonl：{source}")

    diagnostics = []
    metadata = {}
    graph = logs / "tasks.json"
    if graph.exists():
        try:
            tasks = read_json(graph.read_text(encoding="utf-8-sig"))
            if not isinstance(tasks, list):
                raise ValueError("任务图必须是数组")
            for task in tasks:
                if not isinstance(task, dict) or type(task.get("task_id")) is not int:
                    raise ValueError("任务图条目必须含整数 task_id")
                metadata[task["task_id"]] = task
        except (OSError, UnicodeError, ValueError) as exc:
            diagnostics.append(f"{graph}: {exc}")
    else:
        diagnostics.append("未找到 tasks.json；仅展示 JSONL 中的任务。")

    events = []
    for path in files:
        task_id = int(TASK_NAME.fullmatch(path.name).group(1))
        metadata.setdefault(task_id, {"task_id": task_id})
        try:
            # Decode per line so one damaged byte sequence does not discard a task.
            with path.open("rb") as stream:
                for line_number, raw in enumerate(stream, 1):
                    if not raw.strip():
                        continue
                    event = {"id": f"{task_id}:{line_number}", "task_id": task_id,
                             "file": str(path), "line": line_number,
                             "fingerprint": hashlib.sha256(raw).hexdigest(), "flags": []}
                    try:
                        text = raw.decode("utf-8-sig" if line_number == 1 else "utf-8")
                        record = read_json(text)
                        check_record(record)
                        event.update(record=record)
                    except (UnicodeError, ValueError) as exc:
                        text = raw.decode("utf-8", errors="replace")
                        event.update(record={"time": "", "event": "parse_error",
                                             "data": {"error": str(exc), "raw": text}})
                        event["flags"].append("parse_error")
                        diagnostics.append(f"{path.name}:{line_number}: {exc}")
                    event["raw"] = text.rstrip("\r\n")
                    events.append(event)
        except OSError as exc:
            diagnostics.append(f"{path}: {exc}")

    requests = defaultdict(list)
    responses = defaultdict(list)
    inputs = defaultdict(list)
    for event in events:
        record, data = event["record"], event["record"]["data"]
        key = (event["task_id"], data.get("llm_call_number"))
        if record["event"] == "llm_request":
            requests[key].append(event)
        elif record["event"] == "llm_response":
            responses[key].append(event)
        elif record["event"] in ("llm_input", "user_message"):
            inputs[event["task_id"]].append(event)
            content = data.get("content", "")
            event["input_sections"] = input_sections(content) if isinstance(content, str) else []

    for key, group in requests.items():
        for event in group:
            event["context_ids"] = [item["id"] for item in inputs[event["task_id"]]
                                    if item["file"] == event["file"] and item["line"] < event["line"]]
            if not responses[key]:
                event["flags"].append("no_response")
            if len(group) > 1:
                event["flags"].append("duplicate_request")
    for key, group in responses.items():
        for event in group:
            flags = event["flags"]
            data = event["record"]["data"]
            if len(requests[key]) == 1:
                request = requests[key][0]
                event["request_id"] = request["id"]
                request.setdefault("response_ids", []).append(event["id"])
                try:
                    delta = (datetime.fromisoformat(event["record"]["time"].replace("Z", "+00:00")) -
                             datetime.fromisoformat(request["record"]["time"].replace("Z", "+00:00"))).total_seconds()
                    if delta >= 0:
                        event["elapsed_seconds"] = delta
                except (ValueError, TypeError):
                    pass
            else:
                flags.append("no_request" if not requests[key] else "duplicate_request")
            if len(group) > 1:
                flags.append("duplicate_response")
            if not data.get("reasoning", "").strip():
                flags.append("no_reasoning")
            if data.get("finish_reason") == "length":
                flags.append("length")
            calls = data.get("tool_calls", [])
            results = [dict(result) for result in data.get("tool_results", [])]
            call_counts = Counter(call["id"] for call in calls)
            result_counts = Counter(result["tool_call_id"] for result in results)
            tools = []
            for call in calls:
                matched = [r for r in results if r["tool_call_id"] == call["id"]]
                tool = dict(call, results=matched, flags=[])
                if not call["id"] or call_counts[call["id"]] > 1:
                    tool["flags"].append("duplicate_call")
                if not matched:
                    tool["flags"].append("missing_result")
                if result_counts[call["id"]] > 1:
                    tool["flags"].append("duplicate_result")
                try:
                    args = read_json(call["arguments"])
                    if not isinstance(args, dict):
                        raise ValueError("参数不是对象")
                    tool["parsed_arguments"] = args
                except ValueError:
                    tool["flags"].append("invalid_arguments")
                tools.append(tool)
            for result in results:
                result["parsed"] = parse_receipt(result["content"])
                result["status"] = result["parsed"]["status"]
                result["has_more"] = result["parsed"]["has_more"]
                if result["status"] != "ok":
                    flags.append(result["status"])
                if not result["content"].strip():
                    flags.append("empty_result")
                if result["has_more"]:
                    flags.append("has_more")
                if result["tool_call_id"] not in call_counts:
                    flags.append("orphan_result")
            for tool in tools:
                flags.extend(tool["flags"])
            event["tools"] = tools
            event["orphan_results"] = [r for r in results if r["tool_call_id"] not in call_counts]
            event["flags"] = list(dict.fromkeys(flags))

    def instant(event):
        try:
            value = datetime.fromisoformat(event["record"]["time"].replace("Z", "+00:00"))
            return value.timestamp() if value.tzinfo else (value - datetime(1970, 1, 1)).total_seconds()
        except (ValueError, OverflowError):
            return float("inf")

    events.sort(key=lambda event: (instant(event), event["task_id"], event["line"]))
    time_zone = None
    for event in events:
        record = event["record"]
        if record["event"] != "llm_input":
            continue
        content = record["data"].get("content", "")
        if not isinstance(content, str):
            continue
        time_zone = host_timezone(content)
        if time_zone:
            break
    if not time_zone:
        for event in reversed(events):
            if instant(event) == float("inf"):
                continue
            match = re.search(r"(Z|[+-]\d{2}:\d{2})$", event["record"]["time"])
            if match:
                time_zone = "+00:00" if match[1] == "Z" else match[1]
                break
    summaries = []
    for task_id, task in sorted(metadata.items()):
        items = [e for e in events if e["task_id"] == task_id]
        summaries.append(dict(task, event_count=len(items),
                              input_ids=[item["id"] for item in inputs[task_id]],
                              response_count=sum(e["record"]["event"] == "llm_response" for e in items),
                              tool_count=sum(len(e.get("tools", [])) for e in items)))
    system = ""
    try:
        if (logs / "system.log").exists():
            system = (logs / "system.log").read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        diagnostics.append(f"system.log: {exc}")
    return {"source": str(source), "loaded_at_ms": int(datetime.now().timestamp() * 1000), "time_zone": time_zone,
            "tasks": summaries, "events": events, "diagnostics": diagnostics, "system_log": system}


def standalone_html(data):
    # '<' must be escaped even inside JSON strings to prevent closing the script tag.
    encoded = json.dumps(data, ensure_ascii=False, allow_nan=False).replace("<", "\\u003c")
    page = (ASSETS / "index.html").read_text(encoding="utf-8")
    page = page.replace('<link rel="stylesheet" href="/style.css">',
                        "<style>" + (ASSETS / "style.css").read_text(encoding="utf-8") + "</style>")
    page = page.replace('<script src="/app.js" defer></script>',
                        '<script id="snapshot" type="application/json">' + encoded + '</script>\n' +
                        '<script src="/app.js" defer></script>')
    for name in ("vendor/markdown-it.min.js", "app.js"):
        # Escape script end tags in bundled sources as well as snapshot data.
        script = (ASSETS / name).read_text(encoding="utf-8")
        script = re.sub(r"</script", lambda match: r"<\/" + match[0][2:], script, flags=re.IGNORECASE)
        page = page.replace(f'<script src="/{name}" defer></script>', "<script>" + script + "</script>")
    return page


def make_handler(source):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            route = urlsplit(self.path).path
            try:
                if route == "/api/data":
                    body = json.dumps(load_logs(source), ensure_ascii=False, allow_nan=False).encode("utf-8")
                    content_type = "application/json; charset=utf-8"
                elif route in ("/", "/app.js", "/style.css", "/vendor/markdown-it.min.js"):
                    name = "index.html" if route == "/" else route[1:]
                    body = (ASSETS / name).read_bytes()
                    content_type = ("text/html" if route == "/" else "text/css" if route == "/style.css" else "text/javascript") + "; charset=utf-8"
                else:
                    self.send_error(404)
                    return
            except (OSError, ValueError) as exc:
                self.send_error(500, explain=str(exc))
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                # Navigating away can cancel a large response.
                pass

        def log_message(self, format, *args):
            if args and str(args[1] if len(args) > 1 else "") not in ("200", "304"):
                super().log_message(format, *args)

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="运行目录、logs、tasks 目录或 task_<id>.jsonl")
    parser.add_argument("--port", type=int, default=8765, help="本机监听端口，默认 8765；0 为自动分配")
    parser.add_argument("--open", action="store_true", help="自动打开浏览器")
    parser.add_argument("--export", type=Path, metavar="HTML", help="导出独立 HTML 后退出")
    args = parser.parse_args()
    try:
        if not 0 <= args.port <= 65535:
            raise ValueError("端口必须在 0 到 65535 之间")
        data = load_logs(args.source)
        if args.export:
            output = args.export.expanduser().resolve()
            # Do not accidentally overwrite a source log or an application asset.
            if output.suffix.lower() not in (".html", ".htm"):
                raise ValueError("导出文件扩展名须为 .html 或 .htm")
            output.write_text(standalone_html(data), encoding="utf-8")
            print(f"已导出：{output}（{len(data['tasks'])} 个任务，{len(data['events'])} 条事件）")
            return
        with ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.source.resolve())) as server:
            url = f"http://127.0.0.1:{server.server_port}"
            print(f"日志审计：{url}\n来源：{data['source']}\n按 Ctrl+C 退出。", flush=True)
            if args.open:
                webbrowser.open(url)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    except (OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
