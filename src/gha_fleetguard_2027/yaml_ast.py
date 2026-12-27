"""Pure-stdlib line-aware YAML/AST subset parser for GitHub Actions files."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-])?(\d+)?$")
_INT_RE = re.compile(r"^-?\d+$")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")


@dataclass
class YamlNode:
    """Line-aware YAML AST node."""

    kind: str
    value: Any
    line: int
    end_line: int
    key_lines: dict[str, int] = field(default_factory=dict)
    comment: str = ""

    def to_plain(self) -> Any:
        """Convert AST node recursively into plain Python values."""
        if self.kind == "map":
            return {k: v.to_plain() for k, v in self.value.items()}
        if self.kind == "seq":
            return [item.to_plain() for item in self.value]
        return self.value

    def get(self, key: str, default: YamlNode | None = None) -> YamlNode | None:
        """Return child AST node for mapping keys."""
        if self.kind != "map":
            return default
        return self.value.get(key, default)


def _strip_comment(raw_line: str) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw_line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw_line[idx - 1].isspace():
                return raw_line[:idx].rstrip(), raw_line[idx + 1 :].strip()
    return raw_line.rstrip(), ""


def _unquote(text: str) -> tuple[str, bool]:
    s = text.strip()
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'"), True
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1].replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n")
        return inner, True
    return s, False


def _coerce_scalar(text: str) -> Any:
    unquoted, was_quoted = _unquote(text)
    if was_quoted:
        return unquoted
    low = unquoted.lower()
    if low in ("null", "~", ""):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT_RE.fullmatch(unquoted):
        return int(unquoted)
    if _FLOAT_RE.fullmatch(unquoted):
        return float(unquoted)
    return unquoted


def _split_key_value(content: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                if idx + 1 == len(content) or content[idx + 1].isspace():
                    key_raw = content[:idx].strip()
                    rest = content[idx + 1 :].strip()
                    key, _ = _unquote(key_raw)
                    return key, rest
    return None


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _flow_balanced(text: str) -> bool:
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in text:
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
    return depth <= 0


def _parse_flow(*, text: str, line: int, end_line: int, comment: str = "") -> YamlNode:
    s = text.strip()
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return YamlNode("seq", [], line, end_line, comment=comment)
        nodes = [_parse_flow(text=part, line=line, end_line=end_line) for part in _split_flow_items(inner)]
        return YamlNode("seq", nodes, line, end_line, comment=comment)
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        mapping: dict[str, YamlNode] = {}
        key_lines: dict[str, int] = {}
        if inner:
            for part in _split_flow_items(inner):
                kv = _split_key_value(part)
                if kv is not None:
                    k, v = kv
                    mapping[k] = _parse_flow(text=v, line=line, end_line=end_line) if v else YamlNode("scalar", None, line, end_line)
                    key_lines[k] = line
        return YamlNode("map", mapping, line, end_line, key_lines=key_lines, comment=comment)
    return YamlNode("scalar", _coerce_scalar(s), line, end_line, comment=comment)


def _next_content_index(lines: list[str], idx: int) -> int:
    total = len(lines)
    while idx < total:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            idx += 1
            continue
        return idx
    return total


def _indent_of(raw_line: str) -> int:
    return len(raw_line) - len(raw_line.lstrip(" "))


def _collect_flow(lines: list[str], idx: int, initial: str) -> tuple[str, int]:
    parts = [initial]
    end_idx = idx
    combined = initial
    while not _flow_balanced(combined) and end_idx + 1 < len(lines):
        end_idx += 1
        code, _ = _strip_comment(lines[end_idx])
        parts.append(code.strip())
        combined = " ".join(parts)
    return combined, end_idx


def _parse_block_scalar(*, lines: list[str], idx: int, min_indent: int, header: str) -> tuple[YamlNode, int]:
    match = _BLOCK_SCALAR_RE.fullmatch(header.strip())
    style = match.group(1) if match else "|"
    chomp = (match.group(2) or "") if match else ""
    start_line = idx + 1
    cur = idx + 1
    block_indent: int | None = None
    collected: list[str] = []
    last_line = start_line
    while cur < len(lines):
        raw = lines[cur]
        if not raw.strip():
            collected.append("")
            cur += 1
            continue
        ind = _indent_of(raw)
        if block_indent is None:
            if ind < min_indent:
                break
            block_indent = ind
        if ind < block_indent:
            break
        collected.append(raw[block_indent:])
        last_line = cur + 1
        cur += 1
    while collected and collected[-1] == "" and chomp != "+":
        collected.pop()
    joined = ("\n" if style == "|" else " ").join(collected)
    if chomp != "-" and collected:
        joined += "\n"
    return YamlNode("scalar", joined, start_line, last_line), cur


def _parse_value(
    *,
    lines: list[str],
    idx: int,
    base_indent: int,
    rest: str,
    comment: str,
) -> tuple[YamlNode, int]:
    line_no = idx + 1
    if rest:
        if _BLOCK_SCALAR_RE.fullmatch(rest):
            return _parse_block_scalar(lines=lines, idx=idx, min_indent=base_indent + 1, header=rest)
        if rest[0] in "[{":
            combined, end_idx = _collect_flow(lines, idx, rest)
            return _parse_flow(text=combined, line=line_no, end_line=end_idx + 1, comment=comment), end_idx + 1
        return YamlNode("scalar", _coerce_scalar(rest), line_no, line_no, comment=comment), idx + 1

    nxt = _next_content_index(lines, idx + 1)
    if nxt >= len(lines):
        return YamlNode("scalar", None, line_no, line_no, comment=comment), nxt
    nxt_ind = _indent_of(lines[nxt])
    nxt_code, _ = _strip_comment(lines[nxt])
    nxt_stripped = nxt_code.lstrip(" ")
    if nxt_ind > base_indent or (nxt_ind == base_indent and (nxt_stripped == "-" or nxt_stripped.startswith("- "))):
        node, next_idx = _parse_block(lines=lines, idx=nxt, min_indent=nxt_ind)
        if node is not None:
            return node, next_idx
    return YamlNode("scalar", None, line_no, line_no, comment=comment), nxt


def _parse_seq(*, lines: list[str], idx: int, base_indent: int) -> tuple[YamlNode, int]:
    items: list[YamlNode] = []
    start_line = idx + 1
    last_line = start_line
    cur = idx
    while cur < len(lines):
        cur = _next_content_index(lines, cur)
        if cur >= len(lines):
            break
        raw = lines[cur]
        ind = _indent_of(raw)
        if ind != base_indent:
            break
        code, comment = _strip_comment(raw)
        stripped = code.lstrip(" ")
        if stripped != "-" and not stripped.startswith("- "):
            break
        item_line = cur + 1
        after_dash = stripped[1:].lstrip(" ")
        if not after_dash:
            nxt = _next_content_index(lines, cur + 1)
            if nxt < len(lines) and _indent_of(lines[nxt]) > base_indent:
                child, cur = _parse_block(lines=lines, idx=nxt, min_indent=base_indent + 1)
                if child is not None:
                    items.append(child)
                    last_line = child.end_line
                    continue
            items.append(YamlNode("scalar", None, item_line, item_line, comment=comment))
            last_line = item_line
            cur += 1
            continue

        kv = _split_key_value(after_dash)
        if kv is not None:
            first_key, first_rest = kv
            item_indent = len(raw) - len(after_dash)
            mapping: dict[str, YamlNode] = {}
            key_lines: dict[str, int] = {}
            val_node, cur = _parse_value(lines=lines, idx=cur, base_indent=item_indent, rest=first_rest, comment=comment)
            mapping[first_key] = val_node
            key_lines[first_key] = item_line
            end_line = val_node.end_line
            sib_node, cur = _parse_map_entries(
                lines=lines,
                idx=cur,
                base_indent=item_indent,
                existing=(mapping, key_lines),
            )
            end_line = max(end_line, sib_node.end_line)
            items.append(YamlNode("map", mapping, item_line, end_line, key_lines=key_lines))
            last_line = end_line
            continue

        if _BLOCK_SCALAR_RE.fullmatch(after_dash):
            scalar_node, cur = _parse_block_scalar(lines=lines, idx=cur, min_indent=base_indent + 1, header=after_dash)
            items.append(scalar_node)
            last_line = scalar_node.end_line
            continue
        if after_dash[0] in "[{":
            combined, end_idx = _collect_flow(lines, cur, after_dash)
            flow_node = _parse_flow(text=combined, line=item_line, end_line=end_idx + 1, comment=comment)
            items.append(flow_node)
            last_line = flow_node.end_line
            cur = end_idx + 1
            continue
        items.append(YamlNode("scalar", _coerce_scalar(after_dash), item_line, item_line, comment=comment))
        last_line = item_line
        cur += 1
    return YamlNode("seq", items, start_line, last_line), cur


def _parse_map_entries(
    *,
    lines: list[str],
    idx: int,
    base_indent: int,
    existing: tuple[dict[str, YamlNode], dict[str, int]] | None = None,
) -> tuple[YamlNode, int]:
    mapping, key_lines = existing if existing is not None else ({}, {})
    start_line = min(key_lines.values()) if key_lines else idx + 1
    last_line = start_line
    cur = idx
    while cur < len(lines):
        cur = _next_content_index(lines, cur)
        if cur >= len(lines):
            break
        raw = lines[cur]
        ind = _indent_of(raw)
        if ind != base_indent:
            break
        code, comment = _strip_comment(raw)
        stripped = code.lstrip(" ")
        if stripped == "-" or stripped.startswith("- "):
            break
        kv = _split_key_value(stripped)
        if kv is None:
            break
        key, rest = kv
        key_line = cur + 1
        val_node, cur = _parse_value(lines=lines, idx=cur, base_indent=base_indent, rest=rest, comment=comment)
        mapping[key] = val_node
        key_lines[key] = key_line
        last_line = max(last_line, val_node.end_line)
    return YamlNode("map", mapping, start_line, last_line, key_lines=key_lines), cur


def _parse_block(*, lines: list[str], idx: int, min_indent: int) -> tuple[YamlNode | None, int]:
    cur = _next_content_index(lines, idx)
    if cur >= len(lines):
        return None, cur
    raw = lines[cur]
    ind = _indent_of(raw)
    if ind < min_indent:
        return None, cur
    code, comment = _strip_comment(raw)
    stripped = code.lstrip(" ")
    if stripped == "-" or stripped.startswith("- "):
        return _parse_seq(lines=lines, idx=cur, base_indent=ind)
    if _split_key_value(stripped) is not None:
        return _parse_map_entries(lines=lines, idx=cur, base_indent=ind)
    if stripped[0] in "[{":
        combined, end_idx = _collect_flow(lines, cur, stripped)
        return _parse_flow(text=combined, line=cur + 1, end_line=end_idx + 1, comment=comment), end_idx + 1
    return YamlNode("scalar", _coerce_scalar(stripped), cur + 1, cur + 1, comment=comment), cur + 1


def parse_yaml_ast(text: str) -> YamlNode:
    """Parse YAML text into a line-aware YamlNode AST using pure stdlib."""
    if not isinstance(text, str):
        raise TypeError("YAML input must be a string")
    cleaned = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = cleaned.split("\n")
    node, _ = _parse_block(lines=lines, idx=0, min_indent=0)
    if node is None:
        return YamlNode("map", {}, 1, max(1, len(lines)))
    return node
