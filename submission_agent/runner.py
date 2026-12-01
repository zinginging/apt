"""Read indexed telemetry and publish predictions for each isolated scene."""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
from pathlib import Path
from typing import Any, Iterator

from .detector import analyze_records


TACTIC_RE = re.compile(r"^TA\d{4}$")
BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")

# 平台注入的路径
ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()


def validate_prediction(prediction: dict[str, Any]) -> None:
    if set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")
    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")
    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values or any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(value, str) or not value.strip() for value in physical_ids):
        raise ValueError("physical_id_set 必须只包含非空字符串")


def _discover_scenarios(
    data_root: Path,
) -> list[tuple[str, Path, Path]]:
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def _write_prediction(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def _run_multi_scenario(
    answer_root: Path,
    scenarios: list[tuple[str, Path, Path]],
) -> int:
    answer_root.mkdir(parents=True, exist_ok=True)
    failures = 0
    for name, index_path, data_dir in scenarios:
        target_dir = answer_root / name
        try:
            print(f"[runner] scenario={name}", file=sys.stderr)
            prediction = analyze_records(load_indexed_records(index_path, data_dir))
            validate_prediction(prediction)
            _write_prediction(target_dir / "predict.json", prediction)
        except Exception:
            failures += 1
            print(f"场景 {name}\n{traceback.format_exc()}", file=sys.stderr)
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                _write_prediction(
                    target_dir / "predict.json",
                    {"ta_physical_ids": {}, "physical_id_set": []},
                )
            except Exception:
                pass
    if not failures:
        _mark_done(answer_root)
    return 1 if failures else 0


def _mark_done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def main() -> int:
    if not ANSWER_PATH:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(ANSWER_PATH)
    (answer_root / "done.txt").unlink(missing_ok=True)
    if not DATA_PATH:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        return 1
    data_root = Path(DATA_PATH)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            return 1
        scenarios = _discover_scenarios(data_root)
        if not scenarios:
            print(f"[runner] 未在 DATA_PATH 下发现场景: {data_root}", file=sys.stderr)
            return 1
        print(f"[runner] data_root={data_root} scenarios={len(scenarios)}",
              file=sys.stderr)
        return _run_multi_scenario(answer_root, scenarios)
    except Exception:
        print(
            f"ANSWER_PATH={ANSWER_PATH!r}",
            f"DATA_PATH={DATA_PATH!r}",
            traceback.format_exc(),
            sep=chr(10),
            file=sys.stderr,
        )
        return 1


# 日志解析


def _iter_index(path: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """加载 Label_Index.json，逐条产出 (physical_record_id, {linenumber, filepath})。"""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} 不是以 physical_record_id 为键的 JSON 对象")
    for key, value in data.items():
        if not isinstance(value, dict):
            raise ValueError(f"{path} 存在非对象的索引值")
        yield key, value


def _resolve_data_path(entry: dict[str, Any], data_dir: Path) -> Path:
    raw_path = entry.get("filepath")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("索引缺少 filepath")
    relative = Path(raw_path)
    if relative.parts and relative.parts[0] == "data":
        relative = Path(*relative.parts[1:])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("索引包含不安全的数据路径")
    candidate = (data_dir / relative).resolve()
    if data_dir.resolve() not in candidate.parents:
        raise ValueError("数据路径越过数据目录")
    return candidate


def _xml_blocks(path: Path) -> Iterator[str]:
    """Stream Event fragments, including multiple fragments on a single line."""
    start = re.compile(r"<Event(?=[\s>])")
    pending = ""
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        while chunk := stream.read(65536):
            pending += chunk
            offset = 0
            while True:
                match = start.search(pending, offset)
                if match is None:
                    pending = pending[max(offset, len(pending) - 6):]
                    break
                end = pending.find("</Event>", match.end())
                if end == -1:
                    pending = pending[match.start():]
                    break
                offset = end + len("</Event>")
                yield pending[match.start():offset]


def _file_records(path: Path) -> Iterator[dict[str, Any]]:
    if path.suffix.lower() == ".xml":
        for block in _xml_blocks(path):
            yield {"raw_text": block}
        return
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        if path.name.lower().endswith(".bash_history"):
            stamp = None
            lines: list[str] = []
            for line in stream:
                line = line.rstrip("\r\n")
                if BASH_TIMESTAMP_RE.fullmatch(line):
                    if stamp is not None:
                        yield {"raw_text": "\n".join(lines), "timestamp": stamp}
                        lines = []
                    stamp = int(line[1:])
                else:
                    lines.append(line)
            if stamp is not None:
                yield {"raw_text": "\n".join(lines), "timestamp": stamp}
            else:
                for line in lines:
                    if line.strip():
                        yield {"raw_text": line}
            return
        for line in stream:
            if path.suffix.lower() in {".json", ".jsonl"} and line.strip():
                value = json.loads(line)
                if isinstance(value, dict):
                    yield value
                    continue
            yield {"raw_text": line.rstrip("\r\n")}


def load_indexed_records(index_path: Path, data_dir: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """Read each source once and map its logical record numbers to original IDs."""
    files: dict[str, dict[int, list[str]]] = {}
    for physical_id, entry in _iter_index(index_path):
        number = entry.get("linenumber")
        if type(number) is not int or number < 1:
            raise ValueError(f"Invalid record number for {physical_id}")
        files.setdefault(entry["filepath"], {}).setdefault(number, []).append(physical_id)
    for filepath, positions in files.items():
        path = _resolve_data_path({"filepath": filepath}, data_dir)
        for number, record in enumerate(_file_records(path), 1):
            ids = positions.pop(number, ())
            if ids:
                record["_source_path"] = filepath
                for physical_id in ids:
                    yield physical_id, record
            if not positions:
                break
        if positions:
            raise ValueError(f"Index exceeds record count in {filepath}")


if __name__ == "__main__":
    raise SystemExit(main())
