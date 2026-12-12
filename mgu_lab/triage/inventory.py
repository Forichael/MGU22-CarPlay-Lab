"""只读枚举包成员。二进制 ZIP 成员按需在系统临时目录解压。"""

import re
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from zipfile import ZipFile, ZipInfo


PCAP_MAGIC = {bytes.fromhex(value) for value in (
    "d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "0a0d0d0a",
)}


def classify(name):
    path = PurePosixPath(name.lower())
    leaf = path.name
    if re.search(r"\.(?:cfa|btsnoop|pklg|snoop)(?:[._-]\d+)?$", leaf):
        return "hci"
    if re.search(r"\.(?:pcapng|pcap)(?:[.\-_]?\d+)?(?:\.gz)?$", leaf) or re.fullmatch(
        r"(?:baseline|previous)-pcap[.\-_]?\d*", leaf
    ):
        return "pcap"
    if leaf == "app-fallback.log" or re.fullmatch(r"(?:anycar|hypercar)-session\.log(?:\.\d+)?", leaf):
        return "app"
    if leaf == "wire-events.jsonl":
        return "wire"
    if leaf == "timeline.txt":
        return "timeline"
    if leaf in {"metadata.txt", "clock.txt"}:
        return "metadata"
    if leaf in {"wifi.log", "entry.log", "capture-status.txt"}:
        return "capture_log"
    if "system" in path.parts[:-1] or re.search(r"application.?exit.?info|media[_-]session", leaf):
        return "system"
    return None


def _inspect_capture(name, open_binary):
    kind = classify(name)
    if kind is None and re.match(r"(?:baseline-|previous-|entry\.pcap|wifi\.pcap)", PurePosixPath(name).name, re.I):
        with open_binary() as stream:
            if stream.read(4) in PCAP_MAGIC:
                return "pcap"
    return kind


@dataclass(frozen=True)
class Source:
    name: str
    kind: str
    size: int
    path: Path | None = None
    archive: ZipFile | None = None
    member: ZipInfo | None = None

    @contextmanager
    def open(self):
        stream = self.path.open("rb") if self.path is not None else self.archive.open(self.member)
        with stream:
            yield stream

    @contextmanager
    def binary_path(self):
        if self.path is not None:
            yield self.path
            return
        with tempfile.TemporaryDirectory(prefix="mgu-triage-") as temp:
            suffix = "".join(PurePosixPath(self.name).suffixes)
            path = Path(temp) / ("capture" + suffix)
            with self.open() as source, path.open("wb") as output:
                shutil.copyfileobj(source, output)
            yield path


@contextmanager
def inventory(target):
    target = Path(target)
    if target.is_dir():
        sources = []
        for path in sorted(target.rglob("*")):
            if not path.is_file() or not path.resolve().is_relative_to(target.resolve()):
                continue
            name = path.relative_to(target).as_posix()
            if kind := _inspect_capture(name, lambda: path.open("rb")):
                sources.append(Source(name, kind, path.stat().st_size, path=path))
        # Historic archive directories may hold the original ZIP beside its unpacked copy.
        if not sources:
            bundles = [path for prefix in ("anycar", "hypercar")
                       for path in target.glob(f"{prefix}-diagnostics-*.zip") if path.is_file()]
            if len(bundles) == 1:
                with inventory(bundles[0]) as members:
                    yield members
                return
        yield sources
    elif target.suffix.lower() == ".zip":
        with ZipFile(target) as archive:
            sources = []
            seen = set()
            for member in archive.infolist():
                name = member.filename.replace("\\", "/")
                path = PurePosixPath(name)
                if member.is_dir() or path.is_absolute() or ".." in path.parts or ":" in name:
                    continue
                name = path.as_posix()
                if kind := _inspect_capture(name, lambda: archive.open(member)):
                    if name in seen:
                        raise ValueError(f"ZIP 成员路径重复，无法唯一引用原件：{name}")
                    seen.add(name)
                    sources.append(Source(name, kind, member.file_size,
                                          archive=archive, member=member))
            yield sorted(sources, key=lambda source: source.name)
    else:
        kind = _inspect_capture(target.name, lambda: target.open("rb"))
        if kind is None and target.suffix.lower() == ".log":
            kind = "app"
        if kind is None:
            raise ValueError(f"无法识别输入类型：{target.name}")
        yield [Source(target.name, kind, target.stat().st_size, path=target)]
