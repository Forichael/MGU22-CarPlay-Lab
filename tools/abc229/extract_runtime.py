"""从本地只读 ext4 获取回放所需的运行库。不写映像或系统路径。于 WSL 运行。"""

from pathlib import Path
import re
import subprocess
import sys

base, out = map(Path, sys.argv[1:3])
out.mkdir(parents=True, exist_ok=True)
index = {}
for folder in ("/usr/lib", "/lib"):
    entries = subprocess.check_output(
        ["debugfs", "-R", f"ls -p {folder}", str(base)], text=True
    )
    for row in entries.splitlines():
        fields = row.split("/")
        if len(fields) >= 8 and fields[2].startswith("100"):
            index[fields[5]] = f"{folder}/{fields[5]}"
queue = ["libCommonAPI.so.3.2.3", "libCommonAPI-DBus.so.3.2.3", "libdbus-1.so.3"]
done = set()
while queue:
    name = queue.pop()
    if name in done:
        continue
    done.add(name)
    matches = [n for n in index if n == name] or [
        n for n in index if n.startswith(name + ".")
    ]
    if len(matches) != 1:
        raise ValueError((name, matches))
    dest = out / name
    subprocess.run(
        ["debugfs", "-R", f"dump {index[matches[0]]} {dest}", str(base)], check=True
    )
    dynamic = subprocess.check_output(["readelf", "-d", str(dest)], text=True)
    queue.extend(re.findall(r"\(NEEDED\).*?\[(.*?)\]", dynamic))
