"""只读复用本地已编译的手机类，在独立临时目录编译回环桥。"""
import hashlib
import os
import queue
import re
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path


PEER = Path(__file__).resolve().parents[1] / "peer"
REPLAY_CLASSES = Path("tools/bmw-offline-replay/compiled")
KOTLIN_CLASSES = Path("app/build/tmp/kotlin-classes")
APP_CLASSES = {
    "control": "net/CarPlayCtrlAdvertiser",
    "mailbox": "net/CtrlInvitationMailbox",
    "iap2": "iap2/Iap2SenderSession",
    "trust": "iap2/MfiAccessoryTrust",
    "link_engine": "iap2/Iap2LinkEngine",
    "airplay_dns_records": "net/AirplayDnsRecords",
}


def _jar(cache, group, artifact, version):
    jars = list((cache / group / artifact / version).glob(f"*/{artifact}-{version}.jar"))
    if len(jars) != 1:
        raise FileNotFoundError(f"需要本地 {artifact}-{version}.jar")
    return jars[0]


def _resolve_profile(repo, profile):
    replay = repo / REPLAY_CLASSES / "classpath.txt"
    debug = repo / KOTLIN_CLASSES / "debug"
    if profile == "auto":
        if replay.is_file():
            return "145a"
        if debug.is_dir():
            return "mainline"
        raise FileNotFoundError(f"无法识别 APP 轨道，需要 {replay} 或 {debug}")
    if (profile == "145a" and replay.is_file()) or (profile == "mainline" and debug.is_dir()):
        return profile
    if profile in ("145a", "mainline"):
        raise FileNotFoundError(f"{profile} 缺少编译产物：{replay if profile == '145a' else debug}")
    raise ValueError(f"未知 APP 轨道：{profile}")


def _cached_jar(cache, group, artifact):
    root = cache / group / artifact
    jars = [p for p in root.glob("*/*/*.jar") if p.is_file() and p.name == f"{artifact}-{p.parents[1].name}.jar"]
    if not jars:
        raise FileNotFoundError(f"{root} 中缺少 {artifact} 的本地 jar")

    def version_key(jar):
        version = jar.parents[1].name
        match = re.fullmatch(r"(\d+(?:\.\d+)*)(.*)", version)
        if match is None:
            return (), False, version, jar.as_posix()
        release, suffix = match.groups()
        return tuple(map(int, release.split("."))), not suffix, suffix, jar.as_posix()

    return max(jars, key=version_key)


def _mainline_dependencies(cache):
    default_sdk = Path.home() / ".local/lib/android-sdk"
    configured_sdk = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT")
    sdk_roots = [Path(configured_sdk).expanduser().resolve(), default_sdk] if configured_sdk else [default_sdk]
    android_jars = [root / "platforms/android-35/android.jar" for root in sdk_roots]
    android = next((jar for jar in android_jars if jar.is_file()), None)
    if android is None:
        raise FileNotFoundError(f"缺少 Android 35 SDK jar：{', '.join(map(str, android_jars))}")
    artifacts = (
        ("org.jetbrains.kotlin", "kotlin-stdlib"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm"),
        ("dnsjava", "dnsjava"),
        ("org.slf4j", "slf4j-api"),
        ("junit", "junit"),
        ("org.hamcrest", "hamcrest-core"),
    )
    return [android, *(_cached_jar(cache, group, artifact) for group, artifact in artifacts)]


def _class_hashes(class_dirs):
    hashes = {}
    for key, name in APP_CLASSES.items():
        relative = Path("io/github/hypercar") / f"{name}.class"
        binary = next((root / relative for root in class_dirs if (root / relative).is_file()), None)
        hashes[key] = hashlib.sha256(binary.read_bytes()).hexdigest() if binary else None
    return hashes


def _check_samples(cmd, profile, ident, proof_dir, env, cwd):
    check = subprocess.run([*cmd, "samples"], env=env, cwd=cwd, capture_output=True, timeout=45)
    if check.returncode or b"LAB SAMPLES" not in check.stdout.splitlines():
        details = check.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"{profile} 样本校验失败，退出码 {check.returncode}\n{details}")
    if profile == "mainline":
        return {"mode": "mainline_self_check", "identifications": 1, "verified_proofs": 0}
    return {"identifications": len(ident.read_text("ascii").splitlines()),
            "verified_proofs": sum(p.is_dir() for p in proof_dir.iterdir())}


class Phone:
    def __init__(self, process):
        self.process = process
        self.responses = queue.Queue()
        def read():
            for line in process.stdout:
                if line.startswith("LAB "):
                    self.responses.put(line[4:].strip())
            self.responses.put(None)
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()

    def command(self, command, verb):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        try:
            response = self.responses.get(timeout=20)
        except queue.Empty as exc:
            raise TimeoutError(f"手机组件没有返回 {verb}") from exc
        if response is None or response.split()[0] != verb:
            raise RuntimeError(f"手机组件提前退出或应答错序：{response}")
        return [int(n) for n in response.split()[1:]]

    def open(self, stale=False):
        port, = self.command("STALE" if stale else "FRESH", "READY")
        return port

    def bluetooth(self, valid):
        identified, authenticated, requested, wifi = self.command("BT_GOOD" if valid else "BT_BAD", "IAP")
        return {"backend": "APP LinkEngine / Iap2SenderSession, local accessory peer",
                "identification_1d02": identified, "authentication_aa05": authenticated,
                "wifi_request_5702": requested, "wifi_credentials_received": wifi}

    def finish(self):
        accepted, callbacks, receipts, receiver = self.command("FINISH", "RESULT")
        return dict(tcp_accepted=accepted, invitation_callbacks=callbacks, mailbox_receipts=receipts,
                    claimed_receiver=receiver if receiver >= 0 else None)


@contextmanager
def production_phone(repo, *, check_samples=True, jvm_options=(), profile="auto", identification_path=None):
    repo = Path(repo).expanduser().resolve()
    profile = _resolve_profile(repo, profile)
    compiled = repo / REPLAY_CLASSES
    debug = repo / KOTLIN_CLASSES / "debug"
    tests = debug.with_name("debugUnitTest")
    resources = [repo / "app/src" / flavor / "resources" for flavor in ("main", "test")]
    gradle_home = Path(os.getenv("GRADLE_USER_HOME", Path.home() / ".gradle")).expanduser().resolve()
    cache = gradle_home / "caches/modules-2/files-2.1"
    jdk = Path(os.getenv("LAB_JDK", Path.home() / ".local/lib/jdk-17")).expanduser().resolve() / "bin"
    env = os.environ.copy()
    replay_revision = None
    if profile == "145a":
        entries = (compiled / "classpath.txt").read_text(encoding="utf-8-sig").splitlines()
        cp = [Path(entry) for entry in entries if entry]
        if [entry.resolve() for entry in cp[:2]] != [compiled.resolve(), debug.resolve()]:
            raise ValueError("classpath 指向另一份 APP，请提供匹配的工作树")
        jars = [_jar(cache, "junit", "junit", "4.13.2"), _jar(cache, "org.hamcrest", "hamcrest-core", "1.3")]
        cp.extend([tests, *resources, *jars])
        entry_point = "PhonePeer"
        sources = [PEER / "PhonePeer.java", PEER / "BluetoothSession.java"]
        default_ident = compiled / "bluetooth-ident.tsv"
        proof_dir = compiled / "mfi"
        env["HYPERCAR_MFI_CAPTURE_DIR"] = str(proof_dir)
        revision_file = compiled / "revision.txt"
        if revision_file.is_file():
            replay_revision = revision_file.read_text(encoding="utf-8-sig").strip()
    else:
        cp = [debug, tests, *resources, *_mainline_dependencies(cache)]
        entry_point = "MainlinePhonePeer"
        sources = [PEER / "MainlinePhonePeer.java", PEER / "MainlineBluetoothSession.java",
                   *sorted((PEER / "mainline_stubs").rglob("*.java"))]
        default_ident = os.getenv("BMW_REPLAY_IDENT",
                                  PEER.parents[1] / "HyperCarBridge-145A" / REPLAY_CLASSES / "bluetooth-ident.tsv")
        proof_dir = None
    ident = Path(identification_path or default_ident).expanduser().resolve()
    env["BMW_REPLAY_IDENT"] = str(ident)

    git = ["git", "--no-optional-locks", "-C", str(repo)]
    manifest = {
        "app_repo": str(repo),
        "app_profile": profile,
        "git_head": subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip(),
        "git_dirty": bool(subprocess.check_output([*git, "status", "--porcelain"]).strip()),
        "replay_revision": replay_revision,
        "mfi_trust_mode": "shipping_trust_anchor" if profile == "145a" else "compat_passthrough",
        "mfi_proof_fixture": "test_certificate_ecdsa" if profile == "145a" else "ephemeral_public_key_ecdsa",
        "claimed_receiver_source": "receiver_device_id" if profile == "145a" else "connection_id",
        "classpath_jars": [entry.name for entry in cp if entry.suffix.lower() == ".jar"],
        "class_sha256": _class_hashes(cp),
        "bluetooth_identification": {"path": str(ident), "sha256": hashlib.sha256(ident.read_bytes()).hexdigest()
                                     if ident.is_file() else None},
        "historical_bluetooth_samples": None,
    }
    with tempfile.TemporaryDirectory(prefix="mgu-jvm-") as tmp:
        classpath = os.pathsep.join(map(str, [tmp, *cp]))
        subprocess.run([jdk / "javac", "-encoding", "UTF-8", "-cp", classpath, "-d", tmp, *sources],
                       check=True, cwd=tmp, timeout=45)
        cmd = [str(jdk / "java"), *jvm_options, "-cp", classpath, entry_point]
        if check_samples:
            manifest["historical_bluetooth_samples"] = _check_samples(cmd, profile, ident, proof_dir, env, tmp)
        elif profile == "mainline":
            manifest["historical_bluetooth_samples"] = {"mode": "skipped", "reason": "check_samples_disabled"}
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=tmp, env=env,
                              text=True, encoding="utf-8", errors="replace") as child:
            phone = Phone(child)
            try:
                yield phone, manifest
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                phone.reader.join(timeout=2)
