"""只读复用本地已编译的手机类，在独立临时目录编译回环桥。"""
import hashlib
import os
import queue
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path


def _jar(cache, group, artifact, version):
    jars = list((cache / group / artifact / version).glob(f"*/{artifact}-{version}.jar"))
    if len(jars) != 1:
        raise FileNotFoundError(f"需要本地 {artifact}-{version}.jar")
    return jars[0]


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
def production_phone(repo, *, check_samples=True, jvm_options=()):
    replay = repo / "tools/bmw-offline-replay"
    compiled = replay / "compiled"
    tests = repo / "app/build/tmp/kotlin-classes/debugUnitTest"
    cp = (compiled / "classpath.txt").read_text(encoding="utf-8-sig").splitlines()
    if Path(cp[0]).resolve() != compiled.resolve() or Path(cp[1]).resolve() != (tests.parent / "debug").resolve():
        raise ValueError("classpath 指向另一份 APP，请提供匹配的工作树")
    resources = [repo / "app/src" / flavor / "resources" for flavor in ("main", "test")]
    cache = Path(os.getenv("GRADLE_USER_HOME", Path.home() / ".gradle")) / "caches/modules-2/files-2.1"
    jars = [_jar(cache, "junit", "junit", "4.13.2"), _jar(cache, "org.hamcrest", "hamcrest-core", "1.3")]
    jdk = Path(os.environ.get("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin"
    names = {"control": "net/CarPlayCtrlAdvertiser", "mailbox": "net/CtrlInvitationMailbox",
             "iap2": "iap2/Iap2SenderSession", "trust": "iap2/MfiAccessoryTrust"}
    hashes = {key: hashlib.sha256((Path(cp[1]) / "io/github/hypercar" / (name + ".class")).read_bytes()).hexdigest()
              for key, name in names.items()}
    source = Path(__file__).resolve().parents[1] / "peer/PhonePeer.java"
    with tempfile.TemporaryDirectory(prefix="mgu-jvm-") as tmp:
        classpath = os.pathsep.join(map(str, [tmp, *cp, tests, *resources, *jars]))
        subprocess.run([jdk / "javac", "-encoding", "UTF-8", "-cp", classpath, "-d", tmp,
                        source, source.with_name("BluetoothSession.java")],
                       check=True, timeout=45)
        cmd = [str(jdk / "java"), *jvm_options, "-cp", classpath, "PhonePeer"]
        manifest = {"class_sha256": hashes, "historical_bluetooth_samples": None}
        ident = compiled / "bluetooth-ident.tsv"
        proof_dir = compiled / "mfi"
        env = {**os.environ, "BMW_REPLAY_IDENT": str(ident), "HYPERCAR_MFI_CAPTURE_DIR": str(proof_dir)}
        if check_samples:
            proofs = sum(p.is_dir() for p in proof_dir.iterdir())
            ids = len(ident.read_text("ascii").splitlines())
            check = subprocess.run([*cmd, "samples"], env=env, cwd=replay, capture_output=True, timeout=45)
            if check.returncode or b"LAB SAMPLES" not in check.stdout:
                raise RuntimeError("独立历史 iAP2 / 证书样本校验未通过：" + check.stderr.decode(errors="replace")[-1200:])
            manifest["historical_bluetooth_samples"] = {"identifications": ids, "verified_proofs": proofs}
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=replay, env=env,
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
