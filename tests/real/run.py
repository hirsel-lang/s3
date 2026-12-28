#!/usr/bin/env python3
"""Real-endpoint interop for hirsel.ai/s3.

Uses Scaleway directly or starts Garage or SeaweedFS behind Toxiproxy and
the TLS front. Builds the consumer here and runs it once per case. Each object is
read back with boto3 straight from the server, and compared with the bytes
this script generated: SHA-256, the ETag S3 defines for them (MD5, or the MD5
of part MD5s for multipart), and the server's own listing. Each client outcome
is judged against the S3 specification, never against this client's habits.
"""

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import boto3
import botocore.config
import botocore.exceptions

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

IMAGES = {
    "garage": "dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013",
    "seaweedfs": "chrislusf/seaweedfs:4.56@sha256:01e431db4f26c46be5c9a038e52931e7a067066b4d1fa3cbf08f720481f8466d",
    "toxiproxy": "ghcr.io/shopify/toxiproxy:2.13.0@sha256:5d3dae09bc185dcc5ff6cf43abf6062a4a720aff0c4306a471e773acdcd107aa",
}
NAME = "s3.interop.localhost"
BUCKET = "interop"
ACCESS = {"garage": "GK0123456789abcdef01234567", "seaweedfs": "AKIAINTEROPEXAMPLE01"}
SECRET = "8d1f3c0f7e5a4b9c2d6e1f0a3b5c7d9e8f1a2b3c4d5e6f708192a3b4c5d6e7f8"
REGION = {"garage": "garage", "seaweedfs": "us-east-1"}
SERVER_PORT = {"garage": 13900, "seaweedfs": 18333}
PROXY_PORT = 38080
TOXI_API = 38474
FRONT_PORT = 38443
PART = 5 * 1024 * 1024
CONTAINER = "hirsel-4447-"
SETTINGS = ("ENDPOINT", "REGION", "BUCKET", "ACCESS_KEY", "SECRET_KEY")
ESCAPED = ("obj/a space", "obj/a+plus%2F", "obj/café &茶", "obj/q?#<>", "obj/z% /last")
WRONG_SECRET = "incorrect-test-signing-key"


def cloud_config():
    config = {name: os.environ.pop("HIRSEL_S3_TEST_" + name, "") for name in SETTINGS}
    missing = ["HIRSEL_S3_TEST_" + name for name, value in config.items() if not value]
    if missing:
        raise SystemExit("Missing required variables: " + ", ".join(missing))
    url = urllib.parse.urlsplit(config["ENDPOINT"])
    if (url.scheme != "https" or not url.hostname or url.port not in (443, None)
            or url.username or url.password or url.path not in ("", "/") or url.query or url.fragment):
        raise SystemExit("Expected an HTTPS S3 endpoint on port 443")
    return config


def interrupt(signum, frame):
    raise KeyboardInterrupt


def sh(*args, **kw):
    return subprocess.run([str(a) for a in args], check=True, text=True, capture_output=True, **kw).stdout


def docker(*args):
    return sh("docker", *args)


def wait_for(what, probe, seconds=60):
    end = time.monotonic() + seconds
    while True:
        try:
            if probe():
                return
        except Exception:
            pass
        if time.monotonic() > end:
            raise SystemExit(f"timed out waiting for {what}")
        time.sleep(0.25)


def md5_etag(data):
    return '"' + hashlib.md5(data).hexdigest() + '"'


def multipart_etag(data):
    digests = b"".join(hashlib.md5(data[i:i + PART]).digest() for i in range(0, len(data), PART))
    count = (len(data) + PART - 1) // PART
    return '"' + hashlib.md5(digests).hexdigest() + f'-{count}"'


class Interop:
    def __init__(self, opts):
        self.opts = opts
        self.server = opts.server
        self.cloud = self.server == "scaleway"
        self.config = cloud_config() if self.cloud else {
            "ENDPOINT": f"https://{NAME}:{FRONT_PORT}", "REGION": REGION[self.server],
            "BUCKET": BUCKET, "ACCESS_KEY": ACCESS[self.server], "SECRET_KEY": SECRET}
        self.bucket = self.config["BUCKET"]
        self.prefix = f"s3-interop-{uuid.uuid4()}/" if self.cloud else ""
        self.work = Path(opts.work).resolve()
        if self.cloud:
            self.work /= self.prefix
        elif self.work.exists():
            shutil.rmtree(self.work)
        (self.work / "in").mkdir(parents=True)
        (self.work / "out").mkdir()
        self.failures = []
        self.deviations = []
        self.containers = []
        self.front = None
        self.versioned = False

    def safe(self, text):
        names = SETTINGS if self.cloud else ("ACCESS_KEY", "SECRET_KEY")
        for name in names:
            if self.config[name] in text:
                raise ValueError("unexpected configuration in test output")
        if re.search(r"authorization:|(?:x-amz-)?(?:credential|signature)=", text, re.I):
            raise ValueError("unexpected authorization in test output")
        return text

    def data(self):
        rng = random.Random(4447)
        self.files = {
            "small.bin": rng.randbytes(300_000),
            "resume.bin": rng.randbytes(1 << 20),
            "multi.bin": rng.randbytes(2 * PART + (1 << 20)),
            "cond-a.bin": rng.randbytes(1500),
            "cond-b.bin": rng.randbytes(2500),
            "cond-c.bin": rng.randbytes(3500),
            "fault.bin": rng.randbytes(4096),
        }
        for name, data in self.files.items():
            (self.work / "in" / name).write_bytes(data)

    def certificates(self):
        d = self.work / "tls"
        d.mkdir()
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-keyout", d / "ca.key", "-out", d / "ca.pem", "-days", "2",
           "-subj", "/CN=hirsel s3 interop CA",
           "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-keyout", d / "leaf.key", "-out", d / "leaf.csr", "-subj", f"/CN={NAME}")
        (d / "leaf.ext").write_text(
            f"subjectAltName=DNS:{NAME}\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
        sh("openssl", "x509", "-req", "-in", d / "leaf.csr", "-CA", d / "ca.pem", "-CAkey",
           d / "ca.key", "-CAcreateserial", "-out", d / "leaf.pem", "-days", "2",
           "-extfile", d / "leaf.ext")
        shutil.copy(d / "ca.pem", self.work / "in" / "ca.pem")

    def run_container(self, role, image, *args, mounts=()):
        name = CONTAINER + role
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        volume = [x for m in mounts for x in ("-v", m)]
        docker("run", "-d", "--name", name, "--network", "host", *volume, image, *args)
        self.containers.append(name)
        return name

    def start_garage(self):
        config = self.work / "garage.toml"
        config.write_text(f"""metadata_dir = "/tmp/meta"
data_dir = "/tmp/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:13901"
rpc_public_addr = "127.0.0.1:13901"
rpc_secret = "{SECRET}"

[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:13900"
root_domain = ".s3.garage.localhost"

[admin]
api_bind_addr = "127.0.0.1:13903"
""")
        name = self.run_container("garage", IMAGES["garage"], mounts=[f"{config}:/etc/garage.toml:ro"])
        garage = lambda *a: docker("exec", name, "/garage", *a)  # noqa: E731
        wait_for("garage", lambda: "HEALTHY" in garage("status").upper() or garage("node", "id"))
        node = garage("node", "id", "-q").strip().split("@")[0]
        garage("layout", "assign", "-z", "dc1", "-c", "1G", node)
        garage("layout", "apply", "--version", "1")
        garage("key", "import", "--yes", "-n", "interop", ACCESS["garage"], SECRET)
        garage("bucket", "create", BUCKET)
        garage("bucket", "allow", "--read", "--write", "--owner", BUCKET, "--key", "interop")

    def start_seaweedfs(self):
        config = self.work / "s3.json"
        config.write_text(json.dumps({"identities": [{
            "name": "interop",
            "credentials": [{"accessKey": ACCESS["seaweedfs"], "secretKey": SECRET}],
            "actions": ["Admin", "Read", "Write", "List", "Tagging"],
        }]}))
        self.run_container(
            "seaweedfs", IMAGES["seaweedfs"], "server", "-dir=/data", "-ip=127.0.0.1",
            "-ip.bind=127.0.0.1", "-master.port=19333", "-master.volumeSizeLimitMB=64",
            "-volume.port=18081", "-volume.max=8", "-filer", "-filer.port=18888", "-s3",
            "-s3.port=18333", "-s3.config=/etc/s3.json", mounts=[f"{config}:/etc/s3.json:ro"])
        wait_for("seaweedfs", lambda: self.oracle().list_buckets() is not None, 120)
        wait_for("seaweedfs bucket", lambda: self.oracle().create_bucket(Bucket=BUCKET), 60)

    def oracle(self, wrong=False):
        cfg = self.config
        return boto3.client(
            "s3", endpoint_url=cfg["ENDPOINT"] if self.cloud else f"http://127.0.0.1:{SERVER_PORT[self.server]}",
            aws_access_key_id=cfg["ACCESS_KEY"], aws_secret_access_key=WRONG_SECRET if wrong else cfg["SECRET_KEY"],
            region_name=cfg["REGION"],
            config=botocore.config.Config(signature_version="s3v4", s3={"addressing_style": "path"},
                                          connect_timeout=10, read_timeout=30,
                                          retries={"max_attempts": 1}))

    def toxiproxy(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{TOXI_API}{path}", data=data,
                                         method=method, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.read()

    def start_toxiproxy(self):
        self.run_container("toxiproxy", IMAGES["toxiproxy"], "-host", "127.0.0.1", "-port",
                           str(TOXI_API))
        wait_for("toxiproxy", lambda: self.toxiproxy("GET", "/version"))
        self.toxiproxy("POST", "/proxies", {
            "name": "s3", "listen": f"127.0.0.1:{PROXY_PORT}",
            "upstream": f"127.0.0.1:{SERVER_PORT[self.server]}", "enabled": True})

    def build(self):
        if self.opts.consumer:
            shutil.copy2(self.opts.consumer, self.work / "consumer")
            return
        if self.cloud:
            net = ("Net=Resolve *;Connect 0.0.0.0/0 443-443 except non-global;"
                   "Connect 2000::/3 443-443 except non-global;Tls * 443-443 System")
        else:
            digest = hashlib.sha256((self.work / "in" / "ca.pem").read_bytes()).hexdigest()
            port = SERVER_PORT[self.server]
            net = (f"Net=Resolve {NAME};Connect 127.0.0.1/32 {port}-{port};"
                   f"Connect 127.0.0.1/32 {FRONT_PORT}-{FRONT_PORT};"
                   f"Connect ::1/128 {FRONT_PORT}-{FRONT_PORT};"
                   f"Tls {NAME} {FRONT_PORT}-{FRONT_PORT} Roots=sha256:{digest}")
        command = [self.opts.hirsel, "build", HERE.relative_to(ROOT), "--frozen", "--package-store", "vendor",
                   "--grant", "Clock", "--grant", "Tasks", "--grant", "Random",
                   "--grant", "Stdout", "--grant", "Secret:root=env:S3_TEST_SECRET_KEY kdf",
                   "--grant", "Env=S3_TEST_ENDPOINT,S3_TEST_REGION,S3_TEST_BUCKET,S3_TEST_ACCESS_KEY",
                   "--grant", net, "--dir", "in", "--dir", "out"]
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            image = Path(folder) / "consumer"
            subprocess.run([*command, "-o", image.relative_to(ROOT)], check=True, cwd=ROOT)
            shutil.move(image, self.work / "consumer")

    def consumer(self, case, *extra, lanes=4, endpoint=None, style="path"):
        cfg = dict(self.config)
        if endpoint:
            cfg["ENDPOINT"] = endpoint
        if case == "wrong-secret":
            cfg["SECRET_KEY"] = WRONG_SECRET
        args = [case, str(lanes), style, self.prefix, *extra]
        launch = [self.opts.hirsel, "launcher", "run", self.work / "consumer", "--", *args]
        env = {**os.environ, **{"S3_TEST_" + k: v for k, v in cfg.items()}}
        done = subprocess.run([str(a) for a in launch], cwd=self.work,
                              env=env, text=True, capture_output=True, timeout=120)
        sys.stdout.write(self.safe(done.stdout))
        sys.stderr.write(self.safe(done.stderr))
        if done.returncode != 0:
            self.fail(case, f"consumer exited {done.returncode}")
            return {}
        report = {}
        for text in (self.work / "out" / f"{case}.report").read_text().splitlines():
            step, _, outcome = text.partition(" ")
            report[step] = outcome
        return report

    def start_front(self, label, faults):
        rules = self.work / f"{label}.faults.json"
        rules.write_text(json.dumps(faults))
        ready = self.work / f"{label}.ready"
        self.log = self.work / f"{label}.front.jsonl"
        ready.unlink(missing_ok=True)
        self.log.unlink(missing_ok=True)
        tls = self.work / "tls"
        self.front = subprocess.Popen([
            sys.executable, HERE / "front.py", "--port", str(FRONT_PORT),
            "--upstream", f"127.0.0.1:{PROXY_PORT}", "--cert", tls / "leaf.pem",
            "--key", tls / "leaf.key", "--name", NAME, "--faults", rules, "--log", self.log,
            "--ready", ready, "--toxiproxy", f"http://127.0.0.1:{TOXI_API}"])
        wait_for("front", ready.exists, 20)

    def stop_front(self):
        self.front.terminate()
        self.front.wait(10)
        self.front = None
        try:
            entries = [json.loads(x) for x in self.safe(self.log.read_text()).splitlines()]
        except ValueError:
            self.log.unlink()
            raise
        refused = [e for e in entries if e["event"] not in ("request", "cut")]
        if refused:
            self.fail("front", f"refused traffic: {refused}")
        if any(e["sni"] != NAME for e in entries if e["event"] == "request"):
            self.fail("front", "a request arrived without the expected SNI name")
        self.cuts = sum(e["event"] == "cut" for e in entries)
        return [e for e in entries if e["event"] == "request"]

    def case(self, name, *extra, faults=(), lanes=4):
        if self.cloud:
            style = "virtual" if name in ("read", "list", "abort", "escaped") else "path"
            print(f"--- {self.server}: {name} {style}", flush=True)
            return self.consumer(name, *extra, lanes=lanes, style=style), []
        print(f"--- {self.server}: {name} {' '.join(extra)}", flush=True)
        self.start_front("-".join([name, *extra[:1]]) if faults else name, list(faults))
        try:
            report = self.consumer(name, *extra, lanes=lanes)
        finally:
            requests = self.stop_front()
        return report, requests

    def fail(self, case, message):
        if self.cloud:
            self.safe(message)
        print(f"FAIL {self.server} {case}: {message}", flush=True)
        self.failures.append(f"{case}: {message}")

    def check(self, case, condition, message):
        if not condition:
            self.fail(case, message)
        return condition

    def server_object(self, key):
        try:
            got = self.oracle().get_object(Bucket=self.bucket, Key=self.prefix + key)
        except botocore.exceptions.ClientError as e:
            if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
                return None
            raise
        return got["Body"].read(), got["ETag"]

    def expect_object(self, case, key, data, etag, client_etag=None):
        found = self.server_object(key)
        if not self.check(case, found is not None, f"{key} is absent on the server"):
            return
        body, server_etag = found
        self.check(case, hashlib.sha256(body).digest() == hashlib.sha256(data).digest(),
                   f"{key} SHA-256 differs from the uploaded bytes")
        if server_etag != etag:
            self.deviation(case, f"{key} ETag {server_etag} is not the S3 value {etag}")
        if client_etag is not None:
            self.check(case, client_etag == server_etag,
                       f"{key}: client ETag {client_etag} is not the server's {server_etag}")

    def deviation(self, case, message):
        if self.cloud:
            self.safe(message)
        print(f"DEVIATION {self.server} {case}: {message}", flush=True)
        self.deviations.append(f"{case}: {message}")

    def outcome(self, report, step):
        text = report.get(step, "missing")
        word, _, rest = text.partition(" ")
        return word, rest

    def upload(self):
        report, _ = self.case("upload")
        f = self.files
        for step, key, data, etag, ok in (
                ("put-small", "obj/small", f["small.bin"], md5_etag(f["small.bin"]), "ok"),
                ("put-resume", "obj/resume", f["resume.bin"], md5_etag(f["resume.bin"]), "created"),
                ("put-multi", "obj/multi", f["multi.bin"], multipart_etag(f["multi.bin"]), "created")):
            word, tag = self.outcome(report, step)
            if self.check("upload", word == ok, f"{step}: {word} {tag}"):
                self.expect_object("upload", key, data, etag, tag)

    def read(self):
        lo, hi = PART - 700, PART + 900
        report, requests = self.case("read", str(lo), str(hi))
        out = self.work / "out"
        server = self.server_object("obj/small")
        word, tag = self.outcome(report, "get-small")
        if self.check("read", word == "ok", f"get-small: {word} {tag}"):
            self.check("read", (out / "small.got").read_bytes() == self.files["small.bin"],
                       "obj/small read back differs from the uploaded bytes")
            self.check("read", server and tag == server[1], "get-small ETag is not the server's")
        word, tag = self.outcome(report, "get-range")
        if self.check("read", word == "ok", f"get-range: {word} {tag}"):
            self.check("read", (out / "range.got").read_bytes() == self.files["multi.bin"][lo:hi],
                       "ranged read differs from the uploaded bytes")
            self.check("read", tag == multipart_etag(self.files["multi.bin"]), "range ETag differs")
        if not self.cloud:
            ranged = [r for r in requests if r["method"] == "GET" and r["target"].endswith("/obj/multi")]
            self.check("read", any(r["range"] == f"bytes={lo}-{hi - 1}" for r in ranged),
                       f"no GET carried Range bytes={lo}-{hi - 1}: {ranged}")

    def resume(self):
        size = len(self.files["resume.bin"])
        if self.cloud:
            report, requests = self.case("resume-range", lanes=1)
            self.check("resume", 0 < int(report.get("offset", "0")) < size, "no partial body")
            self.check("resume", report.get("stale-resume") == "Precondition",
                       "accepted a stale resume validator")
        else:
            self.toxiproxy("POST", "/proxies/s3/toxics", {
                "name": "cut", "type": "limit_data", "stream": "downstream", "toxicity": 1.0,
                "attributes": {"bytes": size * 4 // 7}})
            try:
                report, requests = self.case("resume", lanes=1)
            finally:
                self.toxiproxy("DELETE", "/proxies/s3/toxics/cut")
        word, tag = self.outcome(report, "get-resume")
        if self.check("resume", word == "ok", f"get-resume: {word} {tag}"):
            self.check("resume", (self.work / "out" / "resume.got").read_bytes()
                       == self.files["resume.bin"], "resumed read differs from the uploaded bytes")
        gets = [r for r in requests if r["method"] == "GET" and r["target"].endswith("/obj/resume")]
        etag = md5_etag(self.files["resume.bin"])
        server = self.server_object("obj/resume")
        self.check("resume", server and tag == server[1], "resumed ETag differs from the server's")
        if self.cloud:
            return
        resumed = [r for r in gets[1:] if r["range"] and r["range"].startswith("bytes=")
                   and not r["range"].startswith("bytes=0-")]
        if self.check("resume", resumed, f"the toxic cut no read, or it restarted from 0: {gets}"):
            self.check("resume", server and resumed[0]["if-match"] == server[1],
                       f"resume If-Match {resumed[0]['if-match']} does not pin ETag {etag}")

    def listing(self):
        report, _ = self.case("escaped", *ESCAPED)
        data = self.files["fault.bin"]
        for i, key in enumerate(ESCAPED, 4):
            word, tag = self.outcome(report, f"escaped-{i}")
            self.check("escaped", word == "ok", f"{key}: {word} {tag}")
            self.expect_object("escaped", key, data, md5_etag(data), tag)
        report, requests = self.case("list", lanes=1)
        word, rest = self.outcome(report, "list")
        if not self.check("list", word == "ok", f"list: {word} {rest}"):
            return
        got = [tuple(x.rsplit(" ", 2)) for x in (self.work / "out" / "list.got").read_text().splitlines()]
        listed = self.oracle().list_objects_v2(Bucket=self.bucket, Prefix=self.prefix + "obj/").get("Contents", [])
        server = [(self.relative(o["Key"]), str(o["Size"]), o["ETag"]) for o in listed]
        self.check("list", got == server, f"client listing {got} is not the server's {server}")
        f = self.files
        want = [("obj/cond", len(f["cond-c.bin"])), ("obj/multi", len(f["multi.bin"])),
                ("obj/resume", len(f["resume.bin"])), ("obj/small", len(f["small.bin"]))]
        want = sorted(want + [(k, len(data)) for k in ESCAPED])
        self.check("list", [(k, int(s)) for k, s, _ in server] == want,
                   f"server listing {server} is not the uploaded set {want}")
        pages = int(report["pages"])
        responses, reused = int(report["responses"]), int(report["reused"])
        self.check("list", (len(want) + 1) // 2 <= pages <= responses, "missing list pages")
        if self.cloud:
            self.check("list", 0 < reused < responses, "no connection reuse across pages")
        else:
            connections = {r["conn"] for r in requests}
            self.check("list", responses == len(requests) and reused == responses - len(connections),
                       "client reuse count disagrees with the TLS front")

    def erase(self):
        direct = None if self.cloud else f"http://127.0.0.1:{SERVER_PORT[self.server]}"
        self.check("erase", self.server_object("obj/absent") is None, "absent key already present")
        report = self.consumer("erase", endpoint=direct)
        for key in ("obj/small", "obj/resume", "obj/multi", "obj/absent"):
            self.check("erase", report.get(key) == "ok", f"{key}: {report.get(key)}")
            self.check("erase", self.server_object(key) is None, f"{key} still present")

    def abort(self):
        report, requests = self.case("abort")
        word, rest = self.outcome(report, "abort-parts")
        self.check("abort", word == "ok", f"abort-parts: {word} {rest}")
        word, rest = self.outcome(report, "abort")
        self.check("abort", word == "ok", f"abort: {word} {rest}")
        if not self.cloud:
            self.check("abort", any(r["method"] == "DELETE" and "/obj/aborted?" in r["target"]
                                    and "uploadId=" in r["target"] for r in requests),
                       "no AbortMultipartUpload reached the server")
        pending = self.oracle().list_multipart_uploads(Bucket=self.bucket, Prefix=self.prefix + "obj/aborted")
        self.check("abort", not pending.get("Uploads"), "upload still pending")
        self.check("abort", self.server_object("obj/aborted") is None, "aborted upload left an object")

    def server_conditionals(self):
        """Asks the server itself, with boto3, whether it honours conditional PUT headers."""
        key = self.prefix + "probe/conditional"
        self.oracle().put_object(Bucket=self.bucket, Key=key, Body=b"first")

        def put_with(field, value):
            client = self.oracle()
            client.meta.events.register(
                "before-sign.s3.PutObject",
                lambda request, **_: request.headers.__setitem__(field, value))
            try:
                put = client.put_object(Bucket=self.bucket, Key=key, Body=b"second")
                return put["ResponseMetadata"]["HTTPStatusCode"]
            except botocore.exceptions.ClientError as e:
                return e.response["ResponseMetadata"]["HTTPStatusCode"]

        absent = put_with("If-None-Match", "*")
        match = put_with("If-Match", '"' + "0" * 32 + '"')
        current = self.oracle().head_object(Bucket=self.bucket, Key=key)["ETag"]
        applied = put_with("If-Match", current)
        print(f"oracle PUT existing If-None-Match={absent}, stale If-Match={match}, current If-Match={applied}")
        self.check("conditional", absent in (200, 412) and match in (200, 412) and applied == 200,
                   "unexpected server response to a conditional PUT")
        self.oracle().delete_object(Bucket=self.bucket, Key=key)
        return absent, match

    def conditional(self):
        absent, match = self.server_conditionals()
        report, requests = self.case("conditional")
        f = self.files
        tag_a, tag_b, tag_c = (md5_etag(f[n]) for n in ("cond-a.bin", "cond-b.bin", "cond-c.bin"))
        # The consumer flips the first hex digit of the quoted ETag.
        stale = tag_a[:1] + ("1" if tag_a[1] == "0" else "0") + tag_a[2:]
        # What S3 specifies, and what a server that ignores the header does instead
        # (stores the body and answers 200). The client must report the server's answer.
        honours_absent, honours_match = absent == 412, match == 412
        if not honours_absent:
            self.deviation("conditional", f"PUT If-None-Match: * on an existing key answered "
                           f"{absent}, not 412 (the header is ignored)")
        if not honours_match:
            self.deviation("conditional", f"PUT If-Match with a stale ETag answered {match}, "
                           f"not 412 (the header is ignored)")
        expected = {
            "if-absent-new": ("applied", tag_a),
            "noclobber-existing": ("exists", "") if honours_absent else ("created", tag_b),
            "if-absent-existing": ("mismatch", "") if honours_absent else ("applied", tag_b),
            "if-match-stale": ("mismatch", "") if honours_match else ("applied", tag_b),
            "if-match-current": ("applied", tag_c),
        }
        for step, want in expected.items():
            got = self.outcome(report, step)
            self.check("conditional", got == want, f"{step}: {got}, expected {want}")
        sent = [(r["if-none-match"], r["if-match"]) for r in requests
                if r["method"] == "PUT" and r["target"] == f"/{BUCKET}/obj/cond"]
        if not self.cloud:
            current = tag_a if honours_absent and honours_match else tag_b
            want_sent = [("*", None), ("*", None), ("*", None), (None, stale), (None, current)]
            self.check("conditional", sent == want_sent,
                       f"conditional PUT headers {sent}, expected {want_sent}")
        self.expect_object("conditional", "obj/cond", f["cond-c.bin"], tag_c)

    def faults(self):
        f = self.files
        key = "fault/redirect"
        report, requests = self.case("fault", "redirect", faults=[{
            "method": "PUT", "path": f"/{BUCKET}/{key}", "times": 1, "action": "redirect"}])
        word, rest = self.outcome(report, "redirect")
        found = self.server_object(key)
        if word == "ok":
            # Following the redirect is allowed only if the object really landed.
            self.check("redirect", found is not None and found[0] == f["fault.bin"],
                       "the client reported a stored object after a 307 that stored nothing")
        else:
            self.check("redirect", word.startswith(("Fatal(", "Retriable(")) and found is None,
                       f"307 outcome {word} {rest}, object present: {found is not None}")

        for action in ("throttle-429", "throttle-503"):
            key = "fault/" + action
            report, requests = self.case("fault", action, faults=[{
                "method": "PUT", "path": f"/{BUCKET}/{key}", "times": 2, "action": action}])
            word, rest = self.outcome(report, action)
            puts = [r for r in requests if r["method"] == "PUT" and r["target"] == f"/{BUCKET}/{key}"]
            self.check(action, word == "ok", f"throttled PUT ended in {word} {rest}")
            self.check(action, [r["fault"] for r in puts] == [action, action, None],
                       "expected 2 throttled PUTs and 1 successful retry")
            self.check(action, all(b["at"] - a["at"] >= 1 for a, b in zip(puts, puts[1:])),
                       "retried before Retry-After elapsed")
            if word == "ok":
                self.expect_object(action, key, f["fault.bin"], md5_etag(f["fault.bin"]), rest)

        key = "fault/multi"
        report, requests = self.case("fault", "truncated-complete", faults=[{
            "method": "POST", "path": f"/{BUCKET}/{key}", "query": "uploadId=", "times": 1,
            "action": "cut-reply"}])
        word, rest = self.outcome(report, "truncated-complete")
        # The server received the Complete; only its reply was cut short.
        self.check("truncated-complete", self.cuts == 1,
                   f"the CompleteMultipartUpload reply was cut {self.cuts} times, expected once")
        if word == "created":
            self.expect_object("truncated-complete", key, f["multi.bin"],
                               multipart_etag(f["multi.bin"]), rest)
        else:
            self.check("truncated-complete", word.startswith(("Fatal(", "Uncertain(", "Retriable(")),
                       f"truncated complete outcome {word} {rest}")

    def settings(self):
        oracle = self.oracle()
        version = oracle.get_bucket_versioning(Bucket=self.bucket).get("Status", "Off")
        self.versioned = version != "Off"
        policy = oracle.get_bucket_lifecycle_configuration(Bucket=self.bucket)
        days = []
        for rule in policy["Rules"]:
            filters = rule.get("Filter", {})
            prefix = filters.get("And", filters).get("Prefix", rule.get("Prefix", ""))
            if rule["Status"] == "Enabled" and (prefix.startswith(self.prefix) or self.prefix.startswith(prefix)):
                if "Days" in rule.get("Expiration", {}):
                    days.append(str(rule["Expiration"]["Days"]))
        report, _ = self.case("settings")
        self.check("settings", report.get("versioning") == version, "versioning disagrees with boto3")
        self.check("settings", report.get("lifecycle") == " ".join(["days", *days]) and "1" in days,
                   "expected the same one-day expiration as boto3")

    def wrong_secret(self):
        try:
            self.oracle(wrong=True).get_object(Bucket=self.bucket, Key=self.prefix + "obj/small")
        except botocore.exceptions.ClientError as error:
            status = error.response["ResponseMetadata"]["HTTPStatusCode"]
            code = error.response["Error"]["Code"]
        else:
            self.fail("wrong-secret", "oracle authenticated with a wrong secret")
            return
        report, _ = self.case("wrong-secret")
        self.check("wrong-secret", status == 403 and code == "SignatureDoesNotMatch"
                   and report.get("wrong-secret") == f"Fatal(Status({status}, {code}))",
                   "expected a matching signature refusal from both clients")

    def relative(self, key):
        if not key.startswith(self.prefix):
            raise ValueError("unexpected key outside test prefix")
        return key[len(self.prefix):]

    def cleanup(self):
        if not self.cloud or not re.fullmatch(r"s3-interop-[0-9a-f-]{36}/", self.prefix):
            raise ValueError("missing run prefix")
        client = self.oracle()

        def remaining():
            groups = [("list_multipart_uploads", ("Uploads",))]
            if self.versioned:
                groups.append(("list_object_versions", ("Versions", "DeleteMarkers")))
            else:
                groups.append(("list_objects_v2", ("Contents",)))
            for operation, fields in groups:
                pages = client.get_paginator(operation).paginate(Bucket=self.bucket, Prefix=self.prefix)
                for page in pages:
                    for field in fields:
                        for item in page.get(field, []):
                            self.relative(item["Key"])
                            yield item

        for item in list(remaining()):
            target = dict(Bucket=self.bucket, Key=item["Key"])
            try:
                if "UploadId" in item:
                    client.abort_multipart_upload(**target, UploadId=item["UploadId"])
                elif "VersionId" in item:
                    client.delete_object(**target, VersionId=item["VersionId"])
                else:
                    client.delete_object(**target)
            except botocore.exceptions.ClientError as error:
                self.fail("cleanup", error.operation_name + " failed")
        visible = client.list_objects_v2(Bucket=self.bucket, Prefix=self.prefix, MaxKeys=1)
        if list(remaining()) or visible.get("Contents"):
            self.fail("cleanup", "objects or multipart uploads remain")
        else:
            print(f"verified {self.prefix} empty, no versions, markers or pending uploads", flush=True)

    def run(self):
        self.data()
        if self.cloud:
            print(f"run prefix {self.prefix}", flush=True)
            signal.signal(signal.SIGTERM, interrupt)
            signal.signal(signal.SIGHUP, interrupt)
        try:
            if not self.cloud:
                self.certificates()
                getattr(self, f"start_{self.server}")()
                self.start_toxiproxy()
            self.build()
            if self.cloud:
                self.settings()
            self.upload()
            self.read()
            self.resume()
            self.conditional()
            self.listing()
            self.abort()
            if self.cloud:
                self.wrong_secret()
            else:
                self.faults()
            self.erase()
        finally:
            if self.cloud:
                for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
                    signal.signal(sig, signal.SIG_IGN)
                self.cleanup()
            if self.front is not None:
                self.front.kill()
            if not self.opts.keep:
                for name in self.containers:
                    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        print(f"=== {self.server}: {len(self.failures)} failures, {len(self.deviations)} deviations")
        for d in self.deviations:
            print(f"deviation: {d}")
        for f in self.failures:
            print(f"failure: {f}")
        return 1 if self.failures else 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", choices=["garage", "seaweedfs", "scaleway"], required=True)
    parser.add_argument("--hirsel", default="hirsel")
    parser.add_argument("--consumer", type=Path, help="already built system-roots consumer for Scaleway")
    parser.add_argument("--work", required=True)
    parser.add_argument("--keep", action="store_true", help="leave the containers running")
    opts = parser.parse_args()
    if opts.consumer and opts.server != "scaleway":
        parser.error("Docker consumers must be built with each run's CA")
    try:
        return Interop(opts).run()
    except Exception as error:
        if opts.server != "scaleway":
            raise
        detail = type(error).__name__
        if isinstance(error, botocore.exceptions.ClientError):
            detail += f" {error.operation_name} HTTP {error.response['ResponseMetadata']['HTTPStatusCode']}"
        print(f"Scaleway interop failed: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
