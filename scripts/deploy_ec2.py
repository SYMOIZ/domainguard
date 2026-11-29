"""Deploy the DomainGuard API container to the existing EC2 host through SSM (no SSH, no new storage).

    python scripts/deploy_ec2.py

Bundles Dockerfile + src/ + replay files, uploads them in chunks with SSM Run Command, then runs
deploy/host_setup.sh on the host (builds the image, starts the container, wires nginx).
"""
import base64
import io
import os
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ec2_run import run  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FILES = ["Dockerfile", "src", "scripts/replay_on_host.py", "fixtures"]
SETTINGS = {  # from the auth stack outputs (infra/auth.yaml); none of these are secrets
    "USER_POOL_ID": os.environ["DG_USER_POOL_ID"],
    "USER_POOL_CLIENT_ID": os.environ["DG_USER_POOL_CLIENT_ID"],
    "ADMIN_EMAILS": os.environ.get("DG_ADMIN_EMAILS", "admin@demo.domainguard.test"),
    "ALLOWED_ORIGINS": os.environ.get("DG_ALLOWED_ORIGINS", "http://localhost:5173"),
}


def bundle() -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for f in FILES:
            tar.add(ROOT / f, arcname=f, filter=lambda t: None if "__pycache__" in t.name else t)
    return base64.b64encode(buf.getvalue()).decode()


def main():
    data = bundle()
    chunks = [data[i:i + 30000] for i in range(0, len(data), 30000)]
    print(f"uploading {len(data) // 1024} KB in {len(chunks)} chunks")
    status, out, err = run("mkdir -p /opt/domainguard && chmod 700 /opt/domainguard && : > /opt/domainguard/bundle.b64")
    assert status == "Success", err
    for i, c in enumerate(chunks):
        status, out, err = run(f"printf '%s' '{c}' >> /opt/domainguard/bundle.b64")
        assert status == "Success", (i, err)
    env = " ".join(f"{k}='{v}'" for k, v in SETTINGS.items())
    script = (ROOT / "deploy" / "host_setup.sh").read_text()
    status, out, err = run(f"export {env}\n{script}", timeout=1200)
    print(out[-4000:])
    if status != "Success":
        print(err[-4000:])
        sys.exit(1)


if __name__ == "__main__":
    main()
