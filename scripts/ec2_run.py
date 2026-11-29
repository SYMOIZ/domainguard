"""Run a shell script on the existing EC2 host through SSM Run Command and print its output.

    python scripts/ec2_run.py path/to/script.sh        # or
    echo "docker ps" | python scripts/ec2_run.py -
"""
import os
import sys
import time

import boto3

# The existing EC2 host that runs DomainGuard (set DG_INSTANCE_ID; profile/region via AWS_PROFILE/AWS_REGION).
INSTANCE = os.environ["DG_INSTANCE_ID"]
session = boto3.Session(profile_name=os.environ.get("AWS_PROFILE"), region_name=os.environ.get("AWS_REGION", "us-east-1"))


def run(script: str, timeout: int = 900) -> tuple[str, str, str]:
    ssm = session.client("ssm")
    cmd = ssm.send_command(InstanceIds=[INSTANCE], DocumentName="AWS-RunShellScript",
                           Parameters={"commands": [script], "executionTimeout": [str(timeout)]},
                           TimeoutSeconds=60)["Command"]["CommandId"]
    while True:
        time.sleep(3)
        try:
            r = ssm.get_command_invocation(CommandId=cmd, InstanceId=INSTANCE)
        except ssm.exceptions.InvocationDoesNotExist:
            continue
        if r["Status"] not in ("Pending", "InProgress", "Delayed"):
            return r["Status"], r["StandardOutputContent"], r["StandardErrorContent"]


if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "-"
    text = sys.stdin.read() if src == "-" else open(src, encoding="utf-8").read()
    status, out, err = run(text)
    print(out)
    if err.strip():
        print("--- stderr ---\n" + err[-3000:])
    print(f"[{status}]")
    sys.exit(0 if status == "Success" else 1)
