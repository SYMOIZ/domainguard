#!/usr/bin/env bash
# Remove DomainGuard completely. Leaves the shared host, its nginx, Postgres and other apps untouched.
#   DG_INSTANCE_ID=i-...  AUTH_STACK=domainguard-auth  ./cleanup.sh
set -euo pipefail
: "${DG_INSTANCE_ID:?set DG_INSTANCE_ID to the EC2 host}"
AUTH_STACK="${AUTH_STACK:-domainguard-auth}"
REGION="${AWS_REGION:-us-east-1}"
ROLE="${DG_INSTANCE_ROLE:-$(aws iam get-instance-profile --instance-profile-name "$(aws ec2 describe-instances --instance-ids "$DG_INSTANCE_ID" --region "$REGION" --query 'Reservations[0].Instances[0].IamInstanceProfile.Arn' --output text | awk -F/ '{print $NF}')" --query 'InstanceProfile.Roles[0].RoleName' --output text)}"

echo "1/3 host: container, nginx route, database, files"
CMD=$(cat <<'EOS'
set -e
docker rm -f domainguard 2>/dev/null || true
docker rmi domainguard:latest 2>/dev/null || true
sed -i '/include \/etc\/nginx\/domainguard.locations;/d' /etc/nginx/conf.d/*.conf
rm -f /etc/nginx/domainguard.locations /etc/cron.daily/domainguard-backup
nginx -t && systemctl reload nginx
docker exec -i sukoon-postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "DROP DATABASE IF EXISTS domainguard" -c "DROP ROLE IF EXISTS domainguard"'
rm -rf /opt/domainguard
EOS
)
CID=$(aws ssm send-command --region "$REGION" --instance-ids "$DG_INSTANCE_ID" --document-name AWS-RunShellScript \
  --parameters "commands=[$(printf '%s' "$CMD" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')]" \
  --query Command.CommandId --output text)
aws ssm wait command-executed --region "$REGION" --command-id "$CID" --instance-id "$DG_INSTANCE_ID" || true

echo "2/3 host role: remove the DomainGuard inline policy from $ROLE"
aws iam delete-role-policy --role-name "$ROLE" --policy-name domainguard-cognito || true

echo "3/3 Cognito: turn off deletion protection, delete the auth stack (pool is retained by policy, so delete it too)"
POOL=$(aws cloudformation describe-stacks --region "$REGION" --stack-name "$AUTH_STACK" --query "Stacks[0].Outputs[?OutputKey=='UserPoolId'].OutputValue" --output text)
aws cognito-idp update-user-pool --region "$REGION" --user-pool-id "$POOL" --deletion-protection INACTIVE \
  --auto-verified-attributes email --mfa-configuration OPTIONAL
aws cloudformation delete-stack --region "$REGION" --stack-name "$AUTH_STACK"
aws cloudformation wait stack-delete-complete --region "$REGION" --stack-name "$AUTH_STACK"
aws cognito-idp delete-user-pool --region "$REGION" --user-pool-id "$POOL" || true

echo "Done. Also delete the web project from your web host's dashboard if you no longer need it."
