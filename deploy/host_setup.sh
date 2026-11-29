#!/bin/bash
# Idempotent setup of DomainGuard on the existing EC2 host (sukoon-hackathon).
# Reuses: Docker, the sukoon-postgres container (new database "domainguard"), nginx + the
# existing Let's Encrypt certificate. Secrets are generated here and never leave the host.
set -euo pipefail
D=/opt/domainguard
mkdir -p "$D/backups"
chmod 700 "$D"

# 1. Code bundle (uploaded in chunks by scripts/deploy_ec2.py)
base64 -d "$D/bundle.b64" > "$D/bundle.tgz"
rm -rf "$D/src.new" && mkdir "$D/src.new" && tar xzf "$D/bundle.tgz" -C "$D/src.new"
rm -rf "$D/src" && mv "$D/src.new" "$D/src" && rm -f "$D/bundle.b64" "$D/bundle.tgz"

# 2. Database + env file, once
if [ ! -f "$D/.env" ]; then
  DBPW=$(openssl rand -hex 24)
  OPS=$(openssl rand -hex 24)
  docker exec -i sukoon-postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='domainguard') THEN
    CREATE ROLE domainguard LOGIN PASSWORD '$DBPW';
  ELSE
    ALTER ROLE domainguard PASSWORD '$DBPW';
  END IF;
END \$\$;
SQL
  docker exec -i sukoon-postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tc "SELECT 1 FROM pg_database WHERE datname='"'"'domainguard'"'"'" | grep -q 1 || psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE DATABASE domainguard OWNER domainguard"'
  umask 077
  cat > "$D/.env" <<ENV
AWS_REGION=us-east-1
USER_POOL_ID=${USER_POOL_ID}
USER_POOL_CLIENT_ID=${USER_POOL_CLIENT_ID}
DATABASE_URL=postgresql://domainguard:${DBPW}@127.0.0.1:5432/domainguard
OPS_KEY=${OPS}
GUARD_ENABLED=true
ADMIN_EMAILS=${ADMIN_EMAILS}
ALLOWED_ORIGINS=${ALLOWED_ORIGINS}
ENV
fi
# keep non-secret settings current on every deploy
sed -i "s|^ADMIN_EMAILS=.*|ADMIN_EMAILS=${ADMIN_EMAILS}|; s|^ALLOWED_ORIGINS=.*|ALLOWED_ORIGINS=${ALLOWED_ORIGINS}|; s|^USER_POOL_ID=.*|USER_POOL_ID=${USER_POOL_ID}|; s|^USER_POOL_CLIENT_ID=.*|USER_POOL_CLIENT_ID=${USER_POOL_CLIENT_ID}|" "$D/.env"

# 3. Build and (re)start the container: host network so it reaches Postgres on 127.0.0.1 and the
#    instance role through IMDS; bound to 127.0.0.1:8090 only; memory-capped for the t3.micro.
docker build -q -t domainguard:latest "$D/src"
docker rm -f domainguard >/dev/null 2>&1 || true
docker run -d --name domainguard --network host --restart unless-stopped --memory 320m \
  --log-opt max-size=10m --log-opt max-file=3 --env-file "$D/.env" domainguard:latest >/dev/null
docker image prune -f >/dev/null

# 4. Nightly database backup (7 days kept), via the existing Postgres container
cat > /etc/cron.daily/domainguard-backup <<'CRON'
#!/bin/bash
docker exec sukoon-postgres sh -c 'pg_dump -U "$POSTGRES_USER" domainguard' | gzip > /opt/domainguard/backups/domainguard-$(date +%F).sql.gz
find /opt/domainguard/backups -name '*.sql.gz' -mtime +7 -delete
CRON
chmod 700 /etc/cron.daily/domainguard-backup

# 5. nginx: one location on the existing HTTPS server (existing certificate)
cat > /etc/nginx/domainguard.locations <<'NGX'
location /domainguard-api/ {
    proxy_pass http://127.0.0.1:8090/;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 60s;
    client_max_body_size 64k;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
}
NGX
if ! grep -q domainguard.locations /etc/nginx/conf.d/sukoon.conf; then
  cp /etc/nginx/conf.d/sukoon.conf "$D/sukoon.conf.bak-$(date +%s)"
  # first server block = the HTTPS one; add the include right after its server_name line
  sed -i '0,/server_name sukoon.tech www.sukoon.tech;/s//server_name sukoon.tech www.sukoon.tech;\n    include \/etc\/nginx\/domainguard.locations;/' /etc/nginx/conf.d/sukoon.conf
fi
nginx -t && systemctl reload nginx

# 6. Health
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8090/health >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -sS http://127.0.0.1:8090/health; echo
curl -sS https://sukoon.tech/domainguard-api/health; echo
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' domainguard
