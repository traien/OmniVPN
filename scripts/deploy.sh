#!/usr/bin/env bash
# Deploys this working tree to an OmniVPN server over SSH and rebuilds the stack.
#
#   ./scripts/deploy.sh root@SERVER_IP [REMOTE_DIR]
#   WEBUI_DOMAIN=vpn.example.com ./scripts/deploy.sh root@SERVER_IP
#
#   ENV_FILE=~/.omnivpn/SERVER_IP.env ./scripts/deploy.sh root@NEW_SERVER
#
# WEBUI_DOMAIN serves the dashboard at https://<that name> with a trusted
# certificate; point the name's DNS A record at the server first.
# SSH asks for the password once. REMOTE_DIR defaults to where the running
# vpn-webui container was started from, or /opt/omnivpn for a first install.
#
# After every deploy the server's .env (all its secrets, BACKUP_PASSPHRASE
# included) is saved to ~/.omnivpn/<host>.env on this computer. Rebuilding a
# lost server needs it: a first install offers to reuse it, or pass ENV_FILE,
# so a backup made on the old server can be imported. ENV_FILE replaces the
# server's .env (the previous one is kept in .deploy-backups/). Otherwise the
# server's .env, profiles/ and Docker volumes are never overwritten or removed.
set -euo pipefail

TARGET="${1:-}"
REMOTE_DIR="${2:-}"
if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 user@host [remote-dir]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONTROL="${TMPDIR:-/tmp}/omnivpn-deploy-$$.sock"
SSH=(ssh -o ControlMaster=auto -o "ControlPath=$CONTROL" -o ControlPersist=120 -o ConnectTimeout=15 "$TARGET")
cleanup() { ssh -o "ControlPath=$CONTROL" -O exit "$TARGET" >/dev/null 2>&1 || true; }
trap cleanup EXIT

step() { printf '\n==> %s\n' "$1"; }

HOST="${TARGET#*@}"
if [[ ! "$HOST" =~ ^[A-Za-z0-9.-]+$ ]]; then
  echo "Use an address like root@203.0.113.10 or root@vpn.example.com." >&2
  exit 2
fi

SAVED_ENV_DIR="$HOME/.omnivpn"
SAVED_ENV="$SAVED_ENV_DIR/$HOST.env"
ENV_SOURCE="${ENV_FILE:-}"
if [[ -n "$ENV_SOURCE" ]]; then
  if [[ ! -r "$ENV_SOURCE" ]] || ! grep -q '^BACKUP_PASSPHRASE=.' "$ENV_SOURCE"; then
    echo "ENV_FILE must be a readable OmniVPN .env with BACKUP_PASSPHRASE set." >&2
    exit 2
  fi
fi

DOMAIN="${WEBUI_DOMAIN:-}"
if [[ -n "$DOMAIN" && ! "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; then
  echo "WEBUI_DOMAIN must be a DNS name such as vpn.example.com." >&2
  exit 2
fi

step "Connecting to $TARGET"
echo "If SSH asks for a key passphrase but you log in with a password, just press Enter."
if ! "${SSH[@]}" true; then
  echo "Could not log in to $TARGET. Check the address, the user and the password." >&2
  exit 1
fi

step "Checking Docker on the server"
if ! "${SSH[@]}" 'command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1'; then
  read -r -p "Docker with Compose is not installed on the server. Install it now with Docker's official installer? [y/N] " answer
  if [[ ! "$answer" =~ ^[Yy]$ ]]; then
    echo "Docker is required. Nothing was changed on the server." >&2
    exit 1
  fi
  "${SSH[@]}" 'set -e; command -v curl >/dev/null || (apt-get update -qq && apt-get install -y -qq curl); curl -fsSL https://get.docker.com | sh; systemctl enable --now docker >/dev/null 2>&1 || true'
  "${SSH[@]}" 'docker compose version' || { echo "Docker installation did not finish." >&2; exit 1; }
fi

if [[ -z "$REMOTE_DIR" ]]; then
  REMOTE_DIR="$("${SSH[@]}" "docker inspect vpn-webui --format '{{ index .Config.Labels \"com.docker.compose.project.working_dir\" }}' 2>/dev/null || true")"
  REMOTE_DIR="${REMOTE_DIR:-/opt/omnivpn}"
fi
echo "Remote directory: $REMOTE_DIR"

step "Backing up the server's current configuration files"
STAMP="$(date +%Y%m%d-%H%M%S)"
"${SSH[@]}" "set -e; mkdir -p '$REMOTE_DIR'; cd '$REMOTE_DIR'
  if [ -f docker-compose.yml ]; then
    mkdir -p '.deploy-backups/$STAMP'
    for f in docker-compose.yml Caddyfile .env; do [ -f \"\$f\" ] && cp -p \"\$f\" '.deploy-backups/$STAMP/' || true; done
    echo 'Saved to $REMOTE_DIR/.deploy-backups/$STAMP'
  else
    echo 'No existing deployment found; this is a first install.'
  fi"

step "Uploading code (tracked files only; .env, profiles and data stay untouched)"
cd "$ROOT"
git ls-files -z -co --exclude-standard \
  | grep -zv -e '^\.claude/' -e '^scripts/' -e '^\.env$' \
  | COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --null -T - -czf - \
  | "${SSH[@]}" "tar -xzf - -C '$REMOTE_DIR' --no-same-owner"

if [[ -z "$ENV_SOURCE" && -r "$SAVED_ENV" ]] && ! "${SSH[@]}" "test -f '$REMOTE_DIR/.env'"; then
  read -r -p "This server has no .env, and settings saved from an earlier deploy exist in $SAVED_ENV. Reuse them (same secrets, so old backups can be imported)? [Y/n] " answer
  [[ "$answer" =~ ^[Nn]$ ]] || ENV_SOURCE="$SAVED_ENV"
fi
if [[ -n "$ENV_SOURCE" ]]; then
  step "Installing saved settings from $ENV_SOURCE"
  saved_ip="$(grep '^VPN_PUBLIC_IP=' "$ENV_SOURCE" | cut -d= -f2- || true)"
  if [[ "$HOST" =~ ^[0-9.]+$ && -n "$saved_ip" && "$saved_ip" != "$HOST" ]]; then
    echo "  Note: VPN_PUBLIC_IP in these settings is $saved_ip, not $HOST."
    echo "  Client profiles connect to $saved_ip; point it at this server or create new profiles."
  fi
  "${SSH[@]}" "umask 077; cat > '$REMOTE_DIR/.env'" < "$ENV_SOURCE"
  echo "  .env installed (the previous one, if any, is in .deploy-backups/)"
fi

step "Preparing .env (existing values are kept)"
"${SSH[@]}" "set -e; cd '$REMOTE_DIR'
  if [ ! -f .env ]; then
    # First install: fill every secret with a new random value.
    rand() { head -c 2048 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c \"\$1\"; }
    sed -e \"s|^VPN_PUBLIC_IP=.*|VPN_PUBLIC_IP=$HOST|\" \
        -e \"s|^VPN_IPSEC_PSK=.*|VPN_IPSEC_PSK=\$(rand 32)|\" \
        -e \"s|^VPN_PASSWORD=.*|VPN_PASSWORD=\$(rand 24)|\" \
        -e \"s|^WEBUI_PASSWORD=.*|WEBUI_PASSWORD=\$(rand 20)|\" \
        -e \"s|^BACKUP_PASSPHRASE=.*|BACKUP_PASSPHRASE=\$(rand 32)|\" \
        -e \"s|^WEBUI_DOMAIN=.*|WEBUI_DOMAIN=$HOST|\" \
        -e \"s|^WEBUI_SECURE_COOKIE=.*|WEBUI_SECURE_COOKIE=true|\" \
        -e \"s|^WEBUI_TRUST_PROXY=.*|WEBUI_TRUST_PROXY=true|\" \
        .env.example > .env
    touch .deploy-new-env
    echo '  created .env with new random secrets'
  fi
  add() { grep -q \"^\$1=\" .env || { printf '%s=%s\n' \"\$1\" \"\$2\" >> .env; echo \"  added \$1=\$2\"; }; }
  # This pinned digest was removed from Docker Hub; fall back to the maintained tag.
  sed -i 's|^IPSEC_IMAGE=hwdsl2/ipsec-vpn-server@sha256:faddc89bd8bfb061fa95825995834d749d84f2ef229c1a657eeffc5c93303ac2\$|IPSEC_IMAGE=hwdsl2/ipsec-vpn-server:latest|' .env
  add WG_PORT 51820
  add REALITY_PORT 8443
  add REALITY_SNI www.samsung.com
  add REALITY_MIN_CLIENT_VER 1.8.0
  add CADDY_HTTPS_PORT 443
  # Let's Encrypt refuses the old example.com placeholder; issue without a contact instead.
  sed -i 's|^ACME_EMAIL=admin@example.com\$|ACME_EMAIL=|' .env
  # Earlier versions of this script served the dashboard only through an SSH tunnel.
  # Serve it at https://<server address> through Caddy instead.
  if grep -q '^WEBUI_DOMAIN=localhost\$' .env; then
    sed -i -e \"s|^WEBUI_DOMAIN=localhost\$|WEBUI_DOMAIN=$HOST|\" \
           -e 's|^WEBUI_SECURE_COOKIE=.*|WEBUI_SECURE_COOKIE=true|' \
           -e 's|^WEBUI_TRUST_PROXY=.*|WEBUI_TRUST_PROXY=true|' .env
    echo '  dashboard now served at https://$HOST'
  fi
  if [ -n '$DOMAIN' ]; then
    sed -i -e 's|^WEBUI_DOMAIN=.*|WEBUI_DOMAIN=$DOMAIN|' \
           -e 's|^WEBUI_SECURE_COOKIE=.*|WEBUI_SECURE_COOKIE=true|' \
           -e 's|^WEBUI_TRUST_PROXY=.*|WEBUI_TRUST_PROXY=true|' .env
    echo '  dashboard domain set to $DOMAIN'
  fi
  chmod 600 .env"

step "Opening the dashboard, REALITY and WireGuard ports in the firewall (only if ufw is active)"
"${SSH[@]}" "set -e; cd '$REMOTE_DIR'
  if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then
    reality=\$(grep '^REALITY_PORT=' .env | cut -d= -f2); wg=\$(grep '^WG_PORT=' .env | cut -d= -f2)
    ufw allow \"\${reality:-8443}/tcp\" >/dev/null && echo \"  allowed \${reality:-8443}/tcp\"
    ufw allow \"\${wg:-51820}/udp\" >/dev/null && echo \"  allowed \${wg:-51820}/udp\"
    https=\$(grep '^CADDY_HTTPS_PORT=' .env | cut -d= -f2)
    ufw allow \"\${https:-443}/tcp\" >/dev/null && echo \"  allowed \${https:-443}/tcp\"
    ufw allow 80/tcp >/dev/null && echo '  allowed 80/tcp'
  else
    echo '  ufw not active; also open these ports in your provider firewall if it has one.'
  fi"

step "Rebuilding and restarting changed services"
"${SSH[@]}" "set -e; cd '$REMOTE_DIR'
  docker compose config -q
  docker compose up -d --build
  docker image prune -f >/dev/null
  docker builder prune -f >/dev/null"

step "Checking health"
"${SSH[@]}" "cd '$REMOTE_DIR'
  for i in \$(seq 1 30); do
    status=\$(docker inspect -f '{{.State.Health.Status}}' vpn-webui 2>/dev/null || echo missing)
    [ \"\$status\" = healthy ] && break
    sleep 2
  done
  docker compose ps
  echo
  echo \"Dashboard health: \$status\"
  docker compose logs --tail 15 vpn-webui xray"

step "Saving the server's settings on this computer"
(
  umask 077
  mkdir -p "$SAVED_ENV_DIR"
  fetched="$SAVED_ENV.new"
  "${SSH[@]}" "cat '$REMOTE_DIR/.env'" > "$fetched"
  if [[ -f "$SAVED_ENV" ]] && cmp -s "$fetched" "$SAVED_ENV"; then
    rm -f "$fetched"
    echo "  $SAVED_ENV is up to date"
  else
    [[ -f "$SAVED_ENV" ]] && mv "$SAVED_ENV" "$SAVED_ENV.$STAMP" && echo "  previous copy kept as $SAVED_ENV.$STAMP"
    mv "$fetched" "$SAVED_ENV"
    echo "  saved to $SAVED_ENV"
  fi
  echo "  It holds every server secret, including BACKUP_PASSPHRASE: keep it private, and"
  echo "  keep a second copy somewhere safe (a password manager). A rebuilt server needs it"
  echo "  to import backups."
)

step "Dashboard access"
"${SSH[@]}" "cd '$REMOTE_DIR'
  if [ -f .deploy-new-env ]; then
    echo \"Dashboard password (shown once; it is also in $REMOTE_DIR/.env): \$(grep '^WEBUI_PASSWORD=' .env | cut -d= -f2)\"
    rm -f .deploy-new-env
  fi
  domain=\$(grep '^WEBUI_DOMAIN=' .env | cut -d= -f2)
  port=\$(grep '^CADDY_HTTPS_PORT=' .env | cut -d= -f2)
  port=\${port:-443}
  [ \"\$port\" = 443 ] && suffix= || suffix=\":\$port\"
  echo \"Dashboard: https://\$domain\$suffix\"
  case \"\$domain\" in
    *[!0-9.]*) ;;
    *) echo '  Served by IP address with a certificate Caddy issues itself: the browser warns once; accept it to continue.' ;;
  esac"
cat <<MSG
If your provider has its own firewall, allow TCP 80 and 443 there too.
Without them, use an SSH tunnel instead:

  ssh -N -L 8080:127.0.0.1:8080 $TARGET

then browse to http://localhost:8080 . Download each client profile again
(Windows ZIP, Apple profile, WireGuard, REALITY link).
MSG
