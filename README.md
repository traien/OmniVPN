# OmniVPN

OmniVPN is a self-hosted, four-protocol VPN stack with a private operations dashboard. Docker Compose runs IKEv2/L2TP, WireGuard, Shadowsocks/Xray, the DNS policy service, and the WebUI as one deployment.

## What it provides

- IKEv2, L2TP/IPsec, WireGuard, Shadowsocks, and VLESS + REALITY client provisioning
- Live tunnel presence, host throughput, and gateway diagnostics
- Per-client DNS ad blocking, with browsing-history collection disabled by default
- Platform connection kits and local QR-code generation
- Authenticated, AES-256-GCM encrypted migration backups
- Rate-limited administration, bounded uploads, and CI security checks without complicating private deployments

## Requirements

- A Linux VPS with Docker Engine and Compose v2
- UDP ports `500`, `4500`, and the WireGuard port (`WG_PORT`, default `51820`); TCP/UDP `8388`; the REALITY TCP port (`REALITY_PORT`, default `8443`)
- Optional HTTPS reverse proxy or private SSH/Tailscale tunnel when accessing the dashboard remotely

The dashboard binds to `127.0.0.1:8080` by default and works over local HTTP. Use HTTPS if you expose it beyond the host.

## Deploy

```bash
cp .env.example .env
# Replace every placeholder with an independently generated secret.
docker compose config
docker compose up -d --build
docker compose ps
```

Long random credentials are recommended but not enforced for personal deployments. The default `WEBUI_SECURE_COOKIE=false` works over local HTTP; set it to `true` when using HTTPS. Set `WEBUI_TRUST_PROXY=true` only when exactly one trusted reverse proxy fronts the dashboard.

Creating a client needs only a name. Every IKEv2 download (Windows ZIP, Apple `.mobileconfig`, Android `.sswan`) carries a freshly exported certificate together with its import password, so devices install it without asking for one, whether or not `VPN_PROTECT_CONFIG` is enabled. The Windows ZIP installer elevates itself; restart Windows once after installing. The L2TP/IPsec password is shown once after creation for legacy devices only. Treat downloaded profiles as credentials: they contain the client identity and its import password.

Some networks block IPsec (UDP `500`/`4500`). Native IKEv2 clients cannot use other ports, so use WireGuard there and move it to an open port, typically `WG_PORT=443` (Caddy serves the dashboard on TCP `443` only, so UDP `443` is free). Clients must download their WireGuard config again after the port changes.

Where VPN protocols themselves are detected and blocked, use VLESS + REALITY. Xray serves it on `REALITY_PORT` and makes the connection look like an ordinary HTTPS visit to `REALITY_SNI`. Every client gets a `vless://` link and QR code in the connection center; import it into Hiddify, v2rayNG, v2rayN, Streisand, or V2Box. It works best on TCP `443`: set `REALITY_PORT=443` and move Caddy with `CADDY_HTTPS_PORT` (or reach the dashboard through an SSH tunnel). Changing the port or SNI means clients must copy their link again. `REALITY_MIN_CLIENT_VER=1.8.0` (the default) admits sing-box based apps such as Hiddify; Xray's own default would refuse them.

Open the dashboard locally or through your chosen reverse proxy. Use `docker compose logs -f vpn-webui` for startup diagnostics.

To reach the dashboard by the server's IP address, set `WEBUI_DOMAIN` to that IP, with `WEBUI_SECURE_COOKIE=true` and `WEBUI_TRUST_PROXY=true`, and open `https://<server IP>`. Caddy cannot get a public certificate for an IP address, so it issues its own: the browser warns once, and you accept it to continue. A DNS name in `WEBUI_DOMAIN` whose A record points at the server gets a trusted Let's Encrypt certificate instead; TCP port `80` must be reachable for it. `ACME_EMAIL` is optional: leave it empty or set a real address, because Let's Encrypt refuses `example.com` addresses. Avoid `WEBUI_BIND_ADDRESS=0.0.0.0`: it exposes the dashboard over plain HTTP, password included.

All stack services use fixed addresses on `vpn-net`: IPsec `.2`, WebUI/DNS `.3`, WireGuard `.4`, Xray `.5`, and Caddy `.6` within `172.20.0.0/16`. Keep these addresses unique. A dynamically addressed container can otherwise take the IPsec address during reboot and prevent VPN startup with `Address already in use`.

If this happens on an older deployment, apply the updated Compose file, recreate only Caddy with `docker compose up -d --no-deps --force-recreate caddy`, then start IPsec with `docker compose up -d --no-deps ipsec-vpn`. Existing client certificates, keys, and profiles remain in the persistent volumes; do not delete volumes or recreate clients.

## Update a server

From a checkout on your computer:

```bash
./scripts/deploy.sh root@SERVER_IP
```

To serve the dashboard at your own domain, point the domain's DNS A record at the server, then deploy with it:

```bash
WEBUI_DOMAIN=vpn.example.com ./scripts/deploy.sh root@SERVER_IP
```

SSH asks for the password once. On a fresh server the script offers to install Docker with Docker's official installer and creates `.env` with new random secrets, then prints the dashboard password once. On an existing server it backs up the server's `docker-compose.yml`, `Caddyfile` and `.env` to `.deploy-backups/`, uploads the tracked code, adds any new `.env` settings with defaults, opens the dashboard, WireGuard and REALITY ports when `ufw` is active, rebuilds with `docker compose up -d --build`, and prints service health. It never touches `.env` values you set, with three exceptions: `WEBUI_DOMAIN` when you pass one; `WEBUI_DOMAIN=localhost`, which earlier versions of the script wrote and which becomes the server address so the dashboard opens at `https://<server address>` (both also turn on secure cookies and proxy trust); and the `ACME_EMAIL=admin@example.com` placeholder, which is emptied. It never touches `profiles/` or Docker volumes. Open TCP `80` and `443` in your provider's firewall if it has one. Download client profiles again afterwards.

## Privacy controls

DNS history and external GeoIP lookup are opt-in:

```dotenv
DNS_LOGGING_ENABLED=false
DNS_LOG_RETENTION_DAYS=30
GEOIP_ENABLED=false
```

Ad blocking still works when DNS history is disabled. WireGuard profiles use the internal DNS policy service at `172.20.0.3`.

## Development

```bash
cd webui
npm ci
npm run check
npm audit --omit=dev
docker build -t omnivpn-webui:test .
```

The CI workflow runs these checks before publishing `ghcr.io/traien/omnivpn-webui`.

## Backups

Exports use the `.ovpnbackup` format and are encrypted with `BACKUP_PASSPHRASE`. Restore validates authentication, allowed paths, entry types, file count, and expanded size before touching active configuration. Store the passphrase separately from the backup.

A backup holds every client: the IKEv2 CA and client certificates, WireGuard server and client keys, the Xray (REALITY and Shadowsocks) keys, per-client L2TP passwords and ad-block settings. Import restores them, restarts the VPN services and then the dashboard, so sign in again afterwards.

To rebuild a lost server so every existing profile keeps working:

1. Use the same public IP (or move the DNS name the profiles use) and the same ports.
2. Deploy with the old server's `.env`, so `BACKUP_PASSPHRASE` and the IPsec PSK match. `scripts/deploy.sh` saves it to `~/.omnivpn/<host>.env` after every deploy and offers to reuse it on a first install; or pass it with `ENV_FILE=path/to/old.env`.
3. Import the latest `.ovpnbackup` in the dashboard.

Without the old `BACKUP_PASSPHRASE` a backup cannot be decrypted, so keep a copy of `.env` off the server.

The IPsec container rewrites `/etc/ppp/chap-secrets` on every start. The dashboard keeps per-client L2TP passwords in `data/l2tp.json` and writes any missing ones back within 30 seconds.

## Security

Generated client profiles and private-key formats are ignored by Git. Never commit `.env`, `profiles/`, certificates, runtime databases, or backup archives. Review [SECURITY.md](SECURITY.md) before operating an internet-facing deployment.
