# Rric00 Cluster Deployment Guide (Master / Regional Slave / Multi-Tenant MCP Gateway)

This directory contains hardened `systemd` unit files for multi-organization Rric00 deployments, complementing `../docker/docker-compose.cluster.yml`.

> **Mandatory Policy Reminder (`GEMINI.md`):**
> - PostgreSQL MUST run strictly on port **5099** (`--db-port=5099` / `RICO_DB_PORT=5099`). Port `5432` is prohibited.
> - Ephemeral C Runners execute signed tasks in memory with zero target-side persistence. Use `rric00-runner-agent.service` **only** on dedicated authorized regional validation appliances / DMZ sensors, never as target persistence.

## 1. Master Control Plane Setup

1. Create system user and directories:
   ```bash
   sudo useradd --system --home-dir /var/lib/rric00 --shell /usr/sbin/nologin rric00
   sudo mkdir -p /opt/rric00 /etc/rric00/pki /var/lib/rric00/keys /var/log/rric00
   sudo chown -R rric00:rric00 /etc/rric00 /var/lib/rric00 /var/log/rric00
   ```
2. Install binaries (`/usr/local/bin/rico`, `/usr/local/bin/rico-server`, `/usr/local/bin/rico-mcp`) and copy `plugins/` + `deployments/migrations/` under `/opt/rric00/`.
3. Initialize PKI & onboard your first customer/tenant (creates persistent Ed25519 master scope signing key, ECDSA mTLS CA + leaf certs with real DNS/IP SANs, and PostgreSQL `5099` workspace/scope row):
   ```bash
   sudo -u rric00 rico cluster onboard \
     --org "Acme Corp" \
     --zone dmz-a \
     --cidr 10.20.0.0/16 \
     --master-addr master.example.com:9443 \
     --ca-dir /etc/rric00/pki \
     --scope-key-file /var/lib/rric00/keys/scope_master.key \
     --out /etc/rric00/tenants/dmz-a
   ```
4. Create `/etc/rric00/master.env`:
   ```dotenv
   RICO_MASTER_ID=master-primary
   RICO_DB_HOST=127.0.0.1
   RICO_DB_PORT=5099
   RICO_DB_NAME=rric00_evidence_db
   RICO_DB_USER=rric00_admin
   RICO_DB_PASSWORD=<strong-password>
   ```
5. Enable Master:
   ```bash
   sudo cp deployments/systemd/rric00-master.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now rric00-master
   ```

## 2. Multi-Tenant MCP Gateway Setup

1. Generate SHA-256 hashes for agent Bearer tokens (never store plaintext tokens on disk):
   ```bash
   printf '%s' 'your-generated-secret-token' | sha256sum | awk '{print $1}'
   ```
2. Create `/etc/rric00/mcp-auth.json` modeled on `../docker/mcp-auth.example.json` (`0600` owned by `rric00`), scoping each tenant principal by `role` (`viewer`, `operator`, `admin`), `workspace_id`, `allowed_scope_ids`, and `allowed_zones`.
3. Issue an MCP client mTLS cert and configure `/etc/rric00/mcp.env`:
   ```bash
   sudo -u rric00 rico cluster pki issue \
     --ca-dir /etc/rric00/pki --role mcp --name mcp \
     --hosts 127.0.0.1,mcp.example.com
   ```
   `/etc/rric00/mcp.env`:
   ```dotenv
   RICO_MASTER_GRPC_ADDR=127.0.0.1:9443
   RICO_MTLS_SERVER_NAME=master.example.com
   RICO_DB_HOST=127.0.0.1
   RICO_DB_PORT=5099
   RICO_DB_PASSWORD=<strong-password>
   ```

## 3. Regional Slave Control Plane (Customer DMZ / Cloud VPC)

Transfer only `/etc/rric00/pki/ca.crt`, `slave.crt`, and `slave.key` produced by `rico cluster onboard` to the remote DMZ host (never transfer `ca.key` or `scope_master.key`).

`/etc/rric00/slave.env`:
```dotenv
RICO_SLAVE_ID=slave-acme-dmz-a
RICO_ZONE=dmz-a
RICO_MASTER_GRPC_ADDR=master.example.com:9443
RICO_MTLS_SERVER_NAME=master.example.com
```
