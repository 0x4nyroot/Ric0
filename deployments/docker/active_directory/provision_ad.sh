#!/bin/bash
set -euo pipefail

# ==============================================================================
# Rric00 Evidence-Driven Security Validation Platform
# Genuine Samba 4 Active Directory Domain Controller Bootstrap
# Domain: RRIC00.LAB | Realm: RRIC00.LAB
# ==============================================================================

DOMAIN_REALM="${DOMAIN_REALM:-RRIC00.LAB}"
DOMAIN_NAME="${DOMAIN_NAME:-RRIC00}"
ADMIN_PASS="${ADMIN_PASS:-Rric00SecureAD2026!}"

echo "[AD-DC] Initializing genuine Active Directory Domain Controller for ${DOMAIN_REALM}..."

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    echo "[AD-DC] Provisioning new Active Directory Forest..."
    rm -rf /etc/samba/smb.conf /var/lib/samba/private/*

    samba-tool domain provision \
        --use-rfc2307 \
        --realm="${DOMAIN_REALM}" \
        --domain="${DOMAIN_NAME}" \
        --server-role=dc \
        --dns-backend=SAMBA_INTERNAL \
        --adminpass="${ADMIN_PASS}"

    echo "[AD-DC] Configuring Kerberos KDC..."
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

    echo "[AD-DC] Domain ${DOMAIN_REALM} provisioned successfully."
else
    echo "[AD-DC] Existing Active Directory database found. Skipping domain provision."
fi

echo "[AD-DC] Starting Samba AD-DC Daemon..."
exec samba -F -i
