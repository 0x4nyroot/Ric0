#!/usr/bin/env bash
set -euo pipefail

# Ric0 Cross-Distro Installer (Arch, Fedora, openSUSE, Alpine/glibc, Debian, Ubuntu, Kali)
# Downloads the official GitHub Release tarball, verifies its SHA-256 checksum,
# and installs the 4 binaries + plugins/playbooks/skills catalog.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/0x4nyroot/Ric0/main/scripts/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/0x4nyroot/Ric0/main/scripts/install.sh | bash -s -- --user

REPO="${RICO_REPO:-0x4nyroot/Ric0}"
VERSION="${RICO_VERSION:-latest}"
PREFIX=""
USER_INSTALL=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --version <ver>   Release tag or version (e.g. v4.1.2 or 4.1.2; default: latest)
  --prefix <dir>    Installation prefix (default: /usr/local for root, ~/.local with --user)
  --user            Install into ~/.local (no sudo required)
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="${2:?missing value for --version}"
            shift 2
            ;;
        --prefix)
            PREFIX="${2:?missing value for --prefix}"
            shift 2
            ;;
        --user)
            USER_INSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' is not installed." >&2
        exit 1
    fi
}

require_cmd curl
require_cmd tar

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [[ "${OS}" != "linux" ]]; then
    echo "Error: unsupported OS '${OS}'. This installer supports Linux." >&2
    exit 1
fi

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
    x86_64|amd64)   ARCH="amd64" ;;
    aarch64|arm64)  ARCH="arm64" ;;
    *)
        echo "Error: unsupported CPU architecture '${RAW_ARCH}'." >&2
        exit 1
        ;;
esac

if [[ -z "${PREFIX}" ]]; then
    if [[ "${USER_INSTALL}" -eq 1 ]]; then
        PREFIX="${HOME}/.local"
    else
        PREFIX="/usr/local"
    fi
fi

if [[ "${VERSION}" == "latest" ]]; then
    echo "[ric0-install] Resolving latest release from github.com/${REPO}..."
    API_URL="https://api.github.com/repos/${REPO}/releases/latest"
    TAG="$(curl -fsSL "${API_URL}" | awk -F'"' '/"tag_name":/{print $4; exit}')"
    if [[ -z "${TAG}" ]]; then
        echo "Error: failed to resolve latest release tag from ${API_URL}." >&2
        exit 1
    fi
else
    TAG="${VERSION}"
    if [[ "${TAG}" != v* ]]; then
        TAG="v${TAG}"
    fi
fi

CLEAN_VER="${TAG#v}"
ARCHIVE_NAME="ric0_${CLEAN_VER}_linux_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE_NAME}"
CHECKSUMS_URL="${BASE_URL}/SHA256SUMS"

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "[ric0-install] Downloading ${ARCHIVE_NAME} (${TAG})..."
curl -fL --progress-bar -o "${TMP_DIR}/${ARCHIVE_NAME}" "${ARCHIVE_URL}"

echo "[ric0-install] Downloading SHA256SUMS..."
curl -fsSL -o "${TMP_DIR}/SHA256SUMS" "${CHECKSUMS_URL}"

echo "[ric0-install] Verifying SHA-256 checksum..."
EXPECTED_HASH="$(awk -v file="${ARCHIVE_NAME}" '$2 == file || $2 == "*"file {print $1; exit}' "${TMP_DIR}/SHA256SUMS")"
if [[ -z "${EXPECTED_HASH}" ]]; then
    echo "Error: checksum entry for ${ARCHIVE_NAME} not found in SHA256SUMS." >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_HASH="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{print $1}')"
else
    echo "Error: neither sha256sum nor shasum is available for checksum verification." >&2
    exit 1
fi

if [[ "${ACTUAL_HASH}" != "${EXPECTED_HASH}" ]]; then
    echo "Error: SHA-256 checksum mismatch for ${ARCHIVE_NAME}!" >&2
    echo "  Expected: ${EXPECTED_HASH}" >&2
    echo "  Actual:   ${ACTUAL_HASH}" >&2
    exit 1
fi
echo "[ric0-install] SHA-256 verified: ${ACTUAL_HASH}"

tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "${TMP_DIR}"
EXTRACT_DIR="${TMP_DIR}/ric0_${CLEAN_VER}_linux_${ARCH}"
if [[ ! -d "${EXTRACT_DIR}" ]]; then
    echo "Error: expected extracted directory ${EXTRACT_DIR} not found." >&2
    exit 1
fi

BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/ric0"

SUDO=""
if [[ ! -w "$(dirname "${BIN_DIR}")" ]] && [[ "$(id -u)" -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    else
        echo "Error: cannot write to ${PREFIX}. Re-run with sudo or pass --user." >&2
        exit 1
    fi
fi

echo "[ric0-install] Installing binaries to ${BIN_DIR}..."
${SUDO} mkdir -p "${BIN_DIR}" "${SHARE_DIR}"
for bin in rico rico-server rico-mcp rico-runner; do
    ${SUDO} install -m 0755 "${EXTRACT_DIR}/bin/${bin}" "${BIN_DIR}/${bin}"
done

echo "[ric0-install] Installing catalog (plugins, playbooks, skills) to ${SHARE_DIR}..."
for data_dir in plugins playbooks skills; do
    ${SUDO} rm -rf "${SHARE_DIR}/${data_dir}"
    ${SUDO} cp -a "${EXTRACT_DIR}/${data_dir}" "${SHARE_DIR}/${data_dir}"
done

if [[ -f "${EXTRACT_DIR}/ric0-welcome.sh" ]]; then
    ${SUDO} install -m 0755 "${EXTRACT_DIR}/ric0-welcome.sh" "${SHARE_DIR}/ric0-welcome.sh"
fi

if [[ -f "${EXTRACT_DIR}/ric0.desktop" ]] && [[ -f "${EXTRACT_DIR}/ric0.svg" ]]; then
    ${SUDO} mkdir -p "${PREFIX}/share/applications" "${PREFIX}/share/icons/hicolor/scalable/apps"
    sed "s|/usr/share/ric0|${SHARE_DIR}|g" "${EXTRACT_DIR}/ric0.desktop" > "${TMP_DIR}/ric0.desktop"
    ${SUDO} install -m 0644 "${TMP_DIR}/ric0.desktop" "${PREFIX}/share/applications/ric0.desktop"
    ${SUDO} install -m 0644 "${EXTRACT_DIR}/ric0.svg" "${PREFIX}/share/icons/hicolor/scalable/apps/ric0.svg"
fi

cat <<EOF

===================================================================
  Ric0 ${TAG} installed successfully!
===================================================================
  Binaries:   ${BIN_DIR}/{rico,rico-server,rico-mcp,rico-runner}
  Catalog:    ${SHARE_DIR}/{plugins,playbooks,skills}

  Next steps:
    rico doctor --skip-db    Verify environment & catalog readiness
    rico plugin list         List validation probes
    rico mcp serve           Start Native Go MCP server (stdio)
===================================================================
EOF

if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo "Note: ${BIN_DIR} is not in your PATH. Add this to your shell profile:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
fi
