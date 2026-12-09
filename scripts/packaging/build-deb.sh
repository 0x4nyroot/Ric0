#!/usr/bin/env bash
set -euo pipefail

# Build a Debian (.deb) package for Ric0 containing:
#   - /usr/bin/{rico,rico-server,rico-mcp,rico-runner}
#   - /usr/share/ric0/{plugins,playbooks,skills,ric0-welcome.sh}
#   - /usr/share/applications/ric0.desktop
#   - /usr/share/icons/hicolor/scalable/apps/ric0.svg
#   - /usr/share/doc/ric0/copyright

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION="${RICO_VERSION:-}"
ARCH="${DEB_ARCH:-}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist}"
SKIP_BUILD=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --version <ver>   Package version (default: RICO_VERSION or Makefile default)
  --arch <arch>     Debian architecture (default: dpkg --print-architecture or amd64)
  --out <dir>       Output directory for .deb artifact (default: dist/)
  --skip-build      Reuse prebuilt binaries in bin/ instead of running make
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="${2:?missing value for --version}"
            shift 2
            ;;
        --arch)
            ARCH="${2:?missing value for --arch}"
            shift 2
            ;;
        --out)
            OUT_DIR="${2:?missing value for --out}"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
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

if [[ -z "${VERSION}" ]]; then
    if git -C "${REPO_ROOT}" describe --tags --exact-match >/dev/null 2>&1; then
        VERSION="$(git -C "${REPO_ROOT}" describe --tags --exact-match | sed 's/^v//')"
    else
        VERSION="$(awk -F'[?]?=' '/^RICO_VERSION/{gsub(/[[:space:]]/, "", $2); print $2; exit}' "${REPO_ROOT}/Makefile")"
    fi
fi
VERSION="${VERSION#v}"
if [[ -z "${VERSION}" ]]; then
    VERSION="4.1.2"
fi

if [[ -z "${ARCH}" ]]; then
    if command -v dpkg >/dev/null 2>&1; then
        ARCH="$(dpkg --print-architecture)"
    else
        case "$(uname -m)" in
            x86_64)  ARCH="amd64" ;;
            aarch64) ARCH="arm64" ;;
            *)       ARCH="amd64" ;;
        esac
    fi
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: dpkg-deb is required to build .deb packages." >&2
    exit 1
fi

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    echo "[build-deb] Building Ric0 v${VERSION} binaries..."
    rm -f "${REPO_ROOT}/bin/rico" "${REPO_ROOT}/bin/rico-server" "${REPO_ROOT}/bin/rico-mcp" "${REPO_ROOT}/bin/rico-runner"
    make -C "${REPO_ROOT}" RICO_VERSION="${VERSION}" \
        bin/rico bin/rico-server bin/rico-mcp bin/rico-runner
fi

BINARIES=(rico rico-server rico-mcp rico-runner)
for bin in "${BINARIES[@]}"; do
    if [[ ! -x "${REPO_ROOT}/bin/${bin}" ]]; then
        echo "Error: expected executable binary ${REPO_ROOT}/bin/${bin} not found." >&2
        exit 1
    fi
done

STAGING_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "${STAGING_DIR}"
}
trap cleanup EXIT

PKG_ROOT="${STAGING_DIR}/ric0_${VERSION}_${ARCH}"
mkdir -p \
    "${PKG_ROOT}/DEBIAN" \
    "${PKG_ROOT}/usr/bin" \
    "${PKG_ROOT}/usr/share/ric0" \
    "${PKG_ROOT}/usr/share/applications" \
    "${PKG_ROOT}/usr/share/icons/hicolor/scalable/apps" \
    "${PKG_ROOT}/usr/share/doc/ric0"

echo "[build-deb] Staging binaries..."
for bin in "${BINARIES[@]}"; do
    install -m 0755 "${REPO_ROOT}/bin/${bin}" "${PKG_ROOT}/usr/bin/${bin}"
done

echo "[build-deb] Staging plugins/, playbooks/, and skills/ into /usr/share/ric0..."
for data_dir in plugins playbooks skills; do
    if [[ ! -d "${REPO_ROOT}/${data_dir}" ]]; then
        echo "Error: required directory ${REPO_ROOT}/${data_dir} not found." >&2
        exit 1
    fi
    cp -a "${REPO_ROOT}/${data_dir}" "${PKG_ROOT}/usr/share/ric0/${data_dir}"
done

# Strip transient Python caches or object files from staged data directories
find "${PKG_ROOT}/usr/share/ric0" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find "${PKG_ROOT}/usr/share/ric0" -type f \( -name "*.pyc" -o -name "*.pyo" -o -name "*.o" \) -delete 2>/dev/null || true

install -m 0755 "${SCRIPT_DIR}/ric0-welcome.sh" "${PKG_ROOT}/usr/share/ric0/ric0-welcome.sh"
install -m 0644 "${SCRIPT_DIR}/ric0.desktop" "${PKG_ROOT}/usr/share/applications/ric0.desktop"
install -m 0644 "${REPO_ROOT}/assets/icon.svg" "${PKG_ROOT}/usr/share/icons/hicolor/scalable/apps/ric0.svg"
install -m 0644 "${REPO_ROOT}/LICENSE" "${PKG_ROOT}/usr/share/doc/ric0/copyright"

INSTALLED_SIZE="$(du -sk "${PKG_ROOT}/usr" | awk '{print $1}')"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: ric0
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Ric0 Maintainers <security@0x4nyroot.dev>
Homepage: https://github.com/0x4nyroot/Ric0
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6
Suggests: postgresql-client
Description: Evidence-Driven Security Validation Platform
 Ric0 deterministically evaluates enterprise defensive controls (EDR, SIEM,
 WAF, IAM, API, and Kubernetes) using atomic, zero-residue C11 probes,
 fail-closed Ed25519 scope enforcement, and a Native Go Control Plane with
 built-in Model Context Protocol (MCP) server support.
EOF

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
    fi

    cat <<'BANNER'

===================================================================
  Ric0 installed successfully!
===================================================================
  Binaries:   /usr/bin/{rico,rico-server,rico-mcp,rico-runner}
  Catalog:    /usr/share/ric0/{plugins,playbooks,skills}

  Ready! Run the following commands from any directory:
    rico doctor --skip-db    Verify environment & catalog readiness
    rico plugin list         List validation probes
    rico mcp serve           Start Native Go MCP server (stdio)
===================================================================

BANNER
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
    fi
fi

exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postrm"

mkdir -p "${OUT_DIR}"
DEB_NAME="ric0_${VERSION}_${ARCH}.deb"
DEB_PATH="${OUT_DIR}/${DEB_NAME}"

echo "[build-deb] Packing ${DEB_PATH}..."
if dpkg-deb --help 2>&1 | grep -q -- "--root-owner-group"; then
    dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${DEB_PATH}"
else
    dpkg-deb --build "${PKG_ROOT}" "${DEB_PATH}"
fi

(
    cd "${OUT_DIR}"
    sha256sum "${DEB_NAME}" > "${DEB_NAME}.sha256"
)

echo "[build-deb] Done: ${DEB_PATH}"
echo "[build-deb] SHA-256: $(cat "${DEB_PATH}.sha256")"
