#!/usr/bin/env bash
# scripts/install_ai_skills.sh
# =============================================================================
# Rric00 (Rico) - Multi-Platform AI Skill Installer
# Links Rric00 skills to Gemini CLI, Google Antigravity, Claude, and Cursor
# Adheres strictly to GEMINI.md: Port 5099, Fail-Closed Scope, Zero Residue
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SKILLS_DIR="${REPO_ROOT}/skills"

SKILL_NAMES=(
    "rric00-security-operator"
    "rric00-plugin-developer"
    "rric00-claude-red-bridge"
)

# Target configurations (Can be overridden via environment variables)
GEMINI_TARGET="${GEMINI_SKILLS_DIR:-${HOME}/.gemini/config/skills}"
CLAUDE_TARGET="${CLAUDE_SKILLS_DIR:-${HOME}/.claude/skills}"
CURSOR_TARGET="${CURSOR_SKILLS_DIR:-${HOME}/.cursor/skills}"

MODE_GEMINI=false
MODE_CLAUDE=false
MODE_CURSOR=false
MODE_ALL=false
DRY_RUN=false
UNINSTALL=false
FORCE=false

print_banner() {
    cat << "EOF"
  ____       _      ___   ___  
 |  _ \ _ __(_) ___/ _ \ / _ \ 
 | |_) | '__| |/ __| | | | | | |
 |  _ <| |  | | (__| |_| | |_| |
 |_| \_\_|  |_|\___|\___/ \___/ 
 ──────────────────────────────────────────────────────────
 Rric00 (Rico) — Multi-Platform AI Skill Installer
 ──────────────────────────────────────────────────────────
EOF
}

print_usage() {
    echo "Kullanım: $0 [SEÇENEKLER]"
    echo ""
    echo "Hedef Ortam Seçenekleri:"
    echo "  --gemini      Google Antigravity ve Gemini CLI ortamına kur ($GEMINI_TARGET)"
    echo "  --claude      Anthropic Claude Code ve Desktop ortamına kur ($CLAUDE_TARGET)"
    echo "  --cursor      Cursor IDE / Roo Code ortamına kur ($CURSOR_TARGET)"
    echo "  --all         Algılanan veya varsayılan tüm AI ortamlarına kur (Varsayılan)"
    echo ""
    echo "Çalışma Modları:"
    echo "  --dry-run     İşlemleri simüle et, diske hiçbir sembolik bağ yazma"
    echo "  --uninstall   Mevcut sembolik bağları ve kurulu yetenekleri kaldır"
    echo "  --force       Hedef dizin veya eski bağlar varsa üzerine yaz"
    echo "  -h, --help    Bu yardım iletisini görüntüle"
    echo ""
    echo "Ortam Değişkenleri:"
    echo "  GEMINI_SKILLS_DIR   Özel Gemini/Antigravity yetenek dizini"
    echo "  CLAUDE_SKILLS_DIR   Özel Claude yetenek dizini"
    echo "  CURSOR_SKILLS_DIR   Özel Cursor yetenek dizini"
}

# Parse command line arguments
if [ $# -eq 0 ]; then
    MODE_ALL=true
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --gemini)
            MODE_GEMINI=true
            shift
            ;;
        --claude)
            MODE_CLAUDE=true
            shift
            ;;
        --cursor)
            MODE_CURSOR=true
            shift
            ;;
        --all)
            MODE_ALL=true
            shift
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --uninstall)
            UNINSTALL=true
            shift
            ;;
        --force)
            FORCE=true
            shift
            ;;
        -h|--help)
            print_banner
            print_usage
            exit 0
            ;;
        *)
            echo "[-] Bilinmeyen seçenek: $1" >&2
            print_usage
            exit 1
            ;;
    esac
done

# Default to all if no specific platform was selected
if [ "$MODE_GEMINI" = false ] && [ "$MODE_CLAUDE" = false ] && [ "$MODE_CURSOR" = false ]; then
    MODE_ALL=true
fi

if [ "$MODE_ALL" = true ]; then
    MODE_GEMINI=true
    MODE_CLAUDE=true
    MODE_CURSOR=true
fi

print_banner

echo "[+] Doğrulama: Kaynak yetenek dizini denetleniyor: ${SKILLS_DIR}"
for skill in "${SKILL_NAMES[@]}"; do
    if [ ! -d "${SKILLS_DIR}/${skill}" ]; then
        echo "[-] Hata: Zorunlu yetenek dizini bulunamadı: ${SKILLS_DIR}/${skill}" >&2
        exit 1
    fi
    if [ ! -f "${SKILLS_DIR}/${skill}/SKILL.md" ]; then
        echo "[-] Hata: SKILL.md dosyası eksik: ${SKILLS_DIR}/${skill}/SKILL.md" >&2
        exit 1
    fi
done
echo "    ✓ Tüm 3 çekirdek yetenek (operator, developer, bridge) doğrulandı."

# Process installation / uninstallation targets
process_target() {
    local target_name="$1"
    local target_dir="$2"

    echo ""
    if [ "$UNINSTALL" = true ]; then
        echo "[*] Kaldırma Hedefi: ${target_name} (${target_dir})"
    else
        echo "[*] Kurulum Hedefi: ${target_name} (${target_dir})"
    fi

    if [ "$DRY_RUN" = false ] && [ "$UNINSTALL" = false ]; then
        mkdir -p "${target_dir}"
    fi

    for skill in "${SKILL_NAMES[@]}"; do
        local src="${SKILLS_DIR}/${skill}"
        local dst="${target_dir}/${skill}"

        if [ "$UNINSTALL" = true ]; then
            if [ -L "${dst}" ] || [ -e "${dst}" ]; then
                if [ "$DRY_RUN" = true ]; then
                    echo "    [DRY-RUN] rm -f '${dst}'"
                else
                    rm -rf "${dst}"
                    echo "    [-] Kaldırıldı: ${dst}"
                fi
            else
                echo "    [ ] Mevcut değil (atlandı): ${dst}"
            fi
        else
            if [ "$DRY_RUN" = true ]; then
                echo "    [DRY-RUN] ln -sfn '${src}' '${dst}'"
            else
                if [ -e "${dst}" ] && [ ! -L "${dst}" ] && [ "$FORCE" = false ]; then
                    echo "    [!] Uyarı: Hedefte sembolik olmayan dosya/dizin var (atlandı): ${dst} (Üzerine yazmak için --force kullanın)"
                    continue
                fi
                ln -sfn "${src}" "${dst}"
                echo "    [+] Bağlandı: ${src} -> ${dst}"
                # Verify link health
                if [ ! -e "${dst}" ]; then
                    echo "    [-] Hata: Kırık sembolik bağ oluştu: ${dst}" >&2
                    exit 1
                fi
            fi
        fi
    done
}

# Execute for chosen modes
if [ "$MODE_GEMINI" = true ]; then
    process_target "Google Antigravity & Gemini CLI" "${GEMINI_TARGET}"
fi

if [ "$MODE_CLAUDE" = true ]; then
    process_target "Anthropic Claude Desktop & Code" "${CLAUDE_TARGET}"
fi

if [ "$MODE_CURSOR" = true ]; then
    process_target "Cursor IDE & Roo Code" "${CURSOR_TARGET}"
fi

echo ""
echo "======================================================================"
if [ "$DRY_RUN" = true ]; then
    echo "✓ [DRY-RUN] Simülasyon başarıyla tamamlandı. Hiçbir bağ oluşturulmadı."
elif [ "$UNINSTALL" = true ]; then
    echo "✓ AI yetenek sembolik bağları başarıyla kaldırıldı."
else
    echo "✓ Rric00 AI yetenekleri hedef ortamlara başarıyla kuruldu ve bağlandı!"
fi
echo "======================================================================"

