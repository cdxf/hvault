#!/usr/bin/env bash
set -euo pipefail

# hvault installer + Google login script
# Usage:
#   ./scripts/login.sh
#   HVAULT_API_URL=https://hvault.example.com ./scripts/login.sh

API_URL="${HVAULT_API_URL:-http://localhost:8080}"
API_URL="${API_URL%/}"
INSTALL_DIR="${HVAULT_INSTALL_DIR:-${HOME}/.hvault/bin}"

if ! command -v curl >/dev/null 2>&1; then
  echo "error: required command 'curl' is not installed" >&2
  exit 1
fi

detect_os() {
  case "$(uname -s)" in
    Linux*)               echo "linux" ;;
    Darwin*)              echo "darwin" ;;
    MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
    *)
      echo "error: unsupported OS: $(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    arm64|aarch64)  echo "arm64" ;;
    *)
      echo "error: unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
EXT=""
if [ "$OS" = "windows" ]; then
  EXT=".exe"
fi

BIN_PATH="${INSTALL_DIR}/hvault${EXT}"
DOWNLOAD_URL="${API_URL}/downloads/hvault/${OS}/${ARCH}"

echo "Installing hvault (${OS}/${ARCH}) from ${DOWNLOAD_URL}..."
mkdir -p "${INSTALL_DIR}"
TMP_BIN="${BIN_PATH}.tmp.$$"
curl -fsSL "${DOWNLOAD_URL}" -o "${TMP_BIN}"
chmod +x "${TMP_BIN}"
mv -f "${TMP_BIN}" "${BIN_PATH}"
echo "Installed hvault -> ${BIN_PATH}"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    PATH_LINE='export PATH="$HOME/.hvault/bin:$PATH"'
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
      if [ -f "$rc" ] && ! grep -Fq '.hvault/bin' "$rc"; then
        printf '\n# hvault CLI\n%s\n' "$PATH_LINE" >> "$rc"
      fi
    done
    export PATH="${INSTALL_DIR}:${PATH}"
    echo "Added ${INSTALL_DIR} to your shell profile (restart your terminal or run: ${PATH_LINE})"
    ;;
esac

echo ""
"${BIN_PATH}" install-skill
echo ""
"${BIN_PATH}" login --no-skill --api-url "${API_URL}"
