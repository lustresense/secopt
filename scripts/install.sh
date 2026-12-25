#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="all"
REPO=""
DRY_RUN=0
UNINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help)
      echo "Usage: $0 --target <agy|claude|gemini|codex|opencode|cursor|git-hook|path|all> [--repo <path>] [--dry-run] [--uninstall]"
      exit 0 ;;
    *) echo "ERROR: Unknown arg: $1" >&2; exit 2 ;;
  esac
done

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s)"
  raw_arch="$(uname -m)"
  case "${raw_os}" in
    Linux)  OS="linux" ;;
    Darwin) OS="darwin" ;;
    *) echo "ERROR: unsupported OS '${raw_os}'. Use scripts/install.ps1 on Windows." >&2; exit 1 ;;
  esac
  case "${raw_arch}" in
    x86_64|amd64)  ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *) echo "ERROR: unsupported architecture '${raw_arch}'. Supported: amd64, arm64." >&2; exit 1 ;;
  esac
}

resolve_binary() {
  if [ -f "$ROOT/bin/secopt-${OS}-${ARCH}" ]; then
    SRC_BIN="$ROOT/bin/secopt-${OS}-${ARCH}"
  elif [ -f "$ROOT/bin/secopt" ]; then
    SRC_BIN="$ROOT/bin/secopt"
  else
    echo "ERROR: compiled secopt binary for ${OS}/${ARCH} not found in '$ROOT/bin/'." >&2
    echo "Run './scripts/build.sh' (or './scripts/build.sh --all') first." >&2
    exit 1
  fi
}

validate_repo() {
  if [ -z "$REPO" ]; then
    echo "ERROR: --repo <path> is required for target '$TARGET'." >&2
    exit 1
  fi
  if [ ! -d "$REPO" ]; then
    echo "ERROR: repository directory does not exist: $REPO" >&2
    exit 1
  fi
  if [ "$TARGET" = "git-hook" ] && [ ! -d "$REPO/.git" ]; then
    echo "ERROR: '$REPO' is not a Git repository (missing .git directory)." >&2
    exit 1
  fi
}

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

detect_platform

if [ "$UNINSTALL" -eq 1 ]; then
  uninstall_one() {
    case "$1" in
      agy) run_cmd rm -rf "$HOME/.gemini/config/plugins/security-optimize" ;;
      claude) run_cmd rm -rf "$HOME/.claude/plugins/security-optimize" ;;
      gemini) run_cmd rm -rf "$HOME/.gemini/extensions/security-optimize" "$HOME/.gemini/skills/security-optimize" ;;
      codex) run_cmd rm -rf "$HOME/.codex/skills/security-optimize" ;;
      opencode) run_cmd rm -rf "$HOME/.opencode/skills/security-optimize" ;;
      cursor) validate_repo; run_cmd rm -f "$REPO/.cursor/rules/security-optimize.mdc" ;;
      git-hook)
        validate_repo
        if [ -f "$REPO/.git/hooks/pre-commit" ] && grep -q "secopt" "$REPO/.git/hooks/pre-commit"; then
          run_cmd rm -f "$REPO/.git/hooks/pre-commit"
        fi ;;
      path) run_cmd rm -f "$HOME/.local/bin/secopt" ;;
      all)
        for t in agy claude gemini codex opencode path; do
          uninstall_one "$t"
        done ;;
      *) echo "ERROR: Invalid --target: $1" >&2; exit 2 ;;
    esac
  }
  uninstall_one "$TARGET"
  echo "Uninstall complete (target=$TARGET, dry-run=$DRY_RUN)."
  exit 0
fi

# Fail-fast preflight BEFORE creating any directories or copying files (K-04)
resolve_binary
if [ "$TARGET" = "cursor" ] || [ "$TARGET" = "git-hook" ]; then
  validate_repo
fi

install_plugin_dir() {
  local dest="$1"
  local patch_agy_hooks="${2:-0}"
  echo "Installing secopt (${OS}/${ARCH}) -> $dest"
  run_cmd mkdir -p "$dest/bin" "$dest/rules" "$dest/skills/security-optimize/references" "$dest/.claude-plugin" "$dest/hooks"
  run_cmd cp "$ROOT/plugin.json" "$ROOT/hooks.json" "$ROOT/gemini-extension.json" "$ROOT/AGENTS.md" "$dest/"
  run_cmd cp "$ROOT/.claude-plugin/plugin.json" "$dest/.claude-plugin/plugin.json"
  run_cmd cp "$ROOT/hooks/hooks.json" "$dest/hooks/hooks.json"
  run_cmd cp "$ROOT/rules/AGENTS.md" "$dest/rules/AGENTS.md"
  run_cmd cp "$ROOT/skills/security-optimize/SKILL.md" "$dest/skills/security-optimize/SKILL.md"
  run_cmd cp "$ROOT"/skills/security-optimize/references/*.md "$dest/skills/security-optimize/references/"
  run_cmd cp "$SRC_BIN" "$dest/bin/secopt"
  run_cmd chmod +x "$dest/bin/secopt"
  if [ "$patch_agy_hooks" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] rewrite ./bin/secopt.exe -> ./bin/secopt in $dest/hooks.json"
    else
      sed -i.bak 's|./bin/secopt.exe|./bin/secopt|g' "$dest/hooks.json"
      rm -f "$dest/hooks.json.bak"
    fi
  fi
}

install_skill_dir() {
  local dest="$1"
  echo "Installing skill -> $dest"
  run_cmd mkdir -p "$dest/references"
  run_cmd cp "$ROOT/skills/security-optimize/SKILL.md" "$dest/SKILL.md"
  run_cmd cp "$ROOT"/skills/security-optimize/references/*.md "$dest/references/"
}

install_one() {
  case "$1" in
    agy) install_plugin_dir "$HOME/.gemini/config/plugins/security-optimize" 1 ;;
    claude) install_plugin_dir "$HOME/.claude/plugins/security-optimize" 1 ;;
    gemini)
      install_plugin_dir "$HOME/.gemini/extensions/security-optimize" 1
      install_skill_dir "$HOME/.gemini/skills/security-optimize" ;;
    codex) install_skill_dir "$HOME/.codex/skills/security-optimize" ;;
    opencode) install_skill_dir "$HOME/.opencode/skills/security-optimize" ;;
    cursor)
      run_cmd mkdir -p "$REPO/.cursor/rules"
      run_cmd cp "$ROOT/rules/AGENTS.md" "$REPO/.cursor/rules/security-optimize.mdc" ;;
    git-hook)
      local hook_file="$REPO/.git/hooks/pre-commit"
      run_cmd mkdir -p "$REPO/.git/hooks"
      if [ -f "$hook_file" ]; then
        local backup="${hook_file}.bak.$(date -u +%Y%m%dT%H%M%SZ)"
        run_cmd cp -p "$hook_file" "$backup"
        echo "Backed up existing pre-commit hook -> $backup"
      fi
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] write $hook_file using secopt from PATH (fallback: $SRC_BIN)"
      else
        cat > "$hook_file" << EOF
#!/usr/bin/env sh
set -eu
BIN="\$(command -v secopt 2>/dev/null || echo "$SRC_BIN")"
exec "\$BIN" gate --staged --fail-on high "\$(git rev-parse --show-toplevel)"
EOF
        chmod +x "$hook_file"
      fi ;;
    path)
      run_cmd mkdir -p "$HOME/.local/bin"
      run_cmd cp "$SRC_BIN" "$HOME/.local/bin/secopt"
      run_cmd chmod +x "$HOME/.local/bin/secopt"
      case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) echo "Note: add '$HOME/.local/bin' to your PATH to run 'secopt' directly." ;;
      esac ;;
    all)
      for t in agy claude gemini codex opencode path; do
        install_one "$t"
      done ;;
    *) echo "ERROR: Invalid --target: $1" >&2; exit 2 ;;
  esac
}

install_one "$TARGET"
echo "Install complete (target=$TARGET, os=${OS}/${ARCH}, dry-run=$DRY_RUN)."
