#!/usr/bin/env bash
set -euo pipefail

DEFAULT_INSTALL_DIR="$HOME/.local/share/deskguard-mcp"
INSTALL_DIR_OVERRIDE="${DESKGUARD_INSTALL_DIR:-}"
INSTALL_DIR="${INSTALL_DIR_OVERRIDE:-$DEFAULT_INSTALL_DIR}"
REPO_URL="${DESKGUARD_REPO_URL:-https://github.com/Dinu-Sreekumar/deskguard-mcp.git}"
MARKER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/deskguard"
MARKER_FILE="$MARKER_DIR/install_dir"
REPAIR_MODE=0

for arg in "$@"; do
  case "$arg" in
    --repair) REPAIR_MODE=1 ;;
    -h|--help)
      printf 'Usage: %s [--repair]\n' "$0"
      exit 0
      ;;
    *)
      printf 'ERROR: Unknown option: %s\n' "$arg" >&2
      printf 'Usage: %s [--repair]\n' "$0" >&2
      exit 2
      ;;
  esac
done

fail() {
  printf 'ERROR: %s\n' "$1" >&2
  exit 1
}

read_marker_dir() {
  if [ -f "$MARKER_FILE" ]; then
    local val=""
    val="$(head -n 1 "$MARKER_FILE" | tr -d '\r')"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [ -n "$val" ]; then
      printf '%s' "$val"
      return 0
    fi
  fi
  return 1
}

is_git_repo_intact() {
  local dir="$1"
  [ -d "$dir/.git" ] || return 1
  git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1
}

is_venv_healthy() {
  local venv_dir="$1"
  [ -x "$venv_dir/bin/python" ] || return 1
  [ -x "$venv_dir/bin/pip" ] || return 1
  "$venv_dir/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1
}

env_has_gemini_key() {
  local env_file="$1"
  [ -f "$env_file" ] || return 1
  local line="" val=""
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in
      \#*|'') continue ;;
      "export GEMINI_API_KEY="*) val="${line#export GEMINI_API_KEY=}" ;;
      "GEMINI_API_KEY="*) val="${line#GEMINI_API_KEY=}" ;;
      *) continue ;;
    esac
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    case "$val" in
      \"*\") val="${val#\"}"; val="${val%\"}" ;;
      \'*\') val="${val#\'}"; val="${val%\'}" ;;
    esac
    if [ -n "$val" ]; then
      return 0
    fi
  done < "$env_file"
  return 1
}

write_gemini_key() {
  local env_file="$1"
  local key_val="$2"
  local tmp_file=""
  local old_umask=""
  old_umask="$(umask)"
  umask 077
  tmp_file="$(mktemp "$(dirname "$env_file")/.env.tmp.XXXXXX")"
  chmod 600 "$tmp_file"
  local replaced=0 line=""
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "GEMINI_API_KEY="*|"export GEMINI_API_KEY="*)
        if [ "$replaced" -eq 0 ]; then
          printf 'GEMINI_API_KEY=%s\n' "$key_val" >> "$tmp_file"
          replaced=1
        fi
        ;;
      *)
        printf '%s\n' "$line" >> "$tmp_file"
        ;;
    esac
  done < "$env_file"
  if [ "$replaced" -eq 0 ]; then
    printf 'GEMINI_API_KEY=%s\n' "$key_val" >> "$tmp_file"
  fi
  mv "$tmp_file" "$env_file"
  chmod 600 "$env_file"
  umask "$old_umask"
}

prompt_yes_no() {
  local prompt="$1"
  local reply=""
  if ! (exec </dev/tty) 2>/dev/null; then
    return 2
  fi
  printf '%s ' "$prompt" >/dev/tty
  if ! IFS= read -r reply </dev/tty; then
    return 1
  fi
  case "$reply" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

find_uv() {
  if command -v uv >/dev/null 2>&1; then
    command -v uv
    return 0
  fi
  if [ -x "$HOME/.local/bin/uv" ]; then
    printf '%s\n' "$HOME/.local/bin/uv"
    return 0
  fi
  return 1
}

if ! command -v git >/dev/null 2>&1; then
  fail "git is required but not found. Install git (e.g. apt install git, dnf install git, or brew install git) and re-run."
fi

if [ "$REPAIR_MODE" -eq 1 ] && [ -z "$INSTALL_DIR_OVERRIDE" ]; then
  if [ ! -e "$DEFAULT_INSTALL_DIR" ]; then
    if RECORDED_DIR="$(read_marker_dir)"; then
      INSTALL_DIR="$RECORDED_DIR"
    fi
  fi
  printf 'Repair mode: targeting %s\n' "$INSTALL_DIR"
fi

USE_UV_VENV=0
UV_BIN=""
PY_EXE=""
FOUND_PY_VER=""

if command -v python3 >/dev/null 2>&1; then
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
    PY_EXE="python3"
  else
    FOUND_PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
  fi
fi

if [ -z "$PY_EXE" ]; then
  if [ -n "$FOUND_PY_VER" ]; then
    printf 'Python >= 3.12 is required (found %s).\n' "$FOUND_PY_VER"
  else
    printf 'Python >= 3.12 is required, but python3 was not found.\n'
  fi

  if UV_BIN="$(find_uv)"; then
    printf '\nManual command:\n  uv python install 3.12\n\n'
    rc=0
    prompt_yes_no "Install Python 3.12 automatically via uv? [y/N]" || rc=$?
    if [ "$rc" -eq 2 ]; then
      printf 'No interactive terminal detected. Run the command above manually and re-run this installer.\n'
      exit 0
    elif [ "$rc" -ne 0 ]; then
      printf 'Aborted without making any changes.\n'
      exit 0
    fi
    "$UV_BIN" python install 3.12
    USE_UV_VENV=1
  else
    printf 'To install Python 3.12 without sudo through the terminal, uv is needed.\n'
    printf '\nManual commands:\n'
    printf '  uv:      curl -LsSf https://astral.sh/uv/install.sh | sh\n'
    printf '           uv python install 3.12\n'
    printf '  Fedora:  sudo dnf install python3.12\n'
    printf '  Ubuntu:  sudo apt install python3.12 python3.12-venv\n'
    printf '  macOS:   brew install python@3.12\n\n'
    rc=0
    prompt_yes_no "Install uv and Python 3.12 automatically into ~/.local/bin? [y/N]" || rc=$?
    if [ "$rc" -eq 2 ]; then
      printf 'No interactive terminal detected. Run one of the manual commands above and re-run this installer.\n'
      exit 0
    elif [ "$rc" -ne 0 ]; then
      printf 'Aborted without making any changes.\n'
      exit 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
      fail "curl is required to install uv automatically. Install curl or Python 3.12 manually and re-run."
    fi
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
    UV_BIN="$(find_uv)" || fail "uv was installed, but could not be found in PATH or $HOME/.local/bin."
    "$UV_BIN" python install 3.12
    USE_UV_VENV=1
  fi
fi

if [ -e "$INSTALL_DIR" ]; then
  if is_git_repo_intact "$INSTALL_DIR"; then
    if [ "$REPAIR_MODE" -eq 1 ]; then
      printf 'Repairing DeskGuard-MCP checkout at %s...\n' "$INSTALL_DIR"
      git -C "$INSTALL_DIR" checkout -- .
      if [ -z "$(git -C "$INSTALL_DIR" status --porcelain)" ]; then
        git -C "$INSTALL_DIR" pull --ff-only
      else
        printf 'WARNING: Uncommitted edits detected in %s; skipping git pull --ff-only.\n' "$INSTALL_DIR"
      fi
    else
      printf 'Updating existing DeskGuard-MCP repository at %s...\n' "$INSTALL_DIR"
      git -C "$INSTALL_DIR" pull --ff-only
    fi
  elif [ "$REPAIR_MODE" -eq 1 ]; then
    if [ "$INSTALL_DIR" = "/" ] || [ "$INSTALL_DIR" = "$HOME" ]; then
      fail "Refusing to re-clone into unsafe path: $INSTALL_DIR"
    fi
    printf 'WARNING: .git metadata in %s is missing or corrupted.\n' "$INSTALL_DIR"
    rrc=0
    prompt_yes_no "Re-clone DeskGuard-MCP cleanly into $INSTALL_DIR (preserving .env)? [y/N]" || rrc=$?
    if [ "$rrc" -eq 2 ]; then
      printf 'No interactive terminal detected. Aborted without modifying %s.\n' "$INSTALL_DIR"
      exit 0
    elif [ "$rrc" -ne 0 ]; then
      printf 'Aborted without modifying %s.\n' "$INSTALL_DIR"
      exit 0
    fi
    ENV_BACKUP=""
    if [ -f "$INSTALL_DIR/.env" ]; then
      ENV_BACKUP="$(mktemp)"
      cp "$INSTALL_DIR/.env" "$ENV_BACKUP"
    fi
    rm -rf "$INSTALL_DIR"
    mkdir -p "$(dirname "$INSTALL_DIR")"
    git clone "$REPO_URL" "$INSTALL_DIR"
    if [ -n "$ENV_BACKUP" ] && [ -f "$ENV_BACKUP" ]; then
      cp "$ENV_BACKUP" "$INSTALL_DIR/.env"
      rm -f "$ENV_BACKUP"
      printf 'Restored preserved .env file.\n'
    fi
  else
    fail "$INSTALL_DIR already exists and is not a git repository. Set DESKGUARD_INSTALL_DIR to an empty path and re-run."
  fi
else
  printf 'Cloning DeskGuard-MCP into %s...\n' "$INSTALL_DIR"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

if [ "$REPAIR_MODE" -eq 1 ] && [ -d "$INSTALL_DIR/.venv" ]; then
  if ! is_venv_healthy "$INSTALL_DIR/.venv"; then
    printf 'Virtual environment at %s/.venv is missing components or broken; rebuilding...\n' "$INSTALL_DIR"
    rm -rf "$INSTALL_DIR/.venv"
  fi
fi

if [ "$USE_UV_VENV" -eq 1 ]; then
  if [ ! -d "$INSTALL_DIR/.venv" ]; then
    printf 'Creating Python 3.12 virtual environment with uv...\n'
    "$UV_BIN" venv --python 3.12 --seed "$INSTALL_DIR/.venv"
  fi
  PY_EXE="$INSTALL_DIR/.venv/bin/python"
fi

printf 'Installing dependencies (no sudo required)...\n'
"$PY_EXE" "$INSTALL_DIR/scripts/dev.py" install

mkdir -p "$MARKER_DIR"
chmod 700 "$MARKER_DIR" 2>/dev/null || true
RESOLVED_INSTALL_DIR="$("$PY_EXE" "$INSTALL_DIR/scripts/dev.py" install-dir 2>/dev/null || printf '%s' "$INSTALL_DIR")"
printf '%s\n' "$RESOLVED_INSTALL_DIR" > "$MARKER_FILE"
chmod 600 "$MARKER_FILE" 2>/dev/null || true

ENV_FILE="$INSTALL_DIR/.env"
if [ ! -f "$ENV_FILE" ] && [ -f "$INSTALL_DIR/.env.example" ]; then
  cp "$INSTALL_DIR/.env.example" "$ENV_FILE"
  printf 'Created %s from .env.example\n' "$ENV_FILE"
fi

if [ -f "$ENV_FILE" ] && ! env_has_gemini_key "$ENV_FILE"; then
  if (exec </dev/tty) 2>/dev/null; then
    printf 'Enter GEMINI_API_KEY (optional, press Enter to skip for local/demo mode): ' >/dev/tty
    gemini_key=""
    IFS= read -r -s gemini_key </dev/tty || gemini_key=""
    printf '\n' >/dev/tty
    gemini_key="${gemini_key%$'\r'}"
    gemini_key="${gemini_key#"${gemini_key%%[![:space:]]*}"}"
    gemini_key="${gemini_key%"${gemini_key##*[![:space:]]}"}"
    if [ -n "$gemini_key" ]; then
      write_gemini_key "$ENV_FILE" "$gemini_key"
      unset gemini_key
      printf 'Saved GEMINI_API_KEY to %s (0600 permissions) — edit anytime.\n' "$ENV_FILE"
    else
      printf 'Skipped. To enable Gemini later, add GEMINI_API_KEY=your_key to %s\n' "$ENV_FILE"
    fi
  else
    printf 'To enable Gemini later, add GEMINI_API_KEY=your_key to %s\n' "$ENV_FILE"
  fi
fi

printf 'Running DeskGuard pre-flight checks...\n'
"$PY_EXE" "$INSTALL_DIR/scripts/dev.py" doctor

printf '\nDeskGuard-MCP is installed at: %s\n' "$INSTALL_DIR"
if [ "$USE_UV_VENV" -eq 1 ]; then
  printf 'Next step:\n  cd "%s" && .venv/bin/python scripts/dev.py demo\n' "$INSTALL_DIR"
else
  printf 'Next step:\n  cd "%s" && python3 scripts/dev.py demo\n' "$INSTALL_DIR"
fi
