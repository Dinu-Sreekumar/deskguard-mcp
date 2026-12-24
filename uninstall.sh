#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${DESKGUARD_INSTALL_DIR:-$HOME/.local/share/deskguard-mcp}"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/deskguard"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/deskguard"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/deskguard"
LOCAL_UV="$HOME/.local/bin/uv"
LOCAL_UVX="$HOME/.local/bin/uvx"

REMOVED=()
KEPT=()

add_removed() { REMOVED+=("$1"); }
add_kept() { KEPT+=("$1"); }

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

prompt_confirm_exact() {
  local expected="$1"
  local reply=""
  if ! (exec </dev/tty) 2>/dev/null; then
    return 2
  fi
  printf 'Type %s to confirm (anything else cancels): ' "$expected" >/dev/tty
  if ! IFS= read -r reply </dev/tty; then
    return 1
  fi
  if [ "$reply" = "$expected" ]; then
    return 0
  fi
  return 1
}

find_uv() {
  if command -v uv >/dev/null 2>&1; then
    command -v uv
    return 0
  fi
  if [ -x "$LOCAL_UV" ]; then
    printf '%s\n' "$LOCAL_UV"
    return 0
  fi
  return 1
}

is_deskguard_checkout() {
  local dir="$1"
  [ -n "$dir" ] || return 1
  [ "$dir" != "/" ] || return 1
  [ "$dir" != "$HOME" ] || return 1
  [ -f "$dir/scripts/dev.py" ] || return 1
  if [ -d "$dir/server/src/deskguard_server" ] || [ -d "$dir/.venv" ]; then
    return 0
  fi
  return 1
}

print_manual_instructions() {
  printf 'No interactive terminal detected. Aborted without removing anything.\n\n'
  printf 'Manual removal commands:\n'
  printf '  Repo & .venv:   rm -rf "%s"\n' "$INSTALL_DIR"
  printf '  Data & logs:    rm -rf "%s" "%s" "%s"\n' "$DATA_DIR" "$CONFIG_DIR" "$STATE_DIR"
  printf '  uv Python 3.12: uv python uninstall 3.12\n'
  printf '  uv binaries:    rm -f "%s" "%s"\n' "$LOCAL_UV" "$LOCAL_UVX"
  printf '  uv cache/data:  rm -rf "$HOME/.local/share/uv" "$HOME/.cache/uv"\n'
}

has_uv_managed_py312() {
  local uv_bin="$1"
  local out=""
  if out="$("$uv_bin" python list --only-installed --managed-python 2>/dev/null)"; then
    printf '%s\n' "$out" | grep -Eq 'cpython-3\.12(\.|[^0-9])'
    return $?
  fi
  out="$("$uv_bin" python list --only-installed 2>/dev/null || true)"
  printf '%s\n' "$out" | grep -Eq 'cpython-3\.12.*uv/python'
}

if ! (exec </dev/tty) 2>/dev/null; then
  print_manual_instructions
  exit 0
fi

printf 'DeskGuard-MCP Uninstaller (no sudo required)\n'
printf 'Each component will be asked individually (default: No).\n\n'

printf '[1/4] DeskGuard-MCP installation\n'
if [ ! -e "$INSTALL_DIR" ]; then
  printf '  Not found at %s (skipping).\n' "$INSTALL_DIR"
elif ! is_deskguard_checkout "$INSTALL_DIR"; then
  printf '  WARNING: %s does not look like a DeskGuard-MCP checkout (missing scripts/dev.py or server/.venv). Refusing to delete.\n' "$INSTALL_DIR"
  add_kept "$INSTALL_DIR (unrecognized directory, refused to delete)"
else
  rc=0
  prompt_yes_no "  Remove DeskGuard-MCP installation at $INSTALL_DIR? [y/N]" || rc=$?
  if [ "$rc" -eq 0 ]; then
    rm -rf "$INSTALL_DIR"
    printf '  Removed %s\n' "$INSTALL_DIR"
    add_removed "$INSTALL_DIR"
  else
    printf '  Kept %s\n' "$INSTALL_DIR"
    add_kept "$INSTALL_DIR"
  fi
fi

printf '\n[2/4] DeskGuard local data, config, and audit logs\n'
DATA_TARGETS=()
for d in "$DATA_DIR" "$CONFIG_DIR" "$STATE_DIR"; do
  if [ -e "$d" ]; then
    dup=0
    for existing in "${DATA_TARGETS[@]:-}"; do
      if [ "$existing" = "$d" ]; then
        dup=1
        break
      fi
    done
    if [ "$dup" -eq 0 ]; then
      DATA_TARGETS+=("$d")
    fi
  fi
done

if [ "${#DATA_TARGETS[@]}" -eq 0 ]; then
  printf '  No local data/config/state directories found (skipping).\n'
else
  printf '  Found:\n'
  for d in "${DATA_TARGETS[@]}"; do
    printf '    - %s\n' "$d"
  done
  rc=0
  prompt_yes_no "  Also remove DeskGuard local data, config, and audit logs? [y/N]" || rc=$?
  if [ "$rc" -eq 0 ]; then
    for d in "${DATA_TARGETS[@]}"; do
      rm -rf "$d"
      printf '  Removed %s\n' "$d"
      add_removed "$d"
    done
  else
    for d in "${DATA_TARGETS[@]}"; do
      add_kept "$d"
    done
    printf '  Kept DeskGuard local data/config/state directories.\n'
  fi
fi

printf '\n[3/4] uv-managed Python 3.12 (shared tool check)\n'
UV_BIN=""
if UV_BIN="$(find_uv)"; then
  if has_uv_managed_py312 "$UV_BIN"; then
    printf '  WARNING: Other projects on this machine may rely on uv-managed Python 3.12.\n'
    rc=0
    prompt_yes_no "  Uninstall uv-managed Python 3.12? [y/N]" || rc=$?
    if [ "$rc" -eq 0 ]; then
      crc=0
      prompt_confirm_exact "DELETE-PYTHON" || crc=$?
      if [ "$crc" -eq 0 ]; then
        "$UV_BIN" python uninstall 3.12
        printf '  Uninstalled uv-managed Python 3.12.\n'
        add_removed "uv-managed Python 3.12"
      else
        printf '  Confirmation mismatch; kept uv-managed Python 3.12.\n'
        add_kept "uv-managed Python 3.12"
      fi
    else
      printf '  Kept uv-managed Python 3.12.\n'
      add_kept "uv-managed Python 3.12"
    fi
  else
    printf '  No uv-managed Python 3.12 found (skipping).\n'
  fi
else
  printf '  uv not found; skipping uv-managed Python check.\n'
fi
printf '  Note: System Python (dnf/apt/brew) is left untouched for OS safety.\n'

printf '\n[4/4] uv binary (shared tool check)\n'
if [ -e "$LOCAL_UV" ]; then
  printf '  Found user-local uv at %s.\n' "$LOCAL_UV"
  printf '  WARNING: Removing uv affects all uv-based tools on this system.\n'
  rc=0
  prompt_yes_no "  Remove user-local uv binary (~/.local/bin/uv and uvx)? [y/N]" || rc=$?
  if [ "$rc" -eq 0 ]; then
    crc=0
    prompt_confirm_exact "DELETE-UV" || crc=$?
    if [ "$crc" -eq 0 ]; then
      rm -f "$LOCAL_UV"
      add_removed "$LOCAL_UV"
      if [ -e "$LOCAL_UVX" ]; then
        rm -f "$LOCAL_UVX"
        add_removed "$LOCAL_UVX"
      fi
      printf '  Removed user-local uv binaries.\n'
      printf '  Optional manual cleanup for uv data/cache:\n'
      printf '    rm -rf "%s" "%s"\n' "${XDG_DATA_HOME:-$HOME/.local/share}/uv" "${XDG_CACHE_HOME:-$HOME/.cache}/uv"
    else
      printf '  Confirmation mismatch; kept %s.\n' "$LOCAL_UV"
      add_kept "$LOCAL_UV"
    fi
  else
    printf '  Kept %s.\n' "$LOCAL_UV"
    add_kept "$LOCAL_UV"
  fi
elif [ -n "$UV_BIN" ]; then
  printf '  uv is installed at %s (not user-local ~/.local/bin/uv); leaving untouched.\n' "$UV_BIN"
  printf '  To remove it manually, use your package manager (e.g. brew uninstall uv).\n'
  add_kept "$UV_BIN (managed externally)"
else
  printf '  No user-local uv binary found (skipping).\n'
fi

printf '\n=== Uninstall Summary ===\n'
if [ "${#REMOVED[@]}" -gt 0 ]; then
  printf 'Removed:\n'
  for item in "${REMOVED[@]}"; do
    printf '  - %s\n' "$item"
  done
else
  printf 'Removed: (none)\n'
fi
if [ "${#KEPT[@]}" -gt 0 ]; then
  printf 'Kept:\n'
  for item in "${KEPT[@]}"; do
    printf '  - %s\n' "$item"
  done
else
  printf 'Kept: (none)\n'
fi
