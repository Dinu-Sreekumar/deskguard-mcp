#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${DESKGUARD_INSTALL_DIR:-$HOME/.local/share/deskguard-mcp}"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/deskguard"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/deskguard"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/deskguard"
MARKER_FILE="$CONFIG_DIR/install_dir"
LOCAL_UV="$HOME/.local/bin/uv"
LOCAL_UVX="$HOME/.local/bin/uvx"

REMOVED=()
KEPT=()
REPO_REMOVED=0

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

prompt_text() {
  local prompt="$1"
  local reply=""
  if ! (exec </dev/tty) 2>/dev/null; then
    return 2
  fi
  printf '%s ' "$prompt" >/dev/tty
  if ! IFS= read -r reply </dev/tty; then
    return 1
  fi
  printf '%s' "$reply"
  return 0
}

expand_user_path() {
  local raw="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import os, sys; print(os.path.expandvars(os.path.expanduser(sys.argv[1])))' "$raw"
    return 0
  fi
  case "$raw" in
    "~") printf '%s' "$HOME" ;;
    "~/"*) printf '%s/%s' "$HOME" "${raw#\~/}" ;;
    "\$HOME") printf '%s' "$HOME" ;;
    "\$HOME/"*) printf '%s/%s' "$HOME" "${raw#\$HOME/}" ;;
    "\${HOME}") printf '%s' "$HOME" ;;
    "\${HOME}/"*) printf '%s/%s' "$HOME" "${raw#\$\{HOME\}/}" ;;
    *) printf '%s' "$raw" ;;
  esac
}

resolve_via_dev_py() {
  local dir="$1"
  local py=""
  if [ -f "$dir/scripts/dev.py" ]; then
    if [ -x "$dir/.venv/bin/python" ]; then
      py="$dir/.venv/bin/python"
    elif command -v python3 >/dev/null 2>&1; then
      py="python3"
    fi
    if [ -n "$py" ]; then
      local out=""
      if out="$("$py" "$dir/scripts/dev.py" install-dir 2>/dev/null)" && [ -n "$out" ]; then
        printf '%s' "$out"
        return 0
      fi
    fi
  fi
  printf '%s' "$dir"
}

has_gui_picker() {
  if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ] && command -v osascript >/dev/null 2>&1; then
    return 0
  fi
  if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    if command -v zenity >/dev/null 2>&1 || command -v kdialog >/dev/null 2>&1; then
      return 0
    fi
  fi
  return 1
}

pick_folder_gui() {
  local selected=""
  if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ]; then
    if command -v osascript >/dev/null 2>&1; then
      selected="$(osascript -e 'POSIX path of (choose folder with prompt "Select DeskGuard-MCP installation folder")' 2>/dev/null)" || return 1
    else
      return 1
    fi
  elif [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    if command -v zenity >/dev/null 2>&1; then
      selected="$(zenity --file-selection --directory --title="Select DeskGuard-MCP installation folder" 2>/dev/null)" || return 1
    elif command -v kdialog >/dev/null 2>&1; then
      selected="$(kdialog --getexistingdirectory "$HOME" --title "Select DeskGuard-MCP installation folder" 2>/dev/null)" || return 1
    else
      return 1
    fi
  else
    return 1
  fi
  selected="${selected%$'\r'}"
  if [ "$selected" != "/" ]; then
    selected="${selected%/}"
  fi
  if [ -z "$selected" ]; then
    return 1
  fi
  printf '%s' "$selected"
  return 0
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

is_safe_path_guard() {
  local dir="$1"
  [ -n "$dir" ] || return 1
  [ "$dir" != "/" ] || return 1
  [ "$dir" != "$HOME" ] || return 1
  return 0
}

is_deskguard_checkout() {
  local dir="$1"
  is_safe_path_guard "$dir" || return 1
  [ -f "$dir/scripts/dev.py" ] || return 1
  if [ -d "$dir/server/src/deskguard_server" ] || [ -d "$dir/.venv" ]; then
    return 0
  fi
  return 1
}

has_deskguard_remnant() {
  local dir="$1"
  local name=""
  for name in scripts server agent shared dashboard .venv .demo; do
    if [ -e "$dir/$name" ]; then
      return 0
    fi
  done
  return 1
}

is_partial_deskguard_install() {
  local dir="$1"
  local marker_match="${2:-0}"
  is_safe_path_guard "$dir" || return 1
  [ -d "$dir" ] || return 1
  if [ "$marker_match" -eq 1 ]; then
    return 0
  fi
  has_deskguard_remnant "$dir"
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
TARGET_DIR=""
TARGET_IS_PARTIAL=0
TARGET_HAS_DEV_PY=0
RECORDED_DIR=""
if RECORDED_DIR="$(read_marker_dir)"; then
  :
fi
DEFAULT_MATCHES_MARKER=0
if [ -n "$RECORDED_DIR" ] && [ "$RECORDED_DIR" = "$INSTALL_DIR" ]; then
  DEFAULT_MATCHES_MARKER=1
fi

if [ -e "$INSTALL_DIR" ] && is_deskguard_checkout "$INSTALL_DIR"; then
  TARGET_DIR="$INSTALL_DIR"
elif [ -d "$INSTALL_DIR" ] && is_partial_deskguard_install "$INSTALL_DIR" "$DEFAULT_MATCHES_MARKER"; then
  printf '  WARNING: %s looks like an incomplete or damaged DeskGuard-MCP installation.\n' "$INSTALL_DIR"
  TARGET_DIR="$INSTALL_DIR"
  TARGET_IS_PARTIAL=1
  if [ -f "$INSTALL_DIR/scripts/dev.py" ]; then
    TARGET_HAS_DEV_PY=1
  fi
else
  printf '  No DeskGuard-MCP installation found at %s.\n' "$INSTALL_DIR"
  if [ -n "$RECORDED_DIR" ] && [ -d "$RECORDED_DIR" ]; then
    RESOLVED_DIR="$RECORDED_DIR"
    if [ -f "$RECORDED_DIR/scripts/dev.py" ]; then
      RESOLVED_DIR="$(resolve_via_dev_py "$RECORDED_DIR")"
    fi
    if is_deskguard_checkout "$RESOLVED_DIR"; then
      rc=0
      prompt_yes_no "  Found a recorded installation at $RESOLVED_DIR (via install-dir). Use this path? [y/N]" || rc=$?
      if [ "$rc" -eq 0 ]; then
        TARGET_DIR="$RESOLVED_DIR"
      fi
    elif is_partial_deskguard_install "$RESOLVED_DIR" 1; then
      printf '  WARNING: Recorded path %s looks like an incomplete or damaged DeskGuard-MCP installation.\n' "$RESOLVED_DIR"
      rc=0
      prompt_yes_no "  Found a recorded installation at $RESOLVED_DIR (via install-dir). Use this path? [y/N]" || rc=$?
      if [ "$rc" -eq 0 ]; then
        TARGET_DIR="$RESOLVED_DIR"
        TARGET_IS_PARTIAL=1
        if [ -f "$RESOLVED_DIR/scripts/dev.py" ]; then
          TARGET_HAS_DEV_PY=1
        fi
      fi
    fi
  fi

  if [ -z "$TARGET_DIR" ]; then
    GUI_HANDLED=0
    if has_gui_picker; then
      grc=0
      prompt_yes_no "  Open a folder picker to select your DeskGuard-MCP installation? [y/N]" || grc=$?
      if [ "$grc" -eq 0 ]; then
        PICKED_DIR=""
        if PICKED_DIR="$(pick_folder_gui)" && [ -n "$PICKED_DIR" ]; then
          GUI_HANDLED=1
          if is_deskguard_checkout "$PICKED_DIR"; then
            TARGET_DIR="$PICKED_DIR"
          elif is_partial_deskguard_install "$PICKED_DIR" 0; then
            printf '  WARNING: %s looks like an incomplete or damaged DeskGuard-MCP installation.\n' "$PICKED_DIR"
            TARGET_DIR="$PICKED_DIR"
            TARGET_IS_PARTIAL=1
            if [ -f "$PICKED_DIR/scripts/dev.py" ]; then
              TARGET_HAS_DEV_PY=1
            fi
          else
            printf '  WARNING: %s does not look like a DeskGuard-MCP checkout (missing scripts/dev.py or server/.venv). Refusing to delete.\n' "$PICKED_DIR"
            add_kept "$PICKED_DIR (unrecognized directory, refused to delete)"
          fi
        else
          printf '  Folder picker cancelled or unavailable; falling back to text prompt.\n'
        fi
      fi
    fi

    if [ -z "$TARGET_DIR" ] && [ "$GUI_HANDLED" -eq 0 ]; then
      CUSTOM_INPUT=""
      if CUSTOM_INPUT="$(prompt_text "  Enter custom DeskGuard-MCP path (or press Enter to skip):")"; then
        CUSTOM_INPUT="${CUSTOM_INPUT#"${CUSTOM_INPUT%%[![:space:]]*}"}"
        CUSTOM_INPUT="${CUSTOM_INPUT%"${CUSTOM_INPUT##*[![:space:]]}"}"
        if [ -n "$CUSTOM_INPUT" ]; then
          CUSTOM_EXPANDED="$(expand_user_path "$CUSTOM_INPUT")"
          if is_deskguard_checkout "$CUSTOM_EXPANDED"; then
            TARGET_DIR="$CUSTOM_EXPANDED"
          elif is_partial_deskguard_install "$CUSTOM_EXPANDED" 0; then
            printf '  WARNING: %s looks like an incomplete or damaged DeskGuard-MCP installation.\n' "$CUSTOM_EXPANDED"
            TARGET_DIR="$CUSTOM_EXPANDED"
            TARGET_IS_PARTIAL=1
            if [ -f "$CUSTOM_EXPANDED/scripts/dev.py" ]; then
              TARGET_HAS_DEV_PY=1
            fi
          else
            printf '  WARNING: %s does not look like a DeskGuard-MCP checkout (missing scripts/dev.py or server/.venv). Refusing to delete.\n' "$CUSTOM_EXPANDED"
            add_kept "$CUSTOM_EXPANDED (unrecognized directory, refused to delete)"
          fi
        else
          printf '  Skipping Step 1.\n'
        fi
      fi
    fi
  fi
fi

if [ -n "$TARGET_DIR" ]; then
  if [ "$TARGET_IS_PARTIAL" -eq 1 ]; then
    rc=0
    prompt_yes_no "  Remove this incomplete DeskGuard-MCP directory anyway? [y/N]" || rc=$?
    if [ "$rc" -eq 0 ]; then
      DO_DELETE=1
      if [ "$TARGET_HAS_DEV_PY" -eq 0 ]; then
        printf '  WARNING: %s does not contain scripts/dev.py.\n' "$TARGET_DIR"
        prc=0
        prompt_confirm_exact "DELETE-PARTIAL" || prc=$?
        if [ "$prc" -ne 0 ]; then
          printf '  Confirmation mismatch; kept %s.\n' "$TARGET_DIR"
          add_kept "$TARGET_DIR"
          DO_DELETE=0
        fi
      fi
      if [ "$DO_DELETE" -eq 1 ]; then
        rm -rf "$TARGET_DIR"
        printf '  Removed %s\n' "$TARGET_DIR"
        add_removed "$TARGET_DIR"
        REPO_REMOVED=1
      fi
    else
      printf '  Kept %s\n' "$TARGET_DIR"
      add_kept "$TARGET_DIR"
    fi
  else
    rc=0
    prompt_yes_no "  Remove DeskGuard-MCP installation at $TARGET_DIR? [y/N]" || rc=$?
    if [ "$rc" -eq 0 ]; then
      rm -rf "$TARGET_DIR"
      printf '  Removed %s\n' "$TARGET_DIR"
      add_removed "$TARGET_DIR"
      REPO_REMOVED=1
    else
      printf '  Kept %s\n' "$TARGET_DIR"
      add_kept "$TARGET_DIR"
    fi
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
    if [ "$REPO_REMOVED" -eq 1 ] && [ -f "$MARKER_FILE" ]; then
      rm -f "$MARKER_FILE"
      printf '  Removed stale install_dir marker at %s\n' "$MARKER_FILE"
      add_removed "$MARKER_FILE"
    fi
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
