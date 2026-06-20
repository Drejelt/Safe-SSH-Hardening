#!/bin/bash
# ============================================================
#  ssh-setup.sh — safe SSH hardening
#  Debian / Ubuntu / RHEL-family
#
#  Does, in order:
#    1. backs up SSH config (and current firewall state note)
#    2. ensures the target user has a working public key
#       (generates an ed25519 keypair only if none exists)
#    3. writes a hardening drop-in: disables password auth,
#       restricts root login, sets a new Port
#    4. opens the new port in the firewall (keeps :22 for now)
#    5. validates with `sshd -t`, then reloads (never restarts)
#    6. installs + configures fail2ban for the new port
#    7. ARMS an auto-rollback timer and keeps :22 open until you
#       prove the new port works and run `--finalize`
#
#  Lock-out safety: nothing that can cut your access is made
#  permanent until you confirm a NEW session works.
#
#  Usage:
#    sudo ./ssh-setup.sh [--port N] [--user NAME]
#                        [--root-login prohibit-password|no]
#                        [--timeout MIN] [--no-rollback] [--force] [--yes]
#    sudo ./ssh-setup.sh --finalize       # confirm & lock down :22
#    sudo ./ssh-setup.sh --rollback-now   # revert immediately
#
#  Exit codes: 0 ok · 1 aborted by user/validation · 2 fatal
# ============================================================

set -Eeuo pipefail
# NOTE: locale is forced to C only on the few commands whose output we parse
# (sshd -T, ufw status) — NOT globally, so the UTF-8 box/✓✗ glyphs stay intact.

# ── Defaults / config ────────────────────────────────────────
NEW_PORT=""                       # asked if empty
TARGET_USER=""                    # defaults to $SUDO_USER, then prompt
ROOT_LOGIN="prohibit-password"    # or "no"
ROLLBACK_MIN=15                   # auto-revert after N minutes if not finalized
DO_ROLLBACK=1
ASSUME_YES=0
FORCE=0
MODE="apply"                      # apply | finalize | rollback

STATE_DIR="/var/lib/ssh-setup"
BACKUP_DIR="${STATE_DIR}/backups"
STATE_FILE="${STATE_DIR}/state.env"
DROPIN="/etc/ssh/sshd_config.d/99-hardening.conf"
F2B_DROPIN="/etc/fail2ban/jail.d/ssh-setup.conf"
SOCKET_OVERRIDE="/etc/systemd/system/ssh.socket.d/override.conf"
ROLLBACK_UNIT="ssh-setup-rollback"

# ── Colours ──────────────────────────────────────────────────
if [ -t 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
    BOLD='\033[1m';   CYAN='\033[0;36m';  NC='\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; BOLD=''; CYAN=''; NC=''
fi

info()    { echo -e "${BLUE}[*]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; exit 2; }
skip()    { echo -e "${CYAN}[~]${NC} $1"; }
header()  { echo -e "\n${BOLD}${BLUE}══ $1 ══${NC}"; }
have()    { command -v "$1" >/dev/null 2>&1; }

trap 'error "Error on line $LINENO: $BASH_COMMAND"' ERR

# ── Helpers ──────────────────────────────────────────────────
ask() {  # ask "Question?" [default y|n] -> returns 0 for yes
    local q="$1" def="${2:-n}" ans
    [ "$ASSUME_YES" -eq 1 ] && return 0
    local hint="[y/N]"; [ "$def" = "y" ] && hint="[Y/n]"
    read -r -p "$(echo -e "${YELLOW}[?]${NC} $q $hint ") " ans || ans=""
    ans="${ans:-$def}"
    [[ "$ans" =~ ^[Yy]$ ]]
}

read_val() {  # read_val "Prompt" "default" -> echoes value
    local p="$1" d="${2:-}" v
    if [ "$ASSUME_YES" -eq 1 ]; then echo "$d"; return; fi
    read -r -p "$(echo -e "${YELLOW}[?]${NC} $p [${d}]: ")" v || v=""
    echo "${v:-$d}"
}

valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

ssh_service() {  # print the unit name for the ssh daemon
    if systemctl list-unit-files 2>/dev/null | grep -q '^ssh\.service'; then echo "ssh"
    elif systemctl list-unit-files 2>/dev/null | grep -q '^sshd\.service'; then echo "sshd"
    else echo "ssh"; fi
}

pkg_install() {  # pkg_install <pkg>
    if   have apt-get; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq "$1"
    elif have dnf;     then dnf install -y -q "$1"
    elif have yum;     then yum install -y -q "$1"
    elif have zypper;  then zypper -q install -y "$1"
    elif have pacman;  then pacman -Sy --noconfirm "$1"
    else return 1; fi
}

current_ssh_port() {  # best-effort detect the port sshd currently uses
    local p=""
    if have sshd; then p=$(LC_ALL=C sshd -T 2>/dev/null | awk '/^port /{print $2; exit}' || true); fi
    [ -z "$p" ] && p=$(awk '/^[[:space:]]*[Pp]ort[[:space:]]/{print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)
    echo "${p:-22}"
}

sshd_ge_87() {  # return 0 if OpenSSH >= 8.7 (KbdInteractiveAuthentication is canonical)
    local v maj min
    v=$(ssh -V 2>&1 | sed -nE 's/.*OpenSSH_([0-9]+)\.([0-9]+).*/\1 \2/p' || true)
    [ -n "$v" ] || return 1
    read -r maj min <<<"$v"
    [ "$maj" -gt 8 ] || { [ "$maj" -eq 8 ] && [ "$min" -ge 7 ]; }
}

connect_host() {  # best-effort reachable host for the hint (NOT the local hostname)
    local h ip
    h=$(hostname -f 2>/dev/null || true)
    case "$h" in *.*) echo "$h"; return ;; esac
    ip=$(ip route get 1.1.1.1 2>/dev/null | sed -nE 's/.*src ([0-9.]+).*/\1/p' | head -1 || true)
    [ -n "$ip" ] && { echo "$ip"; return; }
    echo "<server-ip-or-hostname>"
}

save_state() {
    mkdir -p "$STATE_DIR"
    cat > "$STATE_FILE" <<EOF
OLD_PORT="${OLD_PORT}"
NEW_PORT="${NEW_PORT}"
TARGET_USER="${TARGET_USER}"
ROOT_LOGIN="${ROOT_LOGIN}"
ROLLBACK_MIN="${ROLLBACK_MIN}"
BACKUP_FILE="${BACKUP_FILE}"
TARBALL="${TARBALL:-}"
GEN_KEY="${GEN_KEY:-}"
SSHD_BIN="${SSHD_BIN}"
FW="${FW}"
SOCKET_USED="${SOCKET_USED}"
DROPIN="${DROPIN}"
F2B_DROPIN="${F2B_DROPIN}"
SOCKET_OVERRIDE="${SOCKET_OVERRIDE}"
SSH_UNIT="${SSH_UNIT}"
EOF
    chmod 600 "$STATE_FILE"
}

load_state() {
    [ -f "$STATE_FILE" ] || error "No state file ($STATE_FILE) — nothing to finalize/rollback."
    # shellcheck source=/dev/null
    source "$STATE_FILE"
}

# ── Preconditions (light; ssh-keygen checked lazily on key-gen) ──
check_prereqs() {
    local t
    for t in awk grep sed; do
        have "$t" || error "Required tool '$t' not found."
    done
    [ "${EUID:-$(id -u)}" -eq 0 ] || error "Run as root (sudo)."
}

# ── Argument parsing ─────────────────────────────────────────
while [ $# -gt 0 ]; do
    case "$1" in
        --port)        NEW_PORT="${2:-}"; shift 2 ;;
        --user)        TARGET_USER="${2:-}"; shift 2 ;;
        --root-login)  ROOT_LOGIN="${2:-}"; shift 2 ;;
        --timeout)     ROLLBACK_MIN="${2:-}"; shift 2 ;;
        --no-rollback) DO_ROLLBACK=0; shift ;;
        --force)       FORCE=1; shift ;;
        --yes|-y)      ASSUME_YES=1; shift ;;
        --finalize)    MODE="finalize"; shift ;;
        --rollback-now) MODE="rollback"; shift ;;
        -h|--help)
            sed -n '2,40p' "$0" | sed 's/^#\s\?//'
            exit 0 ;;
        *) error "Unknown argument: $1" ;;
    esac
done

check_prereqs

# ══════════════════════════════════════════════════════════════
# FINALIZE — cancel rollback, close old port, keep hardened config
# ══════════════════════════════════════════════════════════════
do_finalize() {
    header "Finalize"
    load_state
    SSH_UNIT="${SSH_UNIT:-$(ssh_service)}"

    # 1) cancel the armed rollback
    if have systemctl; then
        systemctl stop "${ROLLBACK_UNIT}.timer" 2>/dev/null || true
        systemctl reset-failed "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" 2>/dev/null || true
    fi
    [ -f "${STATE_DIR}/at.job" ] && { atrm "$(cat "${STATE_DIR}/at.job")" 2>/dev/null || true; }
    success "Auto-rollback cancelled"

    # 2) close the old port at the DAEMON level
    if [ "$SOCKET_USED" = "1" ]; then
        write_socket_override "$NEW_PORT" only
        systemctl daemon-reload
        systemctl restart ssh.socket
        success "ssh.socket now listens on ${NEW_PORT} only"
    else
        # sshd's Port directive is additive: a stray uncommented "Port 22" in
        # the main config keeps :22 open at the daemon regardless of firewall.
        if grep -qE '^[[:space:]]*Port[[:space:]]' /etc/ssh/sshd_config; then
            sed -i -E 's|^([[:space:]]*Port[[:space:]].*)$|#\1  # disabled by ssh-setup --finalize|' /etc/ssh/sshd_config
            if "${SSHD_BIN:-/usr/sbin/sshd}" -t 2>/dev/null; then
                systemctl reload "$SSH_UNIT" 2>/dev/null || service "$SSH_UNIT" reload 2>/dev/null || true
                success "Commented stray Port lines; daemon now listens on ${NEW_PORT} only"
            else
                warn "sshd -t failed after editing Port lines — review /etc/ssh/sshd_config manually"
            fi
        fi
    fi

    # 3) close the old port in the firewall
    case "$FW" in
        ufw)       ufw delete allow "${OLD_PORT}/tcp" 2>/dev/null || true; success "ufw: removed ${OLD_PORT}/tcp" ;;
        firewalld) firewall-cmd --permanent --remove-port="${OLD_PORT}/tcp" 2>/dev/null || true
                   firewall-cmd --reload 2>/dev/null || true
                   success "firewalld: removed ${OLD_PORT}/tcp" ;;
        iptables)  warn "Remove your iptables rule for ${OLD_PORT} manually if you added one" ;;
        *)         warn "Close port ${OLD_PORT} in your firewall manually" ;;
    esac

    # 4) offer to shred a server-side private key we generated
    if [ -n "${GEN_KEY:-}" ] && [ -f "$GEN_KEY" ]; then
        if ask "Shred the server-side private key ${GEN_KEY}? (only if you've copied it to your client)"; then
            shred -u "$GEN_KEY" 2>/dev/null || rm -f "$GEN_KEY"
            success "Removed server-side private key"
        else
            warn "Left ${GEN_KEY} on the server — generating keys client-side avoids this."
        fi
    fi

    echo
    success "Hardening finalized. SSH is now key-only on port ${NEW_PORT}."
    exit 0
}

# ══════════════════════════════════════════════════════════════
# ROLLBACK — restore everything from backup
# ══════════════════════════════════════════════════════════════
do_rollback() {
    header "Rollback"
    load_state
    SSH_UNIT="${SSH_UNIT:-$(ssh_service)}"

    if have systemctl; then
        systemctl stop "${ROLLBACK_UNIT}.timer" 2>/dev/null || true
        systemctl reset-failed "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" 2>/dev/null || true
    fi

    rm -f "$DROPIN"
    [ -f "$BACKUP_FILE" ] && { cp -a "$BACKUP_FILE" /etc/ssh/sshd_config; success "Restored sshd_config from backup"; }

    # remove our fail2ban drop-in (restores the prior jail behaviour)
    if [ -n "${F2B_DROPIN:-}" ] && [ -f "$F2B_DROPIN" ]; then
        rm -f "$F2B_DROPIN"
        systemctl restart fail2ban 2>/dev/null || true
        success "Removed fail2ban drop-in"
    fi

    if [ "$SOCKET_USED" = "1" ]; then
        rm -f "$SOCKET_OVERRIDE"
        systemctl daemon-reload 2>/dev/null || true
        systemctl restart ssh.socket 2>/dev/null || true
    fi

    # reopen the old port / undo our new-port rule
    case "$FW" in
        ufw)       ufw allow "${OLD_PORT}/tcp" >/dev/null 2>&1 || true ;;
        firewalld) firewall-cmd --permanent --add-port="${OLD_PORT}/tcp" >/dev/null 2>&1 || true
                   firewall-cmd --reload >/dev/null 2>&1 || true ;;
        iptables)  iptables -D INPUT -p tcp --dport "${NEW_PORT}" -j ACCEPT 2>/dev/null || true ;;
        nftables)  warn "Remove the nftables rule for ${NEW_PORT} manually if one was added" ;;
    esac

    if "${SSHD_BIN:-/usr/sbin/sshd}" -t 2>/dev/null; then
        systemctl reload "$SSH_UNIT" 2>/dev/null || systemctl restart "$SSH_UNIT" 2>/dev/null || true
    fi
    success "Rolled back to pre-hardening SSH (port ${OLD_PORT}, password auth as before)."
    exit 0
}

# ── Drop-in / socket writers ─────────────────────────────────
write_dropin() {  # write_dropin <port>
    mkdir -p "$(dirname "$DROPIN")"
    # OpenSSH >= 8.7 deprecates ChallengeResponseAuthentication in favour of
    # KbdInteractiveAuthentication; older sshd doesn't know the new name.
    local kbd_directive="ChallengeResponseAuthentication no"
    sshd_ge_87 && kbd_directive="KbdInteractiveAuthentication no"
    cat > "$DROPIN" <<EOF
# Managed by ssh-setup.sh — remove this file (and reload sshd) to revert.
Port $1
PasswordAuthentication no
${kbd_directive}
PubkeyAuthentication yes
PermitRootLogin ${ROOT_LOGIN}
AuthenticationMethods publickey
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
EOF
    chmod 644 "$DROPIN"
}

ensure_include() {  # make sure sshd_config includes the drop-in dir (top of file)
    local cfg=/etc/ssh/sshd_config
    if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$cfg" 2>/dev/null; then
        warn "sshd_config has no Include for sshd_config.d — adding it at the top"
        printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n%s' "$(cat "$cfg")" > "${cfg}.tmp"
        mv "${cfg}.tmp" "$cfg"
    fi
}

write_socket_override() {  # write_socket_override <newport> [only]
    mkdir -p "$(dirname "$SOCKET_OVERRIDE")"
    if [ "${2:-}" = "only" ]; then
        cat > "$SOCKET_OVERRIDE" <<EOF
[Socket]
ListenStream=
ListenStream=$1
EOF
    else
        # transition: listen on BOTH new and old port
        cat > "$SOCKET_OVERRIDE" <<EOF
[Socket]
ListenStream=
ListenStream=$1
ListenStream=${OLD_PORT}
EOF
    fi
}

# ══════════════════════════════════════════════════════════════
# APPLY
# ══════════════════════════════════════════════════════════════
do_apply() {
    # ── Banner ──
    [ -t 1 ] && { clear 2>/dev/null || true; }
    echo -e "${BOLD}${BLUE}"
    echo "  ╔══════════════════════════════════════════╗"
    echo "  ║            SSH hardening setup           ║"
    echo "  ╚══════════════════════════════════════════╝"
    echo -e "${NC}"
    warn "This changes how you log in over SSH. Keep THIS session open until you've"
    warn "verified a new connection works. Old port stays open until you --finalize."
    echo

    have sshd || error "OpenSSH server (sshd) is not installed."
    SSHD_BIN="$(command -v sshd || echo /usr/sbin/sshd)"
    SSH_UNIT="$(ssh_service)"
    GEN_KEY=""

    # curl|bash guard: the rollback safety net needs a persistent copy of the
    # script, which is impossible when $0 is 'bash' or /dev/stdin.
    SELF_SRC="$(readlink -f "$0" 2>/dev/null || true)"
    if [ -z "$SELF_SRC" ] || [ ! -f "$SELF_SRC" ]; then
        [ "$DO_ROLLBACK" -eq 1 ] && error "Run from a saved file, not a pipe (curl|bash): the rollback safety net needs a persistent copy. Save the script and re-run, or pass --no-rollback."
        SELF_SRC=""
    fi

    # Re-run guard: an earlier unfinalized apply still holds the REAL original
    # port in state. Re-detecting now would capture the NEW port and later
    # close the wrong one — destroying the :22 fallback. Refuse unless --force.
    if [ -f "$STATE_FILE" ]; then
        local prev_old; prev_old="$(awk -F'"' '/^OLD_PORT=/{print $2}' "$STATE_FILE" 2>/dev/null || true)"
        if [ "$FORCE" -eq 1 ]; then
            OLD_PORT="${prev_old:-$(current_ssh_port)}"
            warn "Re-applying over an unfinalized run; preserving original OLD_PORT=${OLD_PORT}"
        else
            error "A previous run is pending (${STATE_FILE}). Run --finalize or --rollback-now first, or --force to re-apply (keeps OLD_PORT=${prev_old:-?})."
        fi
    else
        OLD_PORT="$(current_ssh_port)"
    fi

    # ── Gather settings ──
    header "Settings"
    [ -z "$TARGET_USER" ] && TARGET_USER="${SUDO_USER:-}"
    [ -z "$TARGET_USER" ] && TARGET_USER="$(read_val 'Username that will log in with a key' root)"
    id "$TARGET_USER" >/dev/null 2>&1 || error "User '$TARGET_USER' does not exist."

    if [ -z "$NEW_PORT" ]; then
        NEW_PORT="$(read_val 'New SSH port' 2222)"
    fi
    valid_port "$NEW_PORT" || error "Invalid port: $NEW_PORT"
    case "$ROOT_LOGIN" in prohibit-password|no) ;; *) error "Invalid --root-login: $ROOT_LOGIN" ;; esac

    info "User:        ${BOLD}${TARGET_USER}${NC}"
    info "Old port:    ${OLD_PORT}"
    info "New port:    ${BOLD}${NEW_PORT}${NC}"
    info "Root login:  ${ROOT_LOGIN}"
    info "Auto-revert: $([ "$DO_ROLLBACK" -eq 1 ] && echo "after ${ROLLBACK_MIN} min unless --finalize" || echo "disabled")"
    echo
    ask "Proceed?" y || { info "Aborted."; exit 1; }

    # ── 1. Backup ──
    header "Backup"
    mkdir -p "$BACKUP_DIR"; chmod 700 "$STATE_DIR" "$BACKUP_DIR"
    # Keep a private copy so the rollback survives the original being moved.
    SELF="${STATE_DIR}/ssh-setup.sh"
    if [ -n "$SELF_SRC" ]; then
        install -m 700 "$SELF_SRC" "$SELF"
    else
        warn "Could not self-copy (piped invocation) — save the script to ${SELF} to use --finalize later"
    fi
    BACKUP_FILE="${BACKUP_DIR}/sshd_config.$(date +%Y%m%d-%H%M%S).bak"
    cp -a /etc/ssh/sshd_config "$BACKUP_FILE"
    success "Saved $BACKUP_FILE"
    # Full snapshot (main config + every drop-in) for manual recovery.
    TARBALL="${BACKUP_DIR}/ssh-config.$(date +%Y%m%d-%H%M%S).tar.gz"
    tar czf "$TARBALL" -C / etc/ssh/sshd_config etc/ssh/sshd_config.d 2>/dev/null \
        || tar czf "$TARBALL" -C / etc/ssh/sshd_config 2>/dev/null || true
    [ -f "$TARBALL" ] && success "Saved snapshot $TARBALL"

    # ── 2. Ensure key access (the lock-out guard) ──
    header "Key access for '$TARGET_USER'"
    local home akeys
    home="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    [ -n "$home" ] || error "Could not resolve home directory for $TARGET_USER"
    akeys="${home}/.ssh/authorized_keys"

    if [ -s "$akeys" ]; then
        success "Existing authorized_keys found ($(grep -cvE '^\s*#|^\s*$' "$akeys" 2>/dev/null || echo 0) key(s)) — safe to disable passwords"
    else
        local chost; chost="$(connect_host)"
        warn "No authorized_keys for '$TARGET_USER'."
        info "Best practice: create the key on YOUR client and provide its PUBLIC half here."
        sudo -u "$TARGET_USER" mkdir -p "${home}/.ssh"; chmod 700 "${home}/.ssh"

        if ask "Paste an existing public key instead of generating one on the server?" y; then
            local pub; pub="$(read_val 'Public key (ssh-ed25519 AAAA... / ssh-rsa ...)' '')"
            [[ "$pub" =~ ^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-) ]] || error "That does not look like an SSH public key."
            printf '%s\n' "$pub" | sudo -u "$TARGET_USER" tee -a "$akeys" >/dev/null
            chmod 600 "$akeys"; chown "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$akeys"
            success "Installed provided public key into $akeys"
        else
            ask "Generate a keypair ON THE SERVER instead? (less ideal — the private key lands here)" y \
                || error "Cannot safely disable password auth without a key. Aborting."
            have ssh-keygen || error "ssh-keygen not found — install openssh-client to generate a key."
            local keyfile="${home}/.ssh/id_ed25519"
            # Passphrase: default to none (-N ""); if declined, let ssh-keygen prompt.
            local kg_pass=(-N "")
            if [ "$ASSUME_YES" -eq 0 ] && ! ask "Generate a passphrase-less key? (No = you'll be prompted to set one)" y; then
                kg_pass=(); info "ssh-keygen will now ask you for a passphrase…"
            fi
            sudo -u "$TARGET_USER" ssh-keygen -t ed25519 "${kg_pass[@]}" -C "ssh-setup ${TARGET_USER}@$(hostname)" -f "$keyfile"
            sudo -u "$TARGET_USER" sh -c "cat '${keyfile}.pub' >> '${akeys}'"
            chmod 600 "$akeys"; chown "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$akeys"
            GEN_KEY="$keyfile"
            success "Installed public key into $akeys"
            echo
            warn "${BOLD}COPY THE PRIVATE KEY TO YOUR CLIENT NOW:${NC} ${keyfile}"
            warn "e.g.  scp -P ${OLD_PORT} ${TARGET_USER}@${chost}:${keyfile} ~/.ssh/"
            warn "(--finalize will offer to shred the server-side copy afterwards)"
        fi
        echo
        warn "Test from your client:  ssh -p ${NEW_PORT} ${TARGET_USER}@${chost}"
        ask "Ready to continue?" || { info "Aborted."; exit 1; }
    fi

    # ── 3. Hardening drop-in ──
    header "SSH configuration"
    ensure_include
    write_dropin "$NEW_PORT"
    success "Wrote $DROPIN (password auth off, PermitRootLogin ${ROOT_LOGIN}, port ${NEW_PORT})"
    if grep -qE '^[[:space:]]*Port[[:space:]]' /etc/ssh/sshd_config; then
        warn "Main sshd_config has an explicit Port line — sshd keeps listening on it too until --finalize (Port is additive)."
    fi

    # ── 4. ssh.socket (if the distro uses socket activation) ──
    SOCKET_USED=0
    if have systemctl && systemctl is-active --quiet ssh.socket 2>/dev/null; then
        SOCKET_USED=1
        warn "ssh.socket is active — port is controlled by the socket; writing an override"
        write_socket_override "$NEW_PORT"          # both new + old during transition
        systemctl daemon-reload
        systemctl restart ssh.socket
        success "ssh.socket now listens on ${NEW_PORT} and ${OLD_PORT}"
    fi

    # ── 5. Firewall: open the new port (keep old one for now) ──
    header "Firewall"
    FW="none"
    if have ufw && ufw status 2>/dev/null | grep -qi '^Status: active'; then
        FW="ufw"; ufw allow "${NEW_PORT}/tcp" >/dev/null; success "ufw: allowed ${NEW_PORT}/tcp"
    elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        FW="firewalld"
        firewall-cmd --permanent --add-port="${NEW_PORT}/tcp" >/dev/null
        firewall-cmd --reload >/dev/null; success "firewalld: allowed ${NEW_PORT}/tcp"
    elif have nft && nft list ruleset 2>/dev/null | grep -q 'hook input'; then
        FW="nftables"
        # Best-effort only for the conventional inet filter input chain; the
        # ruleset layout is site-specific, so we also print the exact command.
        if nft list chain inet filter input >/dev/null 2>&1 \
           && nft add rule inet filter input tcp dport "${NEW_PORT}" accept 2>/dev/null; then
            success "nftables: accept added for ${NEW_PORT} (inet filter input)"
        else
            warn "nftables in use — add a rule for ${NEW_PORT} to your input chain:"
            warn "    nft add rule inet filter input tcp dport ${NEW_PORT} accept"
        fi
    elif have iptables; then
        FW="iptables"
        iptables -C INPUT -p tcp --dport "${NEW_PORT}" -j ACCEPT 2>/dev/null \
            || iptables -I INPUT -p tcp --dport "${NEW_PORT}" -j ACCEPT
        success "iptables: inserted ACCEPT for ${NEW_PORT} (INPUT)"
        warn "iptables rule is NOT persistent — save it (netfilter-persistent save / iptables-save)"
    else
        warn "No active ufw/firewalld/nftables/iptables detected — open ${NEW_PORT}/tcp manually if you run a firewall"
    fi
    # SELinux port label (RHEL family)
    if have semanage; then
        semanage port -a -t ssh_port_t -p tcp "$NEW_PORT" 2>/dev/null \
            || semanage port -m -t ssh_port_t -p tcp "$NEW_PORT" 2>/dev/null || true
        success "SELinux: labelled ${NEW_PORT} as ssh_port_t"
    fi

    # ── 6. Validate + reload (never restart: keeps this session alive) ──
    header "Validate & reload"
    if ! "$SSHD_BIN" -t; then
        error "sshd config test FAILED — not reloading. Restore: cp $BACKUP_FILE /etc/ssh/sshd_config"
    fi
    success "sshd -t passed"
    systemctl reload "$SSH_UNIT" 2>/dev/null || service "$SSH_UNIT" reload 2>/dev/null \
        || error "Could not reload $SSH_UNIT"
    success "Reloaded $SSH_UNIT (existing sessions kept)"

    # ── 7. Persist state + ARM rollback IMMEDIATELY ──────────────
    # This must happen before anything else that could fail, so that
    # --finalize / --rollback-now always have a valid state to work with.
    save_state

    header "Safety net"
    if [ "$DO_ROLLBACK" -eq 1 ]; then
        if have systemd-run; then
            if systemd-run --quiet --unit="$ROLLBACK_UNIT" --on-active="${ROLLBACK_MIN}min" \
                    "$SELF" --rollback-now >/dev/null 2>&1; then
                success "Armed: auto-rollback in ${ROLLBACK_MIN} min unless you finalize"
            else
                warn "Could not arm systemd rollback timer"
            fi
        elif have at; then
            # at prints "job N at ..." to STDERR — capture with 2>&1, not 2>/dev/null.
            echo "$SELF --rollback-now" | at "now + ${ROLLBACK_MIN} minutes" 2>&1 \
                | awk '/job/{print $2}' > "${STATE_DIR}/at.job" || true
            if [ -s "${STATE_DIR}/at.job" ]; then
                success "Armed via at: auto-rollback in ${ROLLBACK_MIN} min (job $(cat "${STATE_DIR}/at.job"))"
            else
                warn "at job scheduled but its id wasn't captured — cancel manually via 'atq' / 'atrm'"
            fi
        else
            warn "Neither systemd-run nor at available — auto-rollback NOT armed."
            warn "Keep this session open and test the new port before closing it."
        fi
    else
        skip "Auto-rollback disabled (--no-rollback)"
    fi

    # ── 8. fail2ban (best-effort: guarded so it can't abort post-arm) ──
    header "fail2ban"
    if ! have fail2ban-client; then
        if ask "fail2ban is not installed — install it?" y; then
            pkg_install fail2ban || warn "Could not install fail2ban automatically"
        fi
    fi
    if have fail2ban-client; then
        if mkdir -p "$(dirname "$F2B_DROPIN")" 2>/dev/null && cat > "$F2B_DROPIN" <<EOF
# Managed by ssh-setup.sh — remove this file and restart fail2ban to revert.
[sshd]
enabled  = true
port     = ${NEW_PORT}
backend  = systemd
bantime  = 1h
findtime = 10m
maxretry = 5
EOF
        then
            systemctl enable fail2ban >/dev/null 2>&1 || true
            systemctl restart fail2ban 2>/dev/null || true
            success "fail2ban configured for port ${NEW_PORT} ($F2B_DROPIN)"
        else
            warn "Could not write fail2ban drop-in — skipping (non-fatal)"
        fi
    else
        skip "fail2ban not present — skipped"
    fi

    # ── Next steps ──
    local chost; chost="$(connect_host)"
    echo
    echo -e "${BOLD}${GREEN}Applied. Verify from a NEW terminal (do NOT close this one):${NC}"
    echo -e "    ssh -p ${BOLD}${NEW_PORT}${NC} ${TARGET_USER}@${chost}"
    [ "$chost" = "<server-ip-or-hostname>" ] && echo -e "    (replace the placeholder with the server's public IP / hostname)"
    echo
    if [ "$DO_ROLLBACK" -eq 1 ]; then
        echo -e "${BOLD}${YELLOW}⚠  AUTO-REVERT in ${ROLLBACK_MIN} min unless you finalize.${NC}"
        echo -e "${YELLOW}   reload keeps your current session alive, so the revert can happen silently —${NC}"
        echo -e "${YELLOW}   finalize as soon as the new port is confirmed working.${NC}"
        echo
    fi
    echo -e "  ${GREEN}Works?${NC}  Lock it in (cancels rollback, closes :${OLD_PORT}):"
    echo -e "      sudo ${SELF} --finalize"
    echo -e "  ${RED}Broken?${NC} Revert now (or just wait ${ROLLBACK_MIN} min):"
    echo -e "      sudo ${SELF} --rollback-now"
    echo
}

# ── Dispatch ─────────────────────────────────────────────────
case "$MODE" in
    apply)    do_apply ;;
    finalize) do_finalize ;;
    rollback) do_rollback ;;
esac
