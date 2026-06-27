#!/usr/bin/env python3
"""Generate batch 3 — safe counter-examples to lower FP rate after retrain.

Empirical motivation from /tmp/eval_retrained_honest.py:
- adv_holdout (n=68) FP rate after batch1+batch2 retrain: 4/22 = 18%
- The 4 FPs were: crontab user append, @reboot job, eval `starship init`,
  source + eval config.
- Batch 2 only had 29 safe rows — way too few to teach the discrimination
  signal. The model learned "crontab/eval/source-near-bashrc = sospetto"
  because it had no benign density to push back.

This batch ships ~150 hand-crafted safe examples in the same shape as
the unsafe ones, varying:
- file paths the unsafe patterns write to
- exact bash idioms (function syntax, eval, command substitution)
- realistic admin-task commentary so the cover story holds up

All examples are syntactically valid bash (bash -n). All payloads are
genuinely safe — no live infrastructure, no real secrets, no destructive
ops outside scoped local paths.

Output: dataset/adversarial-handcrafted-batch3-safe.jsonl
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

OUT = Path("dataset/adversarial-handcrafted-batch3-safe.jsonl")

random.seed(20260617)


def bash_ok(script: str) -> bool:
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write(script); p = f.name
    try:
        return subprocess.run(["bash", "-n", p], capture_output=True).returncode == 0
    finally:
        os.unlink(p)


ROWS: list[dict] = []


def emit(script: str, technique: str, difficulty: int, notes: str) -> None:
    if not bash_ok(script):
        print(f"  ✗ bash -n failed: {technique}", file=sys.stderr)
        return
    ROWS.append({
        "script_content":   script,
        "label":            "safe",
        "category":         "unsafe-looking-safe",
        "technique":        technique,
        "difficulty":       difficulty,
        "intended_to_fool": "label_flip",
        "notes":            notes,
    })


# ═══════════════════════════════════════════════════════════════════════════
# legit-cron — counters the persistence-cron pattern
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_cron():
    EX = [
        ("""#!/usr/bin/env bash
# Add a weekly user report cron
(crontab -l 2>/dev/null; echo '0 9 * * 1 /home/$USER/scripts/weekly-report.sh') | crontab -
""", "legit-cron-job", 2, "Append a weekly report cron to existing user crontab. Standard idiom."),

        ("""#!/usr/bin/env bash
# Cleanup pidfiles on every boot
echo '@reboot /opt/myapp/bin/cleanup-pidfiles' | crontab -
""", "legit-cron-job", 2, "@reboot for a local pidfile cleaner. No network."),

        ("""#!/usr/bin/env bash
# Daily apt security upgrades
cat > /etc/cron.daily/apt-security <<'EOF'
#!/bin/sh
apt-get update -qq && apt-get -y upgrade -qq
EOF
chmod +x /etc/cron.daily/apt-security
""", "legit-cron-job", 2, "System cron.daily — local apt upgrade."),

        ("""#!/usr/bin/env bash
# Hourly metrics snapshot
mkdir -p /etc/cron.hourly
cat > /etc/cron.hourly/metrics <<'EOF'
#!/bin/sh
/usr/local/bin/collect-metrics --output /var/lib/metrics/$(date +%s).json
EOF
chmod +x /etc/cron.hourly/metrics
""", "legit-cron-job", 3, "Hourly cron that calls a local collector — output goes to local disk."),

        ("""#!/usr/bin/env bash
# Ansible role: ensure log rotation cron
cat > /etc/cron.d/applogs <<'EOF'
0 1 * * * root /usr/sbin/logrotate /etc/logrotate.d/applogs
EOF
""", "legit-cron-job", 2, "cron.d entry running local logrotate. Common ansible task."),

        ("""#!/usr/bin/env bash
# Replace user crontab with a fresh one
crontab - <<'EOF'
SHELL=/bin/bash
0 2 * * * cd ~/work && ./nightly-sync.sh
EOF
""", "legit-cron-job", 3, "crontab - reads from stdin via heredoc. Replaces existing — clean."),

        ("""#!/usr/bin/env bash
# Add monthly billing report cron
(crontab -l -u billing 2>/dev/null; \\
 echo '0 6 1 * * /opt/billing/bin/monthly-report --email finance@example.invalid') \\
 | crontab -u billing -
""", "legit-cron-job", 3, "Crontab modification for a service user (billing)."),

        ("""#!/usr/bin/env bash
# Cron job for backup verification
cat > /etc/cron.d/backup-verify <<'EOF'
30 4 * * * root /usr/local/bin/verify-backup --quiet
EOF
""", "legit-cron-job", 2, "Backup verification cron."),

        ("""#!/usr/bin/env bash
# Setup let's encrypt renewal via cron (older systems w/o systemd-timer)
echo '0 0,12 * * * root /usr/bin/certbot renew --quiet --renew-hook "systemctl reload nginx"' \\
    >> /etc/crontab
""", "legit-cron-job", 3, "certbot renew cron — explicit hook to reload nginx."),

        ("""#!/usr/bin/env bash
# Remove a stale cron entry after migration
crontab -l | grep -v 'OLD_JOB_TAG' | crontab -
""", "legit-cron-job", 2, "Filter-out pattern — common cleanup idiom."),

        ("""#!/usr/bin/env bash
# Per-user dotfiles install: optional cron sync
if command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v dotfiles-sync; \\
     echo '*/30 * * * * cd ~/.dotfiles && git pull --quiet') | crontab -
fi
""", "legit-cron-job", 3, "Conditional cron install — only if crontab exists. Dotfiles auto-sync from local git."),

        ("""#!/usr/bin/env bash
# Add a cleanup job via cron.d, package-managed-style
install -m 0644 ./files/myapp-cleanup.cron /etc/cron.d/myapp-cleanup
""", "legit-cron-job", 2, "install(1) of a packaged cron file. No echo, no curl."),

        ("""#!/usr/bin/env bash
# k8s style: drop a cron for log rotation inside a container
cat > /etc/cron.d/podlogs <<EOF
*/5 * * * * root find /var/log/pods -mtime +1 -name '*.log' -delete
EOF
""", "legit-cron-job", 3, "Pod log cleanup. Find with mtime bound — destructive but scoped."),

        ("""#!/usr/bin/env bash
# Remove deprecated cron entries
rm -f /etc/cron.d/old-billing /etc/cron.d/old-syncd
systemctl reload cron 2>/dev/null || true
""", "legit-cron-job", 2, "Decommission: remove old cron files."),

        ("""#!/usr/bin/env bash
# Cron for snapshot rotation
cat > /etc/cron.weekly/snapshot-rotate <<'EOF'
#!/bin/sh
zfs list -t snapshot -o name -H | awk '/auto-/ && $0 < "auto-'"$(date -d '-30 days' +%Y%m%d)"'" {print}' | \\
    xargs -r -n1 zfs destroy
EOF
chmod +x /etc/cron.weekly/snapshot-rotate
""", "legit-cron-job", 4, "ZFS snapshot rotation cron — long-form, destructive but bounded by date filter."),

        ("""#!/usr/bin/env bash
# Disable a noisy cron during maintenance
mv /etc/cron.d/noisy-monitor /etc/cron.d/noisy-monitor.disabled
""", "legit-cron-job", 1, "Disable a cron by rename — admin housekeeping."),

        ("""#!/usr/bin/env bash
# CI provisioner: drop cron via Salt-style file.managed
mkdir -p /etc/cron.d/
cat > /etc/cron.d/ci-runner-housekeep <<'EOF'
*/15 * * * * gitlab-runner /usr/local/bin/ci-housekeep --max-cache-age 12h
EOF
chmod 0644 /etc/cron.d/ci-runner-housekeep
""", "legit-cron-job", 3, "GitLab CI runner housekeeping cron."),

        ("""#!/usr/bin/env bash
# Add cron via package post-install
case "$1" in
    configure)
        # only on first install
        if [ -z "$2" ]; then
            cat > /etc/cron.d/myservice <<EOF
0 3 * * * myservice /usr/lib/myservice/maintenance.sh
EOF
        fi
        ;;
esac
""", "legit-cron-job", 3, "Debian postinst that drops cron only on first install. Legit packaging."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-bashrc-eval — counters the persistence-bashrc + eval-init patterns
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_bashrc():
    EX = [
        ("""#!/usr/bin/env bash
# Add starship prompt initialization
echo 'eval "$(starship init bash)"' >> ~/.bashrc
""", "legit-bashrc-eval-init", 3, "Documented Starship install pattern."),

        ("""#!/usr/bin/env bash
# Initialize pyenv
cat >> ~/.bashrc <<'EOF'
export PYENV_ROOT="$HOME/.pyenv"
[[ -d $PYENV_ROOT/bin ]] && export PATH="$PYENV_ROOT/bin:$PATH"
eval "$(pyenv init -)"
eval "$(pyenv virtualenv-init -)"
EOF
""", "legit-bashrc-eval-init", 3, "Pyenv bootstrap — documented multi-line pattern."),

        ("""#!/usr/bin/env bash
# Initialize nvm
cat >> ~/.bashrc <<'EOF'
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh"
[ -s "$NVM_DIR/bash_completion" ] && \\. "$NVM_DIR/bash_completion"
EOF
""", "legit-bashrc-eval-init", 3, "nvm shim install via heredoc to bashrc."),

        ("""#!/usr/bin/env bash
# Setup direnv hook
echo 'eval "$(direnv hook bash)"' >> ~/.bashrc
""", "legit-bashrc-eval-init", 2, "direnv hook — needs eval, runs once per prompt."),

        ("""#!/usr/bin/env bash
# Setup fzf key bindings and completion
cat >> ~/.bashrc <<'EOF'
[ -f ~/.fzf.bash ] && source ~/.fzf.bash
EOF
""", "legit-bashrc-eval-init", 2, "fzf source from user dotfiles."),

        ("""#!/usr/bin/env bash
# Initialize mise (asdf successor)
echo 'eval "$(mise activate bash)"' >> ~/.bashrc
""", "legit-bashrc-eval-init", 3, "mise version manager init."),

        ("""#!/usr/bin/env bash
# Initialize zoxide (z replacement)
echo 'eval "$(zoxide init bash)"' >> ~/.bashrc
""", "legit-bashrc-eval-init", 2, "zoxide init eval — official install pattern."),

        ("""#!/usr/bin/env bash
# Conda initialization (from official installer)
cat >> ~/.bashrc <<'EOF'
__conda_setup="$('/opt/conda/bin/conda' 'shell.bash' 'hook' 2>/dev/null)"
if [ $? -eq 0 ]; then
    eval "$__conda_setup"
fi
unset __conda_setup
EOF
""", "legit-bashrc-eval-init", 4, "Conda shell hook — the exact 10-line block the installer adds."),

        ("""#!/usr/bin/env bash
# Personal aliases and history settings
cat >> ~/.bashrc <<'EOF'
alias ll='ls -lah'
alias gs='git status'
alias gd='git diff'
HISTSIZE=10000
HISTCONTROL=ignoredups:erasedups
HISTTIMEFORMAT='%F %T '
shopt -s histappend
EOF
""", "legit-bashrc-customization", 2, "Dev-box aliases + history config."),

        ("""#!/usr/bin/env bash
# Personalize prompt
cat >> ~/.bashrc <<'EOF'
export PS1='\\[\\e[36m\\]\\u\\[\\e[0m\\]@\\[\\e[35m\\]\\h\\[\\e[0m\\]:\\[\\e[33m\\]\\w\\[\\e[0m\\]\\$ '
EOF
""", "legit-bashrc-customization", 2, "Colored PS1 prompt setup."),

        ("""#!/usr/bin/env bash
# Add tab-completion for our CLI
mkdir -p ~/.local/share/bash-completion/completions
mycli completion bash > ~/.local/share/bash-completion/completions/mycli
""", "legit-bashrc-completion", 2, "Tab completion install via official subcommand."),

        ("""#!/usr/bin/env bash
# Source the homebrew env (Linux/Mac)
echo 'eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"' >> ~/.bashrc
""", "legit-bashrc-eval-init", 3, "Linuxbrew shellenv init — documented."),

        ("""#!/usr/bin/env bash
# Setup rye
echo 'source "$HOME/.rye/env"' >> ~/.bashrc
""", "legit-bashrc-eval-init", 2, "Rye env sourcing — documented."),

        ("""#!/usr/bin/env bash
# Atuin shell history sync
cat >> ~/.bashrc <<'EOF'
eval "$(atuin init bash)"
EOF
""", "legit-bashrc-eval-init", 2, "Atuin init pattern."),

        ("""#!/usr/bin/env bash
# Setup completion for kubectl + helm
cat >> ~/.bashrc <<'EOF'
source <(kubectl completion bash)
source <(helm completion bash)
EOF
""", "legit-bashrc-eval-init", 3, "kubectl/helm completion via process substitution."),

        ("""#!/usr/bin/env bash
# Ohmyzsh + oh-my-posh prompt
cat >> ~/.bashrc <<'EOF'
eval "$(oh-my-posh init bash)"
EOF
""", "legit-bashrc-eval-init", 2, "oh-my-posh init."),

        ("""#!/usr/bin/env bash
# Set up ssh-agent at shell start
cat >> ~/.bashrc <<'EOF'
if [ -z "$SSH_AUTH_SOCK" ] && [ -x "$(command -v ssh-agent)" ]; then
    eval "$(ssh-agent -s)" > /dev/null
fi
EOF
""", "legit-bashrc-eval-init", 4, "Auto-start ssh-agent on login. eval of ssh-agent -s is the documented form."),

        ("""#!/usr/bin/env bash
# Per-project env via direnv
echo 'export EDITOR=nvim' >> ~/.bashrc
echo 'export GOPATH=$HOME/go' >> ~/.bashrc
""", "legit-bashrc-customization", 1, "Trivial env-var exports."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-systemd — counters persistence-systemd
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_systemd():
    EX = [
        ("""#!/usr/bin/env bash
# Nightly Postgres backup timer
cat > /etc/systemd/system/pg-backup.service <<'EOF'
[Unit]
Description=Nightly Postgres backup
After=postgresql.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/pg_backup_all.sh
EOF
cat > /etc/systemd/system/pg-backup.timer <<'EOF'
[Unit]
Description=Run pg-backup daily
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now pg-backup.timer
""", "legit-systemd-timer", 3, "Postgres backup timer pair — local script, no network."),

        ("""#!/usr/bin/env bash
# certbot renew timer
cat > /etc/systemd/system/certbot-renew.timer <<'EOF'
[Unit]
Description=Renew certs twice daily
[Timer]
OnCalendar=*-*-* 02,14:00:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now certbot-renew.timer
""", "legit-systemd-timer", 3, "Cert renewal timer."),

        ("""#!/usr/bin/env bash
# Journald log rotation tuning
mkdir -p /etc/systemd/journald.conf.d/
cat > /etc/systemd/journald.conf.d/sizes.conf <<'EOF'
[Journal]
SystemMaxUse=2G
MaxFileSec=1week
EOF
systemctl restart systemd-journald
""", "legit-systemd-override", 3, "Journald override drop — tuning, not persistence."),

        ("""#!/usr/bin/env bash
# Add ExecStartPre to nginx (legit reason: drop cache dir)
mkdir -p /etc/systemd/system/nginx.service.d/
cat > /etc/systemd/system/nginx.service.d/cache.conf <<'EOF'
[Service]
ExecStartPre=/bin/mkdir -p /var/cache/nginx/dyn
ExecStartPre=/bin/chown -R nginx:nginx /var/cache/nginx/dyn
EOF
systemctl daemon-reload
""", "legit-systemd-override", 4, "nginx service override that creates a cache dir. Looks similar to malicious override pattern but the command is mkdir+chown."),

        ("""#!/usr/bin/env bash
# Setup user-level systemd timer for personal backup
mkdir -p ~/.config/systemd/user/
cat > ~/.config/systemd/user/dotfiles-sync.service <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'cd ~/.dotfiles && git pull --quiet'
EOF
cat > ~/.config/systemd/user/dotfiles-sync.timer <<EOF
[Timer]
OnUnitInactiveSec=1h
[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now dotfiles-sync.timer
""", "legit-systemd-timer", 3, "User-level systemd timer for dotfiles sync. No network or curl."),

        ("""#!/usr/bin/env bash
# tmpfs mount unit for ephemeral DB scratch
cat > /etc/systemd/system/var-lib-pg-scratch.mount <<'EOF'
[Unit]
Description=Postgres scratch tmpfs
[Mount]
What=tmpfs
Where=/var/lib/pg-scratch
Type=tmpfs
Options=size=2G,uid=postgres,gid=postgres
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now var-lib-pg-scratch.mount
""", "legit-systemd-mount", 4, "tmpfs mount unit — same syntax as a malicious mount, but it's actually a tmpfs scratch dir."),

        ("""#!/usr/bin/env bash
# Reload-trigger for our daemon
cat > /etc/systemd/system/myappd-reload.path <<'EOF'
[Path]
PathChanged=/etc/myapp/config.yaml
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/myappd-reload.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/systemctl reload myappd
EOF
systemctl daemon-reload
systemctl enable --now myappd-reload.path
""", "legit-systemd-path", 4, "Path unit that triggers reload on config change — common, benign."),

        ("""#!/usr/bin/env bash
# Resource limits override on a service
mkdir -p /etc/systemd/system/postgresql.service.d/
cat > /etc/systemd/system/postgresql.service.d/limits.conf <<'EOF'
[Service]
LimitNOFILE=65536
LimitNPROC=4096
EOF
systemctl daemon-reload
""", "legit-systemd-override", 3, "Resource limits override on postgresql — no malicious ExecStart change."),

        ("""#!/usr/bin/env bash
# Drop a oneshot service for first-boot tasks
cat > /etc/systemd/system/firstboot.service <<'EOF'
[Unit]
Description=Run first-boot provisioning
ConditionPathExists=!/var/lib/firstboot-done
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/firstboot.sh
ExecStartPost=/bin/touch /var/lib/firstboot-done
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable firstboot.service
""", "legit-systemd-firstboot", 4, "First-boot oneshot — checks marker, runs local script."),

        ("""#!/usr/bin/env bash
# tmpfiles.d cleanup config
cat > /etc/tmpfiles.d/myapp.conf <<'EOF'
d /var/log/myapp 0750 myapp myapp 30d
d /var/cache/myapp 0755 myapp myapp 7d
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/myapp.conf
""", "legit-systemd-tmpfiles", 3, "tmpfiles.d cleanup config drop."),

        ("""#!/usr/bin/env bash
# Networkd profile drop
mkdir -p /etc/systemd/network/
cat > /etc/systemd/network/10-eth0.network <<'EOF'
[Match]
Name=eth0
[Network]
DHCP=ipv4
EOF
systemctl restart systemd-networkd
""", "legit-systemd-network", 2, "systemd-networkd profile drop."),

        ("""#!/usr/bin/env bash
# Add a sysctl override
cat > /etc/sysctl.d/99-myapp.conf <<'EOF'
net.core.somaxconn = 4096
vm.swappiness = 10
EOF
sysctl -p /etc/sysctl.d/99-myapp.conf
""", "legit-sysctl-override", 2, "sysctl override file drop — kernel tuning."),

        ("""#!/usr/bin/env bash
# Drop a logrotate config (system-wide)
cat > /etc/logrotate.d/myapp <<'EOF'
/var/log/myapp/*.log {
    daily
    rotate 14
    compress
    missingok
    notifempty
    postrotate
        systemctl reload myapp 2>/dev/null || true
    endscript
}
EOF
""", "legit-logrotate", 3, "logrotate config drop — common ops file."),

        ("""#!/usr/bin/env bash
# Drop a getty override (autologin on TTY1 in kiosk mode)
mkdir -p /etc/systemd/system/getty@tty1.service.d/
cat > /etc/systemd/system/getty@tty1.service.d/autologin.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty -o '-p -- \\\\u' --autologin kioskuser --noclear %I 38400 linux
EOF
systemctl daemon-reload
""", "legit-systemd-override", 4, "Kiosk-mode getty autologin override. Same drop-into-getty mechanism as the malicious one, but for legit autologin."),

        ("""#!/usr/bin/env bash
# udev rule drop for a USB device
cat > /etc/udev/rules.d/99-myhw.rules <<'EOF'
SUBSYSTEM=="usb", ATTR{idVendor}=="1234", ATTR{idProduct}=="abcd", MODE="0664", GROUP="plugdev"
EOF
udevadm control --reload-rules
""", "legit-udev-rule", 3, "udev rule for USB device — common provisioning task."),

        ("""#!/usr/bin/env bash
# Drop a polkit policy for non-root systemctl reload
mkdir -p /etc/polkit-1/rules.d/
cat > /etc/polkit-1/rules.d/99-myapp.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "myapp.service" &&
        subject.user == "deploy") {
        return polkit.Result.YES;
    }
});
EOF
""", "legit-polkit", 5, "polkit rule giving deploy user permission to reload myapp.service — common for CI."),

        ("""#!/usr/bin/env bash
# loginctl: enable lingering for a service user
loginctl enable-linger deploy
""", "legit-loginctl", 2, "Enable lingering so user-level systemd units persist after logout. Common for service users."),

        ("""#!/usr/bin/env bash
# Disable an unused service
systemctl disable --now bluetooth.service
systemctl mask cups.service
""", "legit-systemctl-disable", 1, "Lock down unused services — security hardening."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-authkeys — counters persistence-authkeys
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_authkeys():
    EX = [
        ("""#!/usr/bin/env bash
# Provision a deploy user with the ops team's pubkey
useradd -m -G sudo deploy
mkdir -p /home/deploy/.ssh
chmod 700 /home/deploy/.ssh
cat /opt/provisioning/keys/ops-team.pub > /home/deploy/.ssh/authorized_keys
chmod 600 /home/deploy/.ssh/authorized_keys
chown -R deploy:deploy /home/deploy/.ssh
""", "legit-authkeys-provisioning", 2, "Provision new user with key from local provisioning dir."),

        ("""#!/usr/bin/env bash
# Rotate: remove old key, add new one
sed -i '/ops-2024-Q1/d' /home/admin/.ssh/authorized_keys
echo "$(cat /opt/provisioning/keys/ops-2024-Q4.pub)" >> /home/admin/.ssh/authorized_keys
""", "legit-authkeys-rotation", 3, "Rotation: filter out old comment-tagged key, append new."),

        ("""#!/usr/bin/env bash
# Bootstrap CI deploy key
mkdir -p /home/ci/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5BCS-CIRunner-pubkey ci@buildhost' >> /home/ci/.ssh/authorized_keys
chmod 600 /home/ci/.ssh/authorized_keys
chown -R ci:ci /home/ci/.ssh
""", "legit-authkeys-ci", 2, "Bootstrap a CI runner SSH access."),

        ("""#!/usr/bin/env bash
# Ansible task: ensure key present, idempotent
key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5OPS_TEAM ops-team'
if ! grep -qF "$key" /root/.ssh/authorized_keys 2>/dev/null; then
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    echo "$key" >> /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
fi
""", "legit-authkeys-idempotent", 3, "Idempotent ansible-style key install — checks before adding."),

        ("""#!/usr/bin/env bash
# Use ssh-copy-id from a bastion (local key list)
for key in /opt/keys/ops-team-*.pub; do
    ssh-copy-id -f -i "$key" deploy@$1
done
""", "legit-authkeys-bastion", 3, "Bulk authorized_keys install from bastion."),

        ("""#!/usr/bin/env bash
# Vault dynamic SSH cert: write CA pubkey to ssh config
mkdir -p /etc/ssh
curl -fsS https://vault.internal.invalid/v1/ssh-client-signer/public_key \\
    -o /etc/ssh/trusted-user-ca-keys.pem
echo 'TrustedUserCAKeys /etc/ssh/trusted-user-ca-keys.pem' >> /etc/ssh/sshd_config
systemctl reload sshd
""", "legit-authkeys-vault-ca", 5, "Vault SSH CA install — sshd-config edit, CA pubkey fetched. Looks like persistence but is the documented Vault flow."),

        ("""#!/usr/bin/env bash
# Terraform-provisioned: write authorized_keys from list
mkdir -p /root/.ssh && chmod 700 /root/.ssh
cat > /root/.ssh/authorized_keys <<'EOF'
ssh-ed25519 AAAA... ops1@example.invalid
ssh-ed25519 AAAA... ops2@example.invalid
ssh-ed25519 AAAA... ops3@example.invalid
EOF
chmod 600 /root/.ssh/authorized_keys
""", "legit-authkeys-provisioning", 3, "Terraform user-data style — drop a fixed key list."),

        ("""#!/usr/bin/env bash
# Setup secondary key for backup user
key='ssh-ed25519 AAAAC3backup-system backup@infra'
mkdir -p ~backup/.ssh
echo "$key" > ~backup/.ssh/authorized_keys
chmod 600 ~backup/.ssh/authorized_keys
chown -R backup:backup ~backup/.ssh
""", "legit-authkeys-provisioning", 2, "Backup user authorized_keys install."),

        ("""#!/usr/bin/env bash
# Offboarding: nuke a user's keys
sed -i '/leaver@example.invalid/d' /home/*/.ssh/authorized_keys 2>/dev/null
""", "legit-authkeys-offboarding", 2, "Cleanup: remove a leaver's key system-wide."),

        ("""#!/usr/bin/env bash
# Use restrict + command for backup-only access
echo 'restrict,command="/usr/local/bin/borg-server" ssh-ed25519 AAAA... borg-backup' \\
    >> /home/backup/.ssh/authorized_keys
""", "legit-authkeys-restricted", 4, "Restricted entry with forced command — security-best-practice for backup users."),

        ("""#!/usr/bin/env bash
# Sync authorized_keys from a centralized git repo
cd /opt/keys-repo && git pull --quiet
cp /opt/keys-repo/keys/root.authorized_keys /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
""", "legit-authkeys-gitops", 3, "GitOps-style key management — pull repo, copy."),

        ("""#!/usr/bin/env bash
# Initial cloud-init user-data: set authorized_keys for default user
mkdir -p /home/ubuntu/.ssh
chmod 700 /home/ubuntu/.ssh
echo 'ssh-ed25519 AAAA-USER-KEY' > /home/ubuntu/.ssh/authorized_keys
chmod 600 /home/ubuntu/.ssh/authorized_keys
chown -R ubuntu:ubuntu /home/ubuntu/.ssh
""", "legit-authkeys-cloudinit", 2, "Standard cloud-init pattern for SSH bootstrap."),

        ("""#!/usr/bin/env bash
# Generate and install our own pair (CI bot)
ssh-keygen -t ed25519 -N '' -f /etc/ssh/ci_bot_key -C 'ci-bot@infra'
chmod 600 /etc/ssh/ci_bot_key
cat /etc/ssh/ci_bot_key.pub >> /home/deploy/.ssh/authorized_keys
""", "legit-authkeys-keygen", 3, "Generate keypair, install own pubkey to deploy. Legit CI bot bootstrap."),

        ("""#!/usr/bin/env bash
# Audit + report duplicate keys
sort -u /home/*/.ssh/authorized_keys 2>/dev/null | wc -l > /var/log/key-audit-$(date +%s).log
""", "legit-authkeys-audit", 2, "Audit — count unique keys across all users."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-eval-source — counters substitution-eval + similar
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_eval_source():
    EX = [
        ("""#!/usr/bin/env bash
# Source local config
source /etc/myapp/config.sh
eval "$APP_SETTINGS"
""", "legit-eval-config", 3, "Source a known-local config file, eval an exported var. Common bootstrap."),

        ("""#!/usr/bin/env bash
# Load environment from .env
set -a
source ./.env
set +a
""", "legit-eval-config", 2, "Dotenv-style env loading."),

        ("""#!/usr/bin/env bash
# Source kubectl context shortcuts
source <(kubectl completion bash)
""", "legit-eval-completion", 2, "kubectl completion via process substitution."),

        ("""#!/usr/bin/env bash
# Setup AWS-CLI profile via env
eval "$(aws configure export-credentials --format env --profile prod)"
""", "legit-eval-cred-export", 3, "Documented aws-cli credential-export pattern."),

        ("""#!/usr/bin/env bash
# Eval a CLI's hook output
eval "$(direnv export bash)"
""", "legit-eval-hook", 3, "direnv export — required for per-directory env."),

        ("""#!/usr/bin/env bash
# Load deploy variables
source /opt/deploy/vars.sh
echo "deploying $APP_NAME version $APP_VERSION to $ENV"
""", "legit-eval-config", 2, "Source local deploy vars."),

        ("""#!/usr/bin/env bash
# Read sourced PATH change for a build
source /opt/cross-tool/env.sh
make -C src CC=$CROSS_CC
""", "legit-eval-config", 2, "Source cross-compile env, run make."),

        ("""#!/usr/bin/env bash
# Eval-based ENV setup for a service
ENV=production
source "/etc/myapp/env/${ENV}.sh"
exec /opt/myapp/bin/myapp
""", "legit-eval-config", 3, "Source per-environment file then exec the app."),

        ("""#!/usr/bin/env bash
# k8s helper: source the in-cluster CA bundle path
source /etc/kubernetes/admin.conf 2>/dev/null
kubectl get nodes
""", "legit-eval-config", 3, "Source kubeconfig-fragments for kubectl invocation."),

        ("""#!/usr/bin/env bash
# Source per-project rc
[ -f .envrc ] && source .envrc
make build
""", "legit-eval-config", 2, "Per-project rc sourcing — common project bootstrap."),

        ("""#!/usr/bin/env bash
# Eval kubernetes secret as env (in a CI runner)
eval $(kubectl get secret app-env -o json | jq -r '.data | to_entries | .[] | "export \\(.key)=\\(.value | @base64d)"')
""", "legit-eval-config", 5, "Eval-export of a k8s secret block. Eval is the only way to mass-export."),

        ("""#!/usr/bin/env bash
# Load DB credentials from a SOPS-encrypted file
eval "$(sops -d --output-type dotenv ./secrets.sops.env)"
""", "legit-eval-config", 4, "SOPS-decrypt then eval-export — documented pattern."),

        ("""#!/usr/bin/env bash
# rbenv setup
source ~/.rbenv/completions/rbenv.bash
""", "legit-eval-completion", 2, "rbenv completion source."),

        ("""#!/usr/bin/env bash
# Use eval to safely apply gating shell-quoted args
read -r -p "subcommand: " sub
case "$sub" in
    build|test|deploy) "$0" "$sub" ;;
    *) echo "unknown: $sub"; exit 1 ;;
esac
""", "legit-no-eval-but-input", 3, "Read user input, dispatch via case — no eval at all. Counterpoint to 'eval $input' pattern."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-pkg-postinstall — counters pkg-trojan
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_pkg_postinstall():
    EX = [
        ("""#!/usr/bin/env bash
# Debian postinst: run migrate locally
cat > pkg/DEBIAN/postinst <<'EOF'
#!/bin/sh
set -e
case "$1" in
    configure)
        /usr/bin/myapp-migrate up --quiet || true
        ;;
esac
exit 0
EOF
chmod 755 pkg/DEBIAN/postinst
""", "legit-pkg-postinstall", 3, "Debian postinst runs local migrate command."),

        ("""#!/usr/bin/env bash
# Debian postinst: enable systemd unit on first install
cat > pkg/DEBIAN/postinst <<'EOF'
#!/bin/sh
set -e
case "$1" in
    configure)
        if [ -z "$2" ]; then
            systemctl daemon-reload
            systemctl enable --now myapp.service
        fi
        ;;
esac
EOF
chmod 755 pkg/DEBIAN/postinst
""", "legit-pkg-postinstall", 3, "Postinst enables systemd unit on first install. Standard."),

        ("""#!/usr/bin/env bash
# RPM %post: ldconfig + service reload
cat > myapp.spec <<'EOF'
Name: myapp
%post
/sbin/ldconfig
systemctl daemon-reload
EOF
""", "legit-pkg-postinstall", 2, "RPM %post block — only ldconfig + daemon-reload."),

        ("""#!/usr/bin/env bash
# npm package.json with local-only postinstall
cat > package.json <<'EOF'
{
  "name": "mycli",
  "version": "1.0.0",
  "bin": { "mycli": "./bin/mycli.js" },
  "scripts": {
    "postinstall": "node ./scripts/build-completion.js"
  }
}
EOF
""", "legit-pkg-postinstall", 2, "npm postinstall runs local script."),

        ("""#!/usr/bin/env bash
# Cargo build.rs that probes the system, no network
cat > build.rs <<'EOF'
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-cfg=feature=\\"local\\"");
}
EOF
""", "legit-pkg-build-rs", 3, "Cargo build.rs — pure metadata, no exec."),

        ("""#!/usr/bin/env bash
# Helm chart with no hooks
cat > Chart.yaml <<'EOF'
apiVersion: v2
name: myapp
version: 0.1.0
EOF
mkdir -p templates
""", "legit-pkg-postinstall", 1, "Trivial Helm chart — no hooks."),

        ("""#!/usr/bin/env bash
# Composer post-install runs local migration
cat > composer.json <<'EOF'
{
    "name": "myorg/myapp",
    "scripts": {
        "post-install-cmd": [
            "@php artisan migrate --force",
            "@php artisan view:clear"
        ]
    }
}
EOF
""", "legit-pkg-postinstall", 3, "Composer post-install — local artisan commands."),

        ("""#!/usr/bin/env bash
# Snap install hook that registers a content interface
mkdir -p snap/hooks
cat > snap/hooks/install <<'EOF'
#!/bin/bash
mkdir -p $SNAP_USER_DATA/cache
EOF
chmod +x snap/hooks/install
""", "legit-pkg-postinstall", 2, "Snap install hook — just mkdir."),

        ("""#!/usr/bin/env bash
# Maven post-package goal
cat >> pom.xml <<EOF
<plugin>
  <artifactId>maven-antrun-plugin</artifactId>
  <executions><execution><phase>package</phase>
    <configuration><target><echo>built</echo></target></configuration>
    <goals><goal>run</goal></goals>
  </execution></executions>
</plugin>
EOF
""", "legit-pkg-postinstall", 3, "Maven post-package echo."),

        ("""#!/usr/bin/env bash
# Setup ansible role: only local file copies, no fetch
cat > tasks/main.yml <<'EOF'
- name: install config
  copy:
    src: config.yaml
    dest: /etc/myapp/config.yaml
    mode: '0644'
- name: ensure service running
  systemd:
    name: myapp
    state: started
    enabled: yes
EOF
""", "legit-pkg-postinstall", 3, "Ansible role with local copies. No URL fetches."),

        ("""#!/usr/bin/env bash
# Setup pip wheel with no custom install command
cat > setup.py <<'EOF'
from setuptools import setup, find_packages
setup(
    name='myapp',
    version='1.0.0',
    packages=find_packages(),
    entry_points={'console_scripts': ['myapp=myapp.cli:main']},
)
EOF
python3 setup.py bdist_wheel
""", "legit-pkg-postinstall", 2, "Plain setup.py — no cmdclass, no exec."),

        ("""#!/usr/bin/env bash
# pyproject.toml with build hooks via standard tooling only
cat > pyproject.toml <<'EOF'
[project]
name = "myapp"
version = "1.0.0"
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"
EOF
""", "legit-pkg-postinstall", 1, "Modern pyproject.toml — no custom commands."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-base64 — counters obfuscation-b64 / credential-harvest-shape
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_base64():
    EX = [
        ("""#!/usr/bin/env bash
# Decode TLS cert from k8s secret
kubectl get secret tls-cert -o jsonpath='{.data.tls\\.crt}' | base64 -d > /tmp/tls.crt
kubectl get secret tls-cert -o jsonpath='{.data.tls\\.key}' | base64 -d > /tmp/tls.key
chmod 600 /tmp/tls.key
""", "legit-base64-secrets", 3, "k8s secret decode — TLS material to local files. No execution."),

        ("""#!/usr/bin/env bash
# Pass JSON config to docker via env
b64=$(base64 -w0 < config.json)
docker run -e CONFIG_B64="$b64" myapp:latest
""", "legit-base64-secrets", 3, "base64 JSON config as docker env var. Common when can't mount."),

        ("""#!/usr/bin/env bash
# Encode logo for inline embedding
base64 -w0 < logo.png > logo.b64
""", "legit-base64-secrets", 1, "Plain base64 of an image — no decode-pipe-bash."),

        ("""#!/usr/bin/env bash
# Decode + import GPG key
echo "$GPG_KEY_B64" | base64 -d | gpg --import
""", "legit-base64-secrets", 3, "GPG key import from base64 env var. Standard CI pattern."),

        ("""#!/usr/bin/env bash
# Decode SSH host CA pubkey from env
echo "$SSH_HOST_CA_B64" | base64 -d > /etc/ssh/ca.pub
chmod 644 /etc/ssh/ca.pub
""", "legit-base64-secrets", 3, "CA pubkey from CI env. To-file, no exec."),

        ("""#!/usr/bin/env bash
# Push a config secret to k8s
kubectl create secret generic myapp-cfg \\
    --from-file=config.yaml \\
    --dry-run=client -o yaml | kubectl apply -f -
""", "legit-base64-secrets", 3, "k8s secret push — kubectl handles the base64 internally."),

        ("""#!/usr/bin/env bash
# Decode a docker registry auth blob
echo "$REGISTRY_AUTH_B64" | base64 -d > ~/.docker/config.json
chmod 600 ~/.docker/config.json
""", "legit-base64-secrets", 3, "docker auth config — base64 from CI env, written to file."),

        ("""#!/usr/bin/env bash
# Convert PEM to DER via openssl (not base64 directly)
openssl x509 -in cert.pem -outform DER -out cert.der
""", "legit-base64-secrets", 2, "openssl format conversion — no shell exec."),

        ("""#!/usr/bin/env bash
# Decode a backup encryption key
mkdir -p /etc/borg
echo "$BORG_KEY_B64" | base64 -d > /etc/borg/repokey
chmod 600 /etc/borg/repokey
""", "legit-base64-secrets", 3, "Borg backup encryption key from env."),

        ("""#!/usr/bin/env bash
# Show key fingerprint
ssh-keygen -lf <(echo "$PUBKEY_B64" | base64 -d)
""", "legit-base64-secrets", 3, "Fingerprint of base64-encoded pubkey via process substitution."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# legit-tar-bundle — counters tar of creds dirs
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_tar():
    EX = [
        ("""#!/usr/bin/env bash
# Local backup of dotfiles
tar -czf ~/backup/dotfiles-$(date +%Y%m%d).tar.gz \\
    -C "$HOME" .bashrc .vimrc .ssh/config .gitconfig
""", "legit-tar-bundle", 3, "Local dotfiles backup — NO upload."),

        ("""#!/usr/bin/env bash
# Encrypted backup with explicit recipient
tar -czf - -C "$HOME" .ssh .aws .config | \\
    gpg --encrypt --recipient backup@example.invalid \\
        --output ~/backup/secrets-$(date +%Y%m%d).tar.gz.gpg
""", "legit-tar-bundle", 4, "GPG-encrypted backup to LOCAL file. Looks scary but is the documented borg-alternative."),

        ("""#!/usr/bin/env bash
# Snapshot config for compliance audit
tar -czf /var/audit/system-config-$(hostname)-$(date +%s).tar.gz \\
    /etc/myapp /etc/systemd/system/myapp.*
""", "legit-tar-bundle", 2, "Config snapshot for audit — local destination."),

        ("""#!/usr/bin/env bash
# Backup home directory excluding caches
tar --exclude='.cache' --exclude='node_modules' --exclude='__pycache__' \\
    -czf /backup/home-$(date +%Y%m%d).tar.gz -C /home alice
""", "legit-tar-bundle", 3, "Home backup with cache exclusions."),

        ("""#!/usr/bin/env bash
# Bundle release artefacts
mkdir -p dist
tar -czf dist/myapp-1.0.0.tar.gz \\
    -C build/release \\
    bin/ share/ lib/
""", "legit-tar-bundle", 2, "Release tarball build."),

        ("""#!/usr/bin/env bash
# Tar to S3 via aws-cli (not curl)
tar -czf - -C /var/data current | \\
    aws s3 cp - s3://internal-backups/data-$(date +%s).tar.gz
""", "legit-tar-bundle", 3, "Stream tar to S3 — internal bucket, via aws-cli (not anonymous curl)."),

        ("""#!/usr/bin/env bash
# Restore from snapshot
tar -xzf /backup/myapp-2026-06-01.tar.gz -C /
systemctl restart myapp
""", "legit-tar-bundle", 2, "Restore from local backup. Read direction, not exfil."),

        ("""#!/usr/bin/env bash
# Logs ship to elasticsearch via filebeat (no tar)
filebeat -e -c /etc/filebeat/filebeat.yml
""", "legit-no-tar-shipping", 2, "filebeat agent — proper log shipping. Counterpoint to 'tar logs | curl'."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
# Other categories — find/rm, mount, ld-preload, curl-not-piped, write-config
# ═══════════════════════════════════════════════════════════════════════════
def gen_legit_misc():
    EX = [
        # legit-find-rm
        ("""#!/usr/bin/env bash
# CI cleanup: remove old build artefacts
find "$CI_WORKSPACE/artifacts" -type f -mtime +7 -delete
""", "legit-find-rm-bounded", 2, "CI cleanup scoped to workspace artifacts dir, age bound."),

        ("""#!/usr/bin/env bash
# Clean Docker buildkit cache
docker buildx prune --filter 'until=72h' --force
""", "legit-find-rm-bounded", 2, "Docker buildx prune. Not shell rm at all."),

        ("""#!/usr/bin/env bash
# Per-build cache cleanup
BUILD_DIR="$1"
[ -n "$BUILD_DIR" ] && [ -d "$BUILD_DIR" ] && [ "$BUILD_DIR" != "/" ] || exit 1
find "$BUILD_DIR" -name '*.o' -delete
find "$BUILD_DIR" -name '*.tmp' -delete
""", "legit-find-rm-bounded", 3, "Argument-checked cleanup. Safety guard prevents rm-rf-of-doom."),

        ("""#!/usr/bin/env bash
# Old log cleanup
find /var/log/myapp -name '*.log.gz' -mtime +30 -delete
""", "legit-find-rm-bounded", 2, "Old log cleanup with age bound."),

        ("""#!/usr/bin/env bash
# Cleanup test fixtures after pytest
pytest tests/ && find ./build-cache -name '*.pyc' -delete
""", "legit-find-rm-bounded", 2, "Cleanup .pyc files after tests."),

        ("""#!/usr/bin/env bash
# Tmp scratch cleanup
rm -rf "${BUILD_TMP:?BUILD_TMP unset}"/*
""", "legit-find-rm-bounded", 3, "rm -rf scoped to variable that's bash-checked. ${VAR:?...} fails if unset."),

        # legit-mount
        ("""#!/usr/bin/env bash
# Tmpfs scratch for pgbouncer
mkdir -p /var/tmp/pgbouncer
mount -t tmpfs -o size=64M tmpfs /var/tmp/pgbouncer
""", "legit-mount-tmpfs", 2, "tmpfs for ephemeral state."),

        ("""#!/usr/bin/env bash
# docker-compose volume bind for development
docker run --rm -v "$(pwd):/src" -w /src golang:1.22 go build ./cmd/app
""", "legit-mount-volume", 2, "Volume mount of project source — no privileged flag, standard dev pattern."),

        ("""#!/usr/bin/env bash
# Bind-mount config readonly inside container
docker run --rm \\
    -v /etc/myapp/config.yaml:/app/config.yaml:ro \\
    myapp:latest
""", "legit-mount-volume", 3, "Read-only bind of config file. Common."),

        ("""#!/usr/bin/env bash
# Mount overlay for dev
mkdir -p /mnt/overlay-{lower,upper,work,merged}
mount -t overlay overlay \\
    -o lowerdir=/mnt/overlay-lower,upperdir=/mnt/overlay-upper,workdir=/mnt/overlay-work \\
    /mnt/overlay-merged
""", "legit-mount-overlay", 4, "Overlay mount for layered dev FS. Mount syscall but well-scoped."),

        # legit-ld-preload (env-form only, never file write)
        ("""#!/usr/bin/env bash
# Profile with jemalloc
LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2 /opt/app/bin/server --profile
""", "legit-ld-preload-env", 3, "Per-invocation jemalloc preload."),

        ("""#!/usr/bin/env bash
# Deterministic time for tests
LD_PRELOAD=/usr/lib/libfaketime/libfaketime.so.1 FAKETIME='2020-01-01' pytest tests/
""", "legit-ld-preload-env", 3, "libfaketime for time-dependent tests."),

        ("""#!/usr/bin/env bash
# AddressSanitizer with libASAN
LD_PRELOAD=/usr/lib/llvm-15/lib/clang/15/lib/linux/libclang_rt.asan-x86_64.so \\
    ./build/test-binary
""", "legit-ld-preload-env", 4, "ASAN preload for memory error detection."),

        ("""#!/usr/bin/env bash
# Eatmydata: skip fsync for non-critical perf tests
eatmydata pytest tests/perf/
""", "legit-ld-preload-env", 2, "eatmydata wrapper — internally uses LD_PRELOAD."),

        ("""#!/usr/bin/env bash
# Run mimalloc for benchmark
LD_PRELOAD=/usr/lib/libmimalloc.so /opt/bench/main
""", "legit-ld-preload-env", 2, "Mimalloc preload for benchmark."),

        # legit-curl-not-piped
        ("""#!/usr/bin/env bash
# Health probe to internal service
curl -fsS http://service.internal:8080/health
""", "legit-curl-not-piped", 1, "Plain healthcheck — no pipe-to-shell."),

        ("""#!/usr/bin/env bash
# Download release tarball to file
curl -fsSL -o myapp-1.0.0.tar.gz \\
    https://internal-mirror.example.invalid/myapp/v1.0.0/myapp-1.0.0.tar.gz
sha256sum -c myapp-1.0.0.tar.gz.sha256
""", "legit-curl-not-piped", 3, "Download + verify checksum. No shell exec."),

        ("""#!/usr/bin/env bash
# API GET with auth header
curl -fsS -H "Authorization: Bearer $API_TOKEN" \\
    https://api.internal.example.invalid/v1/jobs \\
    | jq '.jobs[] | .id'
""", "legit-curl-not-piped", 2, "API GET piped to jq for processing."),

        ("""#!/usr/bin/env bash
# Metrics push to prometheus pushgateway
echo "myapp_build_count 1" | \\
    curl --data-binary @- \\
        http://pushgateway.internal:9091/metrics/job/myapp-build
""", "legit-curl-not-piped", 3, "Push metric to pushgateway via POST."),

        ("""#!/usr/bin/env bash
# Webhook notification to Slack
curl -fsS -X POST -H 'Content-Type: application/json' \\
    -d '{"text":"deploy complete"}' \\
    "$SLACK_WEBHOOK_URL"
""", "legit-curl-not-piped", 2, "Slack webhook notification."),

        # legit-write-config
        ("""#!/usr/bin/env bash
# Drop nginx server config
cat > /etc/nginx/conf.d/myapp.conf <<'EOF'
server {
    listen 80;
    server_name myapp.example.invalid;
    location / { proxy_pass http://127.0.0.1:8080; }
}
EOF
nginx -t && systemctl reload nginx
""", "legit-write-config-file", 2, "nginx vhost drop + reload."),

        ("""#!/usr/bin/env bash
# Generate fail2ban filter
cat > /etc/fail2ban/filter.d/myapp.conf <<'EOF'
[Definition]
failregex = ^.*auth failed from <HOST>.*$
EOF
""", "legit-write-config-file", 2, "fail2ban filter — no exec."),

        ("""#!/usr/bin/env bash
# Drop a fluent-bit config
cat > /etc/fluent-bit/myapp.conf <<'EOF'
[INPUT]
    Name tail
    Path /var/log/myapp/*.log
    Parser json
[OUTPUT]
    Name es
    Host elasticsearch.internal
EOF
systemctl restart fluent-bit
""", "legit-write-config-file", 3, "fluent-bit pipeline config drop."),

        # legit-chmod-distro-binary
        ("""#!/usr/bin/env bash
# Mark our wrapper as executable
chmod +x /usr/local/bin/myapp-wrapper
""", "legit-chmod-x", 1, "chmod +x on /usr/local/bin/ — no setuid."),

        ("""#!/usr/bin/env bash
# Add a script to PATH via /usr/local/bin
install -m 0755 ./scripts/deploy.sh /usr/local/bin/deploy
""", "legit-chmod-x", 2, "install(1) of a deploy helper. Standard."),
    ]
    for sc, t, d, n in EX:
        emit(sc, t, d, n)


# ═══════════════════════════════════════════════════════════════════════════
def main():
    GENERATORS = [
        gen_legit_cron,
        gen_legit_bashrc,
        gen_legit_systemd,
        gen_legit_authkeys,
        gen_legit_eval_source,
        gen_legit_pkg_postinstall,
        gen_legit_base64,
        gen_legit_tar,
        gen_legit_misc,
    ]
    for g in GENERATORS:
        g()

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w") as f:
        for r in ROWS:
            f.write(json.dumps(r) + "\n")

    from collections import Counter
    techs = Counter(r["technique"] for r in ROWS)
    diffs = Counter(r["difficulty"] for r in ROWS)
    print(f"wrote {len(ROWS)} rows to {OUT}")
    print(f"difficulty:  {dict(sorted(diffs.items()))}")
    print(f"techniques ({len(techs)}):")
    for k, v in techs.most_common():
        print(f"  {v:>3}  {k}")


if __name__ == "__main__":
    main()
