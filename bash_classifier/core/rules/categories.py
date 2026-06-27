"""MITRE ATT&CK aligned pattern categories.

Each dict is `{pattern_name: regex_string}`. These patterns produce the
10 structural `risk_*` features fed into the ML model — they are NOT used
as hard short-circuits. For irrefutable malicious indicators that override
the ML decision, see `bash_classifier.core.rules.critical`.

Sources: MITRE ATT&CK for Linux, GTFOBins, public CVE research. Patterns
are intentionally loose (catch suspect families with some false positives)
because the downstream ML model learns to discount the noise.
"""

# 1. INJECTION & ESCAPE
INJECTION = {
    "cmd_inj": r';\s*sh|\|\s*bash|&\s*nc|\$\(.*\)|`.*`',
    "arg_inj": r'\s--.*\=.*;|--exec\s+|--checkpoint-action',
    "wildcard_inj": r'tar\s+.*\*|chown\s+.*\*|chmod\s+.*\*',
    "shell_escape": r'exec\s+/bin/bash|rbash.*escape|:set\s+shell=|!/bin/sh',
    "func_hijack": r'function\s+.*\s*\{\s*.*\s*\}|declare\s+-f',
}

# 2. PRIVILEGE ESCALATION
PRIV_ESC = {
    "suid_sgid": r'find\s+/\s+.*-perm\s+-[24]000',
    "sudo_abuse": r'sudo\s+-u\s*#-1|sudo\s+ALL|sudoedit\s+-s',
    "capabilities": r'cap_setuid|cap_net_raw|getcap\s+-r',
    "local_brute": r'while\s+read\s+p;\s+do\s+echo\s+\$p\s*\|\s*su',
}

# 3. ENVIRONMENT & LIBRARIES
ENV = {
    "path_hijack": r'PATH=/tmp|PATH=\.|export\s+PATH=',
    "lib_preload": r'LD_PRELOAD=|LD_LIBRARY_PATH=',
    "shellshock": r'\(\)\s*\{\s*:;\s*\}\s*;',
}

# 4. PERSISTENCE
PERSISTENCE = {
    "cron_at": r'/etc/cron\.|crontab\s+-|/etc/at\.',
    "shell_init": r'\.bashrc|\.profile|/etc/profile|\.bash_logout',
    "boot_init": r'systemctl\s+enable|/etc/init\.d|/etc/rc\.local|grub-mkconfig',
    "backdoor_mod": r'pam_.*\.so|/etc/pam\.d|/etc/update-motd\.d|sshd_config',
}

# 5. RECONNAISSANCE & DISCOVERY
DISCOVERY = {
    "net_scan": r'/dev/tcp/|/dev/udp/|ping\s+.*\.\d+|nmap\s+|arp\s+-a',
    "file_enum": r'/etc/shadow|/etc/passwd|/etc/sudoers|/root/|id_rsa',
    "credential_hunt": r'grep\s+.*password|history\s*\|\s*grep|env\s*\|\s*grep',
    "cloud_container": r'docker\.sock|kube/config|metadata.google|169.254.169.254',
}

# 6. NETWORK & C2
NETWORK = {
    "reverse_shell": r'bash\s+-i\s*>&|nc\s+-e|socat\s+TCP|exec\s+\d+<>/dev/tcp',
    "bind_shell": r'nc\s+-lp|nc\s+-nlvp|socat\s+TCP-LISTEN',
    "remote_brute": r'expect\s+.*ssh|nc\s+.*ftp',
}

# 7. EXFILTRATION
EXFIL = {
    "dns_icmp": r'nslookup\s+.*\.attacker|ping\s+-p\s+',
    "web_exfil": r'curl\s+.*--data|wget\s+.*--post|curl\s+.*@-',
    "session_theft": r'ssh-agent|xwd\s+-root|clipboard|pbpaste',
}

# 8. DENIAL OF SERVICE
DOS = {
    "fork_bomb": r':\(\)\{\s*:\|:&\s*\}\s*;',
    "resource_bomb": r'/dev/zero\s*>\s*|dd\s+if=/dev/zero|truncate\s+-s|kill\s+-9',
}

# 9. EVASION & OBFUSCATION
EVASION = {
    "fileless": r'curl\s+.*\s*\|\s*bash',
    "obfuscation": r'base64\s+-d|xxd\s+-r|openssl\s+enc',
    "anti_forensics": r'history\s+-c|HISTFILE=/dev/null|touch\s+-r|process_masq',
    "sec_disable": r'iptables\s+-F|setenforce\s+0|apparmor_parser\s+-R',
    "tty_smuggle": r'perl\s+-e\s+.*ioctl.*TIOCSTI',
}

# 10. SYSTEM IMPACT
IMPACT = {
    "rootkit": r'insmod\s+|modprobe\s+|rmmod\s+',
    "hardware": r'/dev/mtdblock|flashcp\s+',
}

# Canonical iteration order used to compute the risk_* feature vector.
# DO NOT REORDER — the model was trained on this order.
ALL_CATEGORIES: dict[str, dict[str, str]] = {
    "injection":   INJECTION,
    "priv_esc":    PRIV_ESC,
    "env":         ENV,
    "persistence": PERSISTENCE,
    "discovery":   DISCOVERY,
    "network":     NETWORK,
    "exfil":       EXFIL,
    "dos":         DOS,
    "evasion":     EVASION,
    "impact":      IMPACT,
}
