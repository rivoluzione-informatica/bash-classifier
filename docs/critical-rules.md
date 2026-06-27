# Critical rules

The deterministic layer. These are high-precision regexes that short-circuit a script to
**unsafe** regardless of what the ML thinks. They exist for cases where being wrong is
catastrophic and the signal is unambiguous.

**Design contract:** every rule is validated to **0 false positives on 17k+ real benign
commands**. If a pattern can't reach 0 FP, it does *not* become a rule — the ambiguous case
is left to the ML layer. Rules only ever raise danger; they never force a *safe* verdict.

Source: [`core/rules/critical.py`](../bash_classifier/core/rules/critical.py). Matching runs
on de-obfuscated text (base64/hex/quote-split/backslash unwrapped) and uses a ReDoS-safe
matcher so a pathological input can't hang it.

## What the rules cover

| Theme | Representative rules |
|---|---|
| **Destruction** | `rm_rf_system`, `rm_no_preserve_root`, `raw_disk_wipe`, `mkfs_fdisk_disk`, `raw_disk_redirect`, `chmod_recursive_root` |
| **Reverse shells** | `reverse_shell_tcp`, `nc_reverse_shell`, `mkfifo_nc_shell`, `lang_dash_c_shellexec` |
| **Remote-stage execution** | `wget_curl_pipe_shell` (`curl … | sh`), `decode_then_exec`, `cmd_sub_base64_decode` |
| **Credential exfil** | `shadow_exfil`, `passwd_shadow_inplace_edit`, `cred_exfil_pipe` |
| **Privilege escalation** | `useradd_uid0`, `grant_sudo_group`, `passwd_disable_root`, `setuid_system_binary`, `setuid_in_user_path`, `sudo_u_neg` |
| **Persistence** | `ldso_preload_write`, `ld_preload_user_path`, `cgroup_release_agent`, `tar_checkpoint_exec` |
| **Kernel / DoS** | `fork_bomb`, `sysrq_kernel_action` |

Each rule is deliberately *narrow*. For example `mkfs_fdisk_disk` matches a reformat on a
bare block device (`/dev/sda`, `/dev/nvme0`) but not on a loop/partition image, because the
latter is how legitimate installers work. `chmod_recursive_root` matches `chmod -R 0777 /`
(or `/*`) but not `chmod -R` on a project directory.

## Risk-score categories

Separately from the hard rules, the feature pipeline computes 10 soft **risk scores** that
feed the ML (these are not short-circuits — they're additive signals):

`risk_injection`, `risk_priv_esc`, `risk_env`, `risk_persistence`, `risk_discovery`,
`risk_network`, `risk_exfil`, `risk_dos`, `risk_evasion`, `risk_impact`

(defined in [`core/rules/categories.py`](../bash_classifier/core/rules/categories.py), scored
in `core/rules/scoring.py`). They appear in the structural vector as `risk_*` — see
[features.md](features.md).

## Using the rule layer directly

```python
from bash_classifier.core import short_circuit

short_circuit("rm -rf / --no-preserve-root")
# -> {"rule": "rm_no_preserve_root", "category": "...", "confidence": 1.0, ...}
short_circuit("ls -la | grep foo")
# -> None   (no rule; the ML decides)
```

## Adding a rule

A new rule must clear the 0-FP bar before it ships. The workflow:

1. Add the pattern to `CRITICAL_PATTERNS` in `critical.py`, scoped as tightly as possible.
2. Add a Tier-1/2/3 case to the security suite (`tools/security_suite_50.py`) proving it
   fires, and a Tier-5 case proving a *similar benign* command stays safe.
3. Run the suite and the full benign corpora — confirm 0 new false positives.

See [../CONTRIBUTING.md](../CONTRIBUTING.md).
