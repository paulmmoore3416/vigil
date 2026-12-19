# vigil-laps: local administrator password rotation

Shared or never-changed local admin passwords let one compromised machine (or one leaked password) unlock every other machine. Windows LAPS solves this by giving every machine a unique, regularly rotated admin password, escrowed where admins can retrieve it. `vigil-laps` does the same for Linux accounts *and* for anything else whose password can be set from a command: a Pi-hole admin, a database user, a router.

## How it protects the passwords

- Passwords are generated from the OS CSPRNG: 24 characters from a 67-symbol alphabet with look-alikes removed (about 145 bits), or a pronounceable `kufe-ruga-wigi-…` style for passwords that must be typed.
- Each password is encrypted with **[age](https://age-encryption.org)** to your **public** key *before* it is applied. The machine can create escrow but cannot read it: only the private key can, and that key should never be on the machine.
- Order of operations: **generate → encrypt → fsync → apply**. If anything fails, the previous password stays valid and the failure is recorded.
- Retrieval writes an audit record and a NetGuard alert ("Escrowed password retrieved … by alice"). It can also schedule a rotation afterwards, so a password that was looked at does not stay valid.

## Set up

### 1. Create the key pair on removable media

```bash
vigil-laps keygen --out /run/media/$USER/USBKEY/vigil-laps.key
```

```
identity written to /run/media/alice/USBKEY/vigil-laps.key (keep it offline, e.g. on your USB key)
public key (put in /etc/vigil/laps.toml):
  recipients = ["age1rfpztlljtlnnyjgcqczauhzraqhdcda0zvjrncwt6s0892el75fqjchrfj"]
```

Keep a second copy of the key file somewhere safe, such as a password manager or a second USB drive. **If you lose every copy of the private key, escrowed passwords cannot be recovered**, but you can still reset them as root.

Several recipients are allowed (for example your key and a team member's); any one of them can decrypt.

### 2. Configure accounts

```toml
# /etc/vigil/laps.toml
recipients = ["age1rfpztlljtlnnyjgcqczauhzraqhdcda0zvjrncwt6s0892el75fqjchrfj"]
max_age_days = 30

[[account]]
name = "breakglass"          # a local admin used only in emergencies

[[account]]
name = "pihole-web"
target = "command"
command = ["docker", "exec", "-i", "pihole", "sh", "-c", "read -r p; pihole setpassword \"$p\""]
max_age_days = 90
style = "pronounceable"
length = 6
```

For `target = "command"`, the password is written to the command's **stdin** (never on its command line, where `ps` would show it). `stdin_format` controls the exact text; `{password}` and `{account}` are substituted.

### 3. Check and do a dry run

```bash
sudo vigil-laps check
sudo vigil-laps rotate --dry-run
```

```
account    breakglass       Local ok
account    pihole-web       Command ok
account    alice            Local REFUSED – uid 1000 is a human account; set allow_human = true to rotate it
```

Built-in refusals protect you: human accounts (uid ≥ 1000) need `allow_human = true`, and the account that ran `sudo` is never rotated.

### 4. Rotate and schedule

```bash
sudo vigil-laps rotate                         # all enabled accounts, now
sudo systemctl enable --now vigil-laps.timer   # daily check, rotates what is due
```

## Retrieve a password

Plug in the key, then:

```bash
sudo vigil-laps show breakglass -i /run/media/$USER/USBKEY/vigil-laps.key --rotate-after 4h
```

```
breakglass — set 2026-12-18 19:48 — will rotate after 2026-12-18 23:48
kufe-ruga-wigi-guze-kise-zuze-9
```

The password goes to stdout and the message to stderr, so `… | wl-copy` copies only the password. `--version 1` shows the previous password, which is useful if a rotation was applied to a service whose client was not updated yet.

## Status

```bash
sudo vigil-laps status
```

```
breakglass       rotated 2026-12-18 19:48  retrieved 2026-12-18 19:50  not due
pihole-web       rotated 2026-11-02 03:41  retrieved -                 older than 30 days
```

## Files

| Path | Contents |
|---|---|
| `/var/lib/vigil/laps/index.json` | versions, timestamps, rotate-after, last retrieval. **No secrets.** (0600) |
| `/var/lib/vigil/laps/<account>/<timestamp>.age` | one encrypted record per rotation (0600) |
| `/var/log/vigil/laps.jsonl` | audit trail |

Back up `/var/lib/vigil/laps`; it is useless without the private key.
