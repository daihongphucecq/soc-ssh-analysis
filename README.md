# SSH brute-force — analysis & detection

A small, **reproducible** blue-team analysis of the automated SSH brute-force traffic hitting my own internet-facing Linux server, plus the [Sigma](https://github.com/SigmaHQ/sigma) detection rules that flag it. This is the working behind the "Threat telemetry" snapshot on [dhf.io.vn](https://dhf.io.vn) and the write-up *["What a third of a million failed logins taught me about my server"](https://dhf.io.vn/#writing)*.

The goal isn't to look clever — it's to make a claim **checkable**. Anyone can run `analyze.py` on their own `auth.log` and get the same shape of result; the rules in `rules/` are standard, portable Sigma.

## What I found (snapshot — my server's auth logs)

| Metric | Value |
|---|---|
| Failed SSH logins (total) | 400,000+ |
| Attempts targeting `root` | 291,215 |
| Busiest single source network (AS) | 62,798 — AS63949 (Akamai/Linode, US) |
| Distinct source countries | 8+ |

Top targeted usernames — the default-account playbook of automated botnets:
`root` · `ubuntu` · `admin` · `user` · `test` · `oracle` · `postgres` · `git` · `mysql` · `debian`

The heaviest sources were **cloud-hosted** (Akamai/Linode, Azure, Hetzner) across the US, Myanmar, Slovenia, the Netherlands, Bangladesh, Vietnam, Ireland and Finland — rented or compromised VMs, not residential ISPs. Blocking one IP or one country barely moves the needle; the fix is structural.

## Reproduce it

```bash
python3 analyze.py /var/log/auth.log         # on a real server
python3 analyze.py sample/auth.sample.log    # demo on the included synthetic sample
```

`analyze.py` is dependency-free: it parses OpenSSH `Failed password` lines, ranks source IPs and targeted usernames, and prints the table above. The headline numbers come from my own server; `sample/auth.sample.log` is small **synthetic** data (RFC 5737 documentation IPs) so the script and rules are verifiable out of the box.

## Detection — `rules/`

Backend-agnostic Sigma, mapped to MITRE ATT&CK, each with a false-positive note:

| Rule | Catches | ATT&CK |
|---|---|---|
| `ssh_bruteforce.yml` | a burst of failed SSH auth from one source IP | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| `ssh_root_password_spray.yml` | high-volume failed `root` logins | T1110.001 + T1078.003 context |

Convert to your SIEM with `sigma convert -t <splunk|elastic|...>`. Count-based rules use Sigma [correlations](https://sigmahq.io/docs/meta/correlations.html); they assume an `src_ip` field is extracted by your sshd pipeline.

## What this is (and isn't)

A first-year's **first** SOC exercise on a small box — not a production pipeline. The discipline is the point: turn raw logs into ranked signal, write a rule that catches the pattern, document where it will false-positive. The durable lesson (in the write-up) is that defense is structural — disable SSH password auth, least privilege, then watch.

## License
MIT — Dai Hong Phuc, 2026
