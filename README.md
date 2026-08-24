# htr — HackTrace Ranges CLI

Community CLI for submitting flags to hacktrace-ranges.id (modeled after the `htb` CLI experience).

## Installation

```bash
cp htr-cli.py ~/.local/bin/htr
chmod +x ~/.local/bin/htr
pip install --user requests
```

## Authentication

The web login uses RSA-encrypted passwords + reCAPTCHA, so the CLI never asks
for a password. Import session cookies from a logged-in browser instead:

```bash
htr auth login             # manual cookie entry (getpass)
htr auth login --firefox   # auto-import from Firefox cookies.sqlite
```

Required cookies: `ci_session`, `csrf_cookie_name` (optional: `cf_clearance`).
Stored at `~/.config/htr/config.json` (permission 0600).

## Commands

```bash
htr status                              # check session validity
htr labs                                # list all machines (DMZ + Internal)
htr search chimera                      # find a machine by name/slug
htr submit 'FLAG{...}' --lab 4499        # submit by ID
htr submit 'FLAG{...}' --machine Chimera # submit by name (fuzzy)
htr submit 'FLAG{...}' --slug chimera    # submit by slug
```

### Cyber Spree (infra labs)

Cyber Spree labs are multi-machine infrastructure environments (e.g. ApKom: 4
hosts, user+root flags each, pivot between hosts). They live under
`/cyberspree/*` and are NOT part of the `/list_machine/*` list used above.

```bash
htr cs list                              # list Cyber Spree labs
htr cs view apkom                        # machines, progress %, checkpoints
htr cs submit 'FLAG{...}' --slug apkom   # submit a flag
```

Cyber Spree submit verification uses a before/after diff of lab progress
(the server renders the accept/reject result client-side via SweetAlert),
so it cannot false-positive.
