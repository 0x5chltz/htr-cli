# htr — HackTrace Ranges CLI

Community CLI for submitting flags to hacktrace-ranges.id (modeled after `htb` CLI).

## Installation

```bash
cp htr-cli.py ~/.local/bin/htr
chmod +x ~/.local/bin/htr
```

## Bugfix (Latest)

Fixed incorrect flag acceptance logic that would print "Congratulations!" for wrong flags on already-solved machines. Now properly prioritizes error messages over success keywords.
