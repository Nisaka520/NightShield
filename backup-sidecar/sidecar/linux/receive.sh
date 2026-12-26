#!/bin/sh
# Root-owned OpenSSH forced command. Never interpret SSH_ORIGINAL_COMMAND.
set -eu
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin
export TMPDIR=/srv/uvside/scratch
cd /opt/uvside
if [ "$SSH_ORIGINAL_COMMAND" = receive ] &&
   /usr/bin/timeout 24h /usr/bin/python3 -I -B /opt/uvside/uvside.py receive
then
    exit 0
fi
/usr/bin/touch /srv/uvside/scratch/RECEIVE-ALERT
/usr/bin/wall -n "UV receive failed or rollback blocked. Review the protected ledger." >&2
exit 2
