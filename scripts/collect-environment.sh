#!/usr/bin/env bash
# Read existing host metadata only. No installs, mounts, sysctl writes or BPF loads.
set -u
umask 077

usage() {
    cat <<'EOF'
Usage: bash collect-environment.sh [--output-parent EXISTING_DIRECTORY]

Run on a representative Linux host (one per architecture/kernel build).
Creates a private, unique evidence directory under the chosen parent (default .).
Unreadable or absent sources are recorded; collection continues.
Does not escalate privileges, mount filesystems, load BPF or access NAS file data.
Review/redact host, NAS, path and symbol details before sharing.
EOF
}

output_parent=.
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output-parent)
            if [ "$#" -lt 2 ]; then usage >&2; exit 2; fi
            output_parent=$2
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

if [ "$(uname -s)" != Linux ]; then
    printf 'This collector must run on the target Linux host.\n' >&2
    exit 1
fi
if [ ! -d "$output_parent" ]; then
    printf 'Output parent must be an existing directory.\n' >&2
    exit 2
fi
output_parent=$(cd -- "$output_parent" && pwd -P) || exit 1
out=$(mktemp -d "$output_parent/metroplex-evidence-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") || exit 1
status="$out/collection-status.tsv"
printf 'item\tresult\texit_code\n' > "$status"

capture() {
    local item=$1
    shift
    local rc=0
    "$@" > "$out/$item.txt" 2> "$out/$item.stderr.txt" || rc=$?
    if [ "$rc" -eq 0 ]; then
        printf '%s\tok\t0\n' "$item" >> "$status"
    else
        printf '%s\tunavailable_or_failed\t%s\n' "$item" "$rc" >> "$status"
    fi
}

capture collected-at date -u +%Y-%m-%dT%H:%M:%SZ
capture uname uname -a
capture architecture uname -m
capture identity id
capture os-release cat /etc/os-release
capture proc-version cat /proc/version
capture modules cat /proc/modules
capture cgroups cat /proc/cgroups
capture self-cgroup cat /proc/self/cgroup
capture cgroup-filesystems awk '$3 == "cgroup" || $3 == "cgroup2" {print}' /proc/mounts
capture self-mount-namespace readlink /proc/self/ns/mnt
capture init-mount-namespace readlink /proc/1/ns/mnt
capture nfs-mountinfo awk '$0 ~ / - nfs4? / {print}' /proc/self/mountinfo
capture nfs-mountstats awk '
    /^device / {keep = ($0 ~ / with fstype nfs4?( |$)/)}
    keep {print}
' /proc/self/mountstats
capture nfs-client-stats cat /proc/net/rpc/nfs
capture security-lsm cat /sys/kernel/security/lsm
capture selinux-enforce cat /sys/fs/selinux/enforce
capture lockdown cat /sys/kernel/security/lockdown
capture process-limits cat /proc/self/limits
capture cpu-summary awk '/^(processor|model name|CPU architecture|CPU implementer|CPU part|Hardware)[[:space:]:]/ {print}' /proc/cpuinfo

for setting in kernel/unprivileged_bpf_disabled kernel/perf_event_paranoid kernel/kptr_restrict kernel/yama/ptrace_scope; do
    capture "sysctl-${setting//\//-}" cat "/proc/sys/$setting"
done

config_pattern='^(# )?CONFIG_(BPF[^ =]*|[A-Z0-9_]*BPF[A-Z0-9_]*|PERF_EVENTS|KPROBES|KPROBE_EVENTS|KRETPROBES|UPROBES|UPROBE_EVENTS|FTRACE|FTRACE_SYSCALLS|TRACING|TRACEPOINTS|EVENT_TRACING|DEBUG_INFO[^ =]*|DEBUG_FS|KALLSYMS[^ =]*|STACKTRACE[^ =]*|FRAME_POINTER|UNWINDER[^ =]*|CGROUP[^ =]*|NFS[^ =]*|SUNRPC[^ =]*|MODULES|IKCONFIG[^ =]*|SECURITY[^ =]*)[ =]'
kernel_release=$(uname -r)
if [ -r "/boot/config-$kernel_release" ]; then
    capture kernel-config grep -E "$config_pattern" "/boot/config-$kernel_release"
elif [ -r /proc/config.gz ] && command -v gzip >/dev/null 2>&1; then
    # Decompress only kernel configuration metadata into the private evidence directory.
    capture kernel-config-full gzip -cd /proc/config.gz
    capture kernel-config grep -E "$config_pattern" "$out/kernel-config-full.txt"
    rm -f "$out/kernel-config-full.txt"
else
    printf 'kernel-config\tunavailable_or_failed\t1\n' >> "$status"
fi

capture candidate-symbols awk '
    $3 ~ /^(nfs_file_read|nfs_file_write|nfs_file_open|nfs4_file_open|nfs_getattr|nfs_file_fsync|nfs_readdir|nfs_lookup|nfs_commit_inode|rpc_run_task|rpc_exit_task|rpc_execute|xprt_transmit|xprt_request_transmit|xprt_complete_rqst|finish_task_switch)([.]|$)/ {print}
' /proc/kallsyms

trace_root=
for candidate in /sys/kernel/tracing /sys/kernel/debug/tracing; do
    if [ -r "$candidate/available_events" ]; then trace_root=$candidate; break; fi
done
if [ -n "$trace_root" ]; then
    printf '%s\n' "$trace_root" > "$out/trace-root.txt"
    capture relevant-events awk '$0 ~ /^(nfs|nfs4|sunrpc):/ || $0 ~ /^sched:sched_(switch|wakeup|wakeup_new)$/ || $0 ~ /^tcp:tcp_retransmit_skb$/ || $0 ~ /^sock:inet_sock_set_state$/ {print}' "$trace_root/available_events"
    while IFS=: read -r subsystem event; do
        [ -n "$subsystem" ] && [ -n "$event" ] || continue
        capture "event-format-$subsystem-$event" cat "$trace_root/events/$subsystem/$event/format"
    done < "$out/relevant-events.txt"
else
    printf 'trace-events\tunavailable_or_failed\t1\n' >> "$status"
fi

capture kernel-btf ls -l /sys/kernel/btf/vmlinux
capture kernel-build-directory ls -ld "/lib/modules/$kernel_release/build" "/lib/modules/$kernel_release/source"
if command -v rpm >/dev/null 2>&1; then
    capture kernel-packages rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n' 'kernel*'
fi
if command -v modinfo >/dev/null 2>&1; then
    for module in nfs nfsv3 nfsv4 sunrpc; do
        capture "module-$module" modinfo "$module"
    done
fi
for tool in bash clang llc gcc make pahole bpftool bpftrace; do
    if command -v "$tool" >/dev/null 2>&1; then
        if [ "$tool" = bpftool ]; then
            capture "version-$tool" "$tool" version
        else
            capture "version-$tool" "$tool" --version
        fi
    else
        printf 'version-%s\tunavailable_or_failed\t127\n' "$tool" >> "$status"
    fi
done

cat > "$out/REVIEW-BEFORE-SHARING.txt" <<'EOF'
Metroplex host evidence. Static collection only: no BPF capability proof.
May contain host identity, NAS IP/export/mount paths and kernel symbol addresses.
Review/redact according to company policy, keeping consistent anonymous IDs.
Missing/failed sources are listed in collection-status.tsv with stderr files.
An empty event list or zero symbol addresses does not prove lack of support.
Mount data covers the collector's current mount namespace only.
No kernel source, kubeconfig, credentials or NAS business-file contents requested.
EOF
printf 'Evidence directory: %s\nReview files before sharing. See collection-status.tsv for missing items.\n' "$out"
