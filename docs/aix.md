# containerd on AIX

containerd runs on AIX (ppc64) with its own shim, `containerd-shim-wpar-v1`
(runtime type `io.containerd.wpar.v1`). Images must be AIX images: the shim runs
AIX executables, not Linux ones.

It was tested on AIX 7.2 TL4 in a virtual machine. It has not been tested on
AIX 7.3, nor on POWER hardware.

## Two modes

Each runtime handler uses one of two modes:

| | WPAR mode (default) | Host mode |
|---|---|---|
| A container is | a system WPAR | a process tree, chrooted into the image |
| Processes, SysV IPC, hostname | its own | the node's |
| Network | a loopback interface of its own, **nothing else** | the node's |
| User | any | not uid 0 or gid 0, unless the handler is privileged |
| CPU, memory and pids limits | enforced | refused |
| Read-only root file system | refused | supported |
| Start | slow (see [the template](#the-wpar-template)) | fast |

In both modes `/usr` and `/opt` are the node's, read-only, and the contents of
these directories in the image are hidden.

Choose the mode with a file that belongs to root and that nobody else can write:

```toml
# /etc/containerd/aix/aix-host.toml
mode = "host"
# true allows uid 0 and gid 0, with all privileges of root on the node
privileged = false
```

```toml
# /etc/containerd/aix/aix-wpar.toml
mode = "wpar"
# Accept pods although their containers have no network; see below
network = "none"
```

```toml
# /etc/containerd/config.toml
version = 3

[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.aix-wpar]
  runtime_type = "io.containerd.wpar.v1"
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.aix-wpar.options]
    ConfigPath = "/etc/containerd/aix/aix-wpar.toml"

[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.aix-host]
  runtime_type = "io.containerd.wpar.v1"
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.aix-host.options]
    ConfigPath = "/etc/containerd/aix/aix-host.toml"
```

With `ctr`, use `--runtime io.containerd.wpar.v1` and, for host mode,
`--runtime-config-path /etc/containerd/aix/aix-host.toml`.

## Network

There is no CNI on AIX, so pods must set `hostNetwork: true`.

Only containers in host mode then are on the node's network. A container in a
WPAR cannot reach the node or anything else, and cannot be reached. Since that is
not what the pod asked for, a WPAR handler refuses pods, unless its configuration
says `network = "none"`.

With `ClusterFirstWithHostNet` as its `dnsPolicy`, a pod in host mode gets the name
servers of the cluster in `/etc/resolv.conf`. AIX must be able to reach them, and
there is no kube-proxy for AIX: `aix-machine-config-operator` has a service proxy.
WPARs get no `/etc/resolv.conf`.

## Images

The `pause` image of Kubernetes has no variant for AIX. By default containerd makes
a sandbox image of its own, `localhost/aix-pause:1`, which runs the `sleep` of the
node. It is made again if it is missing. Another image can be set as `sandbox` in
`plugins.'io.containerd.cri.v1.images'.pinned_images`.

Registries are configured in `/etc/containerd/certs.d` (see [hosts.md](hosts.md)),
without a setting in `config.toml`.

The snapshots are in `/var/lib/containerd`. `/var` of a new AIX is too small for
them, so make a file system for that directory or increase `/var`.

## What is refused

The shim and the CRI plugin refuse what they cannot provide, rather than run a
container with less isolation or other settings than requested. The error names
the setting.

| Setting | WPAR mode | Host mode |
|---|---|---|
| `hostPID`, `hostIPC` | refused | shared in any case |
| A hostname other than the node's | supported | refused |
| CPU and memory limits, pids limit | supported | refused |
| Read-only root file system | refused | supported |
| Running as root | supported | with `privileged = true` only |
| `privileged: true` | refused | with `privileged = true` only |
| Dropping capabilities | not for uid 0 | not for uid 0 |
| Adding capabilities | refused | refused |
| `allowPrivilegeEscalation: false` | supported (`nosuid` on all file systems) | supported |
| Terminals (`tty`, `exec -t`) | refused | refused |
| Port forwarding | refused | supported |

Refused in both modes: ulimits, cpusets, huge pages, sysctls, user namespaces,
Localhost seccomp and AppArmor profiles, mount propagation, recursive read-only
and ID-mapped mounts, the mount option `noexec` (AIX has none), mounts other than
bind mounts, mounts over `/`, `/dev` or below `/usr`, `/opt` and `/proc`, OCI
hooks, checkpoints, pausing, and changing the limits of a running container.

Without effect in both modes: SELinux labels, the RuntimeDefault profiles of
seccomp and AppArmor, `procMount` with its masked paths, the OOM score, and, in
host mode, CPU requests.

## Limits of a WPAR

Every system WPAR runs some processes of AIX besides the container (`init`,
`srcmstr`, `syslogd` and others), and its limits cover them too. So the shim adds
256 MiB to the memory limit and 40 to the pids limit, which the container can use
if the system processes do not. The memory limit is one of virtual memory: when it
is reached, allocations fail, and no process is killed.

A CPU limit becomes a whole percentage of the node's logical CPUs, rounded up. CPU
requests become WLM shares.

Statistics cover all processes of a container, in a WPAR those of AIX too.
Processes that start and end between two samples are not counted.

## The WPAR template

`mkwpar` takes minutes to populate a WPAR. Build a template once, as root, and the
shim copies that instead:

```console
# contrib/aix/build-wpar-template.sh -p rootvg:4G
```

`-p` creates the file system `/wpool` for the copies. It has no log, which makes
copying much faster. After a crash of the node AIX does not mount it, and the shim
repairs it when it is needed next. Each container takes the size of the template
there, about 40 MB, and what it writes.

The shim refuses a template from another level of AIX, so build it again after an
update. Without a template the shim uses `mkwpar`. For Kubernetes that is too slow:
the kubelet gives up after two minutes (`runtimeRequestTimeout`).

The shim adds the file systems of a WPAR to `/etc/filesystems` and removes them
with it. AIX has no lock for that file, so do not edit it by hand while containers
start.

## When something dies

- containerd can be restarted. Containers keep running, and their output waits.
- When a shim dies, containerd has it cleaned up: the processes or the WPAR are
  stopped and the mounts undone. The data in volumes stays.
- After a reboot, containerd removes what is left of the former containers.

## Building

```console
$ export GOOS=aix GOARCH=ppc64 CGO_ENABLED=0
$ for c in containerd containerd-shim-wpar-v1 ctr; do go build -o bin/$c ./cmd/$c; done
```

Put all three in one directory. containerd finds the shim in its own directory or in
`PATH`.
