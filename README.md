# GLIMPS Malware Host Connector

[![Build Status](https://github.com/glimps-re/host-connector/actions/workflows/go.yml/badge.svg)](https://github.com/glimps-re/host-connector/actions/workflows/go.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/glimps-re/host-connector)](https://goreportcard.com/report/github.com/glimps-re/host-connector)
[![GoDoc](https://pkg.go.dev/badge/github.com/glimps-re/host-connector?status.svg)](https://pkg.go.dev/github.com/glimps-re/host-connector?tab=doc)
[![Release](https://github.com/glimps-re/host-connector/actions/workflows/release.yml/badge.svg)](https://github.com/glimps-re/host-connector/actions/workflows/release.yml)

A security agent tool to scan files and folders for malware using GLIMPS Malware Detect on Windows and GNU/Linux host systems.

## Features

- **File and folder scanning**: Scan individual files or entire directory structures
- **Real-time monitoring**: Watch directories for changes and automatically scan new/modified files
- **Archive extraction**: Extract and scan content from various archive formats
- **Quarantine management**: Automatically quarantine malicious files with encryption
- **Multiple actions**: Configurable actions when malware is detected (quarantine, delete, move, log)
- **Plugin system**: Extensible architecture with built-in plugins for specialized processing (**ONLY FOR GNU/Linux**)

## Architecture

GMHost is built on a modular plugin architecture that enables extensible file processing capabilities:

**Processing Flow**:
1. **File Detection**: Files are discovered through scan or monitoring commands
2. **Plugin Pipeline**: Files pass through registered plugins in sequence
3. **Analysis**: Clean files are sent to GLIMPS Malware Detect for analysis
4. **Action Processing**: Results trigger configured actions (quarantine, delete, move, etc.)
5. **Reporting**: Session and report plugins generate consolidated output

**Plugin Integration Points**:
- **OnStartScanFile**: Intercept files before analysis (filtering, preprocessing)
- **OnScanFile**: Replace GLIMPS Malware analysis
- **WithWaitForOptions**: Modify submission options before analysis
- **OnFileScanned**: Process analysis results (logging, custom actions)
- **OnReport**: Handle generated reports (consolidation, forwarding)
- **ExtractFile**: Custom archive extraction logic
- **GenerateReport**: Custom report generation and formatting

## Usage

```bash
GLIMPS Malware Host connector is a tool to scan files with GLIMPS Malware Detect

Usage:
  GMHost [flags]
  GMHost [command]

Available Commands:
  agent       Start monitoring location with GLIMPS Malware host under Connector manager control
 Global config will not be used.
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  monitoring  Start monitoring location with GLIMPS Malware host
  quarantine  Handle GLIMPS Malware host quarantined files
  scan        Scan folders

Flags:
      --config string                       config file (default "/etc/gmhost/config.yml")
  -d, --debug                               print debug strings
      --extract                             Enable archive extraction (archives are unpacked and contents scanned)
      --extract-min-size string             Minimum file size to attempt extraction (e.g., '8KB') (default "8KB")
      --extract-workers int                 Number of concurrent workers for archive extraction (default 2)
      --follow-symlinks                     Analyze symbolic links to files; a link to a folder found while walking is never entered (if disabled, all links are skipped)
      --gmalware-syndetect                  Use syndetect API to analyze files
      --gmalware-token string               GLIMPS Malware Detect token
      --gmalware-url string                 GLIMPS Malware Detect url (E.g https://gmalware.ggp.glimps.re)
  -h, --help                                help for GMHost
      --insecure                            do not check certificates
      --max-file-size string                Maximum file size to scan directly (e.g., '100MB') (default "100MiB")
      --move-destination string             Target directory for moving clean files (preserves subdirectory structure)
      --move-source string                  Source directory filter (only clean files within this path are moved to destination)
      --print-location string               File path for scan reports (leave empty to print to stdout)
      --quarantine string                   Directory path where quarantined files are stored (default "/var/lib/gmhost/quarantine")
      --quarantine-registry string          Path to the database that store quarantined and restored file entry (leave empty for in-memory store, lost on restart)
      --recursive-extract-max-depth int     Maximum depth for recursive archive extraction (default 10)
      --recursive-extract-max-files int     Maximum total number of files for recursive archive extraction (default 10000)
      --recursive-extract-max-size string   Maximum total size for recursive archive extraction (default "5GB")
      --shutdown-timeout duration           Time allowed to stop on SIGTERM or SIGINT (at least 2s) (default 30s)
      --timeout duration                    Time allowed to analyze each file (default 5m0s)
  -v, --verbose                             Report all scanned files, including clean files (not just malware detections)
      --workers int                         Number of concurrent workers for file analysis (default 4)

Use "GMHost [command] --help" for more information about a command.
```

## Commands

### Scan

Scan files or directories for malware.

```bash
GMHost scan [flags] [path...]

Scan-specific Flags:
      --gui    enable graphical user interface showing scan progress (Windows only)
```

**Examples:**
```bash
# Scan a single file
GMHost scan /path/to/file.exe

# Scan a directory
GMHost scan /path/to/directory

# Scan with GUI (Windows)
GMHost scan --gui C:\Users\Username\Downloads
```

### Monitoring

Start real-time monitoring of directories for file changes.

```bash
Start monitoring location with GLIMPS Malware host

Usage:
  GMHost monitoring [flags] [path...]

Flags:
  -h, --help                   help for monitoring
      --mod-delay duration     Wait time after file modification before scanning (e.g., '30s', prevents scanning incomplete writes) (default 30s)
      --pre-scan               Immediately scan all existing files in monitored paths when monitoring starts
      --disable-fs-watcher     Do not watch filesystem events, only pre-scan and periodic rescan (requires --scan-period)
      --scan-period duration   If set, enable periodic rescan. Time interval between periodic re-scans (e.g., '1h', '30m') (default 0s - disabled)
```

**Examples:**
```bash
# Monitor a directory with pre-scan
GMHost monitoring --pre-scan /home/user/Downloads

# Monitor with periodic re-scanning
GMHost monitoring --scan-period 1h /path/to/watch
```

### Quarantine

Manage quarantined files.

```bash
Handle GLIMPS Malware host quarantined files

Usage:
  GMHost quarantine [command]

Available Commands:
  list        List GLIMPS Malware host quarantined files
  restore     Restore quarantined files
```

**Examples:**
```bash
# List quarantined files
GMHost quarantine list

# Restore a specific file by ID
GMHost quarantine restore d86b21405852d8642ca41afae9dcf0f532e2d67973b0648b0af7c26933f1becb
```

### Agent

Start monitoring location with GLIMPS Malware Host under Connector Manager control.
The configuration is pushed by the Connector Manager and replaces the local one.

```bash
GMHost agent [flags]

Flags:
  -h, --help                      help for agent
      --console-api-key string    Connector Manager API key
      --console-insecure          if set, skip certificate check
      --console-url string        Connector Manager URL
```

**Examples**
```bash
GMHost agent --console-url="http://localhost:8080" --console-api-key=apikey
```

## Configuration

The default configuration file is located at:
- **Linux**: `~/.config/gmhost/config.yml` if it exists, otherwise `/etc/gmhost/config.yml`
- **Windows**: `%APPDATA%\gmhost\config.yml`

The file is read strictly: invalid YAML, a mistyped value or an unknown key makes the connector refuse to start, with an error naming the file and the key. A missing file is accepted: defaults and flags apply.

In agent mode, a configuration pushed by the console is validated before it is applied. If it is refused, the connector keeps the previous one, keeps processing files and raises the console error `host-config-rejected` until a valid configuration is received. After a restart the connector does not start with a rejected configuration: fix it in the console. Keys unknown to this version are ignored and listed in the console error `host-config-unknown-keys`.

### Example Configuration

Every key, with its default value (except `paths`, the GMalware URL and token, and the path examples):

```yaml
# Analysis
gmalware_api_url: https://gmalware.ggp.glimps.re
gmalware_api_token: 00000000-00000000-00000000-00000000-00000000
gmalware_expert_url: ""
gmalware_timeout: 5m
gmalware_user_tags: []
gmalware_no_cert_check: false
gmalware_syndetect: false
gmalware_bypass_cache: false

# Global
paths:
  - /home/user/Downloads
workers: 4
max_file_size: 100MiB
follow_symlinks: false
work_dir: ""                     # system temporary directory
shutdown_timeout: 30s
plugins_config: ""               # e.g. /etc/gmhost/plugins.yml
debug: false

# Archive extraction
extract: false
extract_workers: 2
extract_min_size: 8KB
recursive_extract_max_depth: 10
recursive_extract_max_size: 5GB
recursive_extract_max_files: 10000

# Files that cannot be fully analyzed
unanalyzable_policy:
  too_big: error
  encrypted: error
  empty: pass
  analysis_error: error
  extract_error: error

# Path rules
filepath_filter:
  forbidden_paths: []
  skipped_paths: []

actions:
  delete: true
  quarantine: true
  move: false
  print: true
  log: true

monitoring:
  prescan: false
  period: 0s
  modification_delay: 30s
  disable_fs_watcher: false
  max_tracked_memory: 256MiB
  max_tracked_dir_percent: 25
  reanalyze_period: 0s           # never
  state_db: ""                   # memory only

quarantine:
  location: /var/lib/gmhost/quarantine
  password: infected
  registry: ""                   # in memory
  format: tar

move:
  source: ""
  destination: ""
  mode: copy
  min_throughput: 10MiB

print:
  location: ""                   # stdout
  verbose: false

# Connector Manager (agent command)
console:
  url: ""
  api-key: ""
  insecure: false
```

Sizes accept units such as `8KB`, `100MiB` or `5GB`. Durations use Go syntax (`30s`, `5m`, `1h`).

### Configuration Options

#### GLIMPS Malware Detect

- **`gmalware_api_url`** (required, flag `--gmalware-url`, env `GMALWARE_URL`): URL of the GLIMPS Malware API. At every start and configuration the service must answer `GET /api/lite/v2/status` (`GET /api/v1/status` with syndetect) with HTTP 200. With go-gdetect v1.6.6, a `404` on that endpoint makes the configuration hang and blocks submissions.
- **`gmalware_api_token`** (required, flag `--gmalware-token`, env `GMALWARE_TOKEN`): API token.
- **`gmalware_expert_url`**: URL of the GLIMPS Malware expert interface (optional).
- **`gmalware_timeout`** (default `5m`, flag `--timeout`): Time allowed to analyze each file.
- **`gmalware_user_tags`**: Tags added to every submission.
- **`gmalware_no_cert_check`** (default `false`, flag `--insecure`): Skip TLS certificate verification.
- **`gmalware_syndetect`** (default `false`, flag `--gmalware-syndetect`): Use the syndetect API.
- **`gmalware_bypass_cache`** (default `false`): Ask GMalware to analyze again instead of answering from its cache.

A file is submitted under its host path. A member of an archive is submitted as `<archive path>/<member path>`.

#### Global Settings

- **`paths`** (required, at least 1): Directories or files to monitor and scan. On the command line, they are given as arguments. A path that is itself a symbolic link or a Windows junction (valid or broken) is refused at start-up and when a configuration is received (`the watched path is a symbolic link, configure the folder it points to`): give the folder it points to. A watched path that another account can redirect is refused the same way (`a folder on the path can be redirected by another account: …`, followed by the `chmod go-w` or `chown root` command that fixes it): see [Watched folder permissions](#watched-folder-permissions). A watched path swapped for a link while the connector runs is refused whatever `follow_symlinks` says: a file reached through it is left in place with a warning (`file … refused, left in place`) and retried later, never read, moved, deleted or restored into (atomically on Linux; on other systems the check and the open are two steps). The rescan and the folder walks skip such a path with a `WARN` log `link to a folder ignored`; a swap during a walk can still make it list the entries of the link's target, which are dropped once the swap is seen and never opened. The folders above the watched path are checked at start-up, when a configuration is received and when a removed watched folder is back, not at each walk: once accepted, only root or the connector account can change them. If a watched folder is removed or renamed while the connector runs, an `ERROR` log `watcher error: watched folder removed: <path>` is written to the process log and to the console log; the connector stays available. The path is then checked every 10 seconds: as soon as it is a folder again (a symbolic link is not accepted), it is watched again, the files already in it are processed, and a `WARN` log `watched folder is back: <path> is watched again` is written. A folder back that cannot be watched (a sub-folder that cannot be read) is told once by a `WARN` log `watched folder is back but cannot be watched: …` and checked again. The removal is logged once each time the folder goes away. On Windows only a removal is reported, not a rename of the watched folder. The periodic rescan, when active, still reports the missing folder.
- **`workers`** (default `4`, flag `--workers`): Number of files analyzed concurrently.
- **`max_file_size`** (default `100MiB`, flag `--max-file-size`): Largest file submitted to GMalware. A larger file is extracted if it is an archive and `extract` is on, at any level: a nested archive over `max_file_size` is opened as long as its members fit the extraction budget. Otherwise it follows `unanalyzable_policy.too_big`.
- **`follow_symlinks`** (default `false`, flag `--follow-symlinks`): Analyze a symbolic link to a file. A link to a folder found while walking a folder is never entered, by the monitor or by `scan` (monitor the target folder instead); `scan` does walk a link to a folder given as its argument, and a watched path that is itself a link or junction is refused, even when this option is on (see `paths`). When off, links are skipped, and a file whose path crosses a link is left in place with a warning. Turning it on disables this protection, and a warning is logged when move, delete or quarantine is active.
- **`work_dir`** (default: system temporary directory, `TMPDIR` honored): Base of the private working directory used for extractions and plugin files. A `gmhost-<random>` sub-directory is created there and removed at stop. The session plugin keeps the pending reports of its sessions in `<work_dir>/.gmhost-sessions`, kept between runs: size it like the spools (see [Session Plugin](#session-plugin)). The connector refuses to start if it is a monitored path or lies under one. Use a local disk: `tmpfs` uses RAM, and locks are unreliable on network file systems. See the known risk under [`recursive_extract_max_size`](#extraction-settings) for the writes of dropped members. With the extract plugin, a stream-optimized VMDK is first converted into a disk image there (up to `recursive_extract_max_size` of data) and then extracted (up to the same budget): allow `work_dir` at least 2 × `recursive_extract_max_size` per extraction worker for such disks. `work_dir` must support sparse files: a converted disk is written at its virtual size (up to 2 TiB).
- **`shutdown_timeout`** (default `30s`, at least `2s`, flag `--shutdown-timeout`, local only: not managed by the console): Time allowed to stop on `SIGTERM`/`SIGINT`. Files being processed may finish during part of this time, then they are cut and left in place. The next process does not remember the files cut or still waiting: they are analyzed again at the next start with `prescan`, at the first rescan with a `period`, otherwise only when they are written to again. With `state_db`, `prescan` analyzes again only the files not recorded as analyzed (or changed since), so it is the cheap way to resume them. Without `prescan` or `period`, their number is logged at `WARN` when the process stops. A cut never counts as a failed attempt. Set it below the orchestrator's stop delay (`docker stop -t`, systemd `TimeoutStopSec`). A second signal stops at once. The exit code is `1` if the delay was exceeded. The same delay, counted from the order, bounds a console reconfiguration and the console Stop action: files still being processed after half of it, or 30 s before its end when that is later, are cut and left in place, and the plugins are closed within the rest plus a grace of about 1 s. A reconfiguration that is applied is therefore answered within `shutdown_timeout`, about 1 s and the time to apply the new configuration; one that fails and puts the previous configuration back can take longer. The files a console reconfiguration or Stop cut, or left waiting, are analyzed again by the monitor of the new configuration (after a Stop, at the next Start), even without `prescan` or `period`; a cut never counts as a failed attempt. They are kept within about 4 MiB of memory: the files beyond are logged at `WARN` and analyzed again only when they change or a rescan finds them. A console reconfiguration or Stop keeps watching the monitored paths while it waits: files written meanwhile are analyzed by the next configuration, even without `prescan` or `period` (up to 4 MiB of paths; past that, a `WARN` says so and those files wait for a rescan or a change). After a console Stop, files written until the next Start are analyzed only with `prescan` or `period`. A `shutdown_timeout` sent by the console is ignored.
- **`plugins_config`**: Path to the plugins configuration file (GNU/Linux only, see [Plugin System](#plugin-system)).
- **`debug`** (default `false`, flag `-d`): Enable debug logging.

On Linux, `/proc` must be available: the connector refuses to start without it.

#### Watched folder permissions

Whoever can rename a folder above a watched path can put a link in its place and send the connector, often root, to read, move, delete and restore files elsewhere (`/srv`, `/etc`). A watched path is therefore accepted only when:
- the links on the way to its parent folder are system links (owned by root, in a folder owned by root that neither its group nor others can write, such as `/var -> /private/var` on macOS);
- every folder above its parent, and every folder the path goes through before a system link (`/srv/share` for `/srv/share/cur/lnk/in`), belongs to root or to the connector account and is writable by neither its group nor others, except a root folder with the sticky bit (`/tmp`);
- when its parent sits in a sticky folder (`/tmp/alice`), that parent belongs to root or to the connector account.

The watched path itself and its parent may be writable by depositors.

| Watched path | Result |
|---|---|
| `/srv/share/in`, with `/srv/share` writable by its group | accepted: only the parent is shared |
| `/home/user/Downloads` | accepted: `/home` belongs to root |
| `/tmp/samples` | accepted: the parent is `/tmp` |
| `/srv/share/dept/in`, with `/srv/share` writable by its group | refused: `/srv/share` is above the parent |
| `/tmp/alice/in`, with `/tmp/alice` owned by alice | refused: alice can rename `/tmp/alice` |
| `/home/user/Documents/inbox` | refused: `user` can rename `Documents` |

To fix a refusal, either watch a folder placed directly in the shared folder (`/srv/share/dept` rather than `/srv/share/dept/in`), or remove the write access of the group and others on the folders above (`chmod go-w /srv/share`), or give them to root (`chown root /tmp/alice`). The error names the folder and the command. Folders created under a umask of `002` are writable by their group and are refused above the parent. On macOS extended ACLs are not read: the folders above a watched path must not grant `add_subdirectory` or `delete_child` to other accounts. On Windows only links and junctions are checked: the folders above a watched path must be writable by administrators only, and any reparse point on the way (a OneDrive folder included) is refused as a link.

#### Extraction Settings

- **`extract`** (default `false`, flag `--extract`): Extract archives and analyze their members (see [Archive Extraction](#archive-extraction)).
- **`extract_workers`** (default `2`, flag `--extract-workers`): Number of archives extracted concurrently. Keep it well below `workers` (1:10 to 1:20).
- **`extract_min_size`** (default `8KB`, flag `--extract-min-size`): Files at or below this size are analyzed whole instead of being extracted. Archives of a known format are extracted whatever their size.
- **`recursive_extract_max_depth`** (default `10`): Maximum nesting level. Deeper archives are not opened and follow `unanalyzable_policy.too_big`.
- **`recursive_extract_max_size`** (default `5GB`): Maximum total size extracted from one top-level file, across all levels. A member that is not an archive can be written to `work_dir` up to what is left of this budget before it is refused as too big for GMalware: size `work_dir` for `extract_workers` × `recursive_extract_max_size`.
- **`recursive_extract_max_files`** (default `10000`): Maximum number of files extracted from one top-level file, across all levels.

A member is bounded only by what is left of `recursive_extract_max_size`; `max_file_size` does not limit extraction. Members left out by these limits, or non-archive members larger than `max_file_size` (not submitted), follow `unanalyzable_policy.too_big`.

With the extract plugin, the size a compressed stream (gzip, xz, lzma, lzma86, compressed SWF, SZDD, bzip2, zstd, Z, PPMd), alone or in a split volume (`.001`), announces in its header is not believed for the extraction limits: the stream is decompressed and its real size is measured against what is left of `recursive_extract_max_size`. A stream really over it is stopped at that budget and left out as `extract-limit`, which follows `unanalyzable_policy.too_big`: with `too_big: pass` it is delivered unanalyzed. A stream whose announced size is false and whose real size fits the budget is damaged (`extract_error`). The announced size, up to the budget, still counts for the zip bomb rule: a stream announcing more than the budget with a ratio over 100 is refused as a bomb (damaged) without being decompressed when the budget left exceeds 3 GB.

With the extract plugin, the size every member of an archive announces, capped at what is left of `recursive_extract_max_size`, counts for the zip bomb rule: an archive whose members announce, each capped at the budget left, more than 3 GB at a ratio over 100 is refused as a bomb (damaged, nothing written), an honest one with a very large member included. A member of an archive of several members (zip, 7z, rar, tar…) that announces more than the budget left, alone or with the members before it, is otherwise left out unread as `extract-limit` (`too_big`). Known risk: that size is the archive's own claim, so under `too_big: pass` and `encrypted: pass` a forged declared member size can skip analysis when the budget left is 3 GB or less, or when the archive is padded to more than 1/100 of what it announces.

Known risk: the bytes written for a member that is extracted and then dropped because it really exceeds the limit (a compressed stream measured past what is left of `recursive_extract_max_size`, for example) do not count against the archive's budget, only the size of the files delivered counts. An archive that holds N such members can cost about N times the budget left in disk writes (and in RAM when `work_dir` is on `tmpfs`) before it is finished; the dropped bytes are removed as soon as the member is dropped. Lowering `recursive_extract_max_size` lowers that cost; otherwise size `work_dir` and its disk for that multiple.

#### Unanalyzable Policy

`unanalyzable_policy` decides what happens to a file that cannot be fully analyzed. `error` leaves the file in place (in INPUT) and reports it. `pass` delivers it, marked with the reason in the reports. `mitigate` treats it as malware (quarantined or deleted).

- **`too_big`** (`error` | `pass` | `mitigate`, default `error`): Files larger than `max_file_size` that are not extracted (an archive is), and archive members left out by the extraction limits.
- **`encrypted`** (`error` | `pass` | `mitigate`, default `error`): Archives protected by an unknown password. This also covers damaged archives that may hide encrypted content.
- **`empty`** (`pass` | `skip` | `mitigate`, default `pass`): Files of size 0. `pass` delivers a new empty file, `skip` leaves the file in place with a warning. `pass` is refused with `move.mode: rename`. If the key is absent with `rename`, `skip` is used.
- **`analysis_error`** (`error` | `pass` | `mitigate`, default `error`): Files GMalware failed to analyze. A file with a detection is always malware, whatever this value.
- **`extract_error`** (`error` | `as_file`, default `error`): Archives the extractor finds damaged or inconsistent. An archive it cannot open at all counts only above `max_file_size`; up to it, the archive is analyzed whole. `error` leaves them in place and does not retry until they change. `as_file` analyzes the archive as a plain file, but only when the extractor proved it holds no encrypted content. Otherwise the archive follows `encrypted`. A console warning `extract-error-as-file` is raised while `as_file` is set.

**Risk of `pass`:** a depositor can often make an analysis fail or an archive unreadable on purpose. `pass` then lets unverified files through. Prefer `error` or `mitigate`.

Files that reach the output without a full analysis are listed in the log, in the `print` output and in the reports (`not-analyzed-reason`).

#### Path Rules

`filepath_filter` applies Go regular expressions (RE2, unanchored unless anchored) to the path of every file, and to `<archive path>/<member path>` for archive members. The rules run before analysis and before the plugins.

- **`forbidden_paths`**: Matching files are treated as malware. A forbidden path always wins over a skipped one.
- **`skipped_paths`**: Matching files are delivered without analysis, marked `skipped-path`. A skipped archive is not extracted. Forbidden types and forbidden paths still apply to it.

Limits, which refuse the configuration if exceeded:
- 256 patterns per list, 1024 bytes per pattern and 32 KiB in all
- no empty pattern, no pattern in both lists, and no pattern that matches the empty string
- counted repeats of at most 100
- an estimated 512 instructions per pattern and 4096 in all (about 125 three-letter alternatives fit in one pattern)

A path longer than 4096 bytes is never skipped. When `forbidden_paths` is set, such a file stays in INPUT with an error.

**Risk of `skipped_paths`:** depositors choose their file, folder and member names. Anchor patterns on folders depositors cannot create (`^/srv/in/trusted/`), never on a bare name or extension. To catch hidden trailing characters, write extension rules as `\.exe[^/]*$`. `(?i)` makes a pattern case-insensitive.

```yaml
filepath_filter:
  forbidden_paths:
    - '\.exe[^/]*$'
  skipped_paths:
    - '^/srv/in/trusted/'
```

#### Actions

What happens after a file is analyzed:
- **`delete`** (default `true`): Delete malicious files (after quarantine if enabled).
- **`quarantine`** (default `true`): Store malicious files encrypted in the quarantine directory.
- **`move`** (default `false`): Move clean files from `move.source` to `move.destination`.
- **`print`** (default `true`): Print scan results (see `print`).
- **`log`** (default `true`): Log detections in the connector logs.

#### Monitoring

- **`prescan`** (default `false`, flag `--pre-scan`): Scan existing files when monitoring starts.
- **`period`** (default `0s`: disabled, flag `--scan-period`): Interval between periodic rescans. Temporary failures (network, timeout, disk full) are retried with growing delays. Without a period, a failed file is only retried when it is written to again.
- **`modification_delay`** (default `30s`, flag `--mod-delay`): A file is analyzed only once it has stayed unchanged for this delay. This prevents analyzing incomplete writes. A file whose change time (ctime) is already older than `modification_delay` + 1 minute is submitted at once, e.g. after a restart, a rescan or an eviction from the table; a freshly copied file waits as before. Where the system gives no change time (Windows, macOS) the delay always applies. A value under `1s` logs a warning. A console configuration without the key gives `0`.
- **`disable_fs_watcher`** (default `false`, flag `--disable-fs-watcher`): Do not watch file system events, and rely on pre-scan and periodic rescan. Requires `period`. Meant for network file systems (e.g. CephFS).
- **`max_tracked_memory`** (default `256MiB`, at least `1MiB`): Memory bound of the table of tracked files: files waiting for their `modification_delay`, being analyzed, and already analyzed (kept so that they are not analyzed again while they stay in INPUT, e.g. without `move`). When it is full, the user folder that holds the most entries yields first, its already analyzed files before its waiting ones; an analyzed file evicted this way is analyzed again when a rescan finds it. Files refused this way are picked up again at the next rescan, so set a `period` if the table can overflow. When user folders hold more files than the table, each folder rotates through its own files within its share of the table (counted in entries): the rescan resumes, for each folder, where the previous one was refused. Every file of a folder is analyzed in turn, after at most `⌈files of the folder / its share⌉ + 1` cycles (`modification_delay` + `period` each); with one folder, or folders of equal size, `⌈files / table capacity⌉ + 1` cycles. A file added late in the walk order of a large folder can therefore wait several cycles when there is no file system event. The rotation takes at most 1/16 of `max_tracked_memory` on top of it, about 1.2 to 1.7 KiB per folder in rotation depending on the length of its name (about 10 000 to 14 000 folders at the default, 40 to 55 at `1MiB`). Beyond that, the other folders rotate without priority: the files at the end of their walk order can wait much longer, and the `host-monitor-pressure` event says that files were refused or evicted while no rotation slot was left; raise `max_tracked_memory`. The rotation keeps the first 512 bytes of a path below its folder: files whose paths share those 512 bytes rotate without priority among themselves, and are reported by the same event. Known risk: a user who can create many folders under an owner root (the `depth` of the session plugin, or the first level of a watched path) can exhaust these slots and delay the analysis of the files of other users; files are never released unanalyzed. The `host-monitor-table-full` error event (and console message) is raised when a file is refused, or an analyzed file evicted, while analyzed files hold more than half of the table; it is resolved at the first report (rescan, or one minute later without `period`) with no such refusal or eviction. While it holds, it is sent again at every report, and since the message carries numbers the console gets a new error at each rescan (or each minute without `period`), like `host-monitor-pressure`. Its message depends on `actions.move`: with `move`, it says that processed files left in INPUT fill the table (with their number), that they are analyzed again when the table evicts them, and that they must be removed from INPUT; without `move`, it says that the table is too small for the files monitored, and advises a size: after a rescan, about `⌈files found by the walk × average cost of a tracked file × 1.25⌉` in MiB, never less than the current value plus 1 MiB. With file system events only (no `period`), or when the table already holds as many files as the walk found, the message gives no number: increase `max_tracked_memory`. The `host-monitor-stalled` error event is raised when files wait for analysis and none was handed to it for `max(3 × modification_delay, 1 minute)` although files were refused, or waiting files evicted, since the last submission (a big file copied for minutes, whose deadline keeps moving, raises nothing). It is checked once a minute (the alert arrives up to one minute after that window) and sent once: its message says either that the analysis does not take files (the earliest deadline is past: check the workers and the detect service), or that files are evicted before their `modification_delay` (increase `max_tracked_memory`). It is resolved ("files are handed to analysis again") when a file is handed to the analysis, when no file waits any more, or when the monitor stops (shutdown or reconfiguration). It is not raised while the analysis is paused (API key refused by the console, see [Console](#console)); its window starts again at the resume.
- **`max_tracked_dir_percent`** (default `25`, 0–100): Share of the table above which a user folder yields first when the table is full.
- **`reanalyze_period`** (default `0s`: never, flag `--reanalyze-period`): A file left in the monitored paths is analyzed again, even if it did not change, once its last analysis is older than this period (e.g. `168h`, to apply new detection signatures). Checked at rescans: it requires `period` and must not be shorter, otherwise the configuration is refused. Each file comes due between 80% and 100% of the period (spread by path), so that a mass ingestion is not analyzed again in a single rescan. A file given up after 8 failures is tried again too. A value above `87600h` (10 years) is treated as `87600h`. It works with or without `state_db`; without it, a file evicted from the table is analyzed again anyway.
- **`state_db`** (default empty: memory only, flag `--monitor-state`, Linux only): Database file (SQLite) where the monitor remembers the files already analyzed and the failures waiting for a retry, so that a file left in the monitored paths is not analyzed again after a restart, or when the table evicts it. With it, analyzed files no longer fill `max_tracked_memory`: the table evicts them first, at the cost of a read of the database when a rescan finds them again. A file is recognised by its inode, size, modification and change times (ctime): any change of its content is analyzed again. A file given up after 8 failures is not recorded: it is tried again after a restart.
  - Location: an absolute path on a local disk, outside the monitored paths, `move.destination`, the quarantine directory, `print.location`, `quarantine.registry` and the private `gmhost-*` folders of `work_dir` (the `work_dir` base itself is accepted), and not under `/tmp` or another shared folder: another account can create the folder of the database there before the connector does. Its folder is created (`0750`) when missing, but not the folders above it. Every folder from `/` to the file must belong to root or to the connector user and must not be writable by its group or by others (a root folder with the sticky bit, like `/tmp`, is accepted above the folder of the file, never as that folder: move the database to a folder private to the connector user); no folder may be a symbolic link. The file is created `0600` and must stay a regular file of the connector user without rights for the group or others. Whoever can write the database can make a file look analyzed. With a umask of `002`, create the folder by hand with `install -d -m 0750`.
  - Refused at start or at configuration (the connector stays stopped, as for any invalid configuration): a location breaking these rules, a database used by another process (another connector), a file that is not a monitor state database (left untouched), or one written by a newer version (remove it to go back to an older version).
  - Any change of the configuration managed by the console (secrets excepted), of the plugins file (its rules, secrets included), of a plugin binary (size or modification time), or of the connector version, clears it: every file is analyzed again, as without it. A restart with the same configuration analyzes nothing again.
  - Size: at most 16 × `max_tracked_memory` (4 GiB at the default) plus 64 MiB of write-ahead log. When the cap is reached, records are dropped in key order and those files are analyzed again; `host-monitor-pressure` says so, as it says when analyzed files could not be recorded (write queue full, write error). Lowering the cap does not shrink an existing file. Records of files that left the monitored paths are removed at the end of each rescan, 8 192 records per rescan.
  - RAM: about 11 to 14 MiB measured on top of `max_tracked_memory` (SQLite page cache of 4 MiB, about twice that once allocated, and a write queue of at most 1 024 operations), outside the Go heap for the SQLite part.
  - A database found corrupt at its opening is renamed `<state_db>.corrupt` (replacing an earlier one) and replaced by an empty one; corrupt while it runs, it answers "unknown" (files are analyzed again, never skipped) and is renamed when it is closed. Both raise the `host-monitor-state-error` error event; restart the connector or apply the configuration again to recreate the database. It is resolved when the monitor stops or when the next configuration, or the same one applied again, opens and binds the database without finding it corrupt.
  - Files under a folder the rescan cannot read, or under a watched path that disappeared (unmounted share), keep their records: they are recognised when they are back. Limit: a share unmounted while its mount point stays an empty, readable folder looks emptied, its records are removed and every file is analyzed again when it is mounted back. Watch a subfolder of the share rather than its mount point: an unmount then makes the watched path disappear, and its records are kept.
  - Network file systems: keep the database on a local disk, SQLite locks are not reliable over NFS or CephFS. On a monitored path mounted over CIFS/SMB, the change time comes from the server and can be set by a client: someone who can write there can replace a file analyzed before while restoring its size, modification and change times, and it is taken for already analyzed. FUSE file systems and CephFS have not been checked. This risk is the operator's; leave `state_db` empty for such paths.
  - Ignored on Windows and macOS (a warning is logged): without an inode and a change time, size and modification time are not enough to recognise a file.

#### Quarantine

- **`location`** (default `/var/lib/gmhost/quarantine` on Linux, `%APPDATA%\gmhost\quarantine` on Windows, flag `--quarantine`): Directory of quarantined files (`<sha256>.lock`). It is created with mode `0700` if missing. It must belong to the connector account (or root), must not be writable by group or others, and must not overlap a monitored path, `move.destination` or the work directory. Otherwise the configuration is refused. Avoid `/tmp`, which may be cleaned automatically.
- **`password`** (default `infected`): Password used to encrypt quarantined files. It is needed to restore them.
- **`registry`** (default: in memory, lost on restart, flag `--quarantine-registry`): Database of quarantined and restored files. A released file, seen again at the same path with the same content, is neither analyzed nor filtered (path rules, OnScanFile plugins, size limit; a released archive is neither listed nor extracted); the same content elsewhere is a new file.
- **`format`** (`tar` | `zip`, default `tar`): Container for new quarantined files. `zip` uses traditional PKWARE encryption and opens with Windows Explorer or 7-Zip. Existing files of both formats stay restorable. With `zip`, consider the password **public**, since ZipCrypto is easily broken: don't reuse it elsewhere. A warning is logged at each configuration.

#### Move

- **`source`** (flag `--move-source`): Only clean files under this directory are moved.
- **`destination`** (flag `--move-destination`): Target directory. The subdirectory structure is preserved. Its consumers may write in it, but it must not itself be a symbolic link or junction, and every folder above it, and every folder its path goes through before a system link, must be reached without any link but a system one (owned by root, in a folder only root can write) and, on Linux and macOS, belong to root or to the connector account and not be writable by its group or others (a root folder with the sticky bit, such as `/tmp`, is accepted). Otherwise the configuration is refused. On Windows only links and junctions are checked (ACLs are not read): the folders above the destination must be writable by administrators only. Below it, the connector never follows a link: a file whose destination folder is (or contains) a link stays in place with the error `the destination folder is a link: not moved`.
- **`mode`** (`copy` | `rename`, default `copy`): `copy` copies the analyzed content, checks its SHA256, then removes the source, so exactly what was analyzed is delivered. `rename` moves the file itself: it is cheaper, but a writer holding the file open can still change it. A console warning `host-move-rename` is raised while `rename` is set.
- **`min_throughput`** (default `10MiB`): Minimum copy speed per second in `copy` mode. A copy that takes longer than `size / min_throughput + 1 minute` is abandoned and retried.

#### Print

- **`location`** (default: stdout, flag `--print-location`): File the scan results are written to.
- **`verbose`** (default `false`, flag `-v`): Also report clean files.

#### Console

Connector Manager connection, used by the `agent` command:
- **`url`** (flag `--console-url`): Connector Manager URL.
- **`api-key`** (flag `--console-api-key`): Connector Manager API key.
- **`insecure`** (default `false`, flag `--console-insecure`): Skip TLS certificate verification.

While the console refuses the API key (key revoked or invalid, HTTP 401), the analysis is paused: files keep being detected but are no longer handed to analysis, they wait in their folder (nothing is delivered, moved or quarantined unanalyzed); analyses already started finish. The pause starts within about 30 s of the refusal. It ends at the first request the console accepts again, so about 75 s at most after the console accepts the key (the connector asks again every 60 s at most); a console outage after the revocation does not end it. The pause is logged at `ERROR` (`analysis paused: files are no longer handed to analysis and wait in their folder until it resumes`), again every 10 minutes while it lasts and while monitoring runs. Each refusal is also logged once at `WARN` (`the console refuses the API key (revoked or invalid), polling it again with backoff`). Once the pause ends, the waiting files are handed to analysis at the rate of the workers, with an `INFO` log, in the process log and in the console log (`analysis resumed: waiting files are handed to analysis again after a pause of <duration>`). The `host-monitor-stalled` event is not raised during a pause, and its window starts again at the resume.

## Archive Extraction

When `extract` is enabled, archives are unpacked and each member is analyzed. Archives inside archives are extracted too, within the [extraction limits](#extraction-settings).

**Supported formats:** ZIP, GZIP, TAR, BZIP2, RAR, 7Z, ISO, Brotli, LZ4, XZ, Zstandard, S2, Snappy, Zlib, LZW, plus the formats of the extract plugin (7-Zip). LZ4 is decompressed by the connector itself, with or without the extract plugin. Without the extract plugin, an archive whose format the built-in extractor does not know (CAB, CHM, XAR, OVA...) is handled as an archive the extractor cannot open (see below).

**Conditions to attempt extraction:**
- file size must be > `extract_min_size`, unless the file is an archive of a known format
- file's MIME type must be in the list below

Allowed types for extraction:
```go
"application/x-archive"              // .ar
"application/x-arj"                  // .arj
"application/vnd.ms-cab-compressed"  // .cab
"application/x-cpio"                 // .cpio
"application/x-iso9660-image"        // .iso
"application/x-qemu-disk"            // .qcow, .qcow2
"application/x-lha"                  // .lha
"application/x-lzh-compressed"       // .lzh
"application/vnd.rar"                // .rar
"application/x-virtualbox-vhd"       // .vhd, .vhdx
"application/x-7z-compressed"        // .7z
"application/x-xz"                   // .xz, .tar.xz
"application/x-bzip2"                // .bz2, .tar.bz2
"application/gzip"                   // .gz, .tar.gz, .tgz
"application/x-tar"                  // .tar
"application/x-lzma"                 // .lzma, .tar.lzma
"application/vnd.ms-htmlhelp"        // .chm
"application/x-ms-wim"               // .wim
"application/x-compress"             // .Z
"application/zip"                    // .zip
"application/x-rpm"                  // .rpm
"application/x-apple-diskimage"      // .dmg
"application/vnd.debian.binary-package" // .deb
"application/zstd"                   // .zst, .tar.zst
"application/x-xar"                  // .xar, .pkg
"application/vnd.squashfs"           // .squashfs, .snap, .appimage
"application/x-squashfs"             // .squashfs
"application/x-lz4"                  // .lz4, .tar.lz4

// default MIME type, kept in case identification failed, or for specific raw file formats like flat VMDK
"application/octet-stream"

// MIME types absent from default libmagic database
"application/x-vmdk"                 // .vmdk
"application/x-lzh"                  // .lzh
"application/x-lzh-archive"          // .lzh
"application/x-rar-compressed"       // .rar
"application/x-vhd"                  // .vhd, .vhdx
"application/x-virtualbox-vdi"       // .vdi
```
MIME type detection is done using https://github.com/gabriel-vasile/mimetype.
A DMG (`application/x-apple-diskimage`) is recognized by its UDIF trailer (the last 512 bytes), only when the detector types its first bytes `application/octet-stream` or `application/zlib`: any other type is kept, so a trailer never retypes an executable or a text. A bzip2-compressed DMG (UDBZ) is typed `application/x-bzip2` and is not recognized: 7-Zip opens it as bzip2 and finds data after its end, so it is handled as damaged (`extract_error`). VMDK files are not typed from their content and are only tried as `application/octet-stream` above `extract_min_size`. An LZ4 file (frame format) is recognized by the connector from the standard frame at its start (`application/x-lz4`, whatever else its first bytes look like) and decompressed by the connector into one member (`x.lz4` gives `x`, `x.tlz4` gives `x.tar`), above `extract_min_size` like an `application/octet-stream` file, and at any size as a member of an archive; it must be a run of standard frames that ends exactly at the end of the file, otherwise (skippable frame after a standard one, legacy frame after a standard one, trailing bytes, dictionary, bad checksum) it is handled as damaged (`extract_error`). An LZ4 file that starts with a skippable frame is not taken as LZ4: it is typed `application/zstd` (the skippable frames of zstd and LZ4 share their magic) and handled as a zstd archive, extracted whatever its size. One that starts with a legacy frame is not taken as LZ4 either: it follows the path of any other file. With the extract plugin, a stream-optimized VMDK (compressed grains, as written by qemu, VirtualBox or a VMware export) is recognized by its header and converted by the plugin into a fixed VHD in `work_dir`, then extracted by 7-Zip like any disk image: its members are the files of its file system. Its grain directory and its stream of grains must describe exactly the same grains (each grain where its table says, in increasing order, with no grain left out of either), with zero bytes wherever no data is expected; otherwise it is handled as damaged (`extract_error`). Decompressed grains, zero ones included, over what is left of `recursive_extract_max_size` leave the disk out as `extract-limit`. Its member names are not listed without extracting it.

**Important notes:**
- If any member is malicious, the whole archive is malicious. Members are never removed from an archive.
- Members are extracted to the work directory and cleaned up after analysis.
- An archive with a member that could not be analyzed stays in place, unless `unanalyzable_policy` decides otherwise.
- An archive the extractor cannot open at all (truncated before its index, corrupted start, a format it does not know or cannot extract, or random bytes with an archive extension) is analyzed whole as a plain file when it is not larger than `max_file_size`, and delivered or blocked on its verdict; a warning is logged. Above `max_file_size`, when it is typed as an archive (or its type cannot be read, or it is an office document or package), it is handled as damaged (`extract_error`) and stays in INPUT by default. The same rule holds for archive members. Its recoverable entries are not extracted: see the known risk in the CHANGELOG.
- An archive that is opened and then found damaged (data after its end, CRC or header errors, inconsistent listing, a gzip, xz or bzip2 stream cut short) is handled as damaged (`extract_error`), whatever its size; so is a 7z or zip that 7-Zip recognizes and finds cut (the first volume of a split 7z, a 7z with encrypted headers cut short), whatever its name or extension.
- Office documents and packages (docx, xlsx, pptx, odt, epub, jar, apk) are analyzed whole. They are first checked for encrypted members, which follow `encrypted`.
- Zip bombs (members declaring more than 3 GB with a ratio over 100) are reported and not extracted.

## Actions

Each sequence of actions has a timeout of **30 seconds per GB** (rounded up to the next GB, minimum 30 seconds).
Examples: 1MB -> 30s ; 500MB -> 30s ; 1,2GB -> 60s ; 2GB -> 60s

### Quarantine

- **When**: Malware is detected
- **Effect**: Stores an encrypted copy of the file in the quarantine directory, with its metadata

### Delete

- **When**: Malware is detected (after quarantine if enabled)
- **Effect**: Removes the original malicious file

### Move

- **When**: The file is under `move.source`
- **Effect**:
  - **Clean files**: Moved to the destination, preserving the directory structure. Files are published atomically through a `.gmhost-staging` folder at the root of the destination: consumers must ignore it.
    - A file never replaces an existing one. It is stored next to it as `<name>.conflict-<UTC time>[-n]<ext>`, with a warning. After 6 conflicting names, the file stays in place with an error.
    - Setuid and setgid bits are never copied.
    - A file named `report-session-*` (any case, any depth) is never moved: it stays in place with an error.
  - **Malicious files**: Not moved. A `.locked.json` report is written at the destination path.
  - **Files in error**: Not moved, and neither is an archive with a member that could not be analyzed. The report lists the failed members (`error-subfiles`).

### Print

- **When**: Always (`print.verbose` to include clean files)
- **Effect**: Outputs scan results to stdout or `print.location`

### Log

- **When**: Always
- **Effect**: Logs scan information using structured logging

## Plugin System

GMHost features an extensible plugin architecture that allows for specialized processing of files during the scanning pipeline. Plugins can intercept files at various stages, perform custom analysis, generate reports, and integrate with external systems.

### Built-in Plugins

GMHost includes several built-in plugins (**GNU/Linux only**):

- **extract**: Extracts and scans content from various archive formats
- **filetype_filter**: Filters files based on file type patterns (allow/deny lists)
- **session**: Manages scanning sessions and tracks progress
- **report**: Generates and formats scan reports

### Plugin Configuration

Plugins are configured in a separate YAML file referenced by `plugins_config`. Each entry has two keys:
- **`file`**: The plugin shared object (e.g. `extract.so`)
- **`config`**: The plugin options (see below)

```yaml
# In config.yml
plugins_config: /etc/gmhost/plugins.yml
```

Plugins are called in the order of the file. The recommended order is filters first, then `session`. The connector refuses to start if:
- the file is empty or larger than 1 MiB
- a plugin name or plugin file is declared twice
- the file uses YAML anchors, aliases or merge keys
- a key is unknown
- a plugin is configured on Windows, which does not support plugins

Entries named `filesize_filter`, `filepath_filter` or `error_filter` (or pointing to their `.so` files) are not plugins: they are ignored with a warning and a console error. Use `unanalyzable_policy` and `filepath_filter` instead. A file that holds only such entries is refused.

A complete example is available at `rsc/plugin_config.yml`.

#### Extract Plugin

Extracts archives with an embedded 7-Zip (ZIP, RAR, 7Z, TAR, GZIP, BZIP2, ISO, disk images, etc.). LZ4 files typed by the connector never reach the plugin: the connector decompresses them itself. Size limits are the global ones (`recursive_extract_*`; `max_file_size` bounds only what is submitted, not what is extracted).

| Key | Default | Description |
|---|---|---|
| `default_passwords` | `["infected"]` | Passwords tried on encrypted archives |
| `seven_zip_path` | `""` (embedded binary) | Absolute path of a 7-Zip binary |

```yaml
extract:
  file: extract.so
  config:
    default_passwords:
      - infected
    seven_zip_path: ""
```

Behavior that can block files or the start:
- 7-Zip is checked at every start and configuration. The connector refuses to start if the binary is missing, unsafe (not owned by root or the connector account, or writable by others), older than 26.00, or cannot run (for example `work_dir` on a `noexec` file system). A `7zzs` found in `PATH` is never used.
- Malformed or suspicious archives are refused and stay in INPUT (by default, see `extract_error`):
  - zips with junk before them, gaps or inconsistent headers, and self-extracting zips
  - archives with data after their end
  - member names a file system cannot hold
- An archive with many hard links to one big file counts each link in the extraction budget, and can exceed it.

#### FileType Filter Plugin

Filters files by MIME type, as detected by libmagic. `libmagic` must be installed (see [Installation](#linux)).

| Key | Default | Description |
|---|---|---|
| `forbidden_types` | `[]` | MIME types treated as malware |
| `skipped_types` | `[]` | MIME types delivered without analysis, marked `skipped-type` |

```yaml
filetype_filter:
  file: filetype_filter.so
  config:
    forbidden_types:
      - application/x-executable
      - application/x-msdownload
    skipped_types:
      - text/plain
      - image/png
```

- List types as `type/subtype`, case-insensitive, without parameters. Any other entry is refused.
- `application/octet-stream` (unrecognized content) cannot be in `skipped_types`.
- When `forbidden_types` is set, a file whose type cannot be detected (unreadable, timeout after 5 s) is refused and stays in INPUT. Without it, the file is analyzed.
- **Risk:** `skipped_types` lets files through on their type alone, and a crafted file can fake its type. List only types you accept unanalyzed.

#### Session Plugin

Groups files into sessions by folder, and writes one consolidated report per session when it closes.

| Key | Default | Description |
|---|---|---|
| `root_folder` | — (required) | Absolute base path the sessions are computed from |
| `depth` | `1` | Number of folder levels under `root_folder` that identify a session |
| `delay` | `15m` | Inactivity delay before a session is closed |
| `exports` | `[]` | Directories where session reports are written. Each must follow the rules of `move.destination` (not a link, no folder above it that another account can write; on Windows, folders above writable by administrators only), or the configuration is refused. A session folder below an export that is (or contains) a link gets no report there: the error is logged |
| `report_timeout` | `6m` | Time given to each attempt to write a report (must be positive) |
| `report_retries` | `3` | Failed attempts retried before writing a JSON report instead |
| `inflight_timeout` | `8h` | Longest a file under analysis, or a session without activity (e.g. a file starting or ending its analysis), can hold a session open. Past it the file is dropped, or the session closes with what still waits. Longer than `delay` |
| `max_duration` | `24h` | Longest a session stays open counted from its opening, even if files keep arriving. Longer than `inflight_timeout` |
| `max_spool_size` | `1GiB` | Size of a session's pending reports on disk that closes it (at least `1MiB`) |
| `remove_empty_dirs` | `true` | Remove empty folders below a session once its report is written (Linux only). A folder is removed only when it is unchanged for at least `delay` (never less than 1 minute), so a slow copy is not cut between two files; folders kept for being too recent are cleaned again after that time, up to 3 times |
| `cleanup_timeout` | `2m` | Time given to that removal for one session |

```yaml
session:
  file: session.so
  config:
    root_folder: /srv/samples/
    depth: 2
    delay: 30s
    exports: ["/var/reports"]
```

**Session ID examples** (with `depth: 2` and `root_folder: /srv/samples/`):
- `/srv/samples/user_a/batch1/file1.txt` → session `user_a/batch1`
- `/srv/samples/user_b/upload/file2.txt` → session `user_b/upload`

Watch `root_folder` itself (`paths: [/srv/samples]`): a deeper watched path such as `/srv/samples/user_a/batch1` is refused when depositors can write `/srv/samples` (see [Watched folder permissions](#watched-folder-permissions)).

- A report is named `report-session-<id>-<start>.<ext>`. It is written atomically and never replaces an existing file. A console message gives its path and SHA256.
- If a report cannot be generated (PDF failure, timeout), a JSON report is written instead (console error `session-report-fallback`). If nothing can be written, the session is kept on disk and its report tried again later (console error `session-report-pending`). A stop (restart or configuration push) that leaves no time to generate the reports of the open sessions writes them as JSON too, with one console warning per session (`session "x" reported as JSON: the stop left no time to generate its report`) and no `session-report-fallback`. A generator that fails, or a `report_timeout` that expires, still raises that error, during a stop as well. The sessions the stop cannot report in time are kept on disk (console warning `N session report(s) kept, written at the next start`).
- Pending reports are kept on disk in `<work_dir>/.gmhost-sessions` (mode `0700`, one folder per instance). Size it for `max_spool_size` × the number of sessions open or kept at once. On a full disk, the session is closed at once (console error `session-spool-error`).
- The sessions kept on disk get their report when the plugin starts or is opened again: after a stop, a configuration push, a crash or a `SIGKILL` (after a crash, console warning `session report(s) of a crashed run recovered: they may miss their last reports`). Then every 5 minutes, up to 1 hour apart while reports cannot be written.
- A `work_dir` on `tmpfs` loses the kept sessions when the machine restarts, and at every restart of the service with `PrivateTmp=yes`.
- `root_folder` must not be the base of the work directory.

##### Console errors of the session plugin

The console errors `session-report-fallback`, `session-report-lost`, `session-report-backlog`, `session-report-pending` and `session-spool-error` clear on their own once the cause is gone:

- `session-report-backlog` clears at the first check (at most 5 s) where no session waits for its report.
- `session-spool-error` clears at the first successful write to the spool.
- `session-report-fallback` clears at the first report produced by the report generator (the PDF with the report plugin, the JSON report without it), not by a JSON fallback.
- `session-report-lost` clears at the first session report written, in any format. It means "reports are written again", not "the lost report was recovered": the loss stays in the logs and in the console log (`the report of session ... is lost`). It covers a session that could not be kept on disk, and a kept session whose files cannot be read. It can be raised again later, and so can the others, if the failure comes back.
- `session-report-pending` clears once the reports of the sessions kept on disk after a failure are written, or at start when none is left. The sessions kept by a stop, a configuration push or a crash, and the open sessions, do not hold it.

To clear them, drop one file in a session folder and wait for `delay`.

#### Report Plugin

Renders session reports as PDF from an HTML template, with the pure-Go renderer [htmltopdf](https://github.com/glimps-re/htmltopdf): no browser or external process is needed, and the connector may run as root.

| Key | Default | Description |
|---|---|---|
| `template_path` | `""` (embedded template) | Custom HTML template (Go `html/template`) |
| `chrome_path` | — | Deprecated, ignored: a warning is logged when it is set. Remove it from the configuration |

```yaml
report:
  file: report.so
  config:
    template_path: ""
```

**Look of the PDF** (embedded template, GLIMPS colors): the verdict comes first, a red banner "N fichier(s) bloqué(s)", an amber one "Analyse incomplète" when nothing is blocked but a file is in error or not analyzed, or a green one "Aucune menace détectée" when everything was analyzed and nothing blocked, with the conclusion, then four tiles (Bloqués, Fichiers malveillants, Non analysés, Fichiers en erreur) and a line of the other figures (files listed and analyzed, volumes). The sections that follow (blocked files, blocked archives, not analyzed, in error) each have a counter; a file takes one row, its name in bold and its SHA-256 below, its threats as badges. The header, a dark band with the official GLIMPS logo, the title, the scan ID, the start date and the duration, is on the first page only; the footer `TLP:AMBER` and "Page N of M" are on every page. `template_path` still loads a custom template, which replaces this one entirely.

**Rendering:**
- The fonts are embedded in the plugin (Liberation Sans, DejaVu Sans; licences in [LICENSES.md](LICENSES.md)): nothing to install on the host.
- The renderer is checked on an empty page at every start and configuration; a failure refuses the start.
- One PDF renders in at most 60 s and 64 MiB, with at most 2 renderings at a time; the renderer limits (boxes, styles, work) are bounded below the htmltopdf defaults. A report over a limit falls back to the JSON report.
- A custom template that does not finish (a loop or a wait that writes nothing) is abandoned at `report_timeout` or at the stop, and the report falls back to JSON. The console error `report template did not stop at the end of its time, render abandoned…` names the template, if it has still not returned 2 s later: fix it. The abandoned template keeps running, and keeps its render slot, until it returns or the process restarts (an `INFO` log tells when a reported template frees the slot). While both slots are held this way, every PDF report falls back to JSON at once.
- No JavaScript, network or file access. A custom template must inline its styles (`<style>`); `<img>` is accepted only with a `data:` base64 PNG or JPEG URL (nothing is downloaded; the htmltopdf caps apply); `url()`, `<script>` and `@font-face` are removed.

**Template data:**
- `ScanID`, `ScanStartTime` (RFC 3339), `ScanStartTimeDisplay` (`02/01/2006 15:04:05 (UTC+01:00)`, as shown in the default template), `Duration`
- `NbFileSubmitted`, `NbFileAnalyzed`, `NbFileNotAnalyzed`
- `FileVolume`, `AnalyzedVolume`, `FilteredVolume`
- `TotalMitigated`, `TotalMalware`, `TotalErrors`: `TotalMalware` counts the files detected as malware, not the refusals by path, type or policy
- `MitigatedFiles`, `MitigatedArchives`, `ErrorFiles`, `NotAnalyzedFiles`
- `MoreMitigatedFiles`, `MoreMitigatedArchives`, `MoreErrorFiles`, `MoreNotAnalyzed`: the number of entries left out of each list, which stops at 300 rows

Long names are shortened in the PDF. The JSON report keeps more detail.

### Plugin Development

#### Plugin Interface

All plugins must implement the `plugins.Plugin` interface:

```go
type Plugin interface {
    GetDefaultConfig() (config any)
    Init(config any, hcc HCContext) error
    Close(ctx context.Context) error
}
```

`Close` has no effect when called a second time or on a plugin whose `Init` failed or never ran, and a failed `Init` leaves nothing behind (no goroutine, file or process).

A plugin may also implement `plugins.Validator`:

```go
type Validator interface {
    Validate(config any, vc ValidationContext) error
}
```

The connector calls `Validate` for every plugin before it applies a configuration (start and `Configure`), with the connector still running the previous one: `Validate` checks the configuration and what `Init` needs (binaries, paths) and changes nothing of the plugin in service. Write it as a function of the package, not as a method that writes into the receiver. `vc.GetWorkDir()` is a scratch directory removed when it returns. `vc.DeclareExecutable(path)` checks that a binary is safe to run (absolute, links resolved, regular and executable, owned by root or the connector account, not writable by others; writable by the group only warns, unless the connector runs as root) and records it: call it before running the binary, in `Validate` and in `Init`. `vc.DeclareOutputDir(path)` records a directory the plugin writes to. After the validation and after `Init`, the connector refuses an output directory that is, or is under, a monitored path or the quarantine directory, and an executable under a monitored path, under `move.destination` or under an output directory. A failing `Validate` stops a first start, and makes a `Configure` fail with the previous configuration kept.

The `Register*` methods of `HCContext` are valid during `Init` only: later calls are ignored with a warning. The error returned by `Init` is logged and shown to the operator as is: never include a configuration value in it, it may be a secret.

#### HCContext Interface

Plugins interact with the host connector through the `HCContext` interface:

```go
type HCContext interface {
    SetExtractFile(f ExtractFile)
    RegisterOnStartScanFile(f OnStartScanFile)
    RegisterOnScanFile(f OnScanFile)
    RegisterWithWaitForOptions(f WithWaitForOptionsFunc)
    RegisterOnFileScanned(f OnFileScanned)
    RegisterOnReport(f OnReport)
    RegisterGenerateReport(f GenerateReport)
    GenerateReport(ctx context.Context, reportContext datamodel.ScanContext, reports iter.Seq2[datamodel.Report, error]) (GeneratedReport, error)
    GetLogger() *slog.Logger
    GetConsoleLogger() *slog.Logger
    GetWorkDir() string
    DeclareExecutable(path string) error
    DeclareOutputDir(path string) error
    SetTrackingOwners(root string, depth int) error
    PendingFiles(dir string) int
    NotifyError(ctx context.Context, key string, err error)
    NotifyResolution(ctx context.Context, key string, message string)
}
```

`SetTrackingOwners(root, depth)` lets a plugin that lays files out in sub-folders of `root` (such as `session`) tell the monitor that its owners are the folders `depth` levels below `root`, absolute path required; it is accepted during `Init` only, and a malformed declaration makes `Init` fail. Without any declaration, an owner is the first folder below the shortest monitored path. `PendingFiles(dir)` gives the number of files detected under the owner folder `dir` that have not finished processing (0 for any other folder).

#### Callback Types

Plugins can register callbacks for different stages of the scanning pipeline:

- **`OnStartScanFile`**: Called before a file begins scanning
- **`OnScanFile`**: Replace GLIMPS Malware analysis with custom logic. Called in plugin file order. A result that is not malware, has no `Error` and no `AnalysisError` is a *waiver* (the file is not analyzed); any other non-nil result is a *refusal*. The first refusal wins and stops the chain. A waiver is kept but the following plugins are still called, so a deny-list placed after an allow-list still applies. Without refusal, the first waiver applies; without any result, the file is analyzed. When an archive is waived by its type or its path, its content is not filtered either (a sub-archive all the members of which the extraction left out is not shown to `OnScanFile` either: its members never existed for the plugins)
- **`WithWaitForOptionsFunc`**: Modify submission options before analysis
- **`OnFileScanned`**: Called after a file completes scanning. Every plugin is called, in plugin file order, each receiving the current result; a non-nil return replaces it. A plugin can harden a result, never soften it: a non-nil `Error`, `Malware=true` and a non-empty `AnalysisError`, `MalwareReason`, `Malwares`, `MaliciousSubfiles` and `ErrorSubfiles` are restored by the connector (with a warning naming the plugin)
- **`OnReport`**: Called when a scan report is generated
- **`GenerateReport`**: Custom report generation function. The reports come as a sequence (`iter.Seq2[datamodel.Report, error]`), to be read once; an error of the sequence must end the generation with that error. It returns a `GeneratedReport{Content io.ReadCloser, Extension string}`: the content is not nil exactly when the error is nil, the caller closes it on every path, and the extension (a dot, then letters or digits, 16 characters at most, `.pdf`, `.json`…) names the file the content belongs in. Without a generator plugin the content is a JSON array and the extension is `.json`
- **`ExtractFile`**: Custom archive extraction logic

#### Example Plugin Structure

```go
package main

import (
    "context"
    "errors"
    "log/slog"
    "github.com/glimps-re/host-connector/pkg/plugins"
)

type MyPlugin struct {
    logger *slog.Logger
    config MyConfig
}

type MyConfig struct {
    Setting1 string `yaml:"setting1"`
    Setting2 int    `yaml:"setting2"`
}

var HCPlugin MyPlugin

func (p *MyPlugin) GetDefaultConfig() (config any) {
    return &MyConfig{
        Setting1: "default",
        Setting2: 42,
    }
}

func (p *MyPlugin) Init(config any, hcc plugins.HCContext) error {
    cfg, ok := config.(*MyConfig)
    if !ok {
        return errors.New("bad config type")
    }
    p.config = *cfg
    p.logger = hcc.GetLogger()
    // Register callbacks
    hcc.RegisterOnStartScanFile(p.OnStartScanFile)
    return nil
}

func (p *MyPlugin) Close(ctx context.Context) error {
    // Cleanup plugin resources
    return nil
}

func (p *MyPlugin) OnStartScanFile(file string, sha256 string) *gdetect.Result {
    // Custom file processing logic
    return nil
}

func main() {}
```

#### Plugin Compilation

Plugins are compiled as Go modules and loaded dynamically:

```bash
go build -buildmode=plugin -o myplugin.so main.go
```

#### Testing

GMHost includes comprehensive unit tests for all built-in plugins. Run plugin tests:

```bash
# Test specific plugin
cd cmd/plugins/session && go test -v

# Test with coverage
go test -cover

# Test all plugins
find cmd/plugins -name "*_test.go" -execdir go test \;
```

The end-to-end suite (`test/`) runs the real binary against fake services. Its scenarios are split into `test/core` (tag `e2e_core`) and `test/plugins` (tag `e2e_plugins`); the tag `e2e` selects both. A plain `go test ./test/...` runs only the self-tests of the harness and the fakes, without building GMHost. The full suite takes longer than the default 10-minute timeout of `go test`, so set one:

```bash
go test -race -tags e2e -timeout 30m ./test/...

# One side
go test -race -tags e2e_core -timeout 30m ./test/core/
go test -race -tags e2e_plugins -timeout 30m ./test/plugins/

# A single scenario
go test -race -tags e2e_plugins -timeout 30m -run 'TestE2E_archives$' ./test/plugins/

# Lint, including the suite
golangci-lint run --build-tags e2e ./test/...
```

It needs the Go toolchain and `cmd/plugins/extract/7zzs` (embedded in the extract plugin at build time: the build fails without it); no browser is needed. See `test/doc.go`. The scenarios are described in [docs/e2e-tests.md](docs/e2e-tests.md).

### Security Considerations

- **Sandboxing**: Plugins run in the same process space as GMHost
- **Resource Limits**: Configure appropriate limits to prevent resource exhaustion
- **Input Validation**: Plugins should validate all input data
- **Logging**: Use structured logging for audit trails
- **Error Handling**: Robust error handling prevents plugin failures from affecting the main application

## Installation

### Windows

Download the MSI installer from the [releases page](https://github.com/glimps-re/host-connector/releases) and run it. This will:
- Install GMHost to `C:\Program Files\GMHost\`
- Add right-click context menu items for scanning
- Create a default configuration file

### Linux
#### Prerequisites

GMHost requires **libmagic** to be installed on the host (used for file type detection):

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install libmagic1

# RHEL / Rocky / Fedora
sudo dnf install file-libs
```
#### Install GMHost
Download the appropriate binary from the [releases page](https://github.com/glimps-re/host-connector/releases):

```bash
# Download and install
wget https://github.com/glimps-re/host-connector/releases/latest/download/gmhost-linux-amd64
chmod +x gmhost-linux-amd64
sudo mv gmhost-linux-amd64 /usr/local/bin/gmhost

# Create config directory
sudo mkdir -p /etc/gmhost
```

## Windows Integration

### Add to Startup

To run GMHost monitoring at Windows startup:

```powershell
REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "GMHost" /t REG_SZ /F /D "C:\Program Files\GMHost\gmhost.exe monitoring"
```

### Context Menu

The Windows installer automatically adds context menu items:
- Right-click any file or folder: "GMHost-Scan"
- Right-click `.lock` files: "GMHost-Restore"

## Quarantine Management

### List Quarantined Files

```bash
GMHost quarantine list
```

Output example:
```
|ID                                                              |Reason                   |File                |
|d86b21405852d8642ca41afae9dcf0f532e2d67973b0648b0af7c26933f1becb|malware: eicar           |eicar.txt           |
```

### Restore Files

```bash
# Restore by ID
GMHost quarantine restore d86b21405852d8642ca41afae9dcf0f532e2d67973b0648b0af7c26933f1becb

# Restore by filename (if .lock extension is included)
GMHost quarantine restore d86b21405852d8642ca41afae9dcf0f532e2d67973b0648b0af7c26933f1becb.lock
```

- A restoration never overwrites a file: it fails with "destination already exists".
- Use `--quarantine-registry` with the same registry as the monitoring process. Otherwise the monitoring process is not told about the restoration and quarantines the file again.
- A released file is not analyzed again at its location (see `quarantine.registry`).

**Warning**: Only restore files if you are certain they are safe. Restored files will be in their original, unencrypted form.

## Environment Variables

GMHost respects the following environment variables:
- **`GMALWARE_TOKEN`**: GLIMPS Malware Detect authentication token (used by `--gmalware-token` flag)
- **`GMALWARE_URL`**: GLIMPS Malware Detect API endpoint (used by `--gmalware-url` flag)
- **`TMPDIR`**: Base of the work directory when `work_dir` is not set (Unix)

## Logging

GMHost uses structured JSON logging. Log levels can be controlled with flags:

- **Default**: INFO level and above
- **`--debug` / `-d`**: DEBUG level and above
- **`--verbose` / `-v`**: Print more detailed scan information to console

Example log entry:
```json
{"time":"2024-01-25T12:55:00Z","level":"INFO","msg":"info scanned","file":"/path/to/file","sha256":"abc123...","malware":true,"malwares":["trojan.win32.test"]}
```

## Performance Considerations

- **Workers**: Increase `workers` for faster scanning of many files, but be mindful of system resources and CPU usage
- **Extract Workers**: Adjust `extract_workers` based on your archive extraction workload
- **File size limits**: Adjust `max_file_size` based on your needs and GLIMPS Malware Detect limits
- **Network timeouts**: Increase `gmalware_timeout` for large files or slow connections
- **Symlinks**: Disable `follow_symlinks` (the default) if you don't need to analyze links to files: it keeps the symbolic link checks on. It never makes the connector enter a linked directory found in a folder: monitor the target folder

## Troubleshooting

### Common Issues

1. **"File too large" warnings**: Increase `max_file_size` or enable `extract` for archives
2. **Permission denied**: Ensure GMHost has read access to target directories and write access to quarantine locations
3. **Connection timeouts**: Check network connectivity to GLIMPS Malware Detect and increase `gmalware_timeout`
4. **High CPU usage**: Reduce number of `workers` or adjust monitoring frequency

### Debug Mode

Enable debug logging for detailed troubleshooting:

```bash
GMHost --debug scan /path/to/problematic/file
```

## Security Notes

- Quarantined files are encrypted but should still be handled with care
- The quarantine password is stored in plain text in the configuration file
- GMHost requires network access to GLIMPS Malware Detect for analysis
- Consider firewall rules to restrict GMHost's network access to only necessary endpoints

## Support

- **Documentation**: [GitHub Repository](https://github.com/glimps-re/host-connector)
- **Issues**: [GitHub Issues](https://github.com/glimps-re/host-connector/issues)
- **API Documentation**: [GoDoc](https://pkg.go.dev/github.com/glimps-re/host-connector)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
