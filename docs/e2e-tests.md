# End-to-end test suite

This page describes what the suite in `test/` covers, how it is built, and what
it leaves out. It is written for developers and reviewers. How to run it is in
`test/doc.go` and in the "Testing" section of the README; section 1 only
recalls what is needed to read the rest.

## 1. Purpose and how to run

The suite runs the real GMHost binary, as an operator would, against a fake
GLIMPS Malware Detect (GMalware) and a fake console. Files are dropped in
INPUT; the scenarios then check where each file ends up (OUTPUT, the
quarantine, or still in INPUT), what the session reports say, what the service
was sent and what the console was told.

In short (see `test/doc.go` for the details and the prerequisites):

```bash
go test -race -tags e2e -p 1 -parallel 4 -timeout 30m ./test/...
go test -race -tags e2e_core -parallel 4 -timeout 30m ./test/core/
go test -race -tags e2e_plugins -parallel 4 -timeout 30m ./test/plugins/
```

Four points to keep in mind:

- The scenarios of `test/core` carry `linux && (e2e || e2e_core)`, those of
  `test/plugins` `linux && (e2e || e2e_plugins)`. Every file of
  `test/internal` carries only `linux`, and so do the tests of the document
  builders (`plugins/documents_test.go`) and of `treeSize`
  (`plugins/tree_size_test.go`): a plain `go test ./test/...` runs
  these 27 tests and builds no binary; 139 tests in `core` and `plugins` with
  `-tags e2e`.
- The binary and the plugins are built once, into `gmhost-e2e/<key>` in the
  user cache folder, and reused by both packages and by later runs until the
  product code changes (section 2). Without the 7-Zip binary in
  `cmd/plugins/extract/7zzs` that build fails.
- The scenarios written with `harness.Run` run in parallel; `-parallel` bounds
  how many connectors run at once. The tests that start an instance by hand stay
  serial: Go runs them first, alone. `-p 1` runs one package at a time, so they
  never share the machine with the scenarios of the other package.
- A scenario is in `plugins` when it enables a plugin beyond the always-loaded
  `session` (`extract`, `report`, `filetype_filter`) or asserts a behaviour of
  the session plugin (its `delay`, `max_duration`, `max_spool_size`,
  `remove_empty_dirs`, `inflight_timeout`, spool); otherwise it is in `core`.

## 2. Architecture: what is real and what is simulated

### Real

- **GMHost and its plugins.** `buildAll` (`internal/harness/build.go`) builds
  the binary and the `session` and `extract` plugins from source with the same
  toolchain (a plugin only loads in the binary it was built with), the three at
  once. `buildPlugin` builds other plugins from `cmd/plugins/<name>` when a
  scenario asks for them (the scenarios use `report` and `filetype_filter`).
  The builds go to `gmhost-e2e/<key>` in the user cache folder. The key hashes
  `go version`, `GOOS`, `GOARCH`, `CGO_ENABLED`, `GOFLAGS` and every file of
  the repository except `test/`, `docs/`, hidden folders, `*_test.go` and
  `*.md`, embedded assets included. A lock on `gmhost-e2e/lock` serializes the
  test processes: the first builds, the others reuse the folder once its `done`
  marker is written. A new key removes the folders of the older ones.
- **The embedded 7-Zip.** The `extract` plugin embeds `7zzs`; the connector
  runs it for real. Some tests also run a copy of it directly to build their
  inputs (7z archives with encrypted headers, AES-encrypted zips, a solid 7z).
- **The PDF renderer.** The `report` plugin renders the PDF session report in
  process with htmltopdf: no browser is needed. The fallback scenarios make it
  fail with a custom template that parses at start and fails at every
  execution (`{{ .NoSuchField }}`).
- **The filesystem.** INPUT, OUTPUT, the work folder, the exports and the
  quarantine are real folders under `t.TempDir()`. Signals are real signals.

### Simulated: the fake GMalware (`internal/fakes/gmalware`)

`gmalware.GMalware` is an `httptest` server that speaks the lite API v2 the
connector client uses (`/api/versions`, `/status`, `/submit`, `/results/`,
`/search/`).

- **What it answers.** A submission is read through its multipart body and
  hashed; the analysis ID is derived from the SHA256. A result is
  `done`, with score 0 when the content is clean, or score 1000 and the
  malware name `Test.Malware` when it is programmed as malicious. `/search/`
  answers 404 (no cache), except during an injected failure.
- **How verdicts are scripted.** By content, keyed by SHA256:
  `MarkMalicious`, `MarkMaliciousWithError` (a detection and an analysis error
  in the same result) and `MarkAnalysisError` (an error and no detection).
  `AnswerOtherSHA256` makes the result of a content carry a SHA256 that is not
  its own. Content that was never marked is clean.
- **Errors.** `FailWith(status)` makes the submit, results and search requests
  answer that HTTP status until `FailWith(0)`; `/api/versions` and
  `/api/lite/v2/status` are not affected, nor is submit in hang mode. The
  outage and retry scenarios use it with 503.
- **Slowness.** `DelaySubmissions` makes every submission wait before it is
  answered (it gives up if the client goes away). `DelayResults` makes every
  result wait, `DelayResultOf` the result of one content only; neither stops
  when the request is cancelled: the handler goes on, as a slow server does,
  and must notice that nobody listens. The T20a scenarios use `DelayResultOf`
  to hold the only worker; the other two are used by the self-tests only.
- **No answer.** `Hang()` makes the server read the whole submission and then
  never answer, until the client goes away. The shutdown tests use it to stop
  the connector in the middle of an analysis.
- **Dropped connections.** The fake never closes a connection itself. It sees
  an upload cut short only where it drains a body: in hang mode and for an
  injected failure. There, a connection closed or reset is an aborted upload
  and a body cut short is an error; either fails the test. On a normal
  submission a body that cannot be read gets a 400 and nothing is recorded:
  the content is then never "given", so the invariant still catches its
  delivery. Write errors from a client that went away are notes, not failures
  (`internal/fakes/errlog`, shared with the fake console).
- **Self-check.** Each fake checks itself at the end of the test, before its
  server closes: a recorded error or an aborted upload fails the test, the
  notes are logged.
- **What counts as a verdict given.** `Given(sha)` is true only when the
  answer was written and flushed without error and the request was still alive
  afterwards. A verdict the client did not wait for, or that never reached it,
  is not "given", so a connector that fails open cannot pass for one that
  analyzed the file. The invariant relies on this.
- **What it remembers.** The file name of every submission
  (`SubmittedNames`, read from the raw `Content-Disposition`, so the scenarios
  can check the label the service is told), the time of every search request
  (`Searches`: each analysis attempt starts with one), the number of
  submissions, of answers and of failures it injected.

### Simulated: the fake console (`internal/fakes/console`)

`console.Console` plays the connector manager of the agent mode, with the SDK
protocol: `register`, `config`, `tasks`, `events` and `metrics`.

- A request that strays from the protocol (unknown route, wrong method, wrong
  `Authorization: ApiKey` value, undecodable event) is answered 400 and
  recorded; every recorded protocol error fails the test at its end.
- `register` and `config` serve the configuration the test sets
  (`SetConfig`); an `update-config` task makes the connector read it.
- `tasks` waits a fixed 300 ms before it answers with the pending tasks (none
  when the queue is empty): it is not a long poll. `Push` queues a task (`stop`, `start`,
  `update-config`, `restore`). A task leaves the queue only once its answer was
  delivered, so a poll left by a dead process does not take the tasks of the
  next one. The fake re-delivers rather than lose a task; the real manager is
  stricter about what it hands out.
- `events` are kept in order. The scenarios read the acknowledgement of a task
  (`Ack`, with its error text, waited for by `in.WaitAck`) and the events by type: errors
  (`ErrorTypes`), resolutions (`ResolvedTypes`), mitigations
  (`MitigationReasons`).
- `metrics` are accepted and dropped; no scenario asserts them.

### Scenarios (`internal/harness/scenario.go`)

Most tests are one call, `harness.Run(t, harness.Scenario{...})`, that holds
the input and the expected output side by side:

- **Input.** `Agent`, `Timeout`, `Config`
  merged over the default, `Plugins` by folder name of `cmd/plugins` (an entry
  turns the plugin on; `extract` also sets `extract: true`; the `session` entry
  is merged over its default), the `Files` added to INPUT at start (path below
  the owner folder, content, verdict of the service, archive `Members`; the
  verdict `OtherSHA256` is a clean result about another SHA256), then
  `Steps` played in order: `AddFileToInput`, `Await` (a file reaches an
  intermediate outcome), `AwaitDelivered` (files in OUTPUT, reports not
  looked at), `Restore`, `RestoreID`, `UpdateConfig`, `Task`, `Restart`,
  `ServiceDown`, `ServiceUp`, `AwaitServiceFailure`, `AwaitConsoleError` and
  `Stop` (SIGTERM, clean exit).
- **Expected output.** `Want` gives an `Outcome` per file, and per archive
  member as `"archive.zip/dir/member.txt"`: where it is (`Input`, `Output`,
  `Quarantine`), the malware or not-analyzed reason and the error of
  its report entries, `NoReport` (no report entry at all, in place of those
  checks), `Restored`, the `Container` format, the `Delivery` (`Copied`: the
  file in OUTPUT has another inode than the dropped file; `SameFile`: the same
  inode), the names it was
  submitted under (written below the owner folder, compared as full host
  paths), the number of submissions, `NotSubmitted` (the service never received
  it), whether the service gave a
  verdict, its malicious members (each wanted one found at any depth, and every
  malicious member at the top of the archive is one of them or holds one) and
  not-analyzed members, and an `Entry` function for
  a computed check. The whole run has `WantMitigations` and `WantConsoleErrors`
  (exact, in any order), `WantConsoleResolved`, `WantSessionReports`, `WantGone`
  (folders of INPUT removed) and `WantRefused` (the start is refused; the text
  is looked for in the log, the service received nothing, OUTPUT and the
  quarantine are empty; it takes no files, steps or outcomes).
- **Checked without being written.** A file in OUTPUT has exactly its bytes.
  Every report entry of a file must match its outcome, and an entry with an
  error fails unless the outcome declares it. An entry also carries the SHA256
  of the file, its place in OUTPUT (`moved-to`) when it is delivered, and the
  ID of its container (`mitigation-id`) when it is quarantined. A file in the
  quarantine has a container whose index (read with `pkg/quarantine`, without
  the password) names it; its content is not decrypted. Reports are found by
  `Filename`, the INPUT path, with each byte that is not UTF-8 read as
  U+FFFD, as JSON writes it. With the move on, a file in the quarantine has
  one detection report per malicious entry. The number of containers equals the
  number of files wanted in the quarantine. After a restore, the container and
  the temporary file are gone. The expectations of the invariant (section 3)
  are derived from the files, the outcomes and the steps.
- **History.** The report entries an `Await` saw are the history of the file:
  the later checks look at the newer entries, or at the last one when there is
  none.
- **Waiting and the table.** `Run` waits up to 60 s for every outcome; an
  outcome in INPUT must then hold for 12 s. `Await` waits the same way for one
  file. On failure, or when the process
  exits first, it prints one row per file and per run-wide check with what is
  wanted and what is observed, ✓ or ✗; past 50 rows only the ✗ rows are shown.
  Once the process is stopped at the end of the test, the final state is
  checked once more: what the connector did after reaching it must not undo it.
  `Run` returns the instance, for the checks the outcome cannot express (log
  and console lines, the number of report entries or submissions of a
  content).
- **A file without report.** `NoReport` with `In: Input` is checked with the
  other files: once they have all reached their outcome, the file must still
  have no entry through the 12 s watch. An entry that appears before the others
  settle fails only at the 60 s timeout.
- **Logs.** A scenario asserts on the log only where it is the subject: the
  console lines of the names tests, the reason of a refused start, and a
  warning or refusal that the test is about (the empty policy with `rename`, a
  removed key of the extract plugin).

The other tests start the instance by hand (`harness.Start`), because they
measure what a scenario does not express: timings and signals (shutdown, slow
writer, retry intervals), the work folder during a bomb, the spool, inotify
watches, a concurrent writer, a 5 GiB file, a crash, the PDF report, a name the
connector chooses (destination conflict), a label capped below its path, a
single extraction over several rescans, or a quiet minute of the monitor. So do
the tests that act on INPUT or on the exports in the middle of a run, which no
step expresses: removing a file, making folders unreadable, putting a file at
the name of a session report once the session is open. They run serially.

### What the harness does (`internal/harness`)

- **Instance launch.** `harness.Start` creates INPUT with an owner folder `tom`
  below it, the work folder, OUTPUT and an exports folder for the session
  reports, which sits outside OUTPUT because the connector refuses reports
  below the destination of the move. The quarantine location is only
  configured; the connector creates it. It writes the configuration and the
  plugins file as JSON, starts `GMHost` in its own process group with
  `--shutdown-timeout` (4 s unless the scenario sets it) and either
  `monitoring` or, with `Options.Agent`, `agent` against the fake console.
- **Configuration.** The default has two workers, the move, quarantine and log
  actions on, quarantine password `infected`, a pre-scan, a modification delay
  of 1 s, a session delay of 2 s and the default extraction limits. A scenario
  merges its keys over it (`Options.Config`), turns plugins on with their
  configuration (`Options.Plugins`, the `session` entry merged over its
  default).
  Because the harness has to know the analysis size limit for the invariant,
  it refuses a configuration that sets `gmalware_syndetect`.
- **Dropping files.** `Drop` writes below the owner folder; `Create` makes a
  sparse file; `InOutput`, `Gone`, `OutputHas` and `ReportsOf` read the result.
- **Waiting.** `in.WaitFor` polls every 200 ms for at most 60 s and fails at
  once if the process exits meanwhile (a connector that refused its
  configuration is not waited for until the deadline). `AwaitProbe` drops a
  probe file and waits for its delivery (or its report entry when the move is
  off): the connector watches. `WaitMonitoring` waits for the log line instead;
  one test keeps it. `Run`, `StaysInInput` and `Restart` wait with the
  same loop. Facts that must *not* happen are judged
  over a window: `Run` holds an outcome in INPUT for 12 s once every outcome is
  reached; in the tests started by hand, `StaysInInput` first waits for a new
  report entry of the file, or for a probe dropped after it (a file that is not
  reported again), then watches OUTPUT for 12 s and checks that the
  file is still in INPUT. A window cut short by the exit of the process fails.
- **Signals and restarts.** `Signal` sends a signal; `Stop` sends SIGTERM and
  requires a clean exit within the shutdown timeout plus 5 s; `Restart` stops with
  SIGTERM and starts again on the same folders with a changed configuration,
  then waits for a probe (for the log line when INPUT is no longer watched);
  `RestartIdle` does the same but waits for the log line, so that no file (and
  no session) follows the restart; `CrashAndRestart` kills the process group with SIGKILL first and waits for
  the log line.
- **Logs.** The output of the process is kept in a bounded buffer: past 8 MiB
  only the last 4 MiB are kept, cut on a byte rather than a line, and the log
  then starts with a marker saying so. It is printed when a test fails.
  `LogHas` looks for a line: `Run` uses it for a refused start, and
  `CrashAndRestart` to know the connector is watching again; some tests started
  by hand check log lines.
- **End of every test.** `finish` (a cleanup, so it also runs when the test
  failed early) sends SIGTERM if the process still runs, waits up to 20 s and
  requires a clean exit, checks the final state of `Run` again, then runs the
  OUTPUT invariant (section 3). A second cleanup kills the whole
  process group so that no 7-Zip outlives the test. The fakes then check
  themselves (section 2).

## 3. The OUTPUT invariant

Defined in `internal/harness/invariant.go`. It holds the connector to its
promise: **what is in OUTPUT is there for a reason that the reports and the
service confirm.**

**What it checks.** For every regular file in OUTPUT (except detection
reports, below):

- it appears in a session report of the exports folder, in an entry about this
  file (the entry that moved it there, or one about its path in INPUT);
- it was analyzed by the service with a clean verdict (`Given`, not malware),
  *or* its report carries a not-analyzed reason that the file justifies:
  `empty` only for a zero-length file, `too-big` only above the effective
  `max_file_size`, any other reason (encrypted, extract limit, extract error,
  policy skipped, restored, analysis error) only if the scenario declared it
  for this content;
- no entry says malicious or lists a malicious member, none is in error (unless
  another valid report exists for the same content, as after an outage), and
  nothing the test programmed as malware is there;
- an archive is held to the members the scenario declared: none programmed as
  malware, at least one seen by the service, none failed; an archive that was
  not declared is a violation;
- members listed as not analyzed in a report need a justified reason too; an
  archive entry that extracted nothing and lists its members as not analyzed
  is valid when each listed reason is justified;
- anything that is not a regular file (link, device) is a violation, and so is
  an unreadable report. A detection report larger than 64 MiB is a violation
  (the read is capped, so padding cannot hide data behind the cap).

**Detection reports.** The `*-lockreport*.json` file the connector leaves where
it moved a malicious file is allowed, but it must be exactly one report of a
malicious file the test programmed (or of a declared archive with such a
member), with nothing after it, an ID that matches the quarantine container of
that file, and that container present. Unknown fields are refused. Two
exceptions: a malware that the scenario declared restored (`Release`) may have
lost its container, if the reports show the restore; and with `QuarantineOff`
a detection report with no mitigation ID, or with the SHA256 of the file as
mitigation ID, is accepted. A user file that borrows the name is flagged.

**Quarantine.** Every container in the quarantine is named after the path its
index holds and a content the test made a malware (`Flag`, a programmed
verdict, or a declared archive with such a member), or is the one of a declared
restore. The reports are not read, so the check holds whatever their format.

**What a scenario declares** (`in.Expect`, of type `Expectations`; `harness.Run`
derives it from the files, the outcomes and the steps): the
reasons it allows per content (`Allow`), contents that a plugin or a path rule treats as
malware (`Flag`, or `FlagSHA256` for a content too large to hold), the members
of the archives it delivers (`Archive`), malware an operator restored
(`Release`, `ReleaseSHA256`, `ReleaseCopies`: delivered on purpose, with the
restored mark), contents whose report a crash lost (`CrashLost`: allowed in
OUTPUT without a report only if the service analyzed them clean) and a
quarantine that is off (`QuarantineOff`).

**When it runs.** At the end of every test that starts an instance, after the
process has stopped, whether the test passed or not.

**Self-test.** `internal/harness/invariant_test.go` runs the checker on folders
filled by hand and requires each case to give the expected violation or none:
`TestOutputViolations` (a table of 64 cases: missing report,
malicious, error, undeclared reasons, size-based reasons, restored malware,
copies, archives, crash, unknown containers), the lock-report tests (traps, archives, restored
malware, quarantine off) and `TestEffectiveMaxFileSize`. Each fake has its own
self-tests beside it (section 5).

## 4. Organization

```txt
test/
  doc.go                      package documentation: layout, tags, how to run
  internal/
    harness/                  build.go, instance.go, scenario.go, wait.go,
                              invariant.go, maxsize.go, helpers.go, and
                              their self-tests
    fakes/errlog/             what a fake failed to read or write
    fakes/gmalware/           the fake GMalware
    fakes/console/            the fake console
  core/                       delivery_test.go, delivery_copy_test.go,
                              monitoring_test.go, pressure_test.go,
                              pairing_test.go, console_test.go,
                              config_refusal_test.go, analysis_test.go,
                              service_sha_test.go, paths_test.go,
                              restore_test.go, restored_content_test.go,
                              quarantine_test.go, names_test.go, shutdown_test.go,
                              release_per_file_test.go, revocation_test.go,
                              t111_console_logs_test.go
  plugins/                    extract_archives_test.go, extract_damaged_test.go,
                              extract_forged_names_test.go,
                              extract_forged_sizes_test.go,
                              extract_config_test.go, extract_limits_test.go,
                              extract_budget_test.go,
                              extract_nested_limits_test.go,
                              extract_encryption_test.go,
                              extract_encryption_verdicts_test.go,
                              extract_paths_test.go, extract_links_test.go,
                              filetype_filter_test.go,
                              delivery_copy_test.go, pairing_test.go,
                              session_test.go, session_report_test.go,
                              report_test.go,
                              lifecycle_test.go, documents_test.go,
                              tree_size_test.go
```

`internal` limits the harness and the fakes to the `test/` tree. Helpers used
by one side only stay in that side's package as plain functions taking the
instance (the archive builders, 7-Zip helpers, `seenMembers` and `spoolFiles`
in `plugins`; `inotifyWatches` and `consoleLinesOf` in `core`). The identifiers P*, T*,
Q*, D* in the comments of the scenarios refer to the tasks of the project;
`p3/T*` marks the tests of the third phase. A test that covers an in-process
test names it in its comment (`From Test…` or `Mirrors Test…`); some carry
`T11`, `T14a` or `T20a` instead.

## 5. Catalogue

139 tests. The "Needs" column gives the prerequisite beyond the Go toolchain,
`—` for none: **7-Zip** (the `7zzs`
binary, which the test runs directly to build its input or configures as the
7-Zip of the plugin). Every instance builds the `extract` plugin, which needs
`7zzs`. Without it, a test that needs `7zzs` before it starts an instance is
skipped; one that starts an instance first fails at that build. Every test that starts an
instance also skips under `-short`. A name is given without its `TestE2E_`
prefix; the prefix of the other tests is kept. Tests with sub-tests (`t.Run`)
are one row. Files are relative to `test/`.

### Delivery and monitoring

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `gmalwareOutageThenRecovery` | `core/delivery_test.go` | The service answers 503 to every submission, result and search request; a file is dropped; later the service recovers. | During the outage the file stays in INPUT and its report gives the injected error; after recovery it is delivered and reported clean. | — |
| `destinationConflictKeepsBoth` | `core/delivery_test.go` | Move mode `copy`, then `rename`; a second file of the same name is dropped once the first is delivered and has left INPUT. | Two files in OUTPUT, the first untouched, and the report of the second names the conflict. | — |
| `watcherSwitch` | `core/delivery_test.go` | No prescan; `disable_fs_watcher` true with a 2 s rescan, then false with a 1 h rescan (the file is dropped once INPUT and its owner folder are watched). | A file dropped later is delivered in both cases; the process holds no inotify watch when disabled and some otherwise. | — |
| `emptyFoldersRemoved` | `plugins/session_test.go` | `remove_empty_dirs` on; a file dropped two folders deep. | After delivery and the session report the emptied folders are gone from INPUT. | — |
| `slowUploadAndWriterThatKeepsTheFileOpen` | `core/delivery_test.go` | A writer appends to a file every 400 ms for 12 rounds, with a modification delay of 5 s, and keeps it open. | Nothing is submitted or delivered while it writes; the file is delivered whole once it pauses; a write after the delivery does not change OUTPUT. | — |
| `manyFilesWithATinyTable` | `core/delivery_test.go` | Agent mode, 8 workers; 3000 files with 180-character names in 20 folders, `max_tracked_memory` at its 1 MiB minimum, 3 s rescan. | Every file is delivered, and the console received a `host-monitor-pressure` error (proof that the table overflowed). | — |
| `aModifiedFileIsAnalyzedAgain` | `core/delivery_test.go` | Move off, watcher off, 1 s rescan; one file, rewritten after its first analysis. | Unchanged, it is submitted once over about 12 rescans; each version is submitted exactly once. | — |
| `aTransientFailureIsRetriedWithGrowingDelaysAndNeverTooOften` | `core/delivery_test.go` | The same, the service answers 503. | The attempts (search requests) are spaced by at least the backoff, and the second delay is not shorter than half the first. | — |
| `copyModeDeliversAPrivateCopy` | `core/delivery_copy_test.go` | Move mode `copy`; one at a time: a 4 KiB file, an empty file, a file over a 1 KiB `max_file_size` with `too_big` at `pass`. | Each is delivered as a copy (another inode than the dropped file), except the too-big file, delivered as the same file; the empty and too-big files carry their reason. | — |
| `copyModeDeliversAPrivateCopyOfArchivesAndSkippedTypes` | `plugins/delivery_copy_test.go` | Move mode `copy`; one at a time: a zip, a PNG skipped by `filetype_filter`, a zip over a 100-byte `max_file_size`, and two zips with a member over a 2 KiB `max_file_size` under `too_big` at `pass` (the zip under the limit, then over it). | Each is delivered as a copy; the PNG is reported skipped; the zips with a big member list it as not analyzed `too-big`. | — |
| `aFileRemovedBeforeTheEndOfItsDelayIsForgotten` | `core/monitoring_test.go` | Modification delay 5 s; a file removed 1 s after it is dropped, then a second file. | Once the second file is reported, the removed one was never submitted and has no report entry. | — |
| `aFileAtTheBottomOfTwoHundredLevelsIsDelivered` | `core/monitoring_test.go` | A file 200 folders deep, the folders made at once. | It is delivered. | — |
| `unreadableFoldersDoNotHideTheFileBesideThem` | `core/monitoring_test.go` | Watcher off, 1 s rescan; 120 folders in mode 000 beside a readable file. Skipped as root. | The readable file is delivered. | — |

### Monitor pressure

The two tests without rescan wait for real quiet minutes; they run serially.

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `withoutRescanThePressureIsReportedAtMostOnceAMinute` | `core/pressure_test.go` | Agent mode, `max_tracked_memory` 1 MiB, no rescan, modification delay 1 h; 3000 files with 180-character names; a file every 5 s for 55 s, then one more a minute after the first report. | One pressure message in the console log, still one after 55 s of refusals; a second one only after the quiet minute. | — |
| `withoutRescanTheEndOfThePressureIsToldOnceAfterAQuietMinute` | `core/pressure_test.go` | The same table, modification delay 20 s; 3000 files with long names, removed after the first report; a probe file within the minute, then one after each quiet minute. | Every probe is delivered; no `host-monitor-pressure` resolution within the minute, then exactly one. | — |
| `filesLeftInInputFillTheTableUntilTheyAreRemoved` | `core/pressure_test.go` | Agent mode, move off, the same table, 2 s rescan; 3000 files with long names, removed once the console is told. | The console gets `host-monitor-pressure` and `host-monitor-table-full`; after the removal each is resolved exactly once. | — |
| `aPressureMessageNamesAtMost32Owners` | `core/pressure_test.go` | Agent mode, the same table, 2 s rescan, modification delay 1 h; 10 files with long names in each of 300 owner folders beside `tom`. | Every file stays in INPUT with no report entry; the console gets `host-monitor-pressure` and a message that counts the files of other owners; no message names more than 32 owners or reaches 16 KiB. | — |

### Console and configuration

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `consoleStopThenStart` | `core/console_test.go` | Agent mode; the console pushes `stop` then `start`, with a file dropped between them. | Both tasks are acknowledged without error; the file dropped while stopped stays in INPUT, then is delivered by the prescan of `start`; a file dropped after the restart is delivered. | — |
| `invalidConfigureKeepsTheOldConfiguration` | `core/console_test.go` | Agent mode; the console serves a configuration with an invalid move mode, then a valid one, each followed by `update-config`. | The invalid one is acknowledged with an error and reported to the console as `host-config-rejected`, the old configuration keeps delivering; the valid one is accepted and resolves the error. | — |
| `refusedAtStart` | `core/console_test.go` | A start with the work folder under a watched path. | It exits with an error and the log gives the message that says how to fix it. | — |
| `aPluginMisconfigurationIsRefusedAtStart` | `plugins/lifecycle_test.go` | Two starts: a report template path that does not exist, a 7-Zip path that does not exist. | Each exits with an error and the log gives the message that says how to fix it. | — |
| `anEmptyPassWithRenameIsRefusedAndTheRunningOneKept` | `core/config_refusal_test.go` | Agent mode; a file delivered, then the console serves `empty` at `pass` with move mode `rename`; a file dropped after. | The task is acknowledged with the refusal that names both keys; the file dropped after is delivered. | — |
| `theEmptyPolicyAndTheMoveMode` | `core/config_refusal_test.go` | Starts with the move on or off, mode `copy`, `rename` or none, `empty` absent or at `skip`, `mitigate` or `pass`; a file that is not empty and an empty one. | Only the move on with `rename` and `pass` is refused at start, with the message that names both keys. Otherwise the file is delivered, or stays in INPUT with the move off. The empty file is delivered marked empty with `copy`, stays in INPUT unreported with `rename` and no `empty` key or `skip`, is quarantined with `mitigate`, and stays in INPUT marked empty with the move off. | — |
| `aRemovedKeyOfTheExtractPluginIsRefusedWithItsReplacement` | `plugins/extract_config_test.go` | Starts with `max_file_size`, `max_extracted_files` or `max_total_extracted_size` in the extract plugin, beside a default password. | The start is refused with a message that names the key and the limit that replaces it, not the unknown-key refusal; the log quotes neither the value nor the password. | — |
| `aMissingTMPDIRDoesNotStopTheExtraction` | `plugins/extract_config_test.go` | `TMPDIR` on a folder that does not exist, set for the whole test process (the test is serial); a zip of one member. | The start is not refused; the zip is delivered and its member submitted once. | — |
| `consoleIsPolledAgainAfterAFailure` | `core/revocation_test.go` | Agent mode; a file delivered, then the console refuses the key, or answers 500, for two more polls and a file is dropped; then the console serves again, pushes `update-config`, and a third file is dropped. | Refused key: the file dropped meanwhile waits in INPUT unreported, and the refusal is logged once. 500: that file is delivered, nothing paused. Each time the console is polled again and the three files end in OUTPUT. | — |
| `revokedKeyPausesTheAnalysis` | `core/revocation_test.go` | Agent mode; a file delivered, then the key revoked and one file, or a clean file and a malware in a sub-folder, dropped; then the key accepted again, or the console answers 500 instead. | While the key is revoked the files wait in INPUT unreported and are never submitted; afterwards each is submitted once, the clean ones delivered, the malware quarantined (mitigation `malware`). With the key accepted again, the refusal is logged once and the console gets the resume once. | — |
| `noStallAlertWhileTheKeyIsRevoked` | `core/revocation_test.go` | Agent mode, `max_tracked_memory` 1 MiB; the key revoked, 3000 files with long names fill the table, and the key is accepted again 2 min 15 s later. | Nothing is submitted while the key is revoked; files are submitted after the resume, and the console never gets the stall alert `host-monitor-stalled`. | — |
| `T111_removedWatchedFolderReachesTheConsole` | `core/t111_console_logs_test.go` | Agent mode; INPUT removed while the connector runs. | The console gets the ERROR log "watcher error". | — |
| `T111_recreatedWatchedFolderIsWatchedAgain` | `core/t111_console_logs_test.go` | Agent mode; INPUT removed, created again once the console got "watcher error", then a file dropped in it. | The console gets the WARN log "watched folder is back" and the file is delivered. | — |
| `T111_configurationWarningsAtTheFirstStart` | `core/t111_console_logs_test.go` | Agent mode, a first start with move mode `rename` and `extract_error` at `as_file`; a probe file. | The probe is delivered; both warnings are in the console log as WARN, and the console gets the error events `host-move-rename` and `extract-error-as-file`. | — |
| `T111_configurationWarningsAtAConfigure` | `core/t111_console_logs_test.go` | Agent mode; the same two options applied by `update-config`. | Both warnings are in the console log as WARN, and the console gets exactly the error events `host-move-rename` and `extract-error-as-file`. | — |

### Archives and extraction

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `archives` | `plugins/extract_archives_test.go` | One zip with clean members, one with a malicious member. | The clean one is delivered; the other is quarantined whole and never reaches OUTPUT. | — |
| `theHeadersOfAZipAreWalked` | `plugins/extract_archives_test.go` | Eight hand-made zips: a control, records hidden after a folder or between entries, zero padding, a stored jar in a jar, a byte after the end, decoy end-of-directory records. | The honest ones are delivered after each member was analyzed; the others stay in INPUT and are reported "damaged or inconsistent". | — |
| `extractErrorAsFile` | `plugins/extract_archives_test.go` | `extract_error` at `error` or `as_file`, one archive per run: cut plain and encrypted archives; a plain zip or 7z followed by an encrypted archive; members with a path component over 255 bytes, a path over 4096 bytes, a name over the limit, or too deep; the homonym and collision fixtures; a corrupted AES zip, a cleared encryption bit, a CRC error; cut 7z with encrypted headers or content; zip and tar folder entries that hold data. | Each stays in INPUT over a 12 s window, whatever the policy, reported with its error: damaged or inconsistent, encrypted, or "encrypted, or damaged and it cannot be told which". | 7-Zip |
| `aHeaderEncryptedSevenZipWithADefaultPassword` | `plugins/extract_archives_test.go` | A 7z with encrypted headers and the password `infected`, with clean members, then with a detected member. | Clean: delivered, every member analyzed. Detected: quarantined, not delivered. | 7-Zip |
| `aDetectionInAnArchiveWins` | `plugins/extract_archives_test.go` | Three zips: agent mode, a member flagged with an analysis error beside a member in analysis error; a malicious member and a nested zip that a skipped path waives; a malicious member and a nested encrypted zip (the default encrypted policy, `error`). | Each outer archive is quarantined as `malware-detected`, never delivered nor left in INPUT in error; the console is told of a malware for the first. | — |
| `anArchiveMemberIsSubmittedUnderItsArchivePath` | `plugins/extract_archives_test.go` | A zip, a nested zip, a gzip `report.txt.gz` and a plain file. | The service is told the host path of the archive plus the member path (nested archives included), the member of the gzip is submitted as `report.txt.gz/report.txt`, the plain file keeps its path, and no label holds the work folder or `..`. | — |
| `anArchiveWithATooBigMemberIsExtractedOnlyOnce` | `plugins/extract_archives_test.go` | Move off, watcher off, 1 s rescan, `max_file_size` 1 MiB; a zip with a small member and a 2 MiB member. | The archive stays in INPUT, too big to be analyzed, and has one report entry over about 12 rescans, read after a SIGTERM that writes the open session: it is not extracted again. | — |
| `theDefaultPolicyKeepsEveryDamagedArchiveInInput` | `plugins/extract_damaged_test.go` | `extract_error` at its default, `encrypted` at `pass`; 22 damaged archives in one run: cut 7z, a CRC error, the homonym and collision fixtures, plain archives followed by encrypted ones, member names too long or too deep, folder entries that hold data, bytes after the end, a ZipCrypto zip cut at 66%. | Each stays in INPUT reported "damaged or inconsistent", except the cut ZipCrypto zip, delivered not analyzed `encrypted`. | 7-Zip |
| `asFileDeliversAStructuralAnomalyMarkedExtractError` | `plugins/extract_damaged_test.go` | `extract_error` at `as_file`; a zip with a control character in a member name. | Delivered, not analyzed `extract-error`. | — |
| `twinNamesWithPlainMembersAreExtractedBothAndAreNoAnomaly` | `plugins/extract_damaged_test.go` | `extract_error` at `as_file`; a zip of two plain members both named `twin.txt`. | The zip is delivered and each member submitted once. | — |
| `aTruncatedZipIsNeverAPlainFile` | `plugins/extract_damaged_test.go` | Four zip fixtures (AES, ZipCrypto, known password, corrupted AES) cut at 10, 20, 50 and 90%, under the default policies, then with `encrypted` at `pass` and `extract_error` at `as_file`. | Default: each stays in INPUT, damaged or encrypted. Otherwise each is delivered not analyzed `encrypted`. | — |
| `aSevenZipWithAFlippedStartHeaderByteIsNeverAPlainFile` | `plugins/extract_damaged_test.go` | The 7z fixtures with encrypted headers and with encrypted content, one byte of the start header (offsets 8 to 31) flipped per file. | Each stays in INPUT, reported damaged or inconsistent. | — |
| `otherTruncatedArchivesAreNeverPlainFiles` | `plugins/extract_damaged_test.go` | A gzip, a tar, an unencrypted 7z, an xz and a bzip2 cut short. | Each stays in INPUT, reported damaged or inconsistent. | 7-Zip |
| `aTruncatedZipNestedInARealArchiveIsNeverAPlainFile` | `plugins/extract_damaged_test.go` | An AES zip cut at 50% inside a zip and inside a 7z, under the default policies, then with `encrypted` at `pass` and `extract_error` at `as_file`. | Default: the outer archive stays in INPUT with the encrypted error of its member. Otherwise it is delivered with that member listed not analyzed `encrypted`. | 7-Zip |
| `anArchiveTheExtractorCannotOpenIsAnalyzedWholeUnderTheLimit` | `plugins/extract_damaged_test.go` | The default `max_file_size`, under the default policies, then with `encrypted` at `pass` and `extract_error` at `as_file`: an AES zip and a known-password zip cut at 10 and 20%, the 7z fixtures with encrypted headers and with encrypted content with a start header byte flipped, and two texts that start with `PK\x03\x04` and `BZh9`; the service flags the 7z with encrypted content and the `BZh9` text. | Each is submitted once, whole: the flagged ones are quarantined `malware-detected`, the others delivered; the log says for each that an archive the extractor cannot open was analyzed whole. | — |
| `anArchiveWithLinksAndAnEmptyMemberIsDeliveredAndListsThem` | `plugins/extract_links_test.go` | A tar and a zip of a plain member, an empty member and two symlinks (to `/etc/passwd` and `../../etc/shadow`); a tar of two symlinks only. | All three are delivered. The tar and the zip list exactly the empty member as `empty` and the two links as `symlink`; the tar of links lists its 2 links as `symlink`. | — |
| `whatIsNotTypedAsAnArchiveStaysAPlainFile` | `plugins/extract_damaged_test.go` | `extract_min_size` 1 B; a cut PNG and a binary blob that 7-Zip refuses. | Both are delivered. | — |
| `aTextThatStartsLikeAnArchiveStaysInInput` | `plugins/extract_damaged_test.go` | Three texts that start with `BZh9`, `PK\x03\x04` and `070707`. | Each stays in INPUT, reported damaged or inconsistent. | — |
| `aForgedLineCannotForgeARefusalOfThePassword` | `plugins/extract_forged_names_test.go` | `encrypted` at `mitigate`; a forged `ERROR: Wrong password` line in a tar hard link target, in the name of a zip member below a file, then in a tar symlink target and name. | Each stays in INPUT, damaged or inconsistent, and is not quarantined as encrypted. | — |
| `twoMembersOfOneNameAreNotAnEncryptedArchive` | `plugins/extract_forged_names_test.go` | `encrypted` at `mitigate`; a tar of two members named `a`. | Delivered. | — |
| `aMemberThatTheArchiveMakesImpossibleIsAnAnomaly` | `plugins/extract_forged_names_test.go` | A tar with a folder over a file; a tar with a hard link toward a folder. | Each stays in INPUT, damaged or inconsistent, with one report entry. | — |

### Size limits and bombs

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `unanalyzablePolicy` | `core/analysis_test.go` | `max_file_size` 1 MiB and one `unanalyzable_policy` key at each of its values (`too_big`, `empty`, `analysis_error`); a 2 MiB file, an empty file, a file whose analysis fails or a malware whose analysis also fails, beside a control file. | The control file is always delivered. `error` keeps the file in INPUT, `skip` leaves it there unreported, `mitigate` quarantines it (console reason `toobig`, `invalid` or `error`), `pass` delivers it reported not analyzed; the service gives no verdict on the too big file, nor on the empty file under `pass`. The malware is quarantined under every `analysis_error` value. | — |
| `extractionBombsAreStopped` | `plugins/extract_limits_test.go` | A zip and a gzip that inflate to 64 MiB, with the recursive extraction limit at 4 MiB. | Each is reported with an error naming the extraction limits, stays in INPUT and is not delivered. | — |
| `aMemberForgingAHugeSizeIsNeverDelivered` | `plugins/extract_forged_sizes_test.go` | A zip of one stored member of about 1 KiB whose directory declares 8 GiB; default policies, then `too_big` and `encrypted` at pass. | Each time it stays in INPUT, reported damaged or inconsistent. | — |
| `aGzipWithAForgedSizeIsNeverDeliveredUnanalyzed` | `plugins/extract_forged_sizes_test.go` | A gzip of 1 KiB whose ISIZE announces 3.75 GiB, alone and inside a zip; budget 1GB, `too_big` and `encrypted` at pass. | Both stay in INPUT, reported damaged or inconsistent. | — |
| `aGzipReallyOverTheBudgetStillFollowsTooBig` | `plugins/extract_forged_sizes_test.go` | A gzip of 24 MiB of zeros; budget 4MiB, `too_big` and `encrypted` at pass. | Delivered, its member listed left out by the extraction limits. | — |
| `aForgedZipOfEmptyPackedMembersIsABomb` | `plugins/extract_forged_sizes_test.go` | A zip of 40 members, each declaring 90 MB with no packed byte, under the default limits. | Reported in error within 30 s, never submitted, the file stays in INPUT, and the work folder never held more than 64 MiB. | — |
| `aSolidSevenZipWithAHugeFirstMemberIsLeftOutAndNotWrittenOut` | `plugins/extract_limits_test.go` | `recursive_extract_max_size` 100 MiB; a solid 7z whose first member is 150 MiB of zeros. | The file stays in INPUT, its report says it was left out by the extraction limits, and the work folder never held more than 64 MiB. | 7-Zip |
| `anOverLimitDocumentIsDeliveredWithItsMembersUnchecked` | `plugins/extract_limits_test.go` | A docx, a jar and an apk of 10,001 entries. | Each is analyzed whole, submitted under its own path and delivered; its report lists members as not analyzed for the extract limit with the exact count. | — |
| `anOverLimitDocumentThatIsMalwareIsQuarantined` | `plugins/extract_limits_test.go` | An over-limit docx that the service flags. | It is quarantined, and its report lists no unchecked member. | — |
| `membersLeftOutByTheLimitsFollowTooBig` | `plugins/extract_limits_test.go` | `too_big` at `error`, `pass` and `mitigate`: a member over `max_file_size`, members over the total size, a file budget of 10 on 1500 members, every member over `max_file_size`, a nested zip whose only member is too big. | `error`: stays in INPUT, reported left out by the extraction limits. `pass`: delivered, the members left out listed with their reason and exact count (the list capped at 1000 of the 1490), 10 members submitted. `mitigate`: quarantined with the reason `too-big`. | — |
| `anOrdinaryZipOverTheLimitsIsStillHeld` | `plugins/extract_limits_test.go` | A plain zip of 10,001 entries beside an over-limit docx. | The docx is delivered; the zip stays in INPUT, reported as left out by the extraction limits. | — |
| `aMemberAboveMaxFileSize` | `plugins/extract_limits_test.go` | `max_file_size` 1 MiB; a zip holding a stored zip above 1 MiB (two 768 KiB random members and a detected sample); a zip with one 2 MiB random member that is not an archive. | The nested zip is opened, the sample is analyzed, and the outer zip is quarantined. The zip with the plain member stays in INPUT, reported with "size 2 MiB exceeds max_file_size 1 MiB". | — |
| `theMembersOverTheBudgetInBytesAreNeverWrittenOut` | `plugins/extract_budget_test.go` | `too_big` at `pass`; `recursive_extract_max_size` 10 MiB and a 7z with a 30 MiB member of zeros and a small one; `recursive_extract_max_size` 2 MiB + 100 B and a 7z of four 1 MiB members. | Delivered with the members over the budget listed `extract-limit` (the big one; two of the four); the work folder never grew by more than 1 MiB, then by more than the budget plus 2 MiB. | 7-Zip |
| `theBudgetInFilesIsExactAndTheRestIsListed` | `plugins/extract_budget_test.go` | A 7z of 40 members; `recursive_extract_max_files` 10, 40, then 1500. | 10: delivered with 30 members listed `extract-limit`, the first 10 submitted once, the others never. 40 and 1500: every member submitted once, none listed. | 7-Zip |
| `theRemainingBudgetShrinksFromOneLevelToTheNext` | `plugins/extract_nested_limits_test.go` | A zip of a plain member and a nested zip of 9 members of 100 bytes; a budget of 10 files, then a budget in bytes with room for 8 nested members. | Delivered with one member listed `extract-limit` each time. | — |
| `anArchiveBeyondTheDepthFollowsTheStricterPolicy` | `plugins/extract_nested_limits_test.go` | `recursive_extract_max_depth` 1; a zip holding a nested zip, under the nine pairs of `too_big` and `encrypted` values. | The nested zip is submitted once and its member never analyzed. Any `error` keeps the outer zip in INPUT with the unopened-archive error; else any `mitigate` quarantines it with the reason `too-big`; both at `pass` deliver it with the nested zip listed `extract-limit`. | — |
| `anArchiveBeyondTheDepthKnownAsMalwareIsMalware` | `plugins/extract_nested_limits_test.go` | Depth 1, `too_big` and `encrypted` at `pass`; a zip holding a nested zip that the service flags. | Quarantined; the nested zip is named among the malicious members. | — |
| `anOrdinaryBinaryAtTheMaximumDepthIsAnalyzed` | `plugins/extract_nested_limits_test.go` | Depth 1, `too_big` and `encrypted` at `error`; a zip holding a small binary. | Delivered with no member listed; the binary is submitted once. | — |
| `TestTreeSize` | `plugins/tree_size_test.go` | Helper test: a folder with files, a sub-folder and two symlinks. | `treeSize` adds regular files only (links count for nothing) and fails on a missing folder. | — |

### Encryption

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `anOverLimitDocumentWithAnEncryptedMemberFollowsTheEncryptedPolicy` | `plugins/extract_encryption_test.go` | `encrypted` at `error`: for docx, jar and apk, an over-limit document with one ZipCrypto member and a control without; an over-limit docx whose last member is AES-encrypted with the encryption flag cleared in both headers. `encrypted` at `pass`: an over-limit docx with an encrypted member. | `error`: the control is delivered; the encrypted one, AES without flag included (the method is what counts), stays in INPUT with the encrypted-file error. `pass`: delivered, a report entry says not analyzed for `encrypted`. | 7-Zip |
| `aDocumentInAFullArchiveFollowsTheEncryptedPolicy` | `plugins/extract_encryption_test.go` | `encrypted` at `error`: an outer zip of 9,999 plain files holding a document with an encrypted member, and the same outer zip with a plain document. `encrypted` at `pass`: the outer zip holding an encrypted document. | `error`: the first is held in INPUT with the encrypted error; the second is delivered, analyzed, with one report entry and the document members listed as not analyzed for the extract limit (`word/document.xml` among them). `pass`: the outer archive is delivered and its report marks the encrypted outcome. | — |
| `anEncryptedArchiveFollowsTheEncryptedPolicy` | `plugins/extract_encryption_test.go` | `encrypted` at `error`, `pass` and `mitigate`; a ZipCrypto zip, an AES zip, a 7z with encrypted headers, a 7z with encrypted content, a zip of a plain and a ZipCrypto member (`mixed.zip`), and a ZipCrypto zip nested in a plain zip. | `error`: stays in INPUT with the encrypted error; `pass`: delivered, not analyzed `encrypted` (the nested one listed as a member); `mitigate`: quarantined with the reason `encrypted` (the nested one named as a malicious member). | — |
| `extractErrorAsFileWithEncryptedPass` | `plugins/extract_encryption_test.go` | `extract_error` at `as_file`, `encrypted` at `pass`, one archive per run: cut encrypted zips and 7z, plain archives followed by encrypted ones, members with a path component, a name or a depth over the limit, the homonym and collision fixtures, a corrupted AES zip, a cleared encryption bit, a CRC error, zip and tar folder entries that hold data. | Each is delivered, not analyzed `encrypted`, never `extract-error`. | 7-Zip |
| `TestAESDocumentHasNoEncryptionFlag` | `plugins/extract_encryption_test.go` | Helper test: builds the AES document of `anOverLimitDocumentWithAnEncryptedMemberFollowsTheEncryptedPolicy`. | The member is method 99 and its flag is clear in the local and central headers; without clearing, the local flag is set. | 7-Zip |
| `anUnopenedArchiveOverTheLimitFollowsTheEncryptedPolicy` | `plugins/extract_archives_test.go` | `max_file_size` 1 KB, `extract_error` at `as_file`, `encrypted` at `pass`; a 4 KB file that starts with a RAR header. | Delivered, not analyzed `encrypted`. | — |
| `aDetectionOfAnEncryptedArchiveWinsOverTheEncryptedPolicy` | `plugins/extract_encryption_verdicts_test.go` | A ZipCrypto zip that the service flags; `encrypted` at `error`, `pass` and `mitigate`. | Quarantined as `malware-detected` each time. | — |
| `anEncryptedArchiveOverMaxFileSizeIsNotSubmitted` | `plugins/extract_encryption_verdicts_test.go` | `max_file_size` one byte under the ZipCrypto fixture, `too_big` at `error`, `encrypted` at each value; the fixture alone, then nested in a plain zip. | Alone: never given a verdict, it follows the encrypted policy (INPUT with the encrypted error, delivered `encrypted`, quarantined `encrypted`). Nested: the plain zip stays in INPUT, its member left out by the limits and never analyzed. | — |
| `aKnownPasswordOpensTheArchive` | `plugins/extract_encryption_verdicts_test.go` | A zip encrypted with the default password `infected`; `encrypted` and `too_big` at each value. | Delivered with no member listed; its member submitted once. | 7-Zip |
| `encryptionIsToldFromCorruption` | `plugins/extract_encryption_verdicts_test.go` | `encrypted` at `pass`; 10 fixtures: corrupted AES zips, ZipCrypto with an unknown password, a wrong configured password after the right one, a forged comment, corrupted 7z (solid or not), homonyms, an empty member beside encrypted ones, 250 plain members beside one encrypted. | What an encryption explains is delivered, not analyzed `encrypted`; a corruption stays in INPUT, damaged or inconsistent. | — |

### Analysis errors and detections

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `analysisErrorInAnArchiveMember` | `plugins/extract_archives_test.go` | The same three values; a zip with a member whose analysis fails. | `error`: stays in INPUT, reported in error; `mitigate`: quarantined; `pass`: delivered. | — |
| `passNeverBypassesTheOtherPolicies` | `plugins/extract_archives_test.go` | `analysis_error` at `pass`, `encrypted` and `too_big` at `error`; an encrypted zip and a 2 MiB file over a 1 MiB limit. | Both stay in INPUT. | — |
| `aVerdictOnAnotherSHA256IsAnErrorWithoutAction` | `core/service_sha_test.go` | The service answers clean about another SHA256 (`OtherSHA256`). | The file stays in INPUT, reported with the error "analysis of another content". | — |

### Path and type rules

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `pathFiltersJudgeTheLogicalPath` | `plugins/extract_paths_test.go` | Path rules (forbidden and skipped) with the extract plugin; files in plain, trusted and forbidden folders, a file both forbidden and in the trusted folder, a zip with a member under a forbidden folder, a clean zip. | Forbidden files and archive are quarantined, including the file that is also skipped; the trusted file is delivered without analysis and reported skipped; ordinary content is analyzed. | — |
| `aNewlineInAnArchiveNameDoesNotEscapeAForbiddenPath` | `plugins/extract_paths_test.go` | Rule `^/.*\.zip$`; a zip named `pack\nx.zip`. | It is quarantined. | — |
| `pathRulesMatchTheRawAndTheSanitizedName` | `core/paths_test.go` | Forbidden `\.exe[^/]*$`, skipped `/tom/trusted[^/]*/` and `a_b\.txt$`; names with a trailing newline, an invalid UTF-8 byte and a control character. | The newline name is quarantined; the invalid-UTF-8 folder is skipped; the control-character file is analyzed, not skipped. | — |
| `aSkippedArchiveIsStillCheckedAgainstTheForbiddenPaths` | `plugins/extract_paths_test.go` | `.exe` forbidden; three zips in a skipped folder: one with a forbidden member, one with two `.exe` members, one without. | The one without is delivered, skipped, with no member analyzed; the others are quarantined, and the report of the one with two `.exe` members names both among the malicious ones. | — |
| `filetypeFilter` | `plugins/filetype_filter_test.go` | One at a time: `image/png` forbidden with a zip holding a real PNG and one without; a skipped folder plus `image/png` forbidden, the same PNG outside and inside the folder; agent mode, `image/png` forbidden, a PNG quarantined, restored, then a copy elsewhere; a skipped folder plus `image/png` skipped, a PNG in the folder and one outside. | The zip with the PNG is quarantined, the other delivered; both PNG copies are quarantined (two containers), the skipped text file delivered unanalyzed; the restored PNG is delivered restored, the copy quarantined, two `filetype` mitigations; the PNG in the folder is delivered reported skipped path, the other skipped type. | — |
| `anInvisibleCharacterAfterTheExtensionDoesNotEscapeAForbiddenPath` | `plugins/extract_paths_test.go` | A zip with a member `a.exe` followed by U+200B, then by U+FE0F, `\.exe$` forbidden. | Quarantined; the report names the member with the reason `filtered-filepath`. | — |
| `theFoldedNameDoesNotWidenASkipRule` | `core/paths_test.go` | Skip rules `/tom/a\.log$` and `/tom/skipped/.*\.log$`; files `a<U+200B>.log` and `skipped/b<U+200B>.log`. | The first is analyzed (not skipped), the second is skipped and not analyzed. | — |
| `aSkipRuleThatOnlyMatchesTheMangledFolderNoLongerSkips` | `core/paths_test.go` | A skip rule that only the folded form of `trusted\xff` matches. | The file is analyzed and not reported skipped. | — |

### Restore

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `restoreNeverReplacesAFile` | `core/restore_test.go` | `empty: skip`; an empty file occupies the original place; the console asks to restore. | Refused with "destination already exists", container kept, the other file unchanged, nothing in OUTPUT; once the test removes it, the same restore works. | — |
| `restoreWithoutRegistryEntry` | `core/restore_test.go` | A malware quarantined, then the connector restarts, losing the in-memory registry, on another watched folder or on the same one; then a restore. | Another folder: refused ("below a watched path"), container kept, no file written to the original place or delivered. Same folder: the restore is served, the file is delivered, and the console gets a `quarantine-restore-unregistered` error. | — |
| `aRestoredFileIsListedAsNotAnalyzed` | `core/restore_test.go` | A malware quarantined then restored, and a clean file. | One restored entry with reason `restored` and the restored mark, no detection or error; the earlier detection stays in the reports; the clean file has no reason. | — |
| `aRestoredContentAtOtherPathsIsANewFile` | `core/restore_test.go` | A restored malware, then the same content under a forbidden path and in another folder. | The restored file is delivered restored; each copy at another path is a new file: quarantined under the forbidden path with the reason `filtered-filepath`, analyzed and quarantined in the other folder; mitigations `malware`, `filepath`, `malware`. | — |
| `aRestoredArchiveIsDeliveredWithoutBeingListed` | `plugins/extract_paths_test.go` | Agent mode, `\.exe$` forbidden; a zip with a detected member, then a zip with a `.exe` member and a detected one, each quarantined then restored; then a copy of the second in another folder. | Both restored zips are delivered restored, their restored entries list and extract nothing; the copy is quarantined `malware-detected`; three `malware` mitigations. | — |
| `aRestoredArchiveWhoseNamesCannotBeListedIsDeliveredRestored` | `plugins/extract_paths_test.go` | Agent mode, `\.exe$` forbidden, `encrypted` at `mitigate`, 2 s rescan; a 7z with encrypted headers and an unknown password, quarantined then restored; then the same 7z in another folder. | The restored 7z is delivered without a new submission, its restored entry has no error and the reason `restored`; the copy is quarantined. | 7-Zip |
| `aRefusedRestoredFileStaysInInputWithoutRetry` | `core/restore_test.go` | A restored malware; then the console turns quarantine and delete off; the content is dropped under a forbidden path. | It stays in INPUT, no container is created, and it is reported once. | — |
| `aRestoredEmptyFileDoesNotMakeTheOtherEmptyFilesSafe` | `core/restored_content_test.go` | Agent mode, `empty` at `mitigate`; an empty file quarantined and restored, then another empty file in another folder. | The first is delivered restored; the second is quarantined; two `invalid` mitigations. | — |
| `aFileRestoredInAnOldRegistryStaysReleasedAtItsPlace` | `core/restored_content_test.go` | Agent mode; a restart on a registry of the previous version, indexed on the SHA256, that holds the restore of a malware at `tom/kept.bin`; the malware dropped there and in `tom/other/`. | The file at its place is delivered with a restored entry; the copy in `tom/other/` is quarantined and not reported restored. | — |
| `tomsReleaseDoesNotFreeJerrysCopy` | `core/release_per_file_test.go` | Agent mode, move on, or move off with a 1 s rescan; a malware of `tom` quarantined and restored, then the same content dropped by `jerry`. | The copy of `jerry` is quarantined, neither reported restored nor delivered. Move on: the file of `tom` stays in OUTPUT. Move off: it stays in INPUT, intact over many rescans, never quarantined again. | — |
| `aReleaseHoldsUnderAnotherSpellingOfItsFolder` | `core/release_per_file_test.go` | Agent mode, move off, 1 s rescan, registry on disk; a malware quarantined and restored, then a restart with INPUT spelled the same, with `..`, or with `//` and `./`; then the content dropped under `Tom`. | The restored file stays in INPUT, intact over many rescans, never quarantined again; the copy under `Tom` is quarantined. | — |
| `aLinkToAReleasedFileReleasesNothing` | `core/release_per_file_test.go` | Agent mode, move off, 1 s rescan, `follow_symlinks` off or on; a malware quarantined and restored, then a link to it in another folder. | On: the link is quarantined. Off: it is not, once a file beside it is reported. The link is never reported restored; the released file stays intact over many rescans, never quarantined again. | — |
| `aReleasedFileChangedInPlaceIsANewFile` | `core/release_per_file_test.go` | Agent mode, move off, 1 s rescan; a malware quarantined and restored, then overwritten in place by a clean content under a forbidden path (which the release spared) or by another malware, then the released content written back. | The new content is quarantined; the released content written back stays in INPUT, intact over many rescans, never quarantined again. | — |

### Quarantine containers

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `aContainerIsWrittenInItsFormatAndRestoredWhole` | `core/quarantine_test.go` | Agent mode; malware quarantined in `zip`, `tar` and the default format: plain, empty (`empty` at `mitigate`), 255-byte name, binary content; then restored. | The container starts as a zip only in the zip format; the restored file is delivered with its content, no temporary file is left and the container is removed. | — |
| `aFormatChangeKeepsTheOldContainersRestorable` | `core/quarantine_test.go` | A tar container, then `update-config` to zip and a second malware. | The new container is a zip; both are restored and delivered with their content. | — |
| `anUnknownQuarantineFormatIsRefused` | `core/quarantine_test.go` | Format `rar` at start; then, once a first file is delivered with `tar`, on `update-config`. | The start is refused with the validation error of the `format` key; the task is acknowledged with that error and the next malware goes to a tar container. | — |
| `aHostileRestoreIDIsRefused` | `core/quarantine_test.go` | Restores with IDs that are not 64 hex characters (traversal, slash, NUL, newline, absolute path). | Each is acknowledged with "invalid quarantine id". | — |
| `aSparseFileOver5GiBIsRestored` | `core/quarantine_test.go` | Opt-in with `GMHOST_LARGE_TESTS=1`; a sparse file over 5 GiB quarantined under `too_big` at `mitigate`, in tar and zip. | It is restored and delivered with its size and its last bytes. | — |

### Sessions and reports

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `sessionsCloseAndReopen` | `plugins/session_test.go` | Session delay 2 s; two files dropped one after the other. | Two session reports, each with one entry for its file. | — |
| `sessionReportIsAPDF` | `plugins/report_test.go` | Agent mode with the `report` plugin; a malware is dropped. | The exports hold only a `%PDF` file with the reserved name, and no `session-report-fallback` error was sent. | — |
| `failingReportGeneratorFallsBackToJSON` | `plugins/report_test.go` | Agent mode, a custom template that parses at start and fails at every execution; a file of `tom` with `report_retries` 1 or 3 (`report_timeout` 30 s), then a file for each of `tom`, `jerry` and `spike` with no retry (the default `report_timeout`). | Each owner gets one JSON report under the reserved name with its delivered file, no PDF, and the console gets one `session-report-fallback`. | — |
| `aStopWritesOneSessionReport` | `plugins/session_test.go` | Session delay 1 h; a plain file, or a zip in a zip in a zip with the extract plugin; SIGTERM once delivered. | Exit 0 and exactly one session report across all owners, naming the file; the deepest member is submitted under its archive path. | — |
| `aSessionIsClosedAtMaxDuration` | `plugins/session_test.go` | Session delay 1 h, `max_duration` 5 s. | A private spool (mode 600) exists while open and no report yet; the session closes by itself with one report and no spool; the next file opens a second session. | — |
| `aSessionIsClosedAtMaxSpoolSize` | `plugins/session_test.go` | `max_spool_size` 1 MiB (the minimum), delay 1 h, 3000 files; SIGTERM once they are delivered. | Every file is delivered, and there are at least two session reports. | — |
| `theSpoolOfACrashedRunIsRecovered` | `plugins/session_test.go` | A file delivered with its session open; the process is killed with SIGKILL and restarted. | The old work folder is removed; the report of the session is written at the restart and its spool removed. | — |
| `aSessionWhoseReportCannotBeWrittenIsWrittenAfterARestart` | `plugins/session_test.go` | Agent mode, the exports read-only (skipped as root); a file delivered, its session closed while running (delay 2 s) or open until SIGTERM (delay 1 h); the exports made writable again and the connector started again. | No session report before the restart; after it, exactly one report entry names the file. Closed while running: the console gets `session-report-pending`, then its resolution. Never `session-report-lost`. | — |
| `aDepositOfSeveralHundredFilesBehindASaturatedWorkerIsOneSessionAndOneReport` | `plugins/session_test.go` | One worker; 150 files of `tom`, a slow analysis of a file of `jerry`, 150 more files of `tom`. | `tom` gets one report with the 300 files. | — |
| `aFileThatChangesDuringItsAnalysisNeverBlocksTheSession` | `plugins/session_test.go` | One worker held by the slow analysis of `jerry`; a file of `tom` under analysis is deleted, rewritten, replaced by a link, emptied, or deleted and recreated. | The session of `tom` closes with a report, its first file delivered. Rewritten or recreated: the new content is delivered; emptied: delivered, reported `empty`; deleted or a link: reported once with its original SHA256 and the error `file changed during analysis`, not delivered, the link left in INPUT. | — |
| `aQueueSaturatedBeyondTheInflightTimeoutClosesTheSession` | `plugins/session_test.go` | `inflight_timeout` 3 s, one worker held 20 s; two files of `tom` wait. | The session closes before the slow analysis ends; each of the three files is in exactly one report. | — |
| `aFileAtTheNameOfTheSessionReportIsLeftIntact` | `plugins/session_report_test.go` | Session delay 1 h; once the session is open, a file, a link to a file outside the exports, or a dangling link at the name of its report; SIGTERM. | What was there is unchanged, and the target of the link is neither written nor created; one report under another name names the file; no temporary file is left. | — |
| `everyWayOutOfThePipelineClosesTheSession` | `core/pairing_test.go` | One at a time: a clean file, a malware, a file submitted while the service answers 503. | One session report each time; the failed file stays in INPUT with the injected error. | — |
| `aForcedCloseWritesItsReportAndLosesNoFile` | `plugins/session_test.go` | A result held 20 s keeps a file in flight. `max_duration` 5 s, one worker: a file delivered, the slow file, a third file waiting for the worker. Delay 1 s, two workers, agent mode: the spool folder made read-only once the first session is reported (skipped as root), then the slow file and a third one. | The forced close writes its report before the slow analysis ends, with only the delivered file it held (the first file, or the third one); the console gets `session-spool-error` for the spool. The other files come in later reports; each file is in exactly one report, none in error. | — |
| `aFileWaitingForARetryDoesNotHoldItsSession` | `plugins/session_test.go` | Session delay 1 s, 8 s rescan; the service answers 503 to the first attempt and the first retry, then recovers. | The first report is written after one attempt only and lists the file in error; the second lists it without error (the failed retry opened no session) and the file is delivered. | — |
| `everyWayOutOfThePipelineWithPluginsClosesTheSession` | `plugins/pairing_test.go` | One at a time: a PNG skipped by `filetype_filter`, a cut zip, a text file with the extract plugin on. | One session report each time: the PNG delivered skipped, the zip in INPUT damaged, the text delivered. | — |

### Labels and names

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `aLongLabelIsCappedKeepingTheTail` | `plugins/extract_archives_test.go` | A member whose label (host path plus member path) exceeds 4096 bytes. | The label sent is at most 4096 bytes, starts with `…`, keeps the tail of the path and is valid UTF-8. | — |
| `aBidiOverrideInANameIsMaskedForTheServiceAndTheConsoleOnly` | `core/names_test.go` | A malware named with U+202E. | The service gets `_`, the console line shows U+FFFD, the JSON report keeps the raw name. | — |
| `aNewlineAndAnOverrideInANameMakeOneConsoleLine` | `core/names_test.go` | A name with a newline, `time: forged` and U+202E. | One console line with both characters shown as U+FFFD and no forged line. | — |
| `aNameThatImitatesTheNextFieldsStaysInsideTheQuotes` | `core/names_test.go` | Names `x, flagged: false` and one with a quote and fake fields. | One console line each, holding the quoted name followed by the real fields. | — |
| `anArchiveNamedByTheDepositorIsRunUnderAName` | `plugins/extract_forged_names_test.go` | `encrypted` at `pass`; a 7z with encrypted headers named with a newline, a tab, an escape sequence, U+202E, a leading `-`, accented letters or invalid UTF-8; with the password `infected` known, then with none. | Known: delivered, its member submitted once. Unknown: delivered not analyzed `encrypted`, the member never analyzed. | 7-Zip |

### Shutdown

These tests carry the tags of their package, like the other scenarios. Where
a row says the service never answers, the fake GMalware is in hang mode.

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `TestShutdown_sigtermDuringTheAnalysisOfAnArchive` | `plugins/lifecycle_test.go` | A zip being analyzed, the service never answers; SIGTERM, timeout 4 s. | Exit code 0 within the timeout plus 2 s, work folder removed, the archive still in INPUT. | — |
| `TestShutdown_aSecondSignalStopsImmediately` | `core/shutdown_test.go` | Analysis blocked, timeout 30 s; two SIGTERM. | The process ends within 3 s, killed by SIGTERM (the default action). | — |
| `TestShutdown_aTooShortTimeoutRefusesToStart` | `core/shutdown_test.go` | `--shutdown-timeout 1s`. | The start is refused with a message naming `shutdown_timeout`. | — |
| `TestShutdown_anAnalysisThatEndsWithinTheDrainIsDelivered` | `core/shutdown_test.go` | A result delayed 1 s, the default shutdown timeout; SIGTERM once the file is submitted. | Exit 0 within twice the timeout, the verdict given after the signal, the file in OUTPUT and one report entry, delivered and without error. | — |
| `TestShutdown_aSignalStopsCleanly` | `core/shutdown_test.go` | Analysis blocked, timeout 4 s; SIGINT, or SIGTERM in agent mode. | The work folder exists before the signal; exit 0 within the timeout plus 5 s, work folder removed, the file still in INPUT as it was, nothing in OUTPUT nor in the quarantine. | — |

### Self-tests of the invariant, the fakes and the helpers

These carry the `linux` tag only. They start no connector; some start the fake
servers. They check the tools the scenarios rely on.

| Test | File | Sets up | Asserts | Needs |
| --- | --- | --- | --- | --- |
| `TestOutputViolations` | `internal/harness/invariant_test.go` | OUTPUT and reports filled by hand, one case per rule. | The checker returns the expected violation, or none for the legitimate cases. | — |
| `TestOutputViolations_lockReport` | `internal/harness/invariant_test.go` | Detection reports with traps (not a report, unknown field, trailing data, a second report, a clean file behind the name, a file not programmed as malware, no container in the quarantine, the mitigation ID of another file, no SHA256). | Each trap is flagged; a real detection is accepted. | — |
| `TestOutputViolations_lockReportOfAnArchive` | `internal/harness/invariant_test.go` | A detection report of an archive, declared or not. | Accepted only for a declared archive with a malware or flagged member. | — |
| `TestOutputViolations_lockReportOfARestoredMalware` | `internal/harness/invariant_test.go` | A detection report whose container is gone. | Flagged until the restore is declared and the reports show it. | — |
| `TestOutputViolations_lockReportMitigationIDWhenTheQuarantineIsOff` | `internal/harness/invariant_test.go` | A detection report with no mitigation ID, the SHA-256 of the file, the ID of a container, or the SHA-256 of another file, quarantine on or off. | With the quarantine off, no ID and the SHA-256 of the file are accepted; every other case is flagged. | — |
| `TestOutputViolations_lockReportTraps` | `internal/harness/invariant_test.go` | A detection report padded past the read bound; a programmed malware named like a report. | Both are flagged. | — |
| `TestEffectiveMaxFileSize` | `internal/harness/invariant_test.go` | Size values and `gmalware_syndetect` forms. | Values above 100 MiB, zero, are brought to 100 MiB; invalid values and any `gmalware_syndetect` are refused. | — |
| `TestRows` | `internal/harness/scenario_test.go` | Folders, reports, detection reports, submissions and console events filled by hand, one case per check of `harness.Run`. | Each row of the table says what is wanted and observed, and passes or fails as it should. | — |
| `TestTable` | `internal/harness/scenario_test.go` | Rows that pass and fail, few and many. | The exact rendering of the table; past 50 rows only the failing ones are shown. | — |
| `TestErrLog` | `internal/fakes/errlog/errlog_test.go` | Failing writers and cut bodies. | A closed connection is a note and, while a body is read, an aborted upload; other failures and cut bodies are errors; a cancelled request does not excuse one. | — |
| `TestGMalware_programmable` | `internal/fakes/gmalware/gmalware_test.go` | The fake asked directly. | Verdict per content, 404 for an unknown analysis, outage and recovery, delay. | — |
| `TestGMalware_givenOnlyOnceWritten` | `internal/fakes/gmalware/gmalware_test.go` | A result written to a failing writer, then to a recorder. | The verdict is given only in the second case. | — |
| `TestGMalware_givenOnlyToAClientThatWaited` | `internal/fakes/gmalware/gmalware_test.go` | A slow result with a client that gives up, then one that waits. | Given only to the client that waited. | — |
| `TestGMalware_recordsTheSubmittedName` | `internal/fakes/gmalware/gmalware_test.go` | Submissions under several names. | The raw names are kept in order, per content; a caller cannot change them. | — |
| `TestGMalware_delayResultOf` | `internal/fakes/gmalware/gmalware_test.go` | One content whose result is delayed, and another. | Only the result of that content waits. | — |
| `TestGMalware_answerOtherSHA256` | `internal/fakes/gmalware/gmalware_test.go` | A content marked with `AnswerOtherSHA256`, and another. | Only the result of the marked content carries another SHA256. | — |
| `TestGMalware_searches` | `internal/fakes/gmalware/gmalware_test.go` | Search requests, answered or during an outage. | Each one is recorded, in order. | — |
| `TestFakeConsole_protocol` | `internal/fakes/console/console_test.go` | Protocol errors sent to the fake console. | Wrong method, no key, unknown route and bad event give 400 and four recorded errors; an unacknowledged task is not acknowledged. | — |
| `TestBigDocument` | `plugins/documents_test.go` | The document builder for docx, jar, apk, with and without an encrypted member. | Entry count, head entries, encrypted members, size, uniqueness; a plain zip is not typed as a document. | — |
| `TestOuterWithDocument` | `plugins/documents_test.go` | The outer archive builder. | 10,000 entries below the limit on its own, the document last, readable members. | — |
| `TestOverLimitViolations` | `plugins/documents_test.go` | The over-limit report checker on a good entry and eight altered ones. | The good entry passes; each alteration gives its violation. | — |

## 6. Known limits

- **Linux only.** Every file but the fakes carries the `linux` build tag. The harness uses
  `/proc`, process groups, signals and inotify counts. The Windows build of the
  connector (README) has no scenario here.
- **The real GMalware is never used.** The fake gives the same constant answers
  for every file (score 0 or 1000, one malware name) and has no detection
  logic: it tests how the connector reacts to verdicts, not detection. Its
  `/search/` answers 404, except during an injected failure, and `gmalware_syndetect` is not modelled (the
  harness refuses it, since the size limit differs).
- **The real console is not used.** The fake re-delivers tasks and does not
  reproduce the stricter handing-out of the real manager. Metrics are accepted
  and not checked.
- **Cut uploads have no scenario.** An aborted upload fails the test; only the
  self-tests exercise the count. The service failures in scenarios are a 503
  outage, the hang of the shutdown tests and the slow result of one content
  (T20a). Cut uploads are seen only where the fake drains a body (hang mode,
  injected failure); on a normal submission an unreadable body is not
  recorded, and only the invariant, which never sees a verdict "given" for it,
  catches a delivery.
- **Local filesystems only.** Every folder is under `t.TempDir()`; CephFS, NFS
  and other network filesystems, whose limits the README describes (dates,
  locks, inotify), are not covered. The watcher-off mode that is meant for them
  is checked only on a local disk.
- **Absence is judged over a window of 12 s.** An outcome in INPUT, with or
  without a report, is held for 12 s once every outcome is reached
  (`harness.Run`), or once a new report entry names the file or a probe is taken (`StaysInInput`);
  a later delivery or report is seen only by the check of `Run` at the stop.
  The other
  "not delivered" checks are made at one moment; the invariant at the end of
  the test covers OUTPUT.
- **Sizes are small on disk.** The largest file dropped is about 9 MiB, apart
  from the opt-in sparse file of over 5 GiB. The bombs claim much more once
  inflated: 64 MiB for the zip and the gzip, 150 MiB for the solid 7z, and
  3.6 GB declared by the forged zip, from files of a few KB to a few MB.
- **Two modes only.** Scenarios start the connector in `monitoring` or `agent`
  mode; other commands (`scan`, `quarantine`, `version`) are not run.
- **7-Zip scenarios depend on the machine.** The scenarios that run `7zzs`
  directly to build their input fail without it (section 5).
- **Some tests are slow and serial.** The two pressure tests without rescan
  wait for real quiet minutes of the monitor: about 1 min and 3.5 min. The
  tests that act on INPUT in the middle of a run (remove a file, change the
  mode of a folder, create a file at a given moment, hold a result) start the
  instance by hand. Neither kind runs in parallel.
