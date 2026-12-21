# Merge history: lessons, best practices, anti-patterns

Read this before resolving any upstream merge in this repository, together with
`SKILL.md` in this folder. After each merge, add an entry under "Merge log"
using the template at the end: the symptom, the root cause and its layer, the
lesson, and the guard that now protects it. Keep entries factual. Do not record
credentials or machine-specific secrets.

## Merge log

### 2026-12-21: `merge/1221` <- upstream `wiresock/proxifyre` v2.11.0 (`5c30454`)

- Symptom: upstream v2.11.0 added MSI start-type preservation across upgrade and repair, a `Test-InstallerPackage.ps1` script, and a GUI "Startup type" selector with its test. The fork GUI has no selector. Upstream's `ProxiFyre/Program.cs` registers the service with `StartManually`; the fork's does not, so `ProxiFyre.exe install` would register Topshelf's default, Automatic.
- Root cause (layer): engine install registration (`ProxiFyre/Program.cs`). The fork GUI calls `install` (`ProxiFyreUI/Infrastructure/ServiceManagement.cs:650`, `ProxiFyreUI/Forms/MainForm.cs:619`, `ConfigurationApplyCoordinator.cs:143`), so the Topshelf default reaches fork users.
- Lesson: before choosing a seam for an upstream fix in a fork-owned file, check whether the fork calls that code path. If it does, take the exact upstream hunk: one 5-line `StartManually` hunk, the smallest future conflict surface. Upstream's GUI selector and its test depend on `ProxiFyreUI.Infrastructure` types the fork does not have, so they were not taken; record that gap. Right after `git merge --no-commit`, restore fork-owned paths with `git checkout HEAD -- <path>` and run `git diff origin/main -- <paths>`, which must be empty. A clean auto-merge leaked upstream GUI files again. Docs that link to the GUI selector must be re-pointed (`services.msc`, `sc config`), or they become dead links to a missing `gui.md` anchor.
- Guard: `Test-MergeMaintenance.ps1 -VerifyConfigurationSchema` passes. `ProxiFyre.Tests` 1009 passed, 0 failed. The solution Release x64 rebuild has 0 errors; the 3 warnings (C4819 in `netlib/src/proxy/socks_local_router.h`, C4244 in `netlib-tests`) are in files this merge did not change. `Test-ArtifactProvenance.ps1` passes on `Build\exe` (`ProxiFyre.exe` and `socksify.dll` 2.11.0). The NLog pin `BC73462D...` matches `ProxiFyre/NLog.config`, which equals `origin/main`.
- Not verified: the MSI install and the deferred `sc.exe config` start-type actions, and runtime service registration after `ProxiFyre.exe install` (the `StartManually` effect). The solution build compiles `Package.wxs` only.
- Gap recorded: the GUI "Startup type" selector and `ServiceStartTypeTests.cs` were not taken (fork GUI authority).

### 2026-12-12: `merge/1211` from upstream `wiresock/proxifyre` v2.10.0

- Feature: per-rule `includeChildren` (upstream issue #198).
- Result: merge commit `6c870eb` (parents `73655e1` fork, `e6feeb2` upstream).
  Local only; not pushed.
- Gates: `ProxiFyre.Tests` 1009 passed, 0 failed. `netlib-tests` 539 verified,
  0 failed, 5 unsupported. `Test-MergeMaintenance` with
  `-VerifyConfigurationSchema` and `Test-ArtifactProvenance` passed.
- Runtime (Windows 10 19045, merged build from `Build\exe`, Public network):
  includeChildren on: the inherited child and both direct matches were proxied,
  and the outside-tree control was not. Off: the child was not proxied, and the
  direct matches were. DNS Proxy mode: the router starts with
  `Proxy via SOCKS5 proxy #0`. Traffic-level DNS was not verified, because the
  acceptance SOCKS server has no UDP relay.
- Largest time sink: runtime failures were investigated as code problems for
  too long before the environment control (the pre-merge baseline) was run. See
  "Debugging order" below.

## Best practices

### Identity and contracts at native boundaries

- Record the index base at each boundary. Managed `AddSocks5Proxy` returns a
  one-based handle (`index + 1`, or `-1` on failure). Native router APIs take
  zero-based indexes. Decode in the bridge (`socksify_unmanaged.cpp`), not in
  callers. `set_include_children` and `set_dns_routing` both needed this.
- Set native-only settings before the router starts. `set_proxy_include_children`
  must run before start.
- Check every native return value. A `-1` or `IntPtr.Zero` handle must never reach
  association or policy calls.

### Keep fork logic out of shared files

- Move fork validation into fork-owned helpers
  (`ProxyRuleDestinationRangePolicy.ValidateRanges`,
  `WarnIfIncludeChildrenIgnoresRanges`). The shared `ConfigurationValidator.cs`
  delta shrank to 4 lines, so future upstream edits conflict less.
- Each shared-file touchpoint should be a single call line.

### Project files

- In `*.vcxproj.filters`, put fork entries in their own `ItemGroup` with a
  comment, so upstream's lists merge cleanly.
- Keep the UTF-8 BOM and CRLF line endings. A merge dropped the BOM once. Compare
  the first bytes with `HEAD`.

### GUI and entry points (fork authority)

- Verify fork-owned paths on the committed merged tree, not on `HEAD` before the
  merge is committed: `git diff origin/main -- <paths>` and
  `git rev-parse HEAD:<path>`. Record each exception with its reason. Here,
  `ProxiFyre/ProxiFyreService.cs` differs by 5 lines (the `SetIncludeChildren`
  adapter).
- A GUI feature that is not taken from upstream must still round-trip unknown
  fields. The GUI save path uses `ConfigurationSerializer.CloneRule`.

### Tests and build

- `build.ps1` publishes `Build\`, then deletes `bin\` and `obj\`. Test binaries
  disappear with it. Restore and build directly before running tests (see
  Commands).
- Export with `git worktree` or copy submodules. `git archive` omits `external\`
  and `packages\`, so a baseline build fails.
- Pass mode switches as strings (`-Mode on|off|head`). A `$true` argument via
  `pwsh -File` failed to convert.

### Runtime proof

- Use a control. When a runtime check fails, run the pre-merge baseline through
  the same harness, with the same path and config, before changing code. If it
  fails the same way, the cause is outside the merge.
- Change one variable per run. Keep the executable path fixed across an on/off
  comparison. In this merge, a path change alone flipped the result.
- Count only the current run's evidence. Use a fresh work directory, delete
  copied logs, and filter by timestamp. A stale `socks5.log` once produced a
  false `proxied=True`.
- Keep the harness in the repository (for example under `scripts/`) with
  documented parameters. The probes for this merge lived in `%TEMP%` and cannot
  be re-run from the repo.
- Name the validation layer and its gap in the commit message, for example
  "DNS: log-level only, no traffic proof".

## Anti-patterns

- **Treating gates as runtime proof.** 1009 unit tests and a clean native verify
  say nothing about redirect behavior. State which layer each claim proves.
- **Assuming a reboot cleared the state.** Confirm a real cold boot:
  `LastBootUpTime` must change. Fast Startup "Shut down" does not restart the
  kernel. A reboot also does not remove persistent firewall rules.
- **Assuming elevation after a restart.** Check it:
  `WindowsPrincipal.IsInRole(Administrator)` must be `True`. In `whoami /groups`,
  `BUILTIN\Administrators` shown as "Group used for deny only" means a filtered
  token. A git "dubious ownership" error on an admin-owned repo is a symptom of
  the same thing.
- **Bypassing ownership checks.** Do not add `safe.directory` to get past an
  unelevated token's ownership error. Run from the correct token.
- **Trusting one passing run.** The only pass (23:40) used a firewall-allowed
  path. Explain why a run passed before counting it as proof.
- **Writing verification claims before proof, or leaving caveats after proof.**
  Update the commit message only after a fresh run proves the claim. Amend only
  if no remote contains `HEAD` (`git branch -r --contains HEAD` is empty and no
  upstream is set).
- **Clean auto-merges that drop fork behavior.** In this merge, upstream's UI
  checkbox leaked into the fork GUI with no conflict. See `SKILL.md`
  anti-patterns 5 and 9 for the same class of problem.
- **Slow firewall enumeration.** `Get-NetFirewallRule` piped to
  `Get-NetFirewallApplicationFilter` across all rules took minutes. Filter by
  `-DisplayName` first, then use `Where-Object` on `Action`. In this session, a
  call combining `-DisplayName` with `-Action` failed with a parameter-set
  error, so filter the results instead.
- **Accumulating test artifacts on the system.** Each new test path gained
  firewall Block rules: 28 rules across 14 paths in this merge. Use one stable
  test path with an explicit allow rule, and remove test rules when finished.

## Debugging order for "no proxying" or "no CONNECT"

1. Control: run the pre-merge baseline through the same harness. Identical
   failure means the environment, not the merge.
2. Engine log: is `Redirecting TCP` present? Is `TCP Redirect entry was found`
   present? A redirect decision with no listener hit means the connection never
   completed.
3. TCP table sample during the probe. A client stuck in `SynSent` to the original
   target means the handshake never completed.
4. NIC capture: `pktmon filter add -i <ip>`, then
   `pktmon start --capture --comp nics`, then `pktmon etl2txt`. Zero packets to
   the target means the packet was intercepted before the wire.
5. Windows Firewall: `Get-NetConnectionProfile` (Public or Private). Then
   `Get-NetFirewallRule -DisplayName <name>` piped to
   `Get-NetFirewallApplicationFilter`. Look for Block rules on the exact
   executable path. The redirect listener is an inbound connection, so on a
   Public profile its executable path needs an inbound Allow rule.

## Commands (verified in this repo)

After `build.ps1`, which deletes `bin\`, rebuild test binaries directly:

```
MSBuild socksify.sln /t:Restore /p:RestoreConfigFile=<NuGet.Installer.Config> /p:RestoreLockedMode=false
nuget restore socksify.sln -ConfigFile NuGet.Installer.Config -NonInteractive
MSBuild socksify.sln /m /t:Build /p:Configuration=Release /p:Platform=x64 /nologo /verbosity:minimal
```

Then run `vstest` on `bin\tests\x64\Release\ProxiFyre.Tests.dll`, and run
`bin\tests\x64\Release\netlib-tests.exe --netlib_allow_unsupported`.

Read-only merge check: `scripts/Test-MergeMaintenance.ps1 -VerifyConfigurationSchema`.

## Open items (as of 2026-12-12)

- Not pushed: `merge/1211` at `6c870eb`.
- Two test-only firewall Allow rules remain for
  `%TEMP%\pf-ic-e2e\run-on\proxifyre.exe`. Remove them when they are no longer
  needed.
- Confirm that the installer creates an inbound allow rule for the installed
  `ProxiFyre.exe` path on Public networks. The repo output path
  `bin\exe\x64\Release` already has one.
- Move the runtime probes from `%TEMP%\pf-ic-e2e` into `scripts/`.
- Deferred hotspots: `redirect_decider` call sites in `socks_local_router.h`;
  the `tcp_proxy_socket.h` 10054 fix; `socksify/pch.*` and the PCH/module
  settings in `socksify.vcxproj`.
- The GUI includeChildren toggle was declined. The feature is config-only.

## Entry template

```
### <date>: <branch> <- <upstream ref>
- Symptom:
- Root cause (layer):
- Lesson:
- Guard (test, check, or script):
```
