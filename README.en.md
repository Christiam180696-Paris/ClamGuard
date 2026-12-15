# ClamGuard

![ClamGuard screenshot](captura-clamguard.png)

*Versión en español: [README.md](README.md)*

## What ClamGuard is

ClamGuard is a free graphical interface for Windows that wraps the free
**ClamAV** antivirus engine and its updater **freshclam**. It offers on-demand
scans and resident protection that scans new or modified files in the monitored
folders in the background.

ClamGuard **does not include** the ClamAV engine or signatures: it downloads the
official Cisco Talos installer from GitHub, verifies its SHA-256 hash, installs
it silently and then downloads the virus signatures.

ClamGuard is designed to **work alongside Windows Defender**, not to replace it.

## Features

- Quick scan, folder scan, full computer scan, memory scan and scanning from the
  Explorer context menu.
- Always-on resident protection (a Windows service): it also watches AppData,
  the Startup folders, the root of ProgramData and Outlook attachments, and it
  scans and watches USB drives (flash drives and external disks) while they are
  connected.
- Windows startup monitoring: every new program added to startup (Run keys,
  Startup folders, scheduled tasks and services) is scanned.
- Stopping the processes of a threat (version 1.5.0): when a malicious file is
  detected, the program that runs it is stopped before it is quarantined, and
  each program is scanned as it starts (a switch that works together with
  real-time protection).
- Optional DNS protection (version 1.5.0): Cloudflare, AdGuard or your own DNS on
  the network adapters, with automatic restoration.
- Outdated signature warning: the status turns yellow or red when the
  signatures have not been updated for days.
- Anti-ransomware protection with decoy files.
- Encrypted quarantine, safe-file list and exportable threat history.
- Coexistence with Windows Defender without ever pausing it.
- Silent daily update of ClamGuard (signed releases only), the ClamAV engine and
  the signatures.
- Indicator of compromise (IOC) search, file auditing and a Windows Firewall
  manager.
- Windows tools (version 1.3.0): free up space, check and repair system files,
  check and optimize drives and fix the network.
- Interface in Spanish and English.

## Requirements

- Windows 10 or 11 (x64 or ARM64).
- .NET Framework 4.8 (included in up-to-date Windows 10/11).
- Internet connection to install ClamAV and for updates.
- **Administrator rights (UAC)**.

## Installation and first run

1. Run `ClamGuard.exe` and accept the **User Account Control (UAC)** prompt.
2. ClamGuard copies itself to `Program Files\ClamGuard`, creates a Start menu
   shortcut and registers itself in Windows **Installed apps**. From then on that
   copy, which only administrators can modify, is always used. If you open a
   newer version from another folder, it replaces the installed one; an older
   version never replaces a newer one.
3. Click **Install ClamAV** in the top banner. ClamGuard downloads the official
   MSI (about 220 MB), checks its SHA-256, installs it silently and downloads the
   signatures (about 300 MB more). This may take several minutes.
4. When it finishes, **resident protection turns itself on** without asking.

### UAC and permissions

Installing ClamAV, writing to `%ProgramData%` and registering the resident
service require administrator privileges:

- `ClamGuard.exe` includes a manifest with `requireAdministrator`, so Windows
  shows the UAC prompt when it is opened.
- If the process starts without privileges (for example, a build without the
  manifest), ClamGuard relaunches itself with the `runas` verb to request UAC.
- If you decline the prompt, ClamGuard cannot install ClamAV or turn on resident
  protection, and it closes.

The `CLAMGUARD_NO_ELEVATE=1` environment variable and the `--no-elevate` argument
exist **only for automated tests** and disable this check; do not use them on a
real computer.

### Start with Windows

ClamGuard **always** starts by itself at logon, minimized to the tray and
**without a UAC prompt**. This is done by the same `ClamGuard.exe` in Program
Files, with the `--tray` argument, through a per-user scheduled task named
`ClamGuard Bandeja (<user SID>)`. Every time ClamGuard opens, the task is
registered again in case it was deleted or the path changed. The corresponding
Settings toggle is shown on and cannot be turned off.

## Daily use

### Main window

A **side menu** on the left holds every section: **Dashboard**, **Firewall**,
**Quarantine**, **IOC**, **Audit**, **History**, **Tools** and, at the bottom,
**Settings**
and **About**. Every entry is a page of the window itself (no separate windows
open): a summary card with the status and key figures at the top, and cards by
topic below. While a task is running, the menu shows its progress; you can keep
visiting the pages, but the Firewall, IOC and Audit actions wait until it ends
(Quarantine and History keep working).

- **Dashboard**: cards for scanning, resident protection, signatures, IOC,
  firewall and auditing, plus the activity log.
- **Settings**: all the configuration in cards (General, Folders, Advanced
  protection, Maintenance and Updates) that you scroll with the mouse wheel. As
  soon as something changes, a bar with **Save changes** and **Discard** appears
  at the bottom; nothing is applied until you save. If you leave Settings, hide
  the window or exit ClamGuard with unsaved changes, you are asked whether to
  save them.
- **Firewall**: profile status, mode (Normal, Block all, Allow all) as selectable
  cards, and lists of programs, ports and enabled rules (see
  [Windows Firewall](#windows-firewall)).
- **Quarantine**: isolated files with restore, delete and VirusTotal lookup. The
  list refreshes by itself when a scan ends.
- **IOC**: available indicators, computer search (which can be stopped) and
  results (see [Indicators of compromise](#indicators-of-compromise-ioc)).
- **Audit**: Windows auditing status, the folder and kinds of access recorded,
  and the events read, refreshed every minute while the page is in view (see
  [File auditing](#file-auditing)).
- **History**: every detection, with CSV or HTML export (see
  [Threats and quarantine](#threats-and-quarantine)) and, below, the **Windows
  startup** card with what was added to startup (see
  [Windows startup monitoring](#windows-startup-monitoring)).
- **Tools**: Windows utilities to free up space and check the system (see
  [Windows tools](#windows-tools)).
- **About**: version, links, license and coexistence with Windows.

### Scans

- **Quick scan**: scans the usual folders (Desktop, Downloads, Documents, temp
  and the Startup folder). The list is changed in **Settings → Folders**. You can
  also **Choose another folder…**.
- **Scan memory**: scans running processes and their modules
  (`clamscan --memory`). When it ends, each confirmed detection is handled like the others:
  its process is stopped (see [Process termination](#process-termination)).
- **Scan with ClamGuard** in the Explorer context menu, for files, folders and
  drives (see [Advanced settings](#advanced-settings)). If ClamGuard is already
  open, the scan runs in that window.
- **Check and update**: runs `freshclam`, reloads the signatures in `clamd` and
  shows the date and size of the database.

#### Outdated signature warning

Signature age is measured by the build date of the installed `daily` database
(`daily.cld` or `daily.cvd`, whichever is newer; if its header cannot be read,
the file date), not by the date of the last update attempt. A computer whose
updates have been failing for days no longer shows green:

- **more than 3 days**: yellow status, "Signatures are N days old";
- **more than 7 days**: red status, "Signatures are out of date (N days)".

The warning appears on the protection card of the Dashboard, in the banner at
the top (with an **Update now** button) and in the tray icon and its text. No
warning is shown while the signatures are being updated, and it disappears once
an update succeeds.

### Tray icon

While ClamGuard is open it shows an icon in the **notification area**. The green
dot only appears if protection is really working: real-time scanning enabled
and the engine responding. The icon menu lets you open the window, start a quick
scan, turn the resident on or off, and exit.

- If you close the window while resident protection is active, ClamGuard hides
  in the tray.
- **Exit ClamGuard** closes the interface but keeps protection running, because
  the resident is a Windows service. You can also choose to stop it on exit (see
  [Resident protection](#resident-protection)).
- The window does not block shutting down or signing out.
- **Tray notifications** are shown when the resident detects a threat and when
  something is added to Windows startup. A startup threat shows a single
  notification ("Threat in Windows startup"), not two.
- If the signatures are more than 3 days old the icon dot turns yellow, and red
  after more than 7 (see [Outdated signature warning](#outdated-signature-warning)).

### Threats and quarantine

When a threat is detected, ClamGuard shows a dialog to **Quarantine** or
**Delete** the file. In **Settings → General** you choose what the resident does
on its own (**Quarantine (recommended)** or **Delete permanently**). Heuristic
and PUA detections are never deleted automatically: they are only quarantined
and, if the file has a **valid digital signature**, you are only warned (once)
and the file stays in place.
Before quarantining or deleting, the file's process is stopped (see
[Process termination](#process-termination)).

- The **quarantine** keeps an encrypted copy that cannot run and lets you restore
  it if it is a false positive. When restoring you can **mark the file as safe**
  so it is not detected again. In Program Files, only files with a valid digital
  signature are restored.
- The **Threat history** lists every detection, quarantine and deletion, with
  export to **CSV** or **HTML** and an optional VirusTotal hash lookup (only the
  hash is sent, and only if you ask).
- **Self-test** checks permissions, ClamAV installation, signatures, service,
  engine (with an optional EICAR test), Defender and firewall.

## Resident protection

The `ClamGuardResident` service starts with Windows and watches the folders set
in **Settings → Folders**. By default it also watches the Desktop, Downloads,
Documents and temp folders of every user on the computer. With **Scan removable
drives (USB) when they are connected.** it fully scans each new drive and
watches it while it is connected (see
[USB drives and external disks](#usb-drives-and-external-disks)). It also
watches Windows startup (see
[Windows startup monitoring](#windows-startup-monitoring)).

- **Always on**: every time ClamGuard opens (including at logon) and ClamAV is
  installed, the service is installed if missing and started if stopped.
  Stopping it is **temporary**: it is turned back on the next time ClamGuard
  opens or at logon.
- It runs as `LocalSystem`, always from `Program Files\ClamGuard`, never from the
  `.exe` you opened from Downloads or the Desktop. If the resident was installed
  by an earlier version at another path, ClamGuard moves it when it opens.
- It scans with several threads, remembers clean files until the signatures
  change, and retries locked files. If it misses events (for example, when
  thousands of files are copied at once) it scans the whole folder instead of
  dropping them.
- Files that exceed the scan limits are not treated as threats.
- It runs the **scheduled scan** (see [Advanced settings](#advanced-settings)).

### More watched folders

New in version **1.4.0**.

The **Also watch AppData, Startup, ProgramData and Outlook attachments** switch
(**Settings → Advanced protection**, on by default) adds, for each user profile:

- the user's and the common **Startup** folders;
- `AppData\Roaming` and `AppData\Local`;
- the Outlook attachment cache (`INetCache\Content.Outlook`);
- the **Desktop** and **Documents**, also when they are redirected (for example
  to OneDrive). The path is read from `User Shell Folders` in the user's loaded
  hive; if it is not loaded, the profile's default path is used.

And, for the whole computer, `C:\Users\Public` and **only the root** of
`C:\ProgramData`, without its subfolders (loose executables are dropped there,
but its subfolders change all the time).

To keep the computer responsive, caches inside AppData that change constantly
are not scanned: those of Chrome, Edge and Firefox, `Packages`, `INetCache`
(except Outlook attachments), `Explorer`, `CrashDumps`, `D3DSCache` and the
NVIDIA and AMD shader caches. Neither are the ClamGuard data folder and the
Windows Defender folder. The resident keeps its queue limit. Folders you add or
remove in **Settings → Folders** work as before, and with the switch off the
same folders as in earlier versions are watched.

### USB drives and external disks

New in version **1.4.0**.

Besides flash drives (removable drives), ClamGuard treats **fixed disks
connected over USB** (external disks) as USB, according to WMI
(`MSFT_Disk.BusType = 7` or `Win32_DiskDrive.InterfaceType = 'USB'`).

- When connected they are fully scanned, just like flash drives.
- While connected, the resident watches their whole content like any other
  folder, with the same queue and limits.
- When you **safely eject** one, the resident releases the drive before Windows
  gets its answer, so the eject does not fail because the drive is in use; if
  the eject does not complete, the drive is watched again. When a drive is
  simply unplugged, its watcher is released without errors.
- The system drive and the drive holding ClamGuard's data are never treated as
  USB. Drives without a letter or locked by BitLocker are skipped.
- With **Scan removable drives (USB) when they are connected.** turned off, no
  USB drive is scanned or watched.

### Windows startup monitoring

New in version **1.4.0**.

The resident service watches what runs automatically when Windows starts:

- the `Run` and `RunOnce` keys of `HKLM` (64- and 32-bit views) and of every
  user with a loaded session (`HKU\<SID>`);
- every user's and the common **Startup** folders;
- **scheduled tasks** (`C:\Windows\System32\Tasks`, including subfolders);
- new **services** (`HKLM\SYSTEM\CurrentControlSet\Services` with
  `ImagePath`). For services hosted in `svchost.exe`, their `ServiceDll` is
  judged, not `svchost.exe`.

When a new entry appears (or the program of an existing one changes), ClamGuard
works out the file it runs (the `Run` value path, the shortcut target, the task
action or the service `ImagePath`, without arguments and with variables
expanded) and scans it with the engine:

- **If it is malicious**: the file is quarantined (or deleted) according to the
  threat policy, the entry is removed from startup and a "Threat in Windows
  startup" notification is shown. If the file is in use, the entry is still
  removed and this is noted.
- **If it is clean**: an informational notification is shown ("X was added to
  Windows startup"). Clicking it opens the **Windows startup** card in History,
  where the **Remove from startup** button removes it (it asks first, with "No"
  as the default).
- **Launchers**: if the entry uses `cmd`, `powershell`/`pwsh`, `wscript`,
  `cscript`, `mshta`, `rundll32`, `regsvr32` or other Microsoft tools commonly
  used to run something else (`msiexec`, `regasm`, `regsvcs`, `InstallUtil`,
  `MSBuild`, `cmstp`, `odbcconf`, `forfiles`, `schtasks`, `wmic`, `bitsadmin`,
  `certutil`), the payload is scanned (the script, the DLL, the `.hta`…), not the
  launcher, and the entry never counts as trusted. If there is no file to scan
  (an inline command, `-EncodedCommand`, a URL), it is reported as "Suspicious
  command in Windows startup", without quarantine.
- **No notification**: programs signed by Microsoft inside `%WINDIR%`, and
  trusted updates: the same entry whose program only changes in the version
  number of its path and is signed by the same publisher as before (it is still
  scanned).
- The first time, a snapshot of what is already there is taken without
  notifying; the same happens the first time each user's loaded session is
  seen. Notifications are shown only once, and those older than 24 hours only
  appear in the list.

What it does **not** do:

- It never deletes a service: it only disables it (`Start=4`). It does not
  disable ClamGuard's own service.
- It never quarantines or removes from startup a file signed by Microsoft in
  Windows or in the Windows Defender folder (that is most likely a false
  positive), nor a program with a valid signature and a heuristic or PUA-only
  detection, nor a file you marked as safe or excluded; it only records it in
  the list.
- It never removes a "Suspicious command" entry or a clean one on its own: only
  you can, with **Remove from startup**. Anything done to Windows startup only
  happens after an engine detection or your confirmation.
- It does not use registry notifications (`RegNotifyChangeKeyValue`): it checks
  the registry and folders **every 30 seconds**, and also watches the Startup
  and tasks folders to react sooner. An entry may run before it is checked.
- It does not check users without a loaded session (their hive is not loaded).
  If the program of a malicious entry is already running, it is stopped according
  to [process termination](#process-termination).

## Process termination

New in version **1.5.0**.

When the resident, the scheduled scan, USB or startup monitoring, or a manual
scan detects a malicious file, ClamGuard **first stops the process** that runs it
(or has it loaded, for a DLL, OCX or CPL) and then quarantines or deletes it, so
the file is no longer in use. In a manual scan the processes are stopped when the
scan ends, before you decide what to do with the detection; closing the dialog
does not undo that.

**What is stopped**: the processes whose program is the detected file, or that
have it loaded. Before each process is closed, ClamGuard checks through a single
handle that it is still the same one (same image and same start time), so that
another process that reused the PID is never stopped.

**What is never stopped**:

- system processes (`csrss`, `wininit`, `winlogon`, `smss`, `lsass`, `services`,
  `System`, `Registry`, only if they are in `System32` or `SysWOW64`, or have no
  path) and PID 4 or lower;
- ClamGuard and ClamAV (`ClamGuard.exe`, `clamd.exe`, `freshclam.exe` and
  `clamscan.exe`, only the exact files of the installation), and the ClamGuard
  process itself;
- anything signed by Microsoft and Windows Defender files;
- files on the **safe files** list and the user's exclusions;
- a program with a **valid Authenticode signature** whose detection is only
  **heuristic** or PUA. In a manual scan, if you confirm quarantining or deleting
  it, it is stopped (except for what is protected in the lines above).

If the file is still in use, ClamGuard waits 2 seconds and retries once. If it is
still in use it is left **pending**: the history records it ("will be quarantined
on restart" or "will be deleted on restart"), the tray asks you to restart, and
the service retries at startup and about every 10 minutes. No deletion is
scheduled with Windows. The history shows which processes were stopped (with their
PID) and which were not, and why; the tray notice says "and the process was
stopped".

### Scanning programs as they start

New in version **1.5.0**.

The **Scan programs when they start** switch (**Settings → General**, on by
default; it requires real-time scanning) makes the service subscribe to Windows
process starts (WMI, `Win32_ProcessStartTrace`) and scan each program as it opens,
or the script an interpreter (`cmd`, PowerShell, etc.) runs. It skips anything
signed by Microsoft, allowed files, and files already scanned without changes (they
are scanned again when the signatures change). If a file is malicious, the process
termination described above and the threat policy apply.

**Limit**: the scan is not done before execution. The program **does get to run**
for 1 or 2 seconds, the time the scan takes; it can do harm in that time. It is a
safety net, not a block. If the WMI subscription fails or drops, the service retries
(after 30 seconds, 2 and 10 minutes) and logs it.

## DNS protection

New in version **1.5.0**.

**Settings → DNS protection** (off by default) makes the service change the DNS of
your network adapters to that of a provider that blocks dangerous sites:

| Provider | DNS (IPv4) | DNS (IPv6) |
|---|---|---|
| **Cloudflare** (blocks malware) | `1.1.1.2`, `1.0.0.2` | `2606:4700:4700::1112`, `2606:4700:4700::1002` |
| **AdGuard DNS** (blocks ads, trackers and malware) | `94.140.14.14`, `94.140.15.15` | `2a10:50c0::ad1:ff`, `2a10:50c0::ad2:ff` |
| **Custom** (for example, your Pi-hole) | 1 or 2 IPv4 | up to 2 IPv6 (optional) |

- **Not encrypted**: in this version DNS is **not encrypted** (DNS over HTTPS is
  not used) with any provider, not even on Windows 11. Queries still travel
  unencrypted over the network, as with your router's DNS.
- Virtual and VPN adapters (Hyper-V, WSL, VMware, VirtualBox, VPNs, etc.) are not
  touched, and IPv6 is only changed on adapters that use it.
- After applying it, ClamGuard checks that the DNS resolves. If the chosen provider
  does not respond on that network, the **previous DNS is restored**, the option is
  turned off and you are notified. AdGuard blocks ads and can break a website: if
  that happens, go back to Cloudflare or turn the option off.
- **VPN and browser**: it has no effect if the browser uses its own secure DNS, or
  with a VPN that forces its own.
- The service checks the adapters every 5 minutes and when the network changes: it
  checks again that the chosen DNS resolves (if you join a network that blocks it,
  it restores the previous one, turns the option off and notifies you with a tray
  balloon and on the card), it protects new adapters and it **does not overwrite**
  an adapter whose DNS another program has changed (it is marked "Changed by
  another program"). The card shows the state of each adapter.

**How it is restored**: before changing anything, ClamGuard saves each adapter's
previous configuration in `%ProgramData%\ClamGuard\dns-backup.json` (automatic
through DHCP or static, with the IPv4 and IPv6 addresses kept separately). When
you **turn the option off**, the service returns each adapter to its previous
state. An adapter that is not connected at that moment (a dock or a
USB adapter) keeps its backup and is restored when it comes back.
**Uninstalling** restores it too; if an adapter cannot be restored or is not
connected, the report lists it with its previous DNS and the uninstall continues.

## Anti-ransomware protection

The resident service places hidden **decoy files** in every monitored folder
(except the temp folder): `!!!ClamGuard-no-tocar-<COMPUTER-NAME>-<xxxx>.docx`
and `~~~ClamGuard-no-tocar-<COMPUTER-NAME>-<xxxx>.xlsx`, where `<xxxx>` are four
characters specific to each computer.

- They carry the computer name to stand out from any other file, and the suffix
  so that two computers with the same name sharing a synced folder do not
  overwrite each other's decoys.
- Their content depends only on the computer and the path: if a backup or sync
  brings back an old decoy, it still counts as intact.
- Ransomware that walks through folders encrypting everything it finds will
  almost certainly touch them, and that gives it away.
- It uses its own folder watchers, so it keeps working even if the engine
  (`clamd`) is down.

When a decoy is modified or renamed (or deleted amid a lot of other disk
activity):

- ClamGuard looks for the responsible program: first with the Windows Restart
  Manager and, if that is not enough, the process writing the most to disk.
- If the program is **not trusted**, ClamGuard kills it and quarantines its
  executable. A program is untrusted if it is not in `C:\Windows` (except
  user-writable subfolders such as `Windows\Temp`) or in Program Files, has no
  valid digital signature, is not ClamGuard, ClamAV, Explorer or OneDrive, and is
  not in the list of files marked as safe.
- If the responsible program is trusted, only a **warning** is shown.
- Additional burst warning: 20 files changing extension within 10 seconds in
  the same folder.
- If a decoy is deleted, ClamGuard waits about 10 seconds: if at least 5
  different files in that folder are changed or renamed in the 10 s before and
  after the deletion, it raises the alarm; otherwise, or if the decoy was sent to
  the Recycle Bin, it silently recreates it.

Detections appear as `Heuristics.ClamGuard.Ransomware.Canary`, `.Suspected` and
`.Burst`. Windows Defender is never killed or counted as the culprit.

**Windows Controlled folder access:** if enabled, Windows prevents ClamGuard
from creating decoys in protected folders (Documents, Desktop…). Add
`ClamGuard.exe` to the allowed apps in *Windows Security → Virus & threat
protection → Ransomware protection → Allow an app through Controlled folder
access*. While it cannot, ClamGuard retries after 1 h, then 6 h and then every
24 h, with a single log message per attempt.

What it does **not** do: it does not prevent the first files from being
encrypted before a decoy is touched, and it does not restore anything that was
encrypted. To recover, use OneDrive version history or backups kept off the
computer.

It is turned off in **Settings → Advanced protection** (the "Anti-ransomware
protection" toggle switch). Turning it off deletes the decoys and stops the watcher.
The uninstaller also removes them.

## Windows Defender coexistence

ClamGuard and Windows Defender protect at the same time, and ClamGuard **never
pauses or turns off Defender**. Defender blocks files before they run; ClamGuard
adds a second opinion with the ClamAV signatures. ClamGuard does not register as
an antivirus in Windows Security Center, so Windows never turns Defender off
because ClamGuard is installed.

To keep them out of each other's way, when the resident service starts ClamGuard:

1. Adds **minimal exclusions** to Defender:
   - its internal folders: signatures (`db`), engine (`engine`), temporary files
     (`temp`), encrypted quarantine (`quarantine`) and IOCs (`iocs`);
   - the **processes** `clamd.exe`, `clamscan.exe`, `clamdscan.exe` and
     `freshclam.exe` from ClamAV and the `ClamGuard.exe` in Program Files, so
     Defender does not rescan what ClamGuard is already scanning.

   The downloads folder and the program folder are **not** excluded: executables
   that Defender must check arrive there. Exclusions are applied through WMI
   (`MSFT_MpPreference`), without hidden PowerShell; PowerShell is only used as a
   fallback if WMI fails.
2. Removes, **only once**, the broad exclusions added by earlier versions (the
   whole data folder, the ClamAV folder or the ClamGuard folder). If you add them
   back by hand, they are respected.
3. If an earlier version left Defender paused (the "Pause Windows Defender"
   option no longer exists), it **turns it back on** and deletes the
   `defender-state.json` marker. The interface does the same at startup if the
   service is not running.

In addition, ClamGuard **never touches Defender's files**: it does not scan,
quarantine or delete anything in its folders (definitions, quarantine, history).
If Defender blocks or removes a file before ClamGuard, the history records it as
"handled by Windows Defender" instead of as an error. Uninstalling removes all
the exclusions ClamGuard added.

## Automatic updates

Once a day, when ClamGuard opens (including at logon, from the tray) and when the
day changes if the computer is still on, ClamGuard updates itself silently, in
this order:

1. **ClamGuard**: only if the new release published on GitHub Releases is
   **signed** (see below). It is installed in `Program Files\ClamGuard`, the
   resident is restarted and the window reopens with the new version. The same
   version is attempted **at most twice**; if it fails, the next one is awaited.
2. **ClamAV engine**: only if **ClamGuard installed it** (recognized by its MSI
   product code); a ClamAV installed by other means is not touched. If there is
   a newer official version, the MSI is downloaded, its SHA-256 verified and it is
   installed silently, stopping the resident while it runs. As with ClamGuard,
   each version is attempted at most twice.
3. **Virus signatures**: `freshclam`.

Each step remembers its date: if one fails (for example, no network) it is
retried after 15 minutes, after one hour and then every 3 hours, without
repeating the steps that already succeeded. If a scan is running, the step is
postponed. Everything is written to the log.

A new **unsigned** ClamGuard release is not installed automatically: it is
offered to the user **once**. The **Check for updates** button in **Settings →
Updates** still lets you check manually.

### Updating by hand

New in version **1.5.1**.

If you open a newer `ClamGuard.exe` by hand (for example, downloaded to
Downloads), ClamGuard installs it in `Program Files\ClamGuard` and, if the
resident service is running, **restarts it** so it uses the new version.
Before, the service kept running the previous version until the computer was
restarted. If it cannot be restarted, the log asks you to restart the computer
or the service. Computers already left in that state fix themselves: when
ClamGuard opens as administrator, if the service is still running the previous
copy (`ClamGuard.exe.old-…` in use and the service started before the current
`ClamGuard.exe` was installed), it is restarted once.

### Release signing

Releases are only accepted from the repository set in the `UpdateChecker.Repo`
constant (`src/UpdateChecker.cs`). It currently points to the fork
`Christiam180696-Paris/ClamGuard`; the original project is
`davidcasascompetenciadigital-prog/ClamGuard`.

Each release publishes `SHA256SUMS.txt` and its signature `SHA256SUMS.txt.sig`
(RSA 3072, SHA-256, Base64). The public key is in `src/ReleaseSignature.cs`; the
private key never goes into the repository.

- **Create the key** (once): `tools\new-release-key.ps1` saves it to
  `%USERPROFILE%\.clamguard\release-signing-key.xml`, readable only by you, and
  prints the public key to copy into `ReleaseSignature.PublicKeyXml`. Keep a
  backup: without it, no new versions can be signed.
- **Sign a release**: when the `vX.Y.Z` tag is pushed, GitHub Actions builds
  again and publishes the ZIP and `SHA256SUMS.txt`; those files are not the ones
  in your `dist\`. Download both into a folder and run
  `tools\sign-release.ps1 -Sums <folder>\SHA256SUMS.txt`. The script checks that
  the hashes match the ZIP and the `ClamGuard.exe` inside it, and creates
  `SHA256SUMS.txt.sig`. Attach it to the GitHub release (Edit → attach file, or
  `gh release upload vX.Y.Z <folder>\SHA256SUMS.txt.sig`). Until then, the release
  does not install itself.

Before installing, ClamGuard checks the signature, that the ZIP and
`ClamGuard.exe` match the signed hashes, that the executable is ClamGuard and that
its version is the published one and newer. If anything fails, nothing is
installed.

## Indicators of compromise (IOC)

Searches the computer for **indicators of compromise** by downloading public
databases in **STIX2** format (repositories such as AmnestyTech's
`mvt-indicators`) and comparing them with processes, files, the DNS cache and
registry startup keys. They cover spyware (Pegasus, Predator, stalkerware…) and
other threats.

- **Update IOCs**: downloads or updates the local database.
- **Search the computer**: shows each item being checked in real time and lists
  the matches.
- Downloads only use `https`, have time and size limits (50 MB per file),
  validate the origins from the MVT index and that the content is STIX2, and
  keep the previous version if anything fails. Each source is stored under a
  unique name.
- STIX hashes (`file:hashes.'SHA-256'`, `MD5`, `SHA-1`) are recognized and each
  file is read only once. File and process names must match exactly; paths and
  domains are only matched as substrings if they are at least 6 characters long,
  to avoid false positives.

## File auditing

Turns on Windows file access auditing (`auditpol` and SACL) and shows event 4663
in a readable form. The PowerShell scripts it uses (like those for Windows
Defender and the final uninstall cleanup) run without being written to disk
(`-EncodedCommand`) and receive their data through environment variables, so a
path containing quotes cannot alter the script.

## Windows Firewall

A simple Windows Firewall manager (similar to TinyWall):

- **Modes**:
  - *Normal (recommended)*: blocks inbound and allows outbound traffic. It only
    re-enables the rules that were active before using "Block all"; it does
    **not** enable rules that Windows ships disabled (Remote Desktop, SMB,
    WinRM…).
  - *Block all*: blocks inbound and outbound traffic and temporarily disables the
    active rules (the list is saved the first time so it can be restored).
  - *Allow all (not recommended)*: allows all traffic without turning the
    firewall off. Asks for confirmation.
- **Programs**: add or remove executables from the exceptions list.
- **Ports**: open or close TCP or UDP ports (inbound rule only), list open,
  closed or all ports, and edit them.

Rule names are stripped of special characters before being passed to `netsh`.

## Windows tools

New in version **1.3.0**. The **Tools** page brings together Windows' own
utilities so you do not have to open an administrator console. At the top, a
summary with the last cleanup; below it, four cards. Only one tool runs at a
time, and every row remembers its last result ("Last run: …") with **View
details** to read the full output.

- **Free up space**: **Analyze** works out, without deleting anything, how much
  each category takes up: Windows temporary files (`%WINDIR%\Temp`), every
  user's temporary files (`AppData\Local\Temp` of each profile), the Recycle
  Bin, the Windows Update cache (`SoftwareDistribution\Download`), thumbnails
  (`thumbcache_*.db`) and Windows error reports (WER). Everything is checked
  except the Recycle Bin. **Clean selected** asks before deleting, showing the
  approximate amount (the real one may differ), and can be canceled between one
  file and the next. Files in use are skipped, and in the temporary folders
  (Windows' and the users') files and folders created or modified in the last
  24 hours are kept, since they may belong to an installation in progress. To
  delete the Update cache, Windows Update is stopped and started again
  afterwards.
- **Windows repair**: **Check system files** (`sfc /scannow`) and **Repair the
  Windows image** (`DISM /Online /Cleanup-Image /RestoreHealth`), with their
  percentage. If SFC cannot repair something, it suggests running DISM and
  checking again.
- **Disk**: you choose the drive (with its type, SSD or HDD, when Windows knows
  it). **Check for errors** (`chkdsk X: /scan`, NTFS only) looks for errors while
  you keep using the drive; if something must be repaired offline, **Repair on
  restart** (`fsutil dirty set X:`) appears and asks first. **Optimize drive**
  (`defrag X: /O`) defragments hard disks and sends TRIM to SSDs. Each drive
  shows its own result.
- **Network**: **Flush DNS cache** (`ipconfig /flushdns`) and **Reset Winsock**
  (`netsh winsock reset`, asks first; a restart is needed afterwards).

SFC, DISM, chkdsk and optimization do not keep ClamGuard busy: you can keep using
it and cancel them (Escape asks first). If you exit while one is running,
ClamGuard asks and ends it. The commands run from `System32` with their full
path, without a console or a window.

**Cleanup never touches your personal files or ClamGuard's data**: it only works
inside the folders of the categories above, never enters ClamGuard's data folder
(`%ProgramData%\ClamGuard`) or anything whose name starts with "ClamGuard", and
does not follow junctions or symbolic links. Every folder and file is opened
without following reparse points, and its real path is checked to be inside the
category before it is deleted through that same handle; the folders being walked
cannot be renamed meanwhile. Anything that fails these checks is skipped.

## Advanced settings

In **Settings → Advanced protection**:

- **PUA detection**: detects potentially unwanted applications (adware,
  miners…). May produce more false positives.
- **Anti-ransomware protection**: see [its section](#anti-ransomware-protection).
- **Scheduled scan**: the resident service runs a quick scan on the chosen day
  and time (or every day). If the computer was off, it runs within the next 6
  hours.
- **Exclusions**: folders and extensions that are not scanned.
- **Additional signatures**: `https` URLs of third-party signature databases that
  freshclam downloads along with the official ones, and import of signature
  files or **YARA** rules (`.ndb`, `.hdb`, `.ldb`, `.yar`, `.yara`, `.ign2`…).
- **Resident and quarantine**: watch the folders of every user on the computer
  (on by default), low-privilege engine (recommended), start with Windows
  (always on), scan threads, quarantine days and maximum size, and the list of
  **Files marked as safe** (**View** button).

**Settings → General** also covers the ClamAV folder, real-time scanning, USB
drive scanning, the maximum file size to scan, how often signatures are checked,
the local `clamd` port, the action to take on a threat, the language and the
"Scan with ClamGuard" entry in the Explorer context menu (files, folders and
drives).

## Language

ClamGuard is available in Spanish and English. The language is chosen in
**Settings → General → Idioma / Language** and applies after
restarting the application.

Translations live in `lang\en.json` (embedded into the executable at build time)
as `"original Spanish text": "translation"` pairs. The interface is translated
automatically: windows, menus, messages and the on-screen activity log. Compound
sentences are translated in parts (only multi-word fragments, so paths are not
altered), and texts whose word order changes between languages use templates
such as `L10n.T("hace {0} min", n)`. Logs on disk stay in Spanish. To add a
language, create `lang\<code>.json` with the same format.

## Uninstall

ClamGuard includes a complete uninstall. Ways to start it:

1. From the application: **Settings → Maintenance → Uninstall ClamGuard
   completely…**.
2. From the command line or the shortcut: `ClamGuard.exe --uninstall`.
3. From Windows: **Settings → Apps → Installed apps → ClamGuard → Uninstall**
   (ClamGuard registers itself there at every start).

In the uninstall window you can choose what to remove:

- **Resident service**: stopped and removed from automatic startup. Mandatory.
- **ClamAV engine**: uninstalled with its official MSI installer. If no
  registered installer is found and ClamAV is inside the data folder, it is
  deleted with it; if it is somewhere else, it is left alone so as not to remove
  someone else's installation.
- **DNS**: if DNS protection was on, the adapters' previous DNS is restored (see
  [DNS protection](#dns-protection)).
- **Logs, signatures, settings and downloads**: the contents of
  `%ProgramData%\ClamGuard` are deleted, except the quarantine if you keep it.
- **Quarantine**: the encrypted files are deleted **permanently**. If you need
  them, restore them first.
- **Program files**: `ClamGuard.exe`, `README.md` and the ZIP package. A helper
  process deletes whatever is still in use after the application closes.

In addition, the Windows Defender exclusions added by ClamGuard are always
removed (and Defender is turned back on if an earlier version left it paused),
as are the anti-ransomware decoy files. If you remove the program files, the
Installed apps entry, the Start menu shortcut, the context menu and the
start-with-Windows tasks are removed too.

**Warnings:**

- The quarantine may contain real malware. Review it before deleting it.
- If ClamAV was already installed before you used ClamGuard, the complete
  uninstall will also uninstall it if you select the engine.
- Some files may be in use (for example, the log). The helper process deletes
  them after ClamGuard closes; if anything remains, delete it by hand or restart
  Windows.
- If you run ClamGuard from a development folder (containing `src` or
  `build.ps1`), the program files are not deleted automatically, so the project
  is not lost.

## Data and configuration

ClamGuard stores its data in `%ProgramData%\ClamGuard`. Only SYSTEM and
Administrators can access this folder. The program lives in
`Program Files\ClamGuard`.

| Path | Contents |
| --- | --- |
| `settings.json` | Interface and resident settings. |
| `state.json` | Last scan, last update, last threat, engine state and daily update state. |
| `defender-state.json` | Windows Defender pause marker from earlier versions (deleted when Defender is turned back on). |
| `allowlist.txt` | Files marked as safe (SHA-256). |
| `firewall-state.txt` | Active rules saved when using "Block all". |
| `tools.json` | Last result of each tool on the Tools page. |
| `startup-events.json` | The last 200 Windows startup events (written by the service, read by the interface). |
| `startup-baseline.json` | Startup entries already seen. If it is lost or damaged, a new snapshot is taken without notifying. |
| `logs\clamguard.log` | Interface log. |
| `logs\resident.log` | Resident service log. |
| `logs\msi-install.log` | ClamAV MSI installation log. |
| `engine\clamd.log` | `clamd` engine log. |
| `engine\tmp\` | Engine temporary files. |
| `db\` | ClamAV signature database and imported signatures or YARA rules. |
| `quarantine\` | Encrypted quarantined files and their metadata. |
| `history\threats.csv` | Threat history. |
| `iocs\` | Downloaded indicators of compromise. |
| `downloads\` | MSI installer and downloaded updates. |
| `temp\` | File lists for scans. |
| `locks\` | Locks between the interface and the service. |

For testing, the data folder can be changed with the `CLAMGUARD_DATA`
environment variable, **only with the test build** (`ClamGuard.Test.exe`) or
without privileges. The normal build ignores it: any user program can set
environment variables and so redirect ClamGuard to a folder of its own.

```powershell
$env:CLAMGUARD_DATA = 'D:\ClamGuardData'
.\dist\ClamGuard.Test.exe --no-elevate
```

## Security

- **ClamAV installer**: the MSI is only downloaded from the official
  `Cisco-Talos/clamav` releases on GitHub, with a maximum size. If the API is not
  available, a pinned reference version with its SHA-256 hash is used. The hash
  is verified before running it. If the MSI has an Authenticode signature, it
  must be valid and from Cisco; if it has none, the SHA-256 is trusted and this
  is logged.
- **`clamd` engine**: listens only on `127.0.0.1` (port 3310 by default) and is
  not exposed to the network. It runs under the **LocalService** account (low
  privilege), can only read the signatures and write to `engine\`, and receives
  file contents over the local connection, so it does not read user files. If
  it cannot start that way, SYSTEM is used and a warning is shown. The
  `SHUTDOWN` command is disabled (ClamAV 1.5 or later) so other programs cannot
  stop it. Before sending files to it, ClamGuard checks that the process
  listening on the port is the `clamd.exe` from the trusted installation.
- **Quarantine**: AES-256-CBC + HMAC-SHA256 with separate keys for encryption and
  authentication (derived from a key protected with machine DPAPI), no duplicate
  copies, with configurable expiry and maximum size.
- **Service running as `LocalSystem`**, always from `Program Files\ClamGuard`.
  Therefore:
  - If the data folder (or something inside it) was created by an unprivileged
    user before ClamGuard, it is moved aside to `ClamGuard.untrusted-…`; links
    and junctions are removed and permissions are reset.
  - ClamAV is only accepted in a folder that only SYSTEM, Administrators or
    TrustedInstaller can modify (including its DLLs and parent folders).
  - Quarantine and deletion open the file only once, check that its real path
    does not go through junctions or symbolic links, and encrypt and delete it
    through the same handle. Deletion at reboot is never scheduled.
  - When restoring, the whole chain of destination folders is locked while
    writing, and nothing is restored into Windows, ProgramData, Startup folders
    or the ClamGuard and ClamAV folders. Into Program Files, only if the
    decrypted file has a valid Authenticode signature.
  - Locks between the interface and the service are files inside the protected
    folder, not global mutexes that any program could take.
- **External processes**: system tools (`cmd`, `powershell`, `msiexec`,
  `auditpol`, `ipconfig`…) are launched with their full `System32` path, never
  from the ClamGuard folder; PowerShell scripts are not written to disk and DLLs
  are only loaded from `System32`.
- **ClamGuard updates**: only from the configured repository, signed with the
  project key and verified with SHA-256. Web links are opened without
  administrator privileges.
- **Start with Windows**: the scheduled task XML is written to the installation
  folder (administrators only), never to `%TEMP%`.

## Limitations

- Resident protection is based on `FileSystemWatcher`, not on a kernel
  minifilter. It does not block a file before it runs: it scans it when it is
  created or modified. It is not a replacement for a full antivirus suite.
- There is no email, web browsing or real-time memory protection. Startup
  monitoring checks every 30 seconds: it does not stop a new entry from running
  before it is checked. Scanning programs as they start is not done beforehand
  either: the program runs for 1 or 2 seconds before it is stopped. Process
  termination does not act on protected processes (system, Microsoft, ClamGuard and
  ClamAV, allowed files) nor on signed programs with a heuristic-only detection,
  and DNS protection does nothing if the browser or a VPN uses its own DNS.
- Scanning can use CPU and disk, especially the first time the signatures are
  loaded.
- ClamAV can produce false positives. Always review the quarantine before
  deleting important files.

## Troubleshooting

- Check `%ProgramData%\ClamGuard\logs\clamguard.log` and `resident.log`.
- If the ClamAV installation fails, check `logs\msi-install.log`.
- If the resident does not start, check that the `ClamGuardResident` service
  exists and that the configured port is not in use.
- If Windows Defender blocks a test file (for example, EICAR), it is not a
  ClamGuard failure: Defender intercepts the file before ClamAV sees it.
- If ClamGuard does not appear in the tray at logon, open it once from the Start
  menu: this registers the `ClamGuard Bandeja (<SID>)` task again.
- To test without UAC, use a `-Test` build and set `CLAMGUARD_NO_ELEVATE=1`. The
  service and the MSI cannot be installed this way.

## Building and tests

The project uses C# for .NET Framework 4.8 and is built with the `csc.exe`
included in Windows, without installing the SDK:

```powershell
cd ClamGuard
.\build.ps1          # builds dist\ClamGuard.exe with the UAC manifest, the ZIP and SHA256SUMS.txt
.\build.ps1 -Test    # builds dist\ClamGuard.Test.exe without the manifest (tests)
```

The final build checks that the executable contains `requireAdministrator`; if
it is missing, the script fails. The resulting package is
`dist\ClamGuard-<version>-win.zip`, together with `dist\SHA256SUMS.txt`.

The version is defined in a single place, `AppPaths.ProductVersion`
(`src\AppPaths.cs`); `AssemblyVersion` and `AssemblyFileVersion` are derived from
it. It is used so that a newer installed copy is never replaced by an older one.

### Interface screenshots

```powershell
.\tools\ui-shots.ps1                 # PNG files in dist\shots\
.\tools\ui-shots.ps1 -Out C:\shots
```

It builds `dist\ClamGuard.Shots.Test.exe` (all of `src\*.cs` plus
`tools\UiShots.cs`) and runs it with a temporary data folder and
`CLAMGUARD_NO_ELEVATE=1`. It does not ask for administrator rights and does not
install, deploy or start anything: the window is created without its startup
work. It saves every side-menu page (Dashboard; Settings at the top, Folders,
Advanced protection, Maintenance and with unsaved changes; Firewall, Quarantine,
IOC, Audit, History, Tools and About in several states, with sample data) in
Spanish and
English, at scale 1.0 and
1.5 (`Form.Scale`, approximate) and at the screen's real DPI (`-dpi<dpi>`, the
reference for checking scaling). `dist\` is not committed.

### Automated tests

```powershell
.\build.ps1 -Test
.\tools\test.ps1     # returns exit code 0 if everything passes
```

About 1100 checks load `dist\ClamGuard.Test.exe` in a separate process, with a
temporary data folder, without administrator rights, without ClamAV installed
and without network access: trusted folders, junction attacks against
quarantine and deletion, detection of a program impersonating `clamd`, URL
validation, settings migration, exclusions, scheduled scans, CSV/HTML history,
installation, quarantine, safe list, locks, auditing, digital signatures, daily
update, watched folders, USB drives, Windows startup (with fake sources, without
touching the real registry, tasks or services) and translation.

### Continuous integration

The `.github/workflows/build.yml` workflow (with actions pinned to their commit)
builds, runs the tests and publishes the package as an artifact on every push to
`main` and on every pull request. When a `vX.Y.Z` tag is pushed, it creates the
GitHub release with the ZIP and `SHA256SUMS.txt`. The workflow does not create
the `SHA256SUMS.txt.sig` signature: it is created and uploaded by hand with
`tools\sign-release.ps1` (see [Release signing](#release-signing)).

## Code signing and SmartScreen

The executable has no Authenticode signature. Windows SmartScreen may show a
warning when it is downloaded or run for the first time. To distribute it
publicly, sign `ClamGuard.exe` with a code-signing certificate and keep the UAC
manifest. (This is separate from the RSA release signature, which is only used
by the automatic update.)

## Credits and license

- **Created by:** David Casas M
- **Continued by:** Christiam, with a more complete rework built on David Casas's
  foundation, with new and improved features, and Windows Defender and ClamGuard
  working together for stronger security (also shown in **About**).
- **GitHub:** [davidcasascompetenciadigital-prog](https://github.com/davidcasascompetenciadigital-prog)
- **YouTube:** Competencia_Digital
- **Twitch:** davidcasasm
- **License:** Creative Commons Attribution-ShareAlike
- **FREE software, without warranty or additional support.**

ClamAV and freshclam are Cisco Talos projects distributed under their own
license. ClamGuard does not include the engine or the signatures: it downloads
them from the official sources.
