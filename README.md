# FMW Monitoring Console

## Version 223

Version 223 rebrands the product as **FMW Monitoring Console** across the dashboard, browser titles, reports, help pages, installer and upgrade output, and email notifications. Existing installations automatically replace the previous default dashboard and email sender names while preserving customer-defined names. The `iam-monitoring` package, service, database, and upgrade paths remain unchanged for compatibility.

## Version 222

Version 222 makes the official Oracle wordmark clearly readable throughout the console. The dashboard, reports, help pages, and alert emails now use a larger consistent treatment, and notification emails embed the logo directly for reliable display in Outlook and other mail clients.

## Version 221

Version 221 replaces the simulated Oracle header text with Oracle's current official wordmark asset. The console, historical report, user guide, and help page now use the same approved Oracle Red logo treatment with its original proportions and clear space.

## Version 220

Version 220 updates Oracle KM KA754 recommendations to the December 2026 IDM Stack Patch Bundles: Patch `40410673` for 14c (`14.1.2.1.261205`) and Patch `40390705` for 12.2.1.4 (`12.2.1.4.261202`). November SPB installations are now identified as behind the recommended level, while December wrapper patches are recognized as current. The bundled catalogs and the no-file fallback contain the December constituent patches and preserve supersedence history for accurate component-level and standalone OID/OUD recommendations.

## Version 219

Version 219 detects when an open browser tab is still running an older JavaScript bundle after the dashboard service upgrades. The tab performs one cache-busted reload so the running service version, sidebar badges, and page features stay aligned. Profile-specific attention remains routed by category: infrastructure alerts appear under Server Metrics, while application, WebLogic, and certificate alerts appear under Product Views.

## Version 218

Version 218 keeps global Attention as the cross-environment view and adds selected-profile alert summaries beside the metrics they describe. Infrastructure and Application Metrics now show their own critical and warning counts in the sidebar and at the top of the corresponding page. Selecting an alert opens the affected Server Metrics or Product View directly, so an administrator can move from the profile symptom to the relevant evidence without searching through each page.

## Version 169

Version 169 corrects the OPatch current-level display so recommendation rows are never presented as installed patches. The Current Bundle Patch or Current Stack Bundle card now comes only from patches actually returned by OPatch inventory. When no installed patches are reported, the dashboard identifies the current level as a base installation and keeps the recommendation in the warning state. When the recommended patch is genuinely present in inventory, the recommendation remains green and reports the latest bundle level as applied.

## Version 168

Version 168 adds capacity monitoring for the filesystems that contain configured Oracle homes, domain homes, and instance homes. Server Metrics now shows a Product Disk gauge alongside root disk and a detailed table with each saved purpose and path, the actual filesystem mount, used and available space, and utilization. Multiple configured paths on the same mount, such as OUD `ORACLE_HOME` and `INSTANCE_HOME` under `/opt`, are grouped into one accurate filesystem reading while retaining both purposes. Product-filesystem pressure now participates in the same warning and critical host-health thresholds as root disk.

## Version 167

Version 167 repairs OUD runtime collection for customer shells that enable `noclobber`, prevents dashboard JVM flags from leaking into OUD command scripts, and stops treating instance paths from other hosts as local failures. OUD Product Views now identify Directory Server, Replication Server, and Proxy Server roles and display proxy workflow elements plus their remote LDAP or RDBMS data sources without collecting credentials. Replication Server is reported only when the local synchronization provider exposes an enabled replication server ID or port, rather than whenever a directory server can see the topology. Standalone OUD profiles no longer inherit WebLogic or a localhost OUDSM check unless those services are explicitly configured. Replication remains collected through Oracle's `dsreplication status` command, with clearer host-local diagnostics when a configured instance is not installed on the connected server.

## Version 166

Version 166 incorporates the PatchPilot customer-review findings. One-off patching now offers a guarded **Batch one-offs - OPatch napply** mode for all discovered patches, selected patch IDs, or a server-side OPatch patch-list file; every selected patch is conflict-checked and verified in `lsinventory`, while automatic single-patch rollback is disabled for batch runs. Completed destructive steps cannot be accidentally rerun from their result screens, cleanup retries are preserved in the report, and an already-empty tmp/cache directory is treated as a successful no-op. SPBAT report collection now validates its phase correctly, reports distinguish service inventory from post-start validation, and shared OAM/OIG homes use the selected SPBAT product instead of changing the report identity from component inventory alone. Responsive PatchPilot layouts keep the workflow, form, and live monitor readable on narrower browser windows. Database backup remains a customer-managed approval gate, and PatchPilot continues to pause for human review at operational boundaries.

## Version 165

Version 165 determines OUD and OID patch scope from the collected Oracle home inventory instead of the saved profile toggle. When OPatch/viewInventory does not report a WebLogic distribution, the home is treated as standalone and receives only the latest individual OUD or OID bundle-patch recommendation; IDM Stack Patch Bundles are explicitly marked as not applicable. When a WebLogic distribution is present, the normal SPB recommendation remains enabled. The dashboard wording, status badges, and recommended-level details now distinguish standalone bundle patches from SPBs.

## Version 164

Version 164 updates patch recommendations to the October 2026 IDM Stack Patch Bundles: Patch `40131416` for 14c (`14.1.2.1.261008`) and Patch `40131601` for 12.2.1.4 (`12.2.1.4.261008`). The catalog includes the current constituent patches and product applicability for OAM, OIG, OUD, and OID. Recommendation matching now recognizes superseded patch IDs even when OPatch reports an installed patch only as `One-off`, shows each applicable update once beside the installed component it replaces, and no longer adds repetitive per-member `Not installed` rows to populated inventories. A detected current SPB is treated as the authoritative bundle level.

## Version 163

Version 163 lets PatchPilot switch from an SSH login account to the Oracle software owner when sudo requires a password. The Connect step supports reusing the SSH password, entering a separate sudo password, or using passwordless sudo. Credentials remain session-only, are answered through the interactive SSH terminal, and are not placed in remote commands, logs, reports, or saved profiles. Both direct `sudo -iu oracle` and `sudo su - oracle` authorization styles remain supported, and Test SSH + Path must verify the effective execution user before patching is enabled.

## Version 162

Version 162 compresses PatchPilot remote scripts before base64 transport. This keeps large SPBAT phase payloads well below process and SSH command-length limits while preserving the byte-safe sudo and `sudo su - oracle` execution model from version 161.

## Version 161

Version 161 hardens the separate SSH-login and Oracle-owner workflow introduced in version 160. PatchPilot now transports every remote script as gzip-compressed, base64-decoded standard input so shell variables, heredocs, quotes, SPBAT arguments, and large phase scripts survive SSH, sudo, and `su` login-shell boundaries unchanged. Both direct sudo-as-`oracle` policies and the common root-authorized `sudo su - oracle` policy have been validated with the full PatchPilot Python payload on Oracle Linux.

## Version 160

Version 160 separates the PatchPilot SSH login account from the Oracle software owner. The Connect step now defaults **Oracle Software Owner / Run Commands As** to `oracle`; when the SSH user differs, PatchPilot validates and runs remote commands through passwordless sudo. Direct SSH as the Oracle owner continues to run without sudo.

## Version 159

Version 159 makes the embedded PatchPilot static-file handler compatible with the Python 3.6 runtime used by existing console installations. This fixes the `Remote end closed connection without response` error when opening the PatchPilot tab after upgrading to version 158.

## Version 158

Version 158 bundles the complete PatchPilot 1.1.1 application into the console. Selecting **PatchPilot** opens its SSH and patch-source Connect step immediately, defaults patch type to **Stack Patch Bundle**, and changes the guided left-side workflow for SPB versus other patch types. PatchPilot now runs through the console's own `/patchpilot/` route, so no separate PatchPilot URL or monitoring connection profile is required.

## Version 157

The product was renamed to represent its monitoring, log analysis, reporting, and guided patching capabilities. The existing `iam-monitoring` package, service, database, and upgrade paths remained unchanged for compatibility.

PatchPilot no longer creates or inherits dashboard environment profiles. The PatchPilot mode connects to the existing PatchPilot application and embeds its own SSH and patch-source Connect workflow directly in the console, with an **Open Separately** fallback.

## Version 156

The application now has two top-level modes. **Dashboard** remains the default monitoring, product-information, reporting, and Log Analyzer experience. **PatchPilot** provides a patch workspace that derives non-secret host and product-home details from an existing FMW environment profile.

Patch-specific values such as patch type, server-side patch directory, and change reference are saved as reusable patch connections in the dashboard registry. **Apply Patch** opens the separately deployed PatchPilot application with that context; SSH passwords and private keys are never included in the handoff.

`iam-monitoring` is a Linux-hosted dashboard for Oracle IAM environments, including OUD and WebLogic monitoring, environment bootstrap, scheduled collection, and GitHub-based upgrades.

## Quick Install

Use the normal install command on a new server. It installs/checks the required OS packages, prompts for the dashboard port, and defaults to `8081`.

### Install Without Proxy

```bash
sudo bash -lc 'cd /tmp && rm -rf fmw_dashboard-main fmw-dashboard-main.tar.gz && curl -L https://github.com/reply4ramesh/fmw_dashboard/archive/refs/heads/main.tar.gz -o fmw-dashboard-main.tar.gz && tar -xzf fmw-dashboard-main.tar.gz && bash /tmp/fmw_dashboard-main/server-app/install.sh'
```

### Install With Proxy

```bash
sudo bash -lc 'export http_proxy=http://www-proxy-phx.rameshcorp.com:80; export https_proxy=http://www-proxy-phx.rameshcorp.com:80; cd /tmp && rm -rf fmw_dashboard-main fmw-dashboard-main.tar.gz && curl -L https://github.com/reply4ramesh/fmw_dashboard/archive/refs/heads/main.tar.gz -o fmw-dashboard-main.tar.gz && tar -xzf fmw-dashboard-main.tar.gz && bash /tmp/fmw_dashboard-main/server-app/install.sh'
```

### Prepared Reinstall Only

Use this only when Python, SSH tools, `sshpass`, `tar`, `unzip`, and `cronie` are already installed and you want to avoid a slow `dnf`/`yum` repository refresh.

```bash
sudo bash -lc 'export http_proxy=http://www-proxy-phx.rameshcorp.com:80; export https_proxy=http://www-proxy-phx.rameshcorp.com:80; cd /tmp && rm -rf fmw_dashboard-main fmw-dashboard-main.tar.gz && curl -L https://github.com/reply4ramesh/fmw_dashboard/archive/refs/heads/main.tar.gz -o fmw-dashboard-main.tar.gz && tar -xzf fmw-dashboard-main.tar.gz && bash /tmp/fmw_dashboard-main/server-app/install.sh --skip-os-packages'
```

## Quick Upgrade

Upgrade can be done from the UI or from the Linux command line. The UI upgrade is easier once the dashboard is already running.

### Upgrade Through UI

Open:

```text
Administration -> Help -> GitHub Upgrade
```

If the server needs a proxy for GitHub checks or GitHub upgrade downloads, set it in:

```text
Administration -> Help -> GitHub Update Proxy
```

The UI checks the GitHub `VERSION` first. If the running version is already current, it says you are on the latest version and does not restart the service.

### Upgrade Command Without Proxy

```bash
sudo bash -lc 'cd /tmp && rm -rf fmw_dashboard-main fmw-dashboard-main.tar.gz && curl -L https://github.com/reply4ramesh/fmw_dashboard/archive/refs/heads/main.tar.gz -o fmw-dashboard-main.tar.gz && tar -xzf fmw-dashboard-main.tar.gz && bash /tmp/fmw_dashboard-main/server-app/upgrade.sh'
```

### Upgrade Command With Proxy

```bash
sudo bash -lc 'export http_proxy=http://www-proxy-phx.rameshcorp.com:80; export https_proxy=http://www-proxy-phx.rameshcorp.com:80; cd /tmp && rm -rf fmw_dashboard-main fmw-dashboard-main.tar.gz && curl -L https://github.com/reply4ramesh/fmw_dashboard/archive/refs/heads/main.tar.gz -o fmw-dashboard-main.tar.gz && tar -xzf fmw-dashboard-main.tar.gz && bash /tmp/fmw_dashboard-main/server-app/upgrade.sh'
```

The upgrade keeps `/etc/iam-monitoring.env`, saved environments, runtime state, snapshots, and logs in place.

### Daily Automatic Upgrade

The installer adds a daily GitHub update check at `12:05 AM` in the server's local time zone. The check compares the installed `VERSION` with GitHub and queues the existing upgrade helper only when GitHub has a newer, safely comparable version. Manual checks and upgrades remain available in the UI.

The automatic checker uses the proxy saved under `Administration -> Help -> GitHub Update Proxy`, with `/etc/iam-monitoring.env` as its fallback. Its output is written to `/var/log/iam-monitoring/auto-update.log`, while upgrade details remain in the existing GitHub upgrade log.

To disable only the daily automatic check, add the following to `/etc/iam-monitoring.env`:

```text
IAM_MONITORING_AUTO_UPDATE_ENABLED=false
```

## Uninstall

Use these steps when you want to remove the dashboard from a Linux host.

```bash
sudo systemctl stop iam-monitoring iam-monitoring-upgrader 2>/dev/null || true
sudo systemctl disable iam-monitoring iam-monitoring-upgrader 2>/dev/null || true
sudo rm -f /etc/systemd/system/iam-monitoring.service /etc/systemd/system/iam-monitoring-upgrader.service /etc/cron.d/iam-monitoring
sudo systemctl daemon-reload
sudo rm -rf /opt/iam-monitoring
```

Optional cleanup removes local runtime configuration, saved connection profiles, encrypted passwords, runtime SSH keys, snapshots, and logs:

```bash
sudo rm -f /etc/iam-monitoring.env
sudo rm -rf /var/lib/iam-monitoring/state /var/log/iam-monitoring
sudo userdel iam-monitoring 2>/dev/null || true
```

Skip the optional cleanup if you want to preserve customer connection profiles for a later reinstall.

## Fresh Install State

The GitHub package does not include customer connection profiles, saved passwords, runtime SSH keys, snapshots, logs, or the SQLite registry. Those files are created locally on each installed dashboard server under `/var/lib/iam-monitoring/state` and `/var/log/iam-monitoring`.

When a customer installs from GitHub on a new machine, the dashboard starts with an empty environment registry. They add their own OAM, OAA, OID, OUD, OIG, or WebLogic profiles from `Administration -> Environments`.

## After Install

The installer prints the dashboard URL at the end:

```text
http://<server-ip>:8081/
```

Useful checks:

```bash
sudo systemctl status iam-monitoring --no-pager
sudo systemctl status iam-monitoring-upgrader --no-pager
curl http://127.0.0.1:8081/healthz
sudo journalctl -u iam-monitoring -n 100 --no-pager
sudo tail -F /var/log/iam-monitoring/scheduler.log
sudo tail -F /var/log/iam-monitoring/auto-update.log
```

## Runtime Layout

- Install directory: `/opt/iam-monitoring`
- Runtime env file: `/etc/iam-monitoring.env`
- State directory: `/var/lib/iam-monitoring/state`
- SQLite registry: `/var/lib/iam-monitoring/state/iam-monitoring.sqlite`
- Snapshot directory: `/var/lib/iam-monitoring/state/snapshots`
- Historical report directory: `/var/lib/iam-monitoring/state/history` by default
- Runtime env directory: `/var/lib/iam-monitoring/state/runtime_env`
- Log directory: `/var/log/iam-monitoring`
- Service name: `iam-monitoring`
- Upgrade helper service: `iam-monitoring-upgrader`
- Cron file: `/etc/cron.d/iam-monitoring`

## GitHub Proxy Options

The easiest place to manage GitHub proxy settings is:

```text
Administration -> Help -> GitHub Update Proxy
```

You can also put service-level proxy settings in `/etc/iam-monitoring.env` and restart the service:

```bash
IAM_MONITORING_HTTP_PROXY=http://www-proxy-phx.rameshcorp.com:80
IAM_MONITORING_HTTPS_PROXY=http://www-proxy-phx.rameshcorp.com:80
IAM_MONITORING_NO_PROXY=127.0.0.1,localhost
sudo systemctl restart iam-monitoring
```

## Environment Lifecycle

- Add environments from `Administration -> Environments`.
- Use `Save And Bootstrap` when adding an environment.
- Bootstrap uses the initial SSH user/password or private key once.
- After bootstrap, collection uses the installed runtime SSH key.
- Use `Run Jobs Now` inside an environment to collect immediately.
- Use `Patch Management` inside an environment to launch PatchPilot with the selected profile's non-secret server and Oracle-home context. Patch type and patch directory are selected for each patch run.
- Scheduled collection runs through `/etc/cron.d/iam-monitoring`.

## PatchPilot Integration

Configure the PatchPilot application URL during installation with `--patchpilot-url http://patchpilot-host:4128/`, or later under `Administration -> Global Defaults`. The dashboard reuses the selected FMW environment profile and never places SSH passwords, private keys, or passphrases in the launch URL. PatchPilot asks for the required SSH credential and independently validates the target and patch directory before execution.

## Historical Reports

Historical Reports preserve each collector result as a timestamped JSON file for troubleshooting, comparisons, audit evidence, OPatch review, DMS metrics, infrastructure, and application health. Report bodies are stored on disk rather than in SQLite.

Open an environment and select `Reports -> Historical Reports`:

- `View Report` opens a formatted, expandable, human-readable report.
- `Print / Save PDF` creates a portable human-readable copy through the browser.
- `Download JSON` saves the complete machine-readable collector payload.

Configure report storage under `Administration -> Global Defaults -> Historical Report Storage`. Version 133 defaults to one retention day and at most 48 reports per environment. Files older than the retention window or beyond the count limit are removed during the next collection.

Large reports can approach 2 MB each, so longer retention can consume significant disk space. Set `Custom Storage Directory` to an absolute path on a larger mounted filesystem when needed. The directory or its parent must be writable by the `iam-monitoring` service user. Changing the path does not move existing reports; copy the existing history first.

Example preparation and archival commands:

```bash
sudo mkdir -p /mnt/fmw-history
sudo chown -R iam-monitoring:iam-monitoring /mnt/fmw-history
sudo rsync -a /var/lib/iam-monitoring/state/history/ /mnt/fmw-history/
```

The environment variable `IAM_MONITORING_HISTORY_DIR` can also set the storage root and takes precedence over the dashboard setting.

## DMS Metrics

For WebLogic-backed products such as OAM and OIG, the collector uses the saved WebLogic administrator profile to:

- discover the `dms` application and its server or cluster targets from the WebLogic domain configuration (`config.xml` through online WLST);
- expand cluster targets to their individual AdminServer or managed-server names;
- list the DMS metric tables available on only those targeted servers; and
- collect a bounded, high-value set of OAM, OIG, JVM, JDBC, servlet, thread, WorkManager, and J2EE metrics for the dashboard snapshot.

DMS values are shown under `OAM -> DMS Metrics` and `WebLogic -> DMS Metrics`. The WebLogic user must have Administrator-role access. Passwords remain in the existing encrypted environment profile and are not returned in dashboard payloads or collector command descriptions.

## Source Layout

- `server-app/`: active hosted dashboard server and Linux deployment utilities
- `server-app/static/`: dashboard UI
- `server-app/README.md`: server-app specific notes
- root prototype files: earlier local prototype files kept for reference
