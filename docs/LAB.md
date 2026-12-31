# Lab guide (optional)

**You do not need this to use, test or develop Askance.** It is a test with the real Claude Code
and one real Defender alert.

It builds one Windows 11 virtual machine with Sysmon and Claude Code. The test runs inside
it, never on your main PC. It has two parts:

- **Part 1** (steps 1 to 9) needs no Defender. It checks whether Askance finds the right command for
  each program that Claude Code starts.
- **Part 2** (steps 10 to 12) uses one real alert. Only start it if part 1 works, because
  Microsoft's trial ends after 30 days.

> These steps have not been run yet. The Windows, Sysmon, Defender and Claude Code commands come
> from the official documentation. The collector config was tested on Linux only. The VirtualBox and
> Windows setup screens are described from general knowledge, so a label may differ slightly.

## Before you start

Your main PC needs:

- An Intel or AMD processor (not ARM)
- 16 GB of memory or more
- About 100 GB of free disk space

You also need a paid Claude plan. The free one does not include Claude Code.

If any of these is missing, stop here. The steps would be different.

## 1. Download

1. **VirtualBox** for your system, from <https://www.virtualbox.org/wiki/Downloads>.
   Install it with the default options.
2. **Windows 11 Enterprise evaluation**, from
   <https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise>. Fill in
   the form and choose the **64-bit (x64) ISO**, English. It is free for 90 days and
   needs no product key. Defender for Business supports the Enterprise edition.

## 2. Create the virtual machine

1. In VirtualBox, click **New**.
2. Name: `askance-lab`. ISO image: the file you downloaded.
3. If there is an unattended installation option, turn it **off** (or tick **Skip
   Unattended Installation**).
4. Memory: **8192 MB**. Processors: **4**. Turn on **EFI** if it is shown.
5. Disk: **80 GB**, not pre-allocated.
6. Click **Finish**. Do not start it yet.
7. Select the machine and click **Settings**:
   - **System > Motherboard**: TPM version **2.0**, EFI **on**, Secure Boot **on**.
   - **General > Advanced**: Shared Clipboard **Bidirectional**, Drag'n'Drop **Disabled**.
   - **Network > Adapter 1**: attached to **NAT**.
   - **Shared Folders**: leave this empty.

## 3. Install Windows

Use made-up names everywhere. They end up in the logs.

1. Click **Start**, and press a key if it asks you to boot from the disc.
2. Follow the installer. If it asks for an edition, choose **Windows 11 Enterprise
   Evaluation**. Install on the empty disk.
3. When it asks you to sign in, choose **Sign-in options**, then **Domain join
   instead**. This makes a local account.
4. User name: `labadmin`. Choose a password you use nowhere else.
5. Turn the privacy options off, and finish.
6. Open **Settings > System > About > Rename this PC**. Name it `ASKANCE-LAB` and
   restart.
7. Open **Settings > Windows Update** and install everything. Restart, and repeat until
   it finds nothing new. Built-in Sysmon arrives through these updates.
8. In the VirtualBox window menu, click **Devices > Insert Guest Additions CD image**.
   In Windows, open that disc in File Explorer, run **VBoxWindowsAdditions**, and
   restart. Copy and paste between your PC and the virtual machine now works.

## 4. Add the developer account

A developer should not need administrator rights, so the lab has two accounts:
`labadmin` for setup and `dev` for using Claude Code.

1. Signed in as `labadmin`, right-click **Start** and choose **Terminal (Admin)**.
2. Create the account. It asks for a password.

   ```powershell
   New-LocalUser -Name dev -Password (Read-Host -AsSecureString "Password for dev")
   ```

3. Allow it to sign in as a normal user.

   ```powershell
   Add-LocalGroupMember -Group Users -Member dev
   ```

## 5. Turn on Sysmon

Stay in the administrator terminal.

1. Check that no older Sysmon is installed. This should print nothing.

   ```powershell
   Get-Service sysmon*
   ```

2. Turn on the Windows feature.

   ```powershell
   Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
   ```

3. Make a folder for the config file.

   ```powershell
   mkdir C:\Sysmon
   ```

4. Create the config file. Notepad asks whether to make a new file: click **Yes**.

   ```powershell
   notepad C:\Sysmon\sysmon.xml
   ```

5. Copy everything from [`lab/sysmon.xml`](../lab/sysmon.xml) into Notepad and save.
6. Start Sysmon with that config.

   ```powershell
   sysmon -accepteula -i C:\Sysmon\sysmon.xml
   ```

7. Check it. This should show recent events with ID 1 (start) and 5 (end).

   ```powershell
   Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 10 | Format-Table TimeCreated, Id
   ```

## 6. Install Git and Claude Code

Git for Windows gives Claude Code its Bash tool. Without it, only PowerShell is used,
and Askance has to handle both.

1. In the administrator terminal, install Git.

   ```powershell
   winget install --id Git.Git -e --source winget
   ```

2. Sign out, then sign in as `dev`.
3. Open **Terminal** normally, not as administrator. Install Claude Code.

   ```powershell
   irm https://claude.ai/install.ps1 | iex
   ```

4. Close the terminal, open a new one, and check the version. It must be 2.1.333 or
   newer.

   ```powershell
   claude --version
   ```

   If Windows does not recognise `claude`, read the end of the installer's output. It
   says which folder to add to your PATH.

5. Make an empty test folder and start Claude Code in it.

   ```powershell
   mkdir $HOME\lab-project; cd $HOME\lab-project; claude
   ```

6. Sign in with your own Claude account, trust the folder, and ask it: `Run the command
   whoami`. Click yes when it asks. If it does not ask, that is fine too.
7. Type `/exit`.

## 7. Take a snapshot

1. Shut Windows down inside the virtual machine.
2. In VirtualBox, open the machine's **Snapshots** view and click **Take**. Name it
   `lab-ready`.

You can return to this point if a test goes wrong. The snapshot contains your Claude
sign-in, so do not share it.

## 8. Turn on the telemetry

Claude Code sends its telemetry to a small program, the OpenTelemetry Collector. It writes the
file that Askance reads.

1. Start the machine and sign in as `labadmin`.
2. Open the [collector's releases](https://github.com/open-telemetry/opentelemetry-collector-releases/releases)
   and download the file named `otelcol-contrib_..._windows_amd64.tar.gz`.
3. Open **Terminal**, not as administrator, and unpack the file in a folder of `labadmin`. The
   account `dev`, and so Claude Code, cannot open that folder.

   ```powershell
   mkdir $HOME\otel; cd $HOME\otel; tar -xf (Get-Item $HOME\Downloads\otelcol-contrib_*_windows_amd64.tar.gz)
   ```

4. Create the config file. Copy everything from [`lab/collector.yaml`](../lab/collector.yaml) into
   it and save.

   ```powershell
   notepad $HOME\otel\collector.yaml
   ```

5. Start the collector, and leave this window open.

   ```powershell
   .\otelcol-contrib.exe --config collector.yaml
   ```

6. Press **Ctrl+Alt+Del** (in VirtualBox: **Input > Keyboard**), choose **Switch user**, and sign in
   as `dev`. The collector keeps running.
7. Open **Terminal** and check that this is refused. If it shows files, stop: `dev` could change the
   evidence.

   ```powershell
   dir C:\Users\labadmin\otel
   ```

8. Create Claude Code's settings.

   ```powershell
   notepad $HOME\.claude\settings.json
   ```

   If the file is empty, paste this. If not, add the lines under `env`.

   ```json
   {
     "env": {
       "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
       "OTEL_LOGS_EXPORTER": "otlp",
       "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
       "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
       "OTEL_LOG_TOOL_DETAILS": "1",
       "OTEL_RESOURCE_INCLUDE_HOST": "1",
       "CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER": "1",
       "CLAUDE_CODE_DISABLE_SHELL_HEAD_START": "1",
       "CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS": "1"
     }
   }
   ```

Hook records are left out here. They are only needed for PowerShell commands with more than 512
characters.

## 9. Part 1: does Askance find the right command?

1. As `dev`, start Claude Code in the test folder.

   ```powershell
   cd $HOME\lab-project; claude
   ```

2. Ask it: `Run these one by one, the first five with Bash and the others with PowerShell:
   git --version, git init, mkdir one, echo hello > two.txt, ls -la, Get-Date, hostname,
   New-Item three.txt, Get-ChildItem, Get-Process -Id $PID`. Click yes each time it asks.
3. Type `/exit`, and switch back to `labadmin`.
4. Open **Terminal (Admin)** and save the Sysmon log.

   ```powershell
   Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -Oldest |
     ForEach-Object { $_.ToXml() } | Set-Content $HOME\otel\sysmon.xml -Encoding utf8
   ```

5. Install uv.

   ```powershell
   winget install --id astral-sh.uv -e --source winget
   ```

6. Open a new **Terminal**, get a copy of Askance, and let it compare the two files.

   ```powershell
   cd $HOME; git clone https://github.com/el1tino/askance; cd askance
   ```

   ```powershell
   uv run python lab/matching/links.py $HOME\otel\telemetry.jsonl $HOME\otel\sysmon.xml
   ```

The list shows every program that Claude Code started.

| You see | What it means |
|---|---|
| `confirmed` | Askance found the right command. All ten should look like this |
| `unconfirmed` | The time fits, but Askance does not know how Claude Code wrapped the command. It has to learn this first |
| `no action` | Claude Code started this program by itself. It would look like a possible hijack |
| `ambiguous` | More than one action or program fits. Wait a few seconds between commands and try again |
| `not recorded` | Two programs with the same name and process ID started within a second. Try again |

**If the ten commands are not all `confirmed`, stop here.** The output shows what Askance has to
learn. It contains your commands and paths, so read it before you show it to anyone, and never put
it in this repository.

## 10. Part 2: connect the machine to Defender

1. Start the trial of [Defender for Business](https://learn.microsoft.com/en-us/defender-business/get-defender-business).
   Microsoft may need a few hours to prepare it.
2. In the [Defender portal](https://security.microsoft.com), open **Settings > Endpoints >
   Onboarding**. Choose **Windows 10 and 11**, **Streamlined** and **Local script**, and download the
   package.
3. Copy the package into the virtual machine and unpack it. As `labadmin`, run
   `WindowsDefenderATPLocalOnboardingScript.cmd` in an administrator terminal.
4. In the portal, wait until the machine is listed under **Assets > Devices**.

Connect only this virtual machine, never your main PC.

## 11. Make one real alert

1. As `dev`, start Claude Code again. Copy the command from
   [Microsoft's detection test](https://learn.microsoft.com/en-us/defender-endpoint/run-detection-test),
   ask Claude Code to run it, and click yes. It is harmless: it asks your own PC for a file that does
   not exist.
2. The command keeps its window open, so Claude Code may wait. Give it two minutes, then stop it with
   **Esc**.
3. The alert should be in the portal after about 10 minutes.
4. Export the alert as described in [File import](IMPORT.md#files), and the Sysmon log as in step 9.
   Save both in `$HOME\otel`, the folder of `labadmin`.
5. As `labadmin`, ask for the verdict.

   ```powershell
   uv run askance verdict --alert $HOME\otel\alert.json --telemetry $HOME\otel\telemetry.jsonl --sysmon $HOME\otel\sysmon.xml --protected alert telemetry sysmon
   ```

   All files come from the same machine here, so none is really protected. You can say so in this lab
   only because you know that nobody changed them.

6. The verdict should be **Explained**. Then leave out `telemetry` after `--protected` and run it
   again. It must **not** be Explained any more.

## 12. Clean up

1. In the portal, open **Settings > Endpoints > Offboarding**, download the local script, and run it
   in the virtual machine as administrator.
2. Cancel the trial.
3. Delete the virtual machine and its snapshot. They contain your Claude sign-in.
