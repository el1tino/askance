# Lab setup (optional)

**You do not need this to use, test or develop Askance.** It is only for a later test with
one real Defender alert.

It builds one Windows 11 virtual machine with Sysmon and Claude Code. The test runs inside
it, never on your main PC. Do not start the Defender for Business trial until everything
here works, because it is time-limited.

> These steps have not been run yet. The Windows, Sysmon and Claude Code commands come
> from the official documentation. The VirtualBox and Windows setup screens are
> described from general knowledge, so a label may differ slightly.

## Before you start

Your main PC needs:

- An Intel or AMD processor (not ARM)
- 16 GB of memory or more
- About 100 GB of free disk space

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

4. Close the terminal, open a new one, and check the version. It must be 2.1.242 or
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

## Send back these results

Start the machine, sign in as `labadmin`, open **Terminal (Admin)** and run each line.
Copy the output.

```powershell
Get-ComputerInfo -Property OsName, OsVersion, OsBuildNumber
```

```powershell
Get-Service sysmon* | Format-Table Name, Status
```

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} | Where-Object { $_.Message -match 'claude' } | Select-Object -First 5 | Format-List TimeCreated, Message
```

The last one shows whether Sysmon saw Claude Code start its commands. Check the text for
anything private before you share it, and never put it in this repository.
