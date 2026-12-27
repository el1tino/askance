# Release notes

## 0.2.0

**Please update.** Version 0.1.0 could say Explained when it should not. A second review of the whole
program found the ways below, and all are fixed.

**Could give a wrong Explained in 0.1.0**

- Two Sysmon records told the same process start differently, and Askance used the last one. Now it
  uses none of them and shows a gap.
- The sensitive list was too short. It now knows more ways to switch off protection and logs, and
  more places where passwords are kept. New on it are deleted backups, changed boot settings, changed
  firewall rules, scripts run straight from the internet, and extensions for the code editor.
- Some invisible characters in a command were not noticed.

**What will look different**

- An approved command such as `curl ... | bash` or `code --install-extension ...` now gets needs
  review. Expect a few more of these.
- The web page has a new design. It puts what the agent recorded next to what Windows recorded. It has
  a dark and a print version, and works in the high contrast mode of Windows.

**Also fixed**

- A planted command could make Askance's own warnings unreadable.
- A wrong name for the agent is now noticed. Before, every alert was Not explained, without a hint.
- If an alert names several computers, Askance no longer guesses which one a process ran on.
- Thousands of false events, or a filtered Sysmon log, no longer bury the important reasons. The page
  shows the first few and counts the rest.
- Passwords after short options, such as `docker login -p`, are removed too.
- A file made to slow Askance down no longer blocks the matching. The Sigma rules are faster on such
  text as well, and two of them find more spellings.
- Ctrl+C stops with one short message, a file name cannot control the terminal, and error pages say
  what was wrong.

**Known limits**

- It was still never tested with a real alert, with the real Claude Code or in a real company.
- The sensitive list can never be complete. For example, a script that is saved first and started in a
  second step is not seen as a script from the internet.
- 4 of the 110 labelled cases get a wrong verdict. None of them is a wrong Explained.
  [Each one is described](docs/VERDICTS.md#the-misses).

[All limits](README.md#limits) and the [threat model](docs/THREAT-MODEL.md) say more.

## 0.1.0

The first version. It is an early one: it was tested with made-up files and with real Sysmon
records of a stand-in program, never with a real alert or with the real Claude Code.

**What it does**

- Reads exported files: Defender alerts, Claude Code telemetry, the Sysmon log and, if you have
  them, hook records. There can be several files of each kind. It shows gaps and removes known
  kinds of secrets.
- Finds the agent's action that started a flagged process, by time and by command text.
- Gives one of four verdicts with fixed rules: Explained, Agent action needs review, Possible
  hijack, or Not explained. Every verdict shows its reasons and what is missing.
- Shows the result as a web page on your own PC (`askance serve`) or as text (`askance verdict`).
  `askance demo` shows four made-up alerts.
- Comes with ten Sigma rules for risky things an agent can do.

**What it does not do**

- It never closes, changes or hides an alert, and it does not say that something is safe.
- It knows only Windows and Claude Code.

**Known limits**

- Nobody here has seen how Claude Code wraps its commands on Windows. If the wrapper is unknown,
  nothing can be Explained.
- If a real alert also names the agent, the verdict is needs review at best. If it names the
  terminal too, it is Not explained.
- 4 of the 101 labelled cases get a wrong verdict. None of them is a wrong Explained.
  [Each one is described](docs/VERDICTS.md#the-misses).

[All limits](README.md#limits) and the [threat model](docs/THREAT-MODEL.md) say more.
