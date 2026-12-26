# Release notes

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
