# Security of Dewiar Server Panel

[Русская версия](SECURITY.md)

The panel manages a server with root rights, so vulnerability reports are treated as the most urgent work.

## Reporting a vulnerability

Please do not describe a vulnerability in public issues or discussions before a fix is out.

1. **GitHub private report.** On the repository page: "Security" → "Report a vulnerability". Only the author sees it.
2. **From the panel.** The bug button in the panel menu ("Report a problem") sends a message straight to the author, with an optional screenshot and system details.

Helpful details: panel version, server OS, steps to reproduce, and what an attacker gains.

## What we commit to

| Step | Time |
|---|---|
| Acknowledge the report | within 3 working days |
| Assessment: confirmed or not, and how severe | within 7 days |
| Fix for a critical issue (command execution, login bypass, reading other users' data) | within 14 days |
| Fix for other issues | in the next releases |

Fixed vulnerabilities are described in the changelog. The reporter is credited if they wish.

Good-faith testing on your own server is welcome. Please do not test other people's servers without the owner's consent and do not touch other people's data.

## Supported versions

Fixes are released for the latest version only. The panel updates with one button in Settings.

## How the panel is protected

- **Privileges.** The web part runs as a separate unprivileged user. Everything that needs root is done by a separate helper called through sudo; the panel can pass only a command name from a fixed list and its arguments, which the helper validates itself. Keys, storage passwords and tokens are kept in root-only files and are never returned to the panel.
- **Sign-in.** Passwords are stored as hashes only. Two-factor sign-in and roles (administrator, manager, site owner) are available. API and MCP keys are read-only and stored hashed. Every action is written to an audit log.
- **Sites.** Every change to a site's settings is checked (`nginx -t`, a request to the site before and after) and rolled back on failure; settings have a history with restore. Sites can be isolated from each other. Sites not created in the panel are changed only by an explicit, reversible button.
- **AI assistant.** The model never runs commands itself: the root helper classifies each command; read-only ones run at once, changing ones wait for confirmation, dangerous ones are always confirmed. Passwords and keys in command output are masked before anything is sent to the model. Modes with fewer questions need the administrator's password, apply to one dialog and expire. The assistant can be stopped with a button at any moment.
- **Attack protection.** The Guard watches the logs and blocks attack sources by fixed rules, with no model involved. Blocks are temporary and can be lifted; the administrator's addresses are never blocked. Attackers' requests never reach the model.
- **Contact with the author.** Once a day the panel reports its version, OS, PHP version, time zone, number of sites, whether the AI assistant and alerts are on, and a random installation number. Site names, addresses and server contents are not sent. This can be turned off; the panel keeps working.

## Out of scope

- Actions of a person already signed in as administrator.
- Vulnerabilities of the hosted sites and of software the panel did not install.
- Access to the panel over plain HTTP from the internet when the owner exposed it that way.

## Independent review

A review by an independent cybersecurity centre is planned for January 2027. A short summary and the list of fixes will appear here.
