# LOTL Monitor

A learning prototype that spots suspicious **living-off-the-land (LOTL)** activity by comparing process launches with a baseline of normal behaviour. Built with Python, Wazuh and auditd on Kali Linux.

## The problem

LOTL attackers use trusted, built-in tools such as PowerShell, certutil, curl or netcat. The program itself is legitimate, so the question is not "is this program bad?" but "does this use of it make sense?"

## How it works

`auditd → Wazuh → Python (compare with baseline) → explained alert → Telegram`

| Signal | What it means | Points |
|---|---|---|
| New parent > child program pair on this host | If program A has never started program B on this machine before | 3 |
| User never ran this program before | If this user has never used it in the baseline | 2 |
| Unusual hour for this user | If this user is not normally active at this hour | 1 |
| Each risky command-line pattern | If the command contains something like a hidden window, a download or a reverse shell (each match adds 3) | 3 |

A score of 4 or more raises a MEDIUM alert, and 7 or more a HIGH alert. An unknown parent is not counted as a new pair.

## Try the demo

Only Python 3 is needed. No Wazuh, and no real attacks are run.

```bash
python3 lotl_monitor.py demo
```

![Demo output](Lotl-detection-Img/demo.png)

It generates simulated logs (the kali, amaka and PC-FINANCE names are made up and the timestamps are fake), learns the normal ones and checks a test set. It flags the 5 planted attacks out of 26 events.

## Use it with real logs (Kali)

Requires a working Wazuh manager.

1. Install auditd and record program launches by logged-in users:

```bash
sudo apt update && sudo apt install -y auditd
sudo systemctl enable --now auditd
sudo auditctl -a always,exit -F arch=b64 -S execve -F 'auid>=1000' -F 'auid!=unset' -k audit-wazuh-c
```

2. In `/var/ossec/etc/ossec.conf`, set `<logall_json>yes</logall_json>` and add:

```xml
<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>
```

3. Restart Wazuh, open a new terminal and use the system normally. A few days of activity gives a better baseline.

```bash
sudo systemctl restart wazuh-manager
```

4. Train on clean logs, then check or watch:

```bash
sudo cp /var/ossec/logs/archives/archives.json clean_logs.json
sudo python3 lotl_monitor.py train  clean_logs.json
sudo python3 lotl_monitor.py detect /var/ossec/logs/archives/archives.json
sudo python3 lotl_monitor.py watch  /var/ossec/logs/archives/archives.json
```

![Live Watch output](Lotl-detection-Img/live-watch.png)

The audit rule is lost on reboot unless saved in `/etc/audit/rules.d/`. Full logging uses disk space, so turn it off when you are done.

## Telegram alerts (optional)

Create a bot with @BotFather, send it a message, and get your chat ID from the `getUpdates` API method. Then create `telegram.json`:

```json
{"token": "YOUR_BOT_TOKEN", "chat_id": "YOUR_CHAT_ID"}
```

```bash
chmod 600 telegram.json
sudo python3 lotl_monitor.py telegram-test
```

![Telegram Alert output](Lotl-detection-Img/telegram-alert.png.png)

Alerts send hostnames and command lines to Telegram. Only some passwords and tokens are masked.

## Testing

- Simulated data: all planted attacks detected. These were designed alongside the rules, so this shows the logic works, not how accurate it is.
- Real Kali logs: a harmless `curl` request was flagged, and the Telegram alert arrived.
- Windows Sysmon events are parsed, but have not been tested on real Windows logs.

Detection and false-positive rates have not been measured.

## Limitations

- Familiar tools used at familiar times, with no risky pattern, can be missed.
- Text patterns can be evaded.
- Shell built-ins, redirects, background services, file changes and network connections are not monitored.
- Each event is scored on its own, so attack chains are not correlated.
- Anything malicious in the training data is learned as normal.
- A short baseline produces false positives.

## Future work

Chain detection, file-change alerts, Windows testing and measured accuracy.
