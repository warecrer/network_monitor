Network Monitor - usage notes
=============================

File: /home/user/network_monitor.py
Run:  sudo python3 /home/user/network_monitor.py

What it does
------------
- Interactive interface selection.
- Live capture through tshark, with timestamped text log and CSV.
- Heuristics for possible port scans, host sweeps, repeated connections,
  beaconing (low confidence), DNS query floods, and long/high-label DNS names.
- Optional Telegram alerts.
- Manual and automatic IP blocking with iptables/ip6tables.

Requirements
------------
- root (or CAP_NET_RAW + CAP_NET_ADMIN)
- tshark: sudo apt install tshark
- Python 3.8+

Run interactively
-----------------
  sudo python3 /home/user/network_monitor.py

Menu:
  1) choose interface
  2) set Telegram bot token + chat ID
  3) send a Telegram test message
  4) start monitoring (Ctrl+C to stop)
  5) block an IP manually (both directions)
  6) list/unblock IPs
  7) configure auto-block
  8) show last 50 log lines
  0) exit

Non-interactive examples
------------------------
  sudo python3 /home/user/network_monitor.py --iface wlan0 --duration 300
  sudo python3 /home/user/network_monitor.py --block 203.0.113.10
  sudo python3 /home/user/network_monitor.py --unblock 203.0.113.10
  sudo python3 /home/user/network_monitor.py --test-telegram

Telegram
--------
1. Message @BotFather, send /newbot, and copy the bot token.
2. Start a chat with your bot, send any message, then open:
   https://api.telegram.org/bot<TOKEN>/getUpdates
   and find the numeric chat.id (may be negative for groups).
3. Menu option 2, paste token (hidden) and chat ID, then option 3 to test.
The token is stored in /etc/network-monitor.json with mode 600.

Logs and state
--------------
- Text log: /var/log/network-monitor/network-monitor.log
- CSV log:  /var/log/network-monitor/network-monitor.csv
- Blocks:   /var/lib/network-monitor/blocks.json
- Config:   /etc/network-monitor.json
Logs rotate at 10 MB (previous copy becomes .1).

Important warnings
------------------
- This is heuristic monitoring, not a full IDS/NSM. A threshold hit is not a
  confirmed attack; a quiet capture is not proof that no attack occurred.
- A host on a switched network sees mostly its own traffic. Placement matters.
- Encrypted traffic is metadata only; content is not inspected.
- Auto-block only applies to public IPs on high-confidence port-scan hits
  (50+ distinct ports), and never to private/reserved IPs, allowlisted IPs,
  localhost, the host itself, or the default gateway. Review logs before
  trusting an automatic block.
- iptables rules are not persistent across reboot unless you save them
  (netfilter-persistent/iptables-persistent or your distro's mechanism).
- Only monitor networks/segments you own or are authorized to observe.
