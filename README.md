# 🛡️ DNS Tunneling Detection Lab

A hands-on lab for detecting **DNS tunneling** (and DNS-based C2) using **Zeek** 🔍.
It measures the entropy of DNS query names to flag encoded or exfiltrated
data hidden in DNS traffic.

## 🎯 Why DNS tunneling?
Attackers hide data or command-and-control traffic inside DNS queries because
DNS is rarely blocked 🚪. Tunneled queries typically have long, random-looking
subdomains with high entropy, which this lab detects.

## 📁 Repository contents
| File | Description |
|---|---|
| 📘 `build-guide.md` | Step-by-step guide to set up the lab (environment, Zeek, tunneling tool) |
| 🧪 `dns_entropy.zeek` | Zeek script that calculates entropy of DNS queries and raises alerts above a threshold |
| 🚀 `dns_entropy_v2.zeek` | Improved version: <what changed, e.g. thresholds, length checks, whitelist> |
| 📊 `traffic_log.csv` | Sample DNS traffic log used for analysis |
| 📈 `dns_tunnel_timeline.png` | Timeline showing normal vs. tunneled DNS activity |

## 🧰 Lab setup
- 🐱‍💻 Attacker machine: <OS / tool, e.g. dnscat2 / iodine>
- 🖥️ Victim / sensor machine: <OS, Zeek version>
- 🌐 Network: <e.g. VirtualBox host-only>

See [`build-guide.md`](build-guide.md) for full steps.

## ▶️ How to run
```bash
zeek -r capture.pcap dns_entropy_v2.zeek
```
🚨 Alerts appear in `<notice.log / custom log name>`.

## 🧠 Detection logic
1. 📥 Extract the query name from each DNS request
2. 🔢 Calculate Shannon entropy of the subdomain
3. ⚠️ Flag queries whose entropy/length exceed <threshold>
4. ✨ v2 adds: <improvements>

## 📌 Results
![DNS tunnel timeline](dns_tunnel_timeline.png)

<2-3 lines: what was detected, detection rate, false positives>

## 🛠️ Tools used
Zeek, <tunneling tool>, Python (for the timeline plot), Wireshark

## ⚠️ Disclaimer
For educational and defensive research in an isolated lab only. 🔒

## 👤 Author
**Mohan Kumar VP** | Cybersecurity (SOC / VAPT / DFIR)
🔗 [GitHub](https://github.com/Mohxnn)

## 📩 Request / Contact
Want to discuss the lab or get help setting it up? Open an
[Issue](https://github.com/Mohxnn/DNS-Tunneling-Detection-Lab/issues)
or contact me: <your mohankumarvp2403@gmail.com> | <LinkedIn https://www.linkedin.com/in/mohan-kumar-v-p-453217302>
