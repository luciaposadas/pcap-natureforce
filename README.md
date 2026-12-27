# Incident Report
In the following file we will feature a full incident report corresponding to the PCAP Traffic Analysis Exercise Natureforce published on malware-traffic-analysis.net on the 1st of october 2026.

## Executive summary
Two critical alerts thrown by the SIEM, one pertaining to a suspicious executable file download and the second one related to suspected Command & Control traffic, prompted a network investigation to analyze whether the alerts were true positives or not. The investigation uncovered the connection and data exchange between the host and two different malicious websites, the download of malware on the host machine, and the eventual compromise of the host machine and remote Command & Control traffic with a malicious outside server. 

## Incident overview
The host DESKTOP-4VGYQX7, controlled by a user with the name "bdiaz", was found to be compromised after a multi-stage attack. After visiting two different malicious websites, malware was downloaded that made the machine connect to a remote C2 server. Both of the alerts featured on the exercise were true positives, although the first two malicious websites weren't caught by the SIEM.

## Affected Host and Malware Identification
In the following tables we will feature all the relevant information for identification for both the compromised windows host, and the malicious malware downloaded.

### Compromised Windows Machine
| Attribute | Value |
| --- | --- |
| IP Address           | 10.10.1.128            |
| MAC Address | 00:22:fb:ec:7e:e7 |
| Hostname | DESKTOP-4VGYQX7 |
| User account | bdiaz |

### Malicious executable
| Attribute | Value |
| --- | --- |
| Filename         | runner_ilove.exe                 |
| Source IP | 107[.]175[.]82[.]242 |
| Source port | 9000 |
| SHA-256 | b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061 |

## Findings
### DNS Query of First Malicious Website

### Connection with First Malicious Website and Traffic

### DNS Query of Second Malicious Website

### HTTP Requests of resources from Second Malicious Website

### Traffic and connection with Second Malicious Website

### Connection with malware hosting website

### Request for accesing malware file and response

### Connection with C2 Server
### 

## Technical Timeline
### First malicious website interaction
On the 1st of October 2026 at 15:28:31, the host first came into contact with the first malicious website, sorrelapse[.]best, possibly having been redirected by google ad services beforehand, or clicked on the link through some other means such as email phishing. The exact cause cannot be determined through network analysis alone, but could be if access to endpoint detection services were active at the time. This website is marked as malicious by multiple reputation scanners such as VirusTotal and URLHaus, being labeled as a SmartApeSG type of malware threat.

The DNS Query for this domain was made at 15:28:31, and after being delivered its IP by the domain controller, the connection to the website was established. At that point, data was exchanged through encrypted traffic with TLS, and communication continued in exchange of packets until 15:30:35, when the connection was terminated. The exact data content exchanged cannot be determined as it is encrypted, but we could make the guess that malware could be potentially be transferred to the host at this point, given that the 2MB of information sent to the host is more than enough to send a potential malicious file of this type.

### Second malicious website interaction
At 15:28:59, the host made a DNS query to its domain controller in order to retrieve the IP of the second malicious website, holtandberyl[.]com. Having received the IP, the host then procedes to establish a TCP handshake and therefore a connection with the malicious domain. After this, two separate HTTP requests are made with the method GET, attempting to access two different resources at this website: /prw and /crv. Both attempts are met with a 301 error response, corresponding to the "resource moved permanently" error and redirecting the host to try accesing with HTTPS protocol instead. After each HTTP attempt, connection is re-established with HTTPS protocol instead, and traffic is exchanged normally with encrypted packets.

Again, because of the encryption, we are unable to determine the content of the packets being exchanged. However, we know that 1MB was transferred in total to the host, which would hypothetically be enough for malware to be transmitted. Additionally, reputation scanner websites label this domain as a ClickFix/curl stager URL, claiming that this kind of threat would use both of the resources /prw and /crv to trick the user into inputting a curl command on Windows CMD in order to download malware. Whether the user interacted as intended by the attacker is unknown without endpoint detection logs, however the next evidence (C2 RAT Traffic) is coherent with the reported pattern.

### Malware download
 At 15:30:36, connection is established between the user and the following malicious IP: 107[.]175[.]82[.]242. Inmediately after this, an HTTP request is made from the host to the server, requesting access to a file with the following name: runner_ilove[.]exe. At 15:30:38, the server responds by granting access to this file, essentially allowing the download of this resource. After this, normal traffic continues in HTTPS protocol, the content of which again, we cannot see as it is encrypted, before connection is finally terminated at 15:30:38.

By scanning this file, we have found this file is malware. Although we cannot determine just with network capture whether the file was executed or not, the following evidence of C2 Traffic heavily points to the theory that this file was indeed executed, therefore compromising this host from this point forward. 

### C2 RAT Traffic
At 15:30:44, connection is established with a remote server with the IP 195[.]63[.]128[.]106, hosted by the domain hosted-by-vdsina.com. This IP is labeled as malicious on reputation scanners. Given that the connection starts from th client, the most likely theory is that the previous malware compromised the host and made it come into contact with the remote C2 server. After this initial connection, traffic is exchanged in encrypted packets between the host and the server until the end of the capture file, without terminating the connection.

This behaviour clearly points to C2 Remote Access traffic, checking in with the remote server periodically from the compromised machine in order to receive instructions.

## Nature of the attack

## Indicators of Compromise (IoCs)
- First malicious website IP: 44[.]203[.]10[.]190
- First malicious website domain: sorrelapse[.]best
- Second malicious website IP: 35[.]170[.]55[.]9
- Second malicious website domain: holtandberyl[.]com
- Malware host IP: 107[.]175[.]82[.]242
- Malware full domain: hxxps://107.175.82.242/wilow/runner_ilove.exe
- Malware hash value: b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061
- C2 RAT Server IP: 195[.]63[.]128[.]106
- C2 RAT Server domain: hosted-by-vdsina.com

## Root cause and recommendations

## Appendices
