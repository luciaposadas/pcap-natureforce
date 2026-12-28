# PCAP Traffic Analysis Incident Report
This report documents the investigation carried out as part of the Natureforce PCAP Traffic Analysis Exercise published on malware-traffic-analysis.net on October 1 2026. The main objective is to analyze the network traffic captured in the .pcap file and investigate the security alerts associated with the incident. We will also identify the affected Windows client and determine the nature of the malicious activity.

## Executive summary
Two SIEM alerts promted a network investigation: one concerning the download of a suspicious executable file from an unusual TCP port, and the second one related to suspected Command and Control (C2) traffic.

The investigation identified communication between the affected host and two malicious websites which were not covered by the original alerts, followed by the download of a malicious executable and later communication of the host machine with a remote C2 server. The evidence found supports the conclusion that both of the SIEM alerts were true positives and that the Windows client was compromised.

## Incident overview
The investigation identified DESKTOP-4VGYQX7 (10.10.1.128), associated with the user account with the name "bdiaz", as the compromised Windows machine. The captured network traffic shows communication with two suspicious websites, sorrelapse[.]best and holtandberyl[.]com, followed by a connection to 107.175.82[.]242:9000, from which the file runner_ilove.exe was downloaded. Additionally, later traffic between the host and 195.63.128[.]106:443 was identified as suspected CNCmachineRMS RAT Command and Control (C2) activity. 

## Affected Host and Malware Identification
The following tables summarise all the relevant identification details of the compromised Windows client and the malicious executable downloaded during the incident.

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
### Communication with the first suspicious website
The affected client (10.10.1.128) established a connection with sorrelapse[.]best, which resolves to the IP 44[.]203[.]10[.]190. During this communication, approximately 2MB of data was transferred to the client, although the exact content cannot be retrieved due to encryption. External threat intelligence associates this domain with SmartApeSG and payload delivery activity, making the connection suspicious.

The initial TCP connection and the subsequent packet exchange can be seen in the following screenshot.

![Connection and traffic with sorrelapse[.]best](screenshots/01_sorrelapse_traffic.png)

### HTTP requests and traffic involving the second suspicious website
The affected client made a connection with holtandberyl[.]com, associated with IP address 35[.]170[.]55[.]9. After this, the client proceded to send two HTTP GET requests for the resources /prw and /crv, both of which received an HTTP 301 (Moved Permanently) response redirecting the requests to their HTTPS equivalents. Both of these URLs have been identified by external threat intelligence as malicious ClickFix/curl stager URLs. Additionally, the requests included the User-Agent curl/8.21.0, indicating that they identified themselves as originating from a curl client, which supports this theory.

The two GET Requests and their corresponding responses are shown in the following screenshot.

![HTTP Requests with holtandberyl[.]com](screenshots/02_holtandberyl_http.png)

### Download of the malicious executable
The affected client established a connection with the malicious IP address 107[.]175[.]82[.]242 over TCP port 9000. There was no preceding DNS query for this server in the observed capture. The client then sent an HTTP GET request for the file runner_ilove[.]exe, to which the server responded by delivering the executable. The file was extracted from the network capture and its SHA-256 value was calculated. This hash value was then checked against external threat intelligence, which identified the executable as malicious.

The HTTP GET request for the executable and the corresponding server response can be seen in the following screenshot.

![HTTP GET request of malware file](screenshots/03_malware_file.png)

### Suspected CNCmachineRMS RAT C2 communication
The affected client established a connection with the malicious IP address 195[.]63[.]128[.]106 over TCP port 443. After this initial connection, bidirectional encrypted TLS was observed between the client and the server. External threat intelligence associates this IP address with CNCmachineRMS RAT command and control (C2) activity. This fact combined with the observed network communication supports the theory that the connection was related to C2 activity. However, due to the encryption of the traffic the exact contents of the communication cannot be inspected.

The following screenshot shows the initial TCP connection establishment as well as subsequent encrypted traffic.

![C2 RAT Communication](screenshots/04_c2rat_traffic.png)

## Technical Timeline
### First malicious website interaction
On October 1, 2026, at 15:28:31 (packet 5004), the affected client queried its DNS server for sorrelapse[.]best and received the IP address 44[.]203[.]10[.]190. The client then established a connection with this IP address (packet 5008) and exchanged encrypted TLS traffic with the server. The communication continued until approximately 15:30:35, when the connection was terminated.

### Second malicious website interaction
At approximately 15:28:59 (packet 8228), the client queried its DNS server for holtandberyl[.]com, resolving to 35[.]170[.]55[.]9. Shortly afterwards, the client established a TCP connection with the server and sent two HTTP GET requests for the resources /prw and /crv (packets 8235 and 8345). Both requests received HTTP 301 responses redirecting them to their HTTPS equivalents. The client then established separate TLS connections and exchanged encrypted traffic with the server.

### Malware download
At 15:30:36 (packet 23088), the client established a connection with 107[.]175[.]82[.]242 over TCP port 9000. Shortly afterwards, it sent an HTTP GET request for runner_ilove.exe (packet 23091). The server responded with the requested executable, which was subsequently extracted from the PCAP for analysis. Finally, the connection with the server was terminated at 15:30:38.

### C2 RAT Traffic
At 15:30:44 (packet 24963), the client established a connection with 195[.]63[.]128[.]106 over TCP port 443. Following the initial connection, bidirectional encrypted TLS traffic was exchanged between the client and the server. This communication continued until the end of the captured traffic.

## Nature of the attack
The observed network activity suggests a multi-stage malware infection targeting the Windows client. The incident involved communication with two suspicious websites, followed by the download of a malicious executable (runner_ilove.exe) from an external server. The following communication with an IP address associated with CNCmachineRMS RAT indicates that the executable may have been executed and that the compromised host may have established communication with a remote command-and-control server.

External threat intelligence provides some additional context for the activity. The first website, sorrelapse[.]best, is associated with SmartApeSG and payload delivery, while the URLs accessed on holtandberyl[.]com are identified as ClickFix/curl stager URLs. This suggests that the initial website interactions may have been part of the malware delivery process. However, just with the PCAP alone we cannot establish how the user reached these websites, whether the user interacted with the ClickFix instructions, or whether the downloaded executable was directly responsible for the subsequent C2 communication.

Overall, the available evidence supports the conclusion that the Windows client was compromised and involved in suspected CNCmachineRMS RAT activity. Further endpoint investigation would be required to confirm the exact execution chain and determine the actions performed on the affected machine.

## Indicators of Compromise (IoCs)
- First malicious website IP: 44[.]203[.]10[.]190
- First malicious website domain: sorrelapse[.]best
- Second malicious website IP: 35[.]170[.]55[.]9
- Second malicious website domain: holtandberyl[.]com
- Malware host IP: 107[.]175[.]82[.]242
- Malware full domain: hxxps://107[.]175[.]82[.]242/wilow/runner_ilove.exe
- Malware hash value: b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061
- C2 RAT Server IP: 195[.]63[.]128[.]106
- C2 RAT Server domain: hosted-by-vdsina[.]com

## Root cause and recommendations
### Root cause
The investigation identified a likely multi-stage malware infection involving communication with two suspicious websites, the download of a malicious executable and subsequent communication with suspected CNCmachineRMS RAT command-and-control infrastructure. External threat intelligence associates the second website with ClickFix/curl stager activity, suggesting that the user may have been tricked into executing a command that initiated the malware download. However, the available network evidence does not establish whether this interaction took place or how the initial communication with the websites was initiated.

The download of runner_ilove.exe and the later C2 communication provide evidence of a likely compromise. However, without endpoint logs or forensic evidence the exact execution chain cannot be confirmed.

### Recommendations
Based on the findings of this investigation, the following defensive measures are recommended:

#### Inmediate actions
- **Isolate and investigate the affected host:** Disconnect the compromised machine from the network while preserving relevant forensic evidence. Perform an initial endpoint investigation to identify any additional activity not visible in the PCAP.
- **Block identified indicators of compromise:** Add the identified malicious domains and IP addresses to network security controls such as firewalls or DNS filtering.

#### Short-term actions
- **Improve endpoint monitoring:** Make sure that endpoint detection and response solutions are active and configured to monitor suspicious process execution, command-line activity and unexpected executable downloads.
- **Strengthen user awareness:** Provide guidance on ClickFix-style attacks and other social engineering techniques that attempt to trick users into copying and executing commands on their machines.

#### Long-term actions
- **Implement application control policies:** Restrict the execution of untrusted applications and monitor the use of command-line utilities such as PowerShell and curl, especially when being used by unexpected processes or in unusual contexts.
- **Review and improve security monitoring:** Review SIEM detection rules to identify suspicious connections to known malicious servers, unusual outbound traffic and malicious file downloads. Incorporate threat intelligence to improve detection.

## Conclusion
The investigation identified the affected Windows client, the malicious executable downloaded during the incident and the later communication with the suspected CNCmachineRMS RAT Command & Control server. Both initial SIEM alerts were investigated, and additional suspicious activity involving two malicious websites was found. Although the PCAP provided sufficient evidence to identify the main stages of the incident, the lack of endpoint-level information prevented the confirmation of the exact initial infection vector and the actions performed by the malware on the affected machine.
