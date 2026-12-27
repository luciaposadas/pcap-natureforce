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
- Malware full domain: hxxps://107[.]175[.]82[.]242/wilow/runner_ilove.exe
- Malware hash value: b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061
- C2 RAT Server IP: 195[.]63[.]128[.]106
- C2 RAT Server domain: hosted-by-vdsina[.]com

## Root cause and recommendations

## Conclusion
