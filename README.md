# ARP Spoofing & Man-in-the-Middle (MitM) Demonstration: Layer 2 Cache Poisoning, Credential Interception & Defense-in-Depth Mitigation

![Project Status](https://img.shields.io/badge/Status-Completed-success?style=flat-square)
![Environment](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Ubuntu%20%7C%20VirtualBox-blue?style=flat-square)
![Documentation](https://img.shields.io/badge/Docs-Case%20Study-orange?style=flat-square)

> **Executive Summary:** This project demonstrates an end-to-end Address Resolution Protocol (ARP) Spoofing and Man-in-the-Middle (MitM) attack within a controlled Local Area Network (LAN) laboratory environment (`192.168.43.0/24`). By exploiting the stateless, unauthenticated nature of the ARP protocol using **Bettercap** on a **Kali Linux** attacker machine (`192.168.43.100`), the assessment poisoned the ARP caches of both an **Ubuntu** target workstation (`192.168.43.72`) and the default gateway (`192.168.43.1`), redirecting all bidirectional traffic through the attacker. Packet analysis with **Wireshark** and Bettercap's `net.sniff` module empirically proved the interception of plaintext HTTP payloads, session cookies (`PHPSESSID`), and user login credentials submitted to `http://unicornitems.com/my-account/`, culminating in a comprehensive defense-in-depth mitigation blueprint combining **Dynamic ARP Inspection (DAI)**, **DHCP Snooping**, **Port Security**, **Static ARP Locking**, **Application-Layer Encryption (HTTPS/TLS)**, and **Arpwatch/IDS monitoring**.

| Field | Detail |
| :--- | :--- |
| **Project Title** | ARP Spoofing & Man-in-the-Middle (MitM) Demonstration |
| **Security Researcher** | Chinaza Nnamani |
| **Lab Network Segment** | `192.168.43.0/24` (Shared Local Area Network via Oracle VirtualBox) |
| **Default Gateway** | `192.168.43.1` (Legitimate MAC: `b2:72:bf:d4:90:9e`) |
| **Attacker Machine** | Kali Linux (`192.168.43.100` \| MAC: `08:00:27:4e:bd:db`) |
| **Target Machine** | Ubuntu Desktop (`192.168.43.72` \| MAC: `08:00:27:3f:76:e1` \| Interface: `enp0s3`) |
| **Core Frameworks & Tools** | Bettercap (`net.probe`, `net.recon`, `arp.spoof`, `net.sniff`), Wireshark, `arp`, `ifconfig` |

---

## Table of Contents
- [Tools Used](#tools-used)
- [Skills Learned](#skills-learned)
- [1. Problem Statement & Objectives](#1-problem-statement--objectives)
- [2. Architecture & Design Overview](#2-architecture--design-overview)
- [3. Technology Stack & Tooling](#3-technology-stack--tooling)
- [4. Full Documentation Index](#4-full-documentation-index)
- [5. Implementation Walkthrough](#5-implementation-walkthrough)
  - [Phase 1: Lab Setup, Host Discovery & Baseline ARP Verification](#phase-1-lab-setup-host-discovery--baseline-arp-verification)
  - [Phase 2: Full-Duplex ARP Cache Poisoning Execution](#phase-2-full-duplex-arp-cache-poisoning-execution)
  - [Phase 3: Man-in-the-Middle (MitM) Sniffing & Plaintext Credential Interception](#phase-3-man-in-the-middle-mitm-sniffing--plaintext-credential-interception)
  - [Phase 4: ARP Spoofing Mechanics & Defense-in-Depth Mitigation Architecture](#phase-4-arp-spoofing-mechanics--defense-in-depth-mitigation-architecture)
- [6. Validation, Testing & Proof of Work](#6-validation-testing--proof-of-work)
- [7. Key Challenges & Trade-Offs](#7-key-challenges--trade-offs)
- [8. Future Enhancements](#8-future-enhancements)
- [Author & Contact](#author--contact)

---

## Tools Used

**Virtualization, Operating Systems & Networking**  
![Kali Linux](https://img.shields.io/badge/Kali_Linux_(Attacker)-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu_Linux_(Target)-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![VirtualBox](https://img.shields.io/badge/Oracle_VirtualBox-183A61?style=for-the-badge&logo=virtualbox&logoColor=white)
![Linux Networking](https://img.shields.io/badge/Linux_Net--Tools_(arp_%7C_ifconfig)-FCC624?style=for-the-badge&logo=linux&logoColor=black)

**Offensive Security, Packet Analysis & Interception**  
![Bettercap](https://img.shields.io/badge/Bettercap_(MITM_Framework)-000000?style=for-the-badge&logo=gnubash&logoColor=00FF00)
![Wireshark](https://img.shields.io/badge/Wireshark_(Packet_Analyzer)-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Bash](https://img.shields.io/badge/GNU_Bash-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)

**Defensive Mitigation & Monitoring Controls**  
![Dynamic ARP Inspection](https://img.shields.io/badge/Dynamic_ARP_Inspection_(DAI)-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white)
![DHCP Snooping](https://img.shields.io/badge/DHCP_Snooping_%26_Port_Security-00549E?style=for-the-badge)
![HTTPS TLS](https://img.shields.io/badge/HTTPS_%2F_TLS_Encryption-2088FF?style=for-the-badge&logo=letsencrypt&logoColor=white)
![Arpwatch IDS](https://img.shields.io/badge/Arpwatch_%7C_XArp_%7C_IDS-D9232E?style=for-the-badge)

---

## Skills Learned

**Offensive Network Security & Analysis**  
![Skill 1](https://img.shields.io/badge/Layer_2_ARP_Cache_Poisoning-Network_Exploitation-critical?style=flat-square)
![Skill 2](https://img.shields.io/badge/Full--Duplex_MitM_Interception-Bettercap-844FBA?style=flat-square)
![Skill 3](https://img.shields.io/badge/Deep_Packet_Inspection_(PCAP)-Wireshark-blue?style=flat-square)

**Defensive Engineering & SecOps**  
![Skill 4](https://img.shields.io/badge/Switch--Level_DAI_%26_DHCP_Snooping-Network_Defense-success?style=flat-square)
![Skill 5](https://img.shields.io/badge/Port_Security_%26_Static_ARP_Locking-Access_Control-orange?style=flat-square)
![Skill 6](https://img.shields.io/badge/Anomalous_ARP_Threat_Detection-SecOps-2088FF?style=flat-square)

---

## 1. Problem Statement & Objectives

### Background & Risk / Bottleneck
Within a Local Area Network (LAN), devices communicate at Layer 2 (Data Link Layer) using Media Access Control (MAC) addresses, while routing and application logic rely on Layer 3 Internet Protocol (IP) addresses. The **Address Resolution Protocol (ARP)** bridges these two layers by translating known IP addresses into corresponding physical MAC addresses and storing those mappings temporarily in each host's local **ARP cache (ARP table)**.

However, **ARP is an inherently stateless, unauthenticated protocol**: network hosts implicitly trust and process any incoming ARP reply (`is-at`) and overwrite their existing ARP cache entries, even if the host never broadcasted a corresponding ARP request (`who-has`). A malicious actor connected to the same LAN segment can exploit this protocol flaw by transmitting forged ARP replies to both a target workstation and the default gateway. Once the ARP caches are poisoned, all traffic between the victim and the internet flows silently through the attacker's machine (**Man-in-the-Middle / MitM**), enabling:
* **Eavesdropping (Sniffing):** Inspecting intercepted packets to harvest plaintext passwords, session cookies, and financial/credit card details.
* **Data Modification:** Altering packet payloads in transit before forwarding them to the intended recipient.
* **Session Hijacking:** Stealing active session identifiers (`PHPSESSID`, JWTs) to impersonate authenticated users.
* **Denial-of-Service (DoS):** Dropping traffic (`arp.ban`) to sever network connectivity for targeted hosts.

### Core Objectives
* **Objective 1 (Isolated Lab Topology & Baseline Verification):** Construct an isolated VirtualBox penetration testing lab containing a **Kali Linux** attacker (`192.168.43.100`) and an **Ubuntu** target (`192.168.43.72`) sharing a common gateway (`192.168.43.1`), and document the unpoisoned baseline ARP cache mappings.
* **Objective 2 (Active LAN Discovery & Full-Duplex ARP Poisoning):** Utilize **Bettercap** modules (`net.probe`, `net.recon`, and `arp.spoof` with `arp.spoof.fullduplex = true`) to poison the target's ARP table and verify that the gateway IP (`192.168.43.1`) resolves to the attacker's MAC address (`08:00:27:4e:bd:db`).
* **Objective 3 (Wire-Level Packet Analysis & Credential Interception):** Capture forged ARP requests/replies in **Wireshark** and activate Bettercap's `net.sniff` module to intercept live HTTP `GET`/`POST` traffic, session cookies, and plaintext user credentials (`username` & `password`) submitted to an unsecured web application (`http://unicornitems.com`).
* **Objective 4 (Defense-in-Depth Mitigation Blueprint):** Formulate a multi-layered remediation strategy across network switches (**Dynamic ARP Inspection**, **DHCP Snooping**, **Port Security**), endpoints (**Static ARP Locking**, **HTTPS/TLS/SSH/VPN Encryption**), and security monitoring (**Arpwatch**, **XArp**, **IDS**).

> [!IMPORTANT]
> **Scope Note:** This `README.md` is a complete, self-contained technical case study and lab runbook. All architectural diagrams, Bettercap command sequences, Wireshark packet captures, before-and-after ARP cache proofs, and defensive mitigation frameworks are consolidated directly within this file without requiring separate `architecture.md`, `setup.md`, or `troubleshooting.md` files.

---

## 2. Architecture & Design Overview

### Lab Topology & Attack Workflow (Mermaid Diagram)

```mermaid
graph TD
    subgraph Normal_Flow ["1. Normal LAN Traffic Flow (Pre-Attack Baseline)"]
        U1["💻 Ubuntu Target<br/>IP: 192.168.43.72<br/>MAC: 08:00:27:3f:76:e1<br/>ARP Cache: 192.168.43.1 -> b2:72:bf:d4:90:9e"]
        GW1["🌐 Default Gateway (Router)<br/>IP: 192.168.43.1<br/>MAC: b2:72:bf:d4:90:9e"]
        WEB1(("☁️ External Web Server<br/>[http://unicornitems.com](http://unicornitems.com)<br/>107.180.51.21:80"))

        U1 <-->|"Direct Layer 2 Frame Delivery"| GW1
        GW1 <-->|"WAN Routing"| WEB1
    end

    subgraph MitM_Flow ["2. Poisoned Full-Duplex MitM Flow (Active Bettercap Attack)"]
        U2["💻 Ubuntu Target (Victim)<br/>IP: 192.168.43.72<br/>MAC: 08:00:27:3f:76:e1<br/>⚠️ Poisoned ARP Cache:<br/>192.168.43.1 -> 08:00:27:4e:bd:db"]
        KALI["🥷 Kali Linux (Attacker — Bettercap)<br/>IP: 192.168.43.100<br/>MAC: 08:00:27:4e:bd:db<br/>Modules: net.probe | net.recon | arp.spoof | net.sniff"]
        GW2["🌐 Default Gateway (Router)<br/>IP: 192.168.43.1<br/>MAC: b2:72:bf:d4:90:9e<br/>⚠️ Poisoned ARP Cache:<br/>192.168.43.72 -> 08:00:27:4e:bd:db"]
        WEB2(("☁️ Unsecured HTTP Site<br/>[http://unicornitems.com/my-account/](http://unicornitems.com/my-account/)<br/>107.180.51.21:80"))

        KALI -.->|"Forged ARP Reply:<br/>'192.168.43.1 is at 08:00:27:4e:bd:db'"| U2
        KALI -.->|"Forged ARP Reply:<br/>'192.168.43.72 is at 08:00:27:4e:bd:db'"| GW2

        U2 ==>|"Intercepted HTTP POST<br/>(Plaintext Username, Password & Cookies)"| KALI
        KALI ==>|"Forwarded Traffic"| GW2
        GW2 <-->|"HTTP 200 OK"| WEB2
    end
```

### Key Design & Lab Decisions
1. **Isolated VirtualBox Bridged/NAT-Network LAN (`192.168.43.0/24`):** Hosting both the Kali Linux attacker (`192.168.43.100`) and Ubuntu target (`192.168.43.72`) inside an isolated Oracle VirtualBox network segment ensures that Layer 2 broadcast frames and gratuitous ARP replies remain strictly contained within the lab environment.
2. **Full-Duplex Bi-Directional Spoofing (`arp.spoof.fullduplex true`):** Enabling full-duplex mode instructs Bettercap to simultaneously poison both the Ubuntu victim's ARP table (impersonating the gateway `192.168.43.1`) and the default gateway's ARP table (impersonating the Ubuntu target `192.168.43.72`), ensuring both outbound requests (`POST /my-account/`) and inbound server responses (`HTTP/1.1 200 OK`) traverse the attacker's interface.
3. **Dual-Perspective Verification (Attacker CLI + Target OS & Wireshark):** Rather than relying solely on attacker-side logs, the experiment validates cache poisoning directly on the victim machine via `arp -a`, `ifconfig`, and live **Wireshark** packet captures inspecting raw Ethernet II and ARP frame headers.

---

## 3. Technology Stack & Tooling

### Lab Environment & Asset Inventory

| Role | System / Appliance | IPv4 Address | Hardware MAC Address | Network Interface / Vendor |
| :--- | :--- | :--- | :--- | :--- |
| **Default Gateway** | LAN Router / Gateway (`_gateway`) | `192.168.43.1` | `b2:72:bf:d4:90:9e` | Ethernet (`enp0s3` neighbor) |
| **Attacker Node** | Kali Linux VM (`kali`) | `192.168.43.100` | `08:00:27:4e:bd:db` | PCS Systemtechnik GmbH (VirtualBox) |
| **Target / Victim Node** | Ubuntu Desktop VM (`ubuntu-VirtualBox`) | `192.168.43.72` | `08:00:27:3f:76:e1` | `enp0s3` — PCS Systemtechnik GmbH |
| **Additional LAN Host** | Discovered Peer Endpoint | `192.168.43.162` | `f4:8c:50:49:01:08` | Intel Corporate |
| **External Target Web App** | Unicorn Items E-Commerce Store (`http://unicornitems.com`) | `107.180.51.21:80` | *(Routed via Gateway)* | Apache / PHP 7.3.33 (WooCommerce) |

### Tooling & Module Matrix

| Category | Tool / Module | Role in This Project | Why It Was Chosen |
| :--- | :--- | :--- | :--- |
| **Attack Platform** | Kali Linux (Oracle VirtualBox) | Primary offensive workstation executing Bettercap | Native support for raw socket injection and packet forwarding |
| **Target Platform** | Ubuntu Desktop (Oracle VirtualBox) | Victim workstation browsing HTTP resources and running Wireshark | Represents a standard Linux client on a shared LAN segment |
| **MITM Framework** | `Bettercap` | Modular framework orchestrating probing, ARP spoofing, and HTTP sniffing | Combines host discovery, full-duplex ARP poisoning, and application-layer parsing in one interactive console |
| **Host Discovery** | `net.probe` & `net.recon` (Bettercap) | Actively probes all 256 addresses on `192.168.43.0/24` and builds the host table | `net.probe` automatically triggers `net.recon` as a dependency to map live IP-to-MAC pairs |
| **ARP Poisoning** | `arp.spoof` (Bettercap) | Sends forged gratuitous ARP replies to poison target and gateway caches | Supports `fullduplex`, `internal`, `targets`, `whitelist`, and `skip_restore` parameters |
| **Traffic Sniffing** | `net.sniff` (Bettercap) | Captures and parses application-layer payloads (`HTTP`, `SNI`, credentials, cookies) | Extracts cleartext `POST` bodies and `HTTP 200 OK` JSON responses directly to `events.stream` |
| **Packet Analyzer** | `Wireshark` | Captures raw Layer 2 Ethernet / ARP frames on the target's network interface | Provides empirical frame-level proof of forged ARP broadcasts and MAC address collisions |

---

## 4. Full Documentation Index

All project documentation, command walkthroughs, packet captures, theoretical breakdowns, and mitigation guides are consolidated directly within this `README.md`:

```text
arp-spoofing-mitm-demo/
├── assets/
│   └── images/                      # Step-by-step Kali Linux, Ubuntu, Bettercap, and Wireshark screenshots
├── ARP_SPOOFING_DEMO.pdf            # Original ARP Spoofing Lab Demonstration & Mitigation Report
└── README.md                        # Complete Self-Contained Engineering Case Study & Runbook
```

| Section | Description |
| :--- | :--- |
| [**1. Problem Statement & Objectives**](#1-problem-statement--objectives) | Stateless ARP protocol vulnerability analysis, MitM risk breakdown, and lab objectives. |
| [**2. Architecture & Design Overview**](#2-architecture--design-overview) | Mermaid diagrams comparing normal Layer 2 frame delivery against poisoned full-duplex MitM routing. |
| [**3. Technology Stack & Tooling**](#3-technology-stack--tooling) | Complete IP/MAC inventory (`192.168.43.0/24`) and Bettercap module matrix. |
| [**5. Implementation Walkthrough**](#5-implementation-walkthrough) | Step-by-step execution with all 10 lab screenshots, CLI snippets, Wireshark captures, and mitigation controls. |
| [**6. Validation, Testing & Proof of Work**](#6-validation-testing--proof-of-work) | Before-and-after ARP cache comparison tables and intercepted HTTP credential evidence. |
| [**7. Key Challenges & Trade-Offs**](#7-key-challenges--trade-offs) | Operational nuances including syntax troubleshooting, router ARP protection, and static ARP vs. DAI trade-offs. |
| [**8. Future Enhancements**](#8-future-enhancements) | Lab extensions for Dynamic ARP Inspection (DAI) switch enforcement, Arpwatch alerting, and HSTS testing. |

---

## 5. Implementation Walkthrough

### Phase 1: Lab Setup, Host Discovery & Baseline ARP Verification
For this demonstration, a penetration testing lab was provisioned consisting of two virtual machines connected to the same Gateway (`192.168.43.1`) and hosted on the same Local Area Network (`192.168.43.0/24`):
1. **Kali Linux (Attacker):** `192.168.43.100` (`08:00:27:4e:bd:db`)
2. **Ubuntu (Target):** `192.168.43.72` (`08:00:27:3f:76:e1`)

#### Step 1: Launching Bettercap & Probing the Subnet (`net.probe on`)
On the Kali Linux attacker machine, we installed and launched `bettercap` and enabled network discovery modules to enumerate live endpoints across the `192.168.43.0/24` subnet. Running `net.probe on` automatically started `net.recon` as a required dependency and probed all 256 addresses on `192.168.43.0/24`, immediately detecting the Ubuntu target (`192.168.43.72` — `PCS Systemtechnik GmbH`) and another active host (`192.168.43.162` — `Intel Corporate`).

![Bettercap Launching net.probe on and Discovering LAN Endpoints](./assets/images/page1_img1.png)
*Figure 1: Running Bettercap on Kali Linux (`192.168.43.100`) and executing `net.probe on` to probe 256 addresses across `192.168.43.0/24`, detecting `192.168.43.72` (Ubuntu Target) and `192.168.43.162`.*

#### Step 2: Verifying Dependent Modules (`net.recon` & `net.probe`)
Running `help` inside the Bettercap interactive session confirmed that `events.stream`, `net.probe`, and `net.recon` were all actively running (`running`). Because `net.recon` is a dependent module of `net.probe`, enabling one automatically enables and synchronizes the other.

![Bettercap Module Status Showing events.stream, net.probe, and net.recon Running](./assets/images/page2_img1.png)
*Figure 2: Verifying active Bettercap modules (`events.stream`, `net.probe`, and `net.recon` running together).*

#### Step 3: Checking the Baseline (Unpoisoned) ARP Table on the Ubuntu Target
Before initiating the ARP spoofing attack, we inspected the ARP cache on the Ubuntu target machine (`ubuntu@ubuntu-VirtualBox`) using `arp -a`. The baseline output confirmed normal Layer 2 mappings where the default gateway and the Kali attacker possessed distinct IP and MAC addresses:
* `_gateway (192.168.43.1)` -> `b2:72:bf:d4:90:9e [ether] on enp0s3`
* `kali (192.168.43.100)` -> `08:00:27:4e:bd:db [ether] on enp0s3`

![Ubuntu Target Baseline ARP Table Before Attack](./assets/images/page2_img2.png)
*Figure 3: Baseline `arp -a` output on the Ubuntu target showing the legitimate Gateway MAC (`b2:72:bf:d4:90:9e`) distinct from the Kali Attacker MAC (`08:00:27:4e:bd:db`).*

<details>
<summary><strong>Click to expand: Phase 1 Discovery & Baseline Verification Commands</strong></summary>

```bash
# --- On Kali Linux (Attacker: 192.168.43.100) ---
sudo apt update && sudo apt install bettercap -y
sudo bettercap

# Inside the Bettercap interactive console:
192.168.43.0/24 > 192.168.43.100 » help
192.168.43.0/24 > 192.168.43.100 » net.probe on
```

```bash
# --- On Ubuntu Desktop (Target: 192.168.43.72) ---
arp -a
# Output (Pre-Attack Baseline):
# _gateway (192.168.43.1) at b2:72:bf:d4:90:9e [ether] on enp0s3
# kali (192.168.43.100) at 08:00:27:4e:bd:db [ether] on enp0s3
```

</details>

---

### Phase 2: Full-Duplex ARP Cache Poisoning Execution

#### Step 1: Inspecting and Configuring the `arp.spoof` Module
Next, we queried `help arp.spoof` in Bettercap to review its operational modes (`arp.spoof on`, `arp.ban on`, `arp.spoof off`, `arp.ban off`) and configuration parameters:
* `arp.spoof.fullduplex`: If `true`, both the target(s) and the gateway are attacked simultaneously; otherwise only the target is poisoned (`default=false`).
* `arp.spoof.internal`: If `true`, local connections among computers on the network are also spoofed (`default=false`).
* `arp.spoof.skip_restore`: If `true`, targets' ARP cache won't be restored when spoofing stops (`default=false`).
* `arp.spoof.targets`: Comma-separated list of IP addresses, MAC addresses, or aliases to spoof (`default=<entire subnet>`).
* `arp.spoof.whitelist`: Comma-separated list of IP addresses, MAC addresses, or aliases to skip while spoofing.

We enabled full-duplex spoofing (`set arp.spoof.fullduplex true`), locked the target IP to our Ubuntu machine (`set arp.spoof.targets 192.168.43.72`), and triggered the attack using `arp.spoof on`.

![Bettercap help arp.spoof Parameters and Configuration](./assets/images/page3_img1.png)
*Figure 4: Inspecting the `help arp.spoof` module documentation and parameters in Bettercap prior to launching the full-duplex attack.*

#### Step 2: Capturing Forged ARP Broadcasts & Replies in Wireshark
On the Ubuntu target machine, we launched **Wireshark** and filtered by `arp` to monitor live Layer 2 traffic. The capture revealed a continuous stream of ARP packets from `PCSSystemtec_4e:bd:db` (`08:00:27:4e:bd:db` — Kali Attacker) and the gateway:
* **To the Victim (`192.168.43.72`):** The attacker transmits forged ARP replies claiming that the Gateway's IP (`192.168.43.1`) is associated with the Attacker's MAC address (`08:00:27:4e:bd:db`).
* **To the Gateway (`192.168.43.1`):** The attacker transmits forged ARP replies claiming that the Victim's IP (`192.168.43.72`) is associated with the Attacker's MAC address (`08:00:27:4e:bd:db`).

![Wireshark Capture of ARP Traffic During Active Spoofing](./assets/images/page3_img2.png)
*Figure 5: Wireshark packet capture on the Ubuntu target filtering `arp` traffic, showing continuous ARP probing and forged ARP responses across `192.168.43.0/24`.*

#### Step 3: Verifying the Poisoned ARP Table on the Ubuntu Target
Re-running `ifconfig` and `arp -a` on the Ubuntu target (`192.168.43.72`, `ether 08:00:27:3f:76:e1`) confirmed that the ARP cache was successfully poisoned. Both `_gateway (192.168.43.1)` and `kali (192.168.43.100)` now resolved to the **exact same MAC address (`08:00:27:4e:bd:db`)**, proving that Kali had replaced the gateway's hardware address with its own in the victim's ARP table. Simultaneously, the Wireshark pane on the right explicitly logged `192.168.43.1 is at 08:00:27:4e:bd:db` and `192.168.43.72 is at 08:00:27:4e:bd:db`.

![Ubuntu Target Poisoned ARP Table Showing Identical MAC Addresses for Gateway and Kali](./assets/images/page4_img1.png)
*Figure 6: Post-exploitation `ifconfig` and `arp -a` verification on the Ubuntu target (`192.168.43.72`) proving that both `_gateway (192.168.43.1)` and `kali (192.168.43.100)` now share the attacker's MAC address (`08:00:27:4e:bd:db`).*

<details>
<summary><strong>Click to expand: Phase 2 ARP Spoofing Execution & Verification Commands</strong></summary>

```bash
# --- Inside Bettercap on Kali Linux (Attacker: 192.168.43.100) ---
192.168.43.0/24 > 192.168.43.100 » help arp.spoof
192.168.43.0/24 > 192.168.43.100 » set arp.spoof.fullduplex true
192.168.43.0/24 > 192.168.43.100 » set arp.spoof.targets 192.168.43.72
192.168.43.0/24 > 192.168.43.100 » arp.spoof on
```

```bash
# --- On Ubuntu Desktop (Target: 192.168.43.72) ---
ifconfig
arp -a
# Output (Poisoned State — Collision Confirmed):
# _gateway (192.168.43.1) at 08:00:27:4e:bd:db [ether] on enp0s3
# kali (192.168.43.100) at 08:00:27:4e:bd:db [ether] on enp0s3
```

</details>

---

### Phase 3: Man-in-the-Middle (MitM) Sniffing & Plaintext Credential Interception

#### Step 1: Enabling the Bettercap Packet Sniffer (`net.sniff on`)
With the Kali attacker positioned as a Man-in-the-Middle between the Ubuntu target and the default gateway, we enabled Bettercap's network sniffer module by running `net.sniff on`.

![Bettercap Enabling net.sniff on Module](./assets/images/page4_img2.png)
*Figure 7: Reviewing `net.sniff` parameters (`net.sniff.filter`, `net.sniff.local`, `net.sniff.output`, `net.sniff.verbose`) and enabling `net.sniff on` in Bettercap.*

#### Step 2: Browsing an Unsecured HTTP Website on the Target PC
On the Ubuntu target machine, we opened Firefox and navigated to the unsecured HTTP e-commerce website `http://unicornitems.com` (`107.180.51.21:80`).

![Ubuntu Target Browsing Unsecured Website http://unicornitems.com](./assets/images/page5_img1.png)
*Figure 8: Visiting the unsecured HTTP website `http://unicornitems.com` (`Not Secure`) on the Ubuntu target workstation.*

#### Step 3: Intercepting Plaintext HTTP Responses in Bettercap
Bettercap immediately intercepted the HTTP traffic flowing between `107.180.51.21:80` and `ubuntu-VirtualBox` (`192.168.43.72`), logging the full `HTTP/1.1 200 OK` response header (`Server: Apache`, `X-Powered-By: PHP/7.3.33`, `Access-Control-Allow-Origin: http://unicornitems.com`) and JSON shopping cart payload in cleartext.

![Bettercap Intercepting Plaintext HTTP 200 OK Response from unicornitems.com](./assets/images/page5_img2.png)
*Figure 9: Bettercap (`net.sniff.http.response`) intercepting and displaying the plaintext `HTTP/1.1 200 OK` JSON response from `107.180.51.21:80` to `ubuntu-VirtualBox`.*

#### Step 4: Demonstrating Credential Harvesting on `http://unicornitems.com/my-account/`
To demonstrate the critical danger of submitting credentials over unencrypted HTTP during a MitM attack, we navigated to `http://unicornitems.com/my-account/` on the Ubuntu target and submitted a login attempt (`USERNAME OR EMAIL ADDRESS` and `PASSWORD`).

![Ubuntu Target Submitting Login Credentials on http://unicornitems.com/my-account/](./assets/images/page6_img1.png)
*Figure 10: Submitting login credentials (`testuser` and password) on the unsecured `http://unicornitems.com/my-account/` login page from the Ubuntu target.*

On the Kali Linux attacker console, Bettercap (`net.sniff.http.request`) instantaneously captured the `POST /my-account/ HTTP/1.1` packet from `ubuntu-VirtualBox` to `unicornitems.com`, exposing the session cookies (`PHPSESSID=2e9a720e1e403355a575ea790ba41c67`) and the URL-encoded form body containing the **plaintext username and password** (`username=...&password=...&woocommerce-login-nonce=...`).

![Bettercap Intercepting Plaintext HTTP POST Login Credentials](./assets/images/page6_img2.png)
*Figure 11: Empirical proof of credential interception—Bettercap (`net.sniff.http.request`) captures the `POST /my-account/ HTTP/1.1` payload, session cookies (`PHPSESSID`), and plaintext `username` and `password` fields.*

---

### Phase 4: ARP Spoofing Mechanics & Defense-in-Depth Mitigation Architecture

#### How ARP & ARP Spoofing Work Under the Hood
* **ARP's Role:** Within a LAN, devices communicate at Layer 2 using hardware MAC addresses, but applications and routing tables address hosts by IPv4 address. ARP translates an IP address into its corresponding MAC address.
* **ARP Cache:** Each host maintains a temporary ARP cache (table) of IP-to-MAC mappings.
* **ARP Request / Reply Cycle:** When Host A wants to communicate with Host B on the local subnet and lacks Host B's MAC address, Host A broadcasts an ARP Request (`Who has <Host B IP>? Tell <Host A IP>`). Host B responds with a unicast ARP Reply (`<Host B IP> is at <Host B MAC>`), which Host A caches.
* **The Stateless Protocol Flaw:** Because ARP is stateless and lacks cryptographic authentication, operating systems accept unsolicited ARP replies and overwrite existing cache entries—allowing an attacker to poison both the victim and gateway caches and establish a persistent Man-in-the-Middle position.

#### Layered Defense-in-Depth Mitigation Architecture

```mermaid
graph LR
    subgraph L1_Switch ["1. Network Switch Controls (Primary Defense)"]
        DHCP["DHCP Snooping<br/>(Builds Trusted IP-to-MAC Binding Database)"]
        DAI["Dynamic ARP Inspection (DAI)<br/>(Validates Every ARP Packet Against Binding Table;<br/>Drops Spoofed ARP Replies on Untrusted Ports)"]
        PSEC["Port Security<br/>(Limits Max MAC Addresses Per Switch Port;<br/>Shuts Down Port on MAC Violation)"]
        DHCP --> DAI
    end

    subgraph L2_Endpoint ["2. Host & Cryptographic Controls"]
        SARP["Static ARP Entries (ARP Locking)<br/>(Permanent Non-Expiring IP-to-MAC Entries<br/>on Critical Servers & Gateways)"]
        ENC["End-to-End Encryption (HTTPS / TLS / SSH / VPN)<br/>(Renders Intercepted MitM Payloads<br/>Cryptographically Unreadable)"]
    end

    subgraph L3_SecOps ["3. Detection & Continuous Monitoring"]
        ARPW["ARP Monitors (Arpwatch / XArp)<br/>(Logs IP-to-MAC Changes & Alerts Admins<br/>on Sudden Gateway MAC Flapping)"]
        IDS["Intrusion Detection System (IDS)<br/>(Detects High-Volume ARP Floods &<br/>Duplicate IP-to-MAC Claims)"]
    end

    L1_Switch --> L2_Endpoint --> L3_SecOps
```

1. **Network Device Security (Managed Switches — Most Effective Organizational Defense):**
   * **Dynamic ARP Inspection (DAI):** Inspects every ARP packet on the LAN and validates it against a trusted IP-to-MAC binding database built by **DHCP Snooping**. If an incoming ARP reply on an **untrusted port** (connected to end-user devices) contains an IP-to-MAC pairing that does not match the DHCP Snooping binding table, the switch drops the packet immediately.
   * **Switch Port Security:** Limits the maximum number of valid MAC addresses permitted on a physical switch port and restricts MAC spoofing by shutting down the port (`err-disable`) or dropping frames when unauthorized MAC addresses appear.
2. **Host-Based & Cryptographic Controls:**
   * **Static ARP Entries (`ARP Locking`):** Manually binds permanent, non-expiring IP-to-MAC entries (`arp -s`) in the ARP cache of critical servers and gateways so unsolicited spoofed ARP replies cannot overwrite them.
   * **Encryption & Secure Protocols (`HTTPS/TLS`, `SSH`, `VPN`):** While encryption does not stop Layer 2 ARP cache poisoning itself, it neutralizes payload eavesdropping. Even if an attacker intercepts traffic via MitM, TLS/HTTPS encrypts HTTP headers, session cookies, and login credentials so they cannot be read in plaintext.
3. **Detection & Continuous Monitoring:**
   * **ARP Monitoring Tools (`Arpwatch` & `XArp`):** Continuously track IP-to-MAC pairings on the local segment and alert administrators via email/syslog whenever a known gateway or host MAC address changes (`flip-flop`).
   * **Intrusion Detection Systems (`IDS` — Snort / Suricata):** Detect anomalous Layer 2 patterns, including high-frequency gratuitous ARP floods, invalid source MAC headers, and multiple MAC addresses claiming ownership of the same IP address.

<details>
<summary><strong>Click to expand: Defensive Configuration Examples (Cisco IOS DAI, Static ARP & Arpwatch)</strong></summary>

```ios
! --- 1. Cisco IOS Switch Configuration: DHCP Snooping + Dynamic ARP Inspection (DAI) + Port Security ---
configure terminal
ip dhcp snooping
ip dhcp snooping vlan 10
ip arp inspection vlan 10

! Configure uplink port to Router/DHCP Server as TRUSTED
interface GigabitEthernet0/1
 description Uplink_To_Default_Gateway_192.168.43.1
 ip dhcp snooping trust
 ip arp inspection trust
 exit

! Configure end-user access ports as UNTRUSTED with rate-limiting and Port Security
interface range FastEthernet0/1 - 24
 description End_User_Access_Ports
 switchport mode access
 switchport port-security
 switchport port-security maximum 1
 switchport port-security violation restrict
 ip arp inspection limit rate 15
 exit
```

```bash
# --- 2. Linux Host-Based Mitigation: Static ARP Locking on Ubuntu Target ---
# Permanently lock the legitimate Gateway MAC (b2:72:bf:d4:90:9e) so spoofed replies are ignored:
sudo ip neigh replace 192.168.43.1 lladdr b2:72:bf:d4:90:9e nud permanent dev enp0s3
# Or using legacy net-tools:
sudo arp -s 192.168.43.1 b2:72:bf:d4:90:9e

# --- 3. Linux Detection: Installing & Running Arpwatch on Interface enp0s3 ---
sudo apt install arpwatch -y
sudo systemctl enable --now arpwatch@enp0s3
sudo tail -f /var/log/syslog | grep arpwatch
```

</details>

---

## 6. Validation, Testing & Proof of Work

### 1. Pre-Attack Baseline vs. Post-Spoofing ARP Cache Comparison (`Ubuntu Target: 192.168.43.72`)

| Target ARP Table Entry | IPv4 Address | Pre-Attack MAC Address (Baseline) | Post-Attack MAC Address (Poisoned) | Interface | Verification Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`_gateway`** | `192.168.43.1` | `b2:72:bf:d4:90:9e` *(Legitimate Router)* | **`08:00:27:4e:bd:db`** *(Spoofed — Matches Kali)* | `enp0s3` | **Poisoned (MitM Active)** |
| **`kali`** | `192.168.43.100` | `08:00:27:4e:bd:db` *(Attacker VM)* | **`08:00:27:4e:bd:db`** *(Attacker VM)* | `enp0s3` | **Collision Confirmed** |

### 2. End-to-End Attack & Interception Validation Matrix

| Test Phase / Scenario | Tool / Command Executed | Baseline (Before Attack) | Post-Implementation (During Attack) | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Test 1: Subnet Host Discovery** | `net.probe on` -> `net.recon on` | Unknown active hosts on `192.168.43.0/24` | Probed 256 IPs; discovered `192.168.43.72` (`08:00:27:3f:76:e1`) & `192.168.43.162` | **Passed** |
| **Test 2: Full-Duplex ARP Poisoning** | `set arp.spoof.fullduplex true` -> `arp.spoof on` | `192.168.43.1` mapped to `b2:72:bf:d4:90:9e` | `192.168.43.1` overwritten with Kali MAC `08:00:27:4e:bd:db` on Ubuntu `enp0s3` | **Passed** |
| **Test 3: Wire-Level ARP Inspection** | Wireshark (`arp` filter on `enp0s3`) | Normal occasional ARP resolution | Continuous forged ARP replies (`192.168.43.1 is at 08:00:27:4e:bd:db`) captured | **Passed** |
| **Test 4: Plaintext HTTP Response Sniffing** | `net.sniff on` (`http://unicornitems.com`) | Traffic flowed directly between Ubuntu and Gateway | Intercepted `HTTP/1.1 200 OK` JSON response from `107.180.51.21:80` in Kali console | **Passed** |
| **Test 5: Cleartext Credential Harvesting** | `POST /my-account/ HTTP/1.1` on `unicornitems.com` | Credentials sent directly to web server | Intercepted `PHPSESSID` cookie and plaintext `username` & `password` form fields | **Passed** |

---

## 7. Key Challenges & Trade-Offs

> [!NOTE]
> Documenting CLI syntax pitfalls, protocol dependencies, and defensive trade-offs provides practical value for both penetration testers and network defenders.

* **Challenge 1: Bettercap Command Syntax (`net probe on` vs. `net.probe on`)**
  * *Issue:* During initial setup in Bettercap, typing `net probe on` (with a space instead of a period) triggered `[sys.log] [err] unknown or invalid syntax "net probe on", type help for the help menu.` (visible in Figure 1).
  * *Resolution:* Corrected the module invocation syntax to use dot-notation (`net.probe on`), which immediately initialized `net.recon` and began probing all 256 addresses across `192.168.43.0/24`.
* **Challenge 2: Half-Duplex vs. Full-Duplex ARP Spoofing (`arp.spoof.fullduplex`)**
  * *Issue:* By default, Bettercap sets `arp.spoof.fullduplex` to `false`, which only poisons the target workstation while leaving the gateway's ARP cache untouched. While this captures outbound requests, return traffic from the gateway bypasses the attacker unless both endpoints are poisoned (though routers with built-in ARP protection may resist gateway-side spoofing).
  * *Resolution:* Explicitly enabled `set arp.spoof.fullduplex true` so Bettercap poisoned both `192.168.43.72` (Ubuntu) and `192.168.43.1` (Gateway), allowing `net.sniff` to capture both `net.sniff.http.request` (`POST /my-account/`) and `net.sniff.http.response` (`HTTP/1.1 200 OK`).
* **Challenge 3: Static ARP Entries vs. Dynamic ARP Inspection (DAI) Scalability**
  * *Issue:* Static ARP locking (`arp -s`) completely prevents an endpoint from accepting spoofed ARP replies, but manually maintaining static IP-to-MAC tables across hundreds of dynamic client workstations is administratively unscalable.
  * *Resolution:* Reserved Static ARP entries for critical fixed infrastructure (default gateways and core servers) while recommending switch-level **Dynamic ARP Inspection (DAI)** backed by **DHCP Snooping** for scalable enterprise LAN protection, paired with mandatory **HTTPS/TLS** encryption so application payloads remain unreadable even on untrusted public networks.

---

## 8. Future Enhancements

- [ ] **HTTPS / TLS Downgrade & HSTS Validation (`http.proxy` & `sslstrip`):** Test Bettercap's `http.proxy` and `https.proxy` modules against targets with and without **HTTP Strict Transport Security (HSTS)** to demonstrate how HSTS preloading prevents SSL-stripping attacks.
- [ ] **DNS Spoofing Integration (`dns.spoof`):** Combine `arp.spoof` with Bettercap's `dns.spoof` module in the lab to demonstrate how a Man-in-the-Middle attacker can redirect domain queries (`unicornitems.com`) to a local phishing listener.
- [ ] **Automated Detection Lab with `Arpwatch` & `Suricata`:** Deploy an `Arpwatch` daemon and a `Suricata` IDS sensor on the Ubuntu target to capture real-time syslog alerts when `08:00:27:4e:bd:db` overwrites `b2:72:bf:d4:90:9e`.
- [ ] **Virtual Switch DAI Enforcement (GNS3 / EVE-NG):** Replicate the topology inside GNS3 with a managed Cisco IOSvL2 switch configured with `ip dhcp snooping` and `ip arp inspection` to empirically capture switch-level packet drops (`%SW_DAI-4-DHCP_SNOOPING_DENY`).

---

## Author & Contact

**Chinaza Nnamani**  
Cybersecurity Professional | Penetration Tester & Cloud Security Consultant  
* **GitHub:** [@ch1n4x4](https://github.com/ch1n4x4)
* **LinkedIn:** [linkedin.com/in/chinaza-nnamani](https://linkedin.com/in/chinaza-nnamani)