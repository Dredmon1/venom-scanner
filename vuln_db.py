"""
VENOM SCANNER — Offline Vulnerability Database
Built-in risk mappings, CVEs, and security recommendations.
Works without any external AI — always available as fallback.
"""

# Port → service + vulnerability intelligence
VULN_DATABASE = {
    21: {
        "service": "FTP",
        "risk": "high",
        "description": "File Transfer Protocol — often allows anonymous access or uses cleartext credentials.",
        "known_cves": ["CVE-2015-3306 (ProFTPD)", "CVE-2011-2523 (vsftpd backdoor)"],
        "attack_vectors": [
            "Anonymous login (user: anonymous)",
            "Brute-force credentials",
            "FTP bounce attack",
            "Cleartext credential sniffing"
        ],
        "recommendations": [
            "Disable anonymous access",
            "Use SFTP (SSH-based) instead of FTP",
            "Enforce strong passwords",
            "Restrict to specific IP ranges"
        ]
    },
    22: {
        "service": "SSH",
        "risk": "low",
        "description": "Secure Shell — encrypted remote access. Generally secure but misconfiguration is common.",
        "known_cves": ["CVE-2024-6387 (regreSSHion)", "CVE-2016-0777 (roaming bug)"],
        "attack_vectors": [
            "Brute-force / password spraying",
            "Key-based auth bypass if misconfigured",
            "Version-specific exploits",
            "Username enumeration"
        ],
        "recommendations": [
            "Disable password auth, use key-based only",
            "Change default port",
            "Use fail2ban or rate limiting",
            "Keep OpenSSH updated"
        ]
    },
    23: {
        "service": "Telnet",
        "risk": "critical",
        "description": "Telnet — unencrypted remote access. ALL traffic including passwords sent in cleartext.",
        "known_cves": ["CVE-2020-10188 (netkit-telnet)", "CVE-2019-9853"],
        "attack_vectors": [
            "Credential sniffing (cleartext)",
            "Man-in-the-middle attacks",
            "Brute-force login",
            "Session hijacking"
        ],
        "recommendations": [
            "DISABLE Telnet immediately",
            "Replace with SSH",
            "If required, restrict to local network only",
            "Monitor all Telnet sessions"
        ]
    },
    25: {
        "service": "SMTP",
        "risk": "medium",
        "description": "Simple Mail Transfer Protocol — email relay. Often misconfigured as open relay.",
        "known_cves": ["CVE-2019-10149 (Exim RCE)", "CVE-2020-7247 (OpenSMTPD)"],
        "attack_vectors": [
            "Open relay abuse for spam",
            "User enumeration (VRFY/EXPN)",
            "Email spoofing",
            "Buffer overflow exploits"
        ],
        "recommendations": [
            "Disable open relay",
            "Require authentication",
            "Implement SPF/DKIM/DMARC",
            "Disable VRFY and EXPN commands"
        ]
    },
    53: {
        "service": "DNS",
        "risk": "medium",
        "description": "Domain Name System — name resolution. Zone transfers and cache poisoning are key risks.",
        "known_cves": ["CVE-2020-1350 (SIGRed)", "CVE-2008-1447 (Kaminsky)"],
        "attack_vectors": [
            "DNS zone transfer (AXFR)",
            "Cache poisoning",
            "DNS amplification DDoS",
            "Subdomain enumeration"
        ],
        "recommendations": [
            "Restrict zone transfers to authorized servers",
            "Enable DNSSEC",
            "Rate-limit recursive queries",
            "Monitor for unusual query patterns"
        ]
    },
    80: {
        "service": "HTTP",
        "risk": "medium",
        "description": "Hypertext Transfer Protocol — unencrypted web traffic. Large attack surface.",
        "known_cves": ["CVE-2021-41773 (Apache path traversal)", "CVE-2017-5638 (Struts2 RCE)"],
        "attack_vectors": [
            "Directory traversal / path enumeration",
            "SQL injection",
            "Cross-site scripting (XSS)",
            "Server misconfiguration exposure",
            "Unencrypted data transmission"
        ],
        "recommendations": [
            "Redirect all traffic to HTTPS",
            "Enable security headers (CSP, HSTS, X-Frame-Options)",
            "Keep web server software updated",
            "Disable directory listing",
            "Implement WAF"
        ]
    },
    110: {
        "service": "POP3",
        "risk": "medium",
        "description": "Post Office Protocol v3 — email retrieval. Cleartext credentials.",
        "known_cves": ["CVE-2007-1558 (fetchmail)", "CVE-2014-3566 (POODLE)"],
        "attack_vectors": [
            "Credential sniffing (cleartext)",
            "Brute-force login",
            "Man-in-the-middle"
        ],
        "recommendations": [
            "Use POP3S (encrypted) on port 995",
            "Enforce TLS/SSL",
            "Implement account lockout"
        ]
    },
    135: {
        "service": "MSRPC",
        "risk": "high",
        "description": "Microsoft RPC — Windows service endpoint mapper. Major attack surface.",
        "known_cves": ["CVE-2003-0352 (Blaster worm)", "CVE-2008-4250 (Conficker)"],
        "attack_vectors": [
            "Remote code execution",
            "Service enumeration",
            "Lateral movement in domain",
            "Null session attacks"
        ],
        "recommendations": [
            "Block at firewall (should never be internet-facing)",
            "Restrict to internal network",
            "Keep Windows fully patched",
            "Disable if not needed"
        ]
    },
    139: {
        "service": "NetBIOS",
        "risk": "high",
        "description": "NetBIOS Session Service — Windows file/printer sharing. Legacy protocol with many exploits.",
        "known_cves": ["CVE-2017-0143 (EternalBlue)", "CVE-2009-3103 (SMBv2)"],
        "attack_vectors": [
            "Null session enumeration",
            "Share enumeration",
            "Pass-the-hash attacks",
            "EternalBlue / WannaCry"
        ],
        "recommendations": [
            "Disable NetBIOS over TCP/IP",
            "Block ports 137-139 at firewall",
            "Use SMBv3 with encryption",
            "Disable SMBv1"
        ]
    },
    143: {
        "service": "IMAP",
        "risk": "medium",
        "description": "Internet Message Access Protocol — email access. Often cleartext.",
        "known_cves": ["CVE-2019-11356 (Cyrus IMAP)", "CVE-2021-33515 (Dovecot)"],
        "attack_vectors": [
            "Credential sniffing",
            "Brute-force login",
            "Buffer overflow exploits"
        ],
        "recommendations": [
            "Use IMAPS (port 993) with TLS",
            "Disable plaintext IMAP",
            "Implement rate limiting"
        ]
    },
    443: {
        "service": "HTTPS",
        "risk": "low",
        "description": "HTTP over TLS — encrypted web traffic. Generally secure but application-layer vulns persist.",
        "known_cves": ["CVE-2014-0160 (Heartbleed)", "CVE-2021-44228 (Log4Shell)"],
        "attack_vectors": [
            "SSL/TLS misconfigurations",
            "Weak cipher suites",
            "Certificate issues",
            "Application-layer attacks (SQLi, XSS)"
        ],
        "recommendations": [
            "Use TLS 1.3, disable TLS 1.0/1.1",
            "Enable HSTS",
            "Regular certificate rotation",
            "Web application security testing"
        ]
    },
    445: {
        "service": "SMB",
        "risk": "critical",
        "description": "Server Message Block — Windows file sharing. One of the most exploited protocols.",
        "known_cves": ["CVE-2017-0144 (EternalBlue/WannaCry)", "CVE-2020-0796 (SMBGhost)"],
        "attack_vectors": [
            "EternalBlue exploit",
            "SMBGhost (compression vuln)",
            "Relay attacks (NTLM relay)",
            "Share enumeration",
            "Ransomware propagation"
        ],
        "recommendations": [
            "NEVER expose to internet",
            "Disable SMBv1 completely",
            "Require SMB signing",
            "Use SMBv3 with encryption",
            "Block port 445 at perimeter firewall"
        ]
    },
    993: {
        "service": "IMAPS",
        "risk": "low",
        "description": "IMAP over SSL/TLS — encrypted email access.",
        "known_cves": [],
        "attack_vectors": ["Weak SSL/TLS config", "Brute-force with valid certs"],
        "recommendations": ["Enforce TLS 1.2+", "Implement rate limiting"]
    },
    995: {
        "service": "POP3S",
        "risk": "low",
        "description": "POP3 over SSL/TLS — encrypted email retrieval.",
        "known_cves": [],
        "attack_vectors": ["Weak SSL/TLS config", "Brute-force attempts"],
        "recommendations": ["Enforce TLS 1.2+", "Account lockout policies"]
    },
    1433: {
        "service": "MSSQL",
        "risk": "critical",
        "description": "Microsoft SQL Server — database service. High-value target for attackers.",
        "known_cves": ["CVE-2020-0618 (SSRS RCE)", "CVE-2019-1068 (RCE)"],
        "attack_vectors": [
            "Default 'sa' account with weak password",
            "xp_cmdshell command execution",
            "SQL injection from web apps",
            "Brute-force authentication"
        ],
        "recommendations": [
            "Never expose to internet",
            "Disable 'sa' account or use strong password",
            "Disable xp_cmdshell",
            "Use Windows Authentication mode",
            "Enable auditing"
        ]
    },
    1521: {
        "service": "Oracle DB",
        "risk": "high",
        "description": "Oracle Database TNS Listener — enterprise database.",
        "known_cves": ["CVE-2012-1675 (TNS Poison)", "CVE-2018-3004"],
        "attack_vectors": [
            "TNS Poisoning",
            "Default credentials",
            "SID enumeration",
            "SQL injection"
        ],
        "recommendations": [
            "Restrict listener access",
            "Change default passwords",
            "Enable TNS encryption",
            "Regular patching"
        ]
    },
    3306: {
        "service": "MySQL",
        "risk": "high",
        "description": "MySQL Database — widely used RDBMS. Often misconfigured with remote root access.",
        "known_cves": ["CVE-2012-2122 (auth bypass)", "CVE-2016-6662 (privilege escalation)"],
        "attack_vectors": [
            "Default/weak root credentials",
            "Remote root access enabled",
            "SQL injection from web apps",
            "User enumeration"
        ],
        "recommendations": [
            "Bind to 127.0.0.1 only",
            "Disable remote root login",
            "Use strong passwords",
            "Enable query logging"
        ]
    },
    3389: {
        "service": "RDP",
        "risk": "critical",
        "description": "Remote Desktop Protocol — Windows remote access. Top target for ransomware.",
        "known_cves": ["CVE-2019-0708 (BlueKeep)", "CVE-2019-1182 (DejaBlue)"],
        "attack_vectors": [
            "BlueKeep exploit (pre-auth RCE)",
            "Brute-force / credential stuffing",
            "Man-in-the-middle (without NLA)",
            "Session hijacking",
            "Ransomware entry point"
        ],
        "recommendations": [
            "NEVER expose directly to internet",
            "Use VPN or RD Gateway",
            "Enable NLA (Network Level Authentication)",
            "Enforce MFA",
            "Implement account lockout",
            "Keep fully patched"
        ]
    },
    5432: {
        "service": "PostgreSQL",
        "risk": "high",
        "description": "PostgreSQL Database — powerful RDBMS often exposed accidentally.",
        "known_cves": ["CVE-2019-9193 (COPY command RCE)", "CVE-2023-5868"],
        "attack_vectors": [
            "Default postgres user with weak password",
            "Trust authentication misconfiguration",
            "COPY FROM PROGRAM command execution",
            "SQL injection"
        ],
        "recommendations": [
            "Restrict pg_hba.conf to specific IPs",
            "Never use 'trust' authentication remotely",
            "Use strong passwords",
            "Disable unnecessary extensions"
        ]
    },
    5900: {
        "service": "VNC",
        "risk": "critical",
        "description": "Virtual Network Computing — remote desktop. Often weakly authenticated.",
        "known_cves": ["CVE-2006-2369 (auth bypass)", "CVE-2019-15678 (RCE)"],
        "attack_vectors": [
            "No authentication / weak passwords",
            "Unencrypted sessions",
            "Brute-force attacks",
            "Screen capture / keylogging"
        ],
        "recommendations": [
            "Require strong authentication",
            "Tunnel through SSH or VPN",
            "Never expose directly to internet",
            "Use more secure alternatives"
        ]
    },
    6379: {
        "service": "Redis",
        "risk": "critical",
        "description": "Redis — in-memory data store. Historically no authentication by default.",
        "known_cves": ["CVE-2022-0543 (Lua sandbox escape)", "CVE-2015-4335 (RCE)"],
        "attack_vectors": [
            "No authentication (default)",
            "CONFIG SET to write SSH keys",
            "Lua sandbox escape",
            "Data exfiltration"
        ],
        "recommendations": [
            "Enable AUTH with strong password",
            "Bind to 127.0.0.1",
            "Disable dangerous commands (CONFIG, FLUSHALL)",
            "Use Redis 6+ with ACLs"
        ]
    },
    8080: {
        "service": "HTTP-Proxy",
        "risk": "medium",
        "description": "Alternative HTTP port — often used for proxies, dev servers, and management interfaces.",
        "known_cves": ["CVE-2017-12615 (Tomcat RCE)", "CVE-2020-1938 (GhostCat)"],
        "attack_vectors": [
            "Management interface exposure",
            "Default credentials on admin panels",
            "Proxy abuse / open proxy",
            "Application vulnerabilities"
        ],
        "recommendations": [
            "Restrict access to admin interfaces",
            "Change default credentials",
            "Use reverse proxy with authentication",
            "Monitor for unauthorized access"
        ]
    },
    8443: {
        "service": "HTTPS-Alt",
        "risk": "medium",
        "description": "Alternative HTTPS port — management consoles, application servers.",
        "known_cves": [],
        "attack_vectors": [
            "Management console exposure",
            "Self-signed certificate issues",
            "Default credentials"
        ],
        "recommendations": [
            "Use valid TLS certificates",
            "Restrict access",
            "Change default credentials"
        ]
    },
    27017: {
        "service": "MongoDB",
        "risk": "critical",
        "description": "MongoDB — NoSQL database. Notoriously exposed without authentication.",
        "known_cves": ["CVE-2013-1892 (RCE)", "Multiple data exposure incidents"],
        "attack_vectors": [
            "No authentication (default in older versions)",
            "Database enumeration and dump",
            "Injection attacks",
            "Ransom attacks on exposed instances"
        ],
        "recommendations": [
            "ALWAYS enable authentication",
            "Bind to 127.0.0.1",
            "Enable TLS/SSL",
            "Use role-based access control",
            "Regular backups"
        ]
    },
}

# Generic fallback for unlisted ports
GENERIC_ANALYSIS = {
    "low": {
        "description": "Standard service port with typical risk profile.",
        "attack_vectors": ["Service-specific enumeration", "Version fingerprinting"],
        "recommendations": ["Keep service updated", "Monitor access logs", "Restrict to necessary IPs"]
    },
    "medium": {
        "description": "Service with moderate risk — potential for exploitation if misconfigured.",
        "attack_vectors": ["Configuration enumeration", "Default credentials", "Known CVE exploitation"],
        "recommendations": ["Review configuration", "Apply latest patches", "Restrict network access"]
    },
    "high": {
        "description": "High-risk service — commonly targeted by attackers.",
        "attack_vectors": ["Brute-force attacks", "Known exploit chains", "Privilege escalation"],
        "recommendations": ["Firewall restriction", "Strong authentication", "Regular patching", "Monitoring"]
    }
}


def analyze_port(port: int, service: str = "", banner: str = "") -> dict:
    """
    Analyze a single port using the built-in vulnerability database.
    Returns risk assessment, attack vectors, and recommendations.
    """
    if port in VULN_DATABASE:
        entry = VULN_DATABASE[port]
        analysis = {
            "port": port,
            "service": entry["service"],
            "risk": entry["risk"],
            "description": entry["description"],
            "known_cves": entry["known_cves"],
            "attack_vectors": entry["attack_vectors"],
            "recommendations": entry["recommendations"],
        }
        # Enhance with banner info if available
        if banner:
            analysis["banner_note"] = f"Detected banner: {banner}"
        return analysis
    else:
        # Generic analysis based on port range
        if port < 1024:
            risk = "medium"
        elif port < 10000:
            risk = "low"
        else:
            risk = "low"
        generic = GENERIC_ANALYSIS[risk]
        return {
            "port": port,
            "service": service or f"unknown (port {port})",
            "risk": risk,
            "description": generic["description"],
            "known_cves": [],
            "attack_vectors": generic["attack_vectors"],
            "recommendations": generic["recommendations"],
        }


def generate_offline_report(scan_results: list) -> str:
    """
    Generate a complete security analysis report from scan results
    using only the built-in vulnerability database.
    
    Args:
        scan_results: List of dicts with keys: port, state, service, banner, risk_level
    
    Returns:
        Markdown-formatted analysis report
    """
    if not scan_results:
        return "## ✅ No Open Ports Detected\n\nThe scan found no open ports on the target. The host may be well-firewalled or unreachable."

    report_lines = []
    report_lines.append("## 🔒 VENOM SCANNER — Security Analysis Report")
    report_lines.append(f"*Mode: Offline Analysis Engine*\n")
    report_lines.append(f"**{len(scan_results)} open port(s) detected.**\n")

    # Risk summary
    critical = [r for r in scan_results if analyze_port(r["port"])["risk"] == "critical"]
    high = [r for r in scan_results if analyze_port(r["port"])["risk"] == "high"]
    medium = [r for r in scan_results if analyze_port(r["port"])["risk"] == "medium"]
    low = [r for r in scan_results if analyze_port(r["port"])["risk"] not in ("critical", "high", "medium")]

    report_lines.append("### Risk Summary")
    if critical:
        report_lines.append(f"- 🔴 **Critical**: {len(critical)} port(s)")
    if high:
        report_lines.append(f"- 🟠 **High**: {len(high)} port(s)")
    if medium:
        report_lines.append(f"- 🟡 **Medium**: {len(medium)} port(s)")
    if low:
        report_lines.append(f"- 🟢 **Low**: {len(low)} port(s)")
    report_lines.append("")

    # Detailed per-port analysis
    report_lines.append("---")
    report_lines.append("### Detailed Port Analysis\n")

    for result in scan_results:
        analysis = analyze_port(
            result["port"],
            result.get("service", ""),
            result.get("banner", "")
        )

        risk_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(analysis["risk"], "⚪")

        report_lines.append(f"#### {risk_icon} Port {analysis['port']} — {analysis['service']}")
        report_lines.append(f"**Risk Level:** {analysis['risk'].upper()}\n")
        report_lines.append(f"{analysis['description']}\n")

        if analysis.get("banner_note"):
            report_lines.append(f"> {analysis['banner_note']}\n")

        if analysis["known_cves"]:
            report_lines.append("**Known CVEs:**")
            for cve in analysis["known_cves"]:
                report_lines.append(f"- `{cve}`")
            report_lines.append("")

        if analysis["attack_vectors"]:
            report_lines.append("**Attack Vectors:**")
            for vector in analysis["attack_vectors"]:
                report_lines.append(f"- {vector}")
            report_lines.append("")

        if analysis["recommendations"]:
            report_lines.append("**Recommendations:**")
            for rec in analysis["recommendations"]:
                report_lines.append(f"- ✅ {rec}")
            report_lines.append("")

        report_lines.append("---")

    report_lines.append("\n*Report generated by VENOM SCANNER offline analysis engine.*")
    return "\n".join(report_lines)
