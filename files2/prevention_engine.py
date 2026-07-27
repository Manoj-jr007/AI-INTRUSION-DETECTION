PREVENTION_MAP = {
    "backdoor": {
        "label": "Backdoor",
        "steps": [
            "Scan systems for unauthorized remote access tools",
            "Monitor outbound connections to unknown IPs",
            "Enforce application whitelisting policies",
            "Audit user accounts for privilege escalation",
        ],
    },
    "ddos": {
        "label": "DDoS",
        "steps": [
            "Enable DDoS mitigation and scrubbing service",
            "Apply rate limiting per source IP",
            "Block suspicious IPs via firewall rules",
            "Monitor for abnormal traffic volume spikes",
        ],
    },
    "dos": {
        "label": "DoS",
        "steps": [
            "Enable SYN cookies and connection limits",
            "Apply rate limiting on affected services",
            "Configure firewall to drop malformed packets",
            "Use load balancing to distribute traffic",
        ],
    },
    "injection": {
        "label": "Injection",
        "steps": [
            "Sanitize and validate all user inputs",
            "Use parameterized queries and prepared statements",
            "Enable WAF rules to block injection patterns",
            "Audit application code for vulnerable endpoints",
        ],
    },
    "mitm": {
        "label": "MITM",
        "steps": [
            "Enable Dynamic ARP Inspection (DAI)",
            "Use static ARP entries for critical hosts",
            "Enforce HTTPS and certificate pinning",
            "Monitor ARP tables for spoofing anomalies",
        ],
    },
    "normal": {
        "label": "Normal",
        "steps": [
            "No threat detected — continue monitoring",
            "Maintain baseline traffic logging",
            "Ensure IDS signatures are up to date",
            "Review periodic audit logs for anomalies",
        ],
    },
    "password": {
        "label": "Password Attack",
        "steps": [
            "Enforce account lockout after failed attempts",
            "Enable multi-factor authentication (MFA)",
            "Rate-limit login attempts per IP",
            "Alert on repeated failed authentication events",
        ],
    },
    "ransomware": {
        "label": "Ransomware",
        "steps": [
            "Isolate affected systems from the network immediately",
            "Restore files from clean offline backups",
            "Scan all endpoints for ransomware payloads",
            "Block known ransomware C2 server IPs",
        ],
    },
    "scanning": {
        "label": "Scanning",
        "steps": [
            "Close all unused ports and services",
            "Enable port-scan detection rules in IDS",
            "Configure firewall to block scanner IPs",
            "Log and alert on repeated scan attempts",
        ],
    },
    "xss": {
        "label": "XSS",
        "steps": [
            "Implement Content Security Policy (CSP) headers",
            "Sanitize and encode all user-supplied output",
            "Enable WAF rules targeting XSS payloads",
            "Audit web application templates for unsafe rendering",
        ],
    },
}
 
DEFAULT_STEPS = [
    "Monitor all network traffic continuously",
    "Isolate affected systems immediately",
    "Review event logs for anomalies",
    "Update firewall rules for this pattern",
]
 
 
def get_prevention(attack):
    # Case-insensitive lookup — handles "ddos", "DDoS", "DDOS" etc.
    attack_key = attack.strip().lower()
    entry      = PREVENTION_MAP.get(attack_key)
 
    if entry:
        label = entry["label"]
        steps = entry["steps"]
    else:
        label = attack
        steps = DEFAULT_STEPS
 
    items_html = "".join(
        f'<div style="display:flex;align-items:flex-start;gap:10px;'
        f'padding:8px 0;border-bottom:1px solid rgba(99,102,241,0.15)">'
        f'<span style="color:#10b981;font-size:16px;margin-top:1px">✦</span>'
        f'<span style="color:#cbd5e1;font-size:13px;font-family:JetBrains Mono,monospace">{step}</span>'
        f'</div>'
        for step in steps
    )
 
    html = f"""
<div style="background:#1e293b;border:1px solid rgba(99,102,241,0.30);
            border-radius:12px;padding:18px 20px;margin-top:4px">
  <div style="display:flex;align-items:center;gap:8px;margin-bottom:14px">
    <span style="font-size:18px">⚠️</span>
    <span style="color:#f87171;font-size:13px;font-weight:700;
                 font-family:JetBrains Mono,monospace;text-transform:uppercase;
                 letter-spacing:1px">Attack Detected</span>
    <span style="background:rgba(220,38,38,0.15);border:1px solid rgba(220,38,38,0.4);
                 border-radius:6px;padding:2px 10px;
                 color:#fca5a5;font-size:12px;font-family:JetBrains Mono,monospace">
      {label}
    </span>
  </div>
  <div style="color:#64748b;font-size:11px;font-family:JetBrains Mono,monospace;
              text-transform:uppercase;letter-spacing:1px;margin-bottom:10px">
    Recommended Mitigation Steps
  </div>
  {items_html}
</div>
"""
    return html