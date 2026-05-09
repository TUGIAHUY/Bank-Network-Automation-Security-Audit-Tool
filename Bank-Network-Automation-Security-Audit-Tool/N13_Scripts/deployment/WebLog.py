import socket
import threading
import re
import json
from flask import Flask, render_template_string, jsonify, request
from datetime import datetime
from collections import defaultdict

# --- CẤU HÌNH ---
HOST_IP = '0.0.0.0'
SYSLOG_PORT = 514
LOG_FILE = 'network_logs_detailed.txt'
MAX_LOGS_DISPLAY = 500

app = Flask(__name__)

# --- CẤU TRÚC LOG FIELDS ---
LOG_FIELDS = [
    "timestamp", "severity", "facility", "source_ip", "destination_ip",
    "hostname", "user", "interface", "action", "status", "protocol",
    "port_src", "port_dst", "event_id", "category", "raw_message"
]

# --- HTML DASHBOARD ---
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <title>Blue Team SIEM Dashboard</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
        :root {
            --bg-primary: #0a0e27;
            --bg-secondary: #151a30;
            --bg-card: #1a1f3a;
            --border: #2d3561;
            --text-primary: #e4e8f0;
            --text-secondary: #9ba3c0;
            --text-muted: #6c7a9b;
            --accent-cyan: #00ffff;
            --accent-blue: #00d4ff;
            --severity-0: #ff0055;  /* Emergency */
            --severity-1: #ff3366;  /* Alert */
            --severity-2: #ff5588;  /* Critical */
            --severity-3: #ff6b9d;  /* Error */
            --severity-4: #ffaa00;  /* Warning */
            --severity-5: #48dbfb;  /* Notice */
            --severity-6: #00ff88;  /* Info */
            --severity-7: #a29bfe;  /* Debug */
        }
        
        body {
            background: linear-gradient(135deg, var(--bg-primary) 0%, #0f1428 100%);
            color: var(--text-primary);
            font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
            font-size: 13px;
            min-height: 100vh;
            padding-bottom: 30px;
        }
        
        .navbar-custom {
            background: rgba(26, 31, 58, 0.98);
            backdrop-filter: blur(10px);
            border-bottom: 2px solid var(--accent-cyan);
            box-shadow: 0 4px 20px rgba(0, 255, 255, 0.2);
            padding: 15px 0;
        }
        
        .brand-text {
            font-size: 1.3rem;
            font-weight: 700;
            letter-spacing: 2px;
        }
        
        .brand-accent {
            color: var(--accent-cyan);
            text-shadow: 0 0 10px var(--accent-cyan);
        }
        
        .status-live {
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 8px 15px;
            background: rgba(0, 255, 136, 0.1);
            border: 1px solid #00ff88;
            border-radius: 20px;
        }
        
        .pulse-dot {
            width: 10px;
            height: 10px;
            background: #00ff88;
            border-radius: 50%;
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0%, 100% { box-shadow: 0 0 0 0 rgba(0, 255, 136, 0.7); }
            50% { box-shadow: 0 0 0 10px rgba(0, 255, 136, 0); }
        }
        
        /* Filter Panel */
        .filter-panel {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 15px;
            margin-bottom: 20px;
        }
        
        .filter-group {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            align-items: center;
        }
        
        .filter-input {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            color: var(--text-primary);
            padding: 8px 12px;
            border-radius: 6px;
            font-size: 12px;
        }
        
        .filter-input:focus {
            outline: none;
            border-color: var(--accent-cyan);
            box-shadow: 0 0 0 2px rgba(0, 255, 255, 0.1);
        }
        
        /* Stats Bar */
        .stats-bar {
            display: flex;
            gap: 15px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }
        
        .stat-item {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 10px 15px;
            display: flex;
            align-items: center;
            gap: 10px;
            min-width: 150px;
        }
        
        .stat-value {
            font-size: 1.5rem;
            font-weight: 700;
            color: var(--accent-cyan);
        }
        
        .stat-label {
            font-size: 0.75rem;
            color: var(--text-muted);
            text-transform: uppercase;
        }
        
        /* Log Table */
        .log-container {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow: hidden;
        }
        
        .log-header {
            background: var(--bg-secondary);
            padding: 15px 20px;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .table-wrapper {
            overflow-x: auto;
            max-height: 70vh;
            position: relative;
        }
        
        .log-table {
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
            font-size: 12px;
        }
        
        .log-table thead th {
            background: var(--bg-secondary);
            color: var(--accent-cyan);
            font-weight: 600;
            text-transform: uppercase;
            padding: 12px 10px;
            border-bottom: 2px solid var(--accent-cyan);
            position: sticky;
            top: 0;
            z-index: 10;
            font-size: 10px;
            letter-spacing: 0.5px;
            white-space: nowrap;
        }
        
        .log-table tbody tr {
            background: rgba(26, 31, 58, 0.3);
            border-bottom: 1px solid var(--border);
            transition: all 0.15s ease;
        }
        
        .log-table tbody tr:hover {
            background: rgba(0, 212, 255, 0.08);
            box-shadow: inset 0 0 0 1px var(--accent-blue);
        }
        
        .log-table td {
            padding: 10px;
            border-right: 1px solid var(--border);
            vertical-align: middle;
            max-width: 250px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        
        .log-table td:last-child {
            border-right: none;
            max-width: 400px;
        }
        
        /* Severity Badges */
        .severity-badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            white-space: nowrap;
        }
        
        .sev-0 { background: var(--severity-0); color: #fff; }
        .sev-1 { background: var(--severity-1); color: #fff; }
        .sev-2 { background: var(--severity-2); color: #fff; }
        .sev-3 { background: var(--severity-3); color: #fff; }
        .sev-4 { background: var(--severity-4); color: #000; }
        .sev-5 { background: var(--severity-5); color: #000; }
        .sev-6 { background: var(--severity-6); color: #000; }
        .sev-7 { background: var(--severity-7); color: #fff; }
        
        /* Field Values */
        .field-ip {
            color: var(--accent-cyan);
            font-weight: 600;
        }
        
        .field-user {
            color: #feca57;
        }
        
        .field-interface {
            color: #48dbfb;
        }
        
        .field-action {
            font-weight: 600;
        }
        
        .action-permit { color: #00ff88; }
        .action-deny { color: #ff3366; }
        .action-drop { color: #ff5588; }
        
        .field-status {
            font-weight: 600;
        }
        
        .status-up { color: #00ff88; }
        .status-down { color: #ff3366; }
        .status-success { color: #00ff88; }
        .status-failed { color: #ff3366; }
        
        .field-protocol {
            color: #a29bfe;
            text-transform: uppercase;
        }
        
        .field-port {
            color: var(--text-muted);
            font-family: monospace;
        }
        
        .field-event {
            background: rgba(0, 212, 255, 0.15);
            padding: 2px 6px;
            border-radius: 3px;
            color: var(--accent-blue);
            font-family: 'Courier New', monospace;
            font-size: 11px;
        }
        
        .field-category {
            display: inline-block;
            padding: 3px 8px;
            border-radius: 3px;
            font-size: 10px;
            font-weight: 600;
            border: 1px solid;
        }
        
        .cat-auth { color: #feca57; border-color: #feca57; background: rgba(254, 202, 87, 0.1); }
        .cat-network { color: #48dbfb; border-color: #48dbfb; background: rgba(72, 219, 251, 0.1); }
        .cat-system { color: #a29bfe; border-color: #a29bfe; background: rgba(162, 155, 254, 0.1); }
        .cat-security { color: #ff6b9d; border-color: #ff6b9d; background: rgba(255, 107, 157, 0.1); }
        
        .field-raw {
            color: var(--text-secondary);
            font-size: 11px;
            font-style: italic;
        }
        
        /* Scrollbar */
        ::-webkit-scrollbar {
            width: 10px;
            height: 10px;
        }
        
        ::-webkit-scrollbar-track {
            background: var(--bg-secondary);
        }
        
        ::-webkit-scrollbar-thumb {
            background: var(--border);
            border-radius: 5px;
        }
        
        ::-webkit-scrollbar-thumb:hover {
            background: var(--accent-cyan);
        }
        
        /* Export Button */
        .btn-export {
            background: var(--accent-cyan);
            color: #000;
            border: none;
            padding: 8px 15px;
            border-radius: 6px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s;
        }
        
        .btn-export:hover {
            background: var(--accent-blue);
            box-shadow: 0 0 15px var(--accent-cyan);
        }
    </style>
</head>
<body>

<!-- Navbar -->
<nav class="navbar navbar-custom navbar-dark">
    <div class="container-fluid px-4">
        <div class="brand-text">
            <i class="fas fa-shield-halved me-2"></i>
            <span class="brand-accent">SIEM</span> LOG ANALYZER
        </div>
        <div class="d-flex align-items-center gap-3">
            <div class="status-live">
                <div class="pulse-dot"></div>
                <span style="font-weight: 600; font-size: 12px;">LIVE CAPTURE</span>
            </div>
            <button class="btn-export" onclick="exportLogs()">
                <i class="fas fa-download me-2"></i>EXPORT JSON
            </button>
        </div>
    </div>
</nav>

<!-- Main Content -->
<div class="container-fluid px-4 mt-4">
    
    <!-- Statistics Bar -->
    <div class="stats-bar">
        <div class="stat-item">
            <i class="fas fa-list" style="color: var(--accent-cyan); font-size: 1.5rem;"></i>
            <div>
                <div class="stat-value">{{ logs|length }}</div>
                <div class="stat-label">Total Events</div>
            </div>
        </div>
        <div class="stat-item">
            <i class="fas fa-server" style="color: #48dbfb; font-size: 1.5rem;"></i>
            <div>
                <div class="stat-value">{{ stats.unique_sources }}</div>
                <div class="stat-label">Sources</div>
            </div>
        </div>
        <div class="stat-item">
            <i class="fas fa-users" style="color: #feca57; font-size: 1.5rem;"></i>
            <div>
                <div class="stat-value">{{ stats.unique_users }}</div>
                <div class="stat-label">Users</div>
            </div>
        </div>
        <div class="stat-item">
            <i class="fas fa-network-wired" style="color: #a29bfe; font-size: 1.5rem;"></i>
            <div>
                <div class="stat-value">{{ stats.unique_interfaces }}</div>
                <div class="stat-label">Interfaces</div>
            </div>
        </div>
    </div>

    <!-- Filter Panel -->
    <div class="filter-panel">
        <div class="filter-group">
            <label style="color: var(--text-muted); font-weight: 600;">FILTERS:</label>
            <input type="text" class="filter-input" placeholder="Source IP..." id="filter-ip" style="width: 150px;">
            <input type="text" class="filter-input" placeholder="User..." id="filter-user" style="width: 120px;">
            <input type="text" class="filter-input" placeholder="Interface..." id="filter-interface" style="width: 120px;">
            <select class="filter-input" id="filter-severity" style="width: 120px;">
                <option value="">All Severity</option>
                <option value="0">Emergency</option>
                <option value="1">Alert</option>
                <option value="2">Critical</option>
                <option value="3">Error</option>
                <option value="4">Warning</option>
                <option value="5">Notice</option>
                <option value="6">Info</option>
                <option value="7">Debug</option>
            </select>
            <input type="text" class="filter-input" placeholder="Search message..." id="filter-search" style="width: 200px;">
        </div>
    </div>

    <!-- Log Table -->
    <div class="log-container">
        <div class="log-header">
            <h6 class="mb-0" style="color: var(--accent-cyan); font-weight: 700;">
                <i class="fas fa-stream me-2"></i>EVENT LOG STREAM
            </h6>
            <span style="color: var(--text-muted); font-size: 11px;">
                <i class="far fa-clock me-1"></i>Auto-refresh: 5s
            </span>
        </div>
        
        <div class="table-wrapper">
            <table class="log-table">
                <thead>
                    <tr>
                        <th>TIMESTAMP</th>
                        <th>SEV</th>
                        <th>FACILITY</th>
                        <th>SOURCE IP</th>
                        <th>DEST IP</th>
                        <th>HOSTNAME</th>
                        <th>USER</th>
                        <th>INTERFACE</th>
                        <th>ACTION</th>
                        <th>STATUS</th>
                        <th>PROTO</th>
                        <th>SRC:PORT</th>
                        <th>DST:PORT</th>
                        <th>EVENT ID</th>
                        <th>CATEGORY</th>
                        <th>RAW MESSAGE</th>
                    </tr>
                </thead>
                <tbody>
                    {% for log in logs %}
                    <tr>
                        <td style="color: var(--text-muted);">{{ log.timestamp }}</td>
                        <td>
                            <span class="severity-badge sev-{{ log.severity }}">
                                {{ log.severity_name }}
                            </span>
                        </td>
                        <td style="color: var(--text-secondary);">{{ log.facility }}</td>
                        <td class="field-ip">{{ log.source_ip }}</td>
                        <td class="field-ip">{{ log.destination_ip or '-' }}</td>
                        <td style="color: var(--text-primary); font-weight: 600;">{{ log.hostname or '-' }}</td>
                        <td class="field-user">{{ log.user or '-' }}</td>
                        <td class="field-interface">{{ log.interface or '-' }}</td>
                        <td class="field-action {% if log.action %}action-{{ log.action.lower() }}{% endif %}">
                            {{ log.action or '-' }}
                        </td>
                        <td class="field-status {% if log.status %}status-{{ log.status.lower() }}{% endif %}">
                            {{ log.status or '-' }}
                        </td>
                        <td class="field-protocol">{{ log.protocol or '-' }}</td>
                        <td class="field-port">{{ log.port_src or '-' }}</td>
                        <td class="field-port">{{ log.port_dst or '-' }}</td>
                        <td>
                            {% if log.event_id and log.event_id != '-' %}
                            <span class="field-event">{{ log.event_id }}</span>
                            {% else %}
                            -
                            {% endif %}
                        </td>
                        <td>
                            {% if log.category %}
                            <span class="field-category cat-{{ log.category.lower() }}">{{ log.category }}</span>
                            {% else %}
                            -
                            {% endif %}
                        </td>
                        <td class="field-raw" title="{{ log.raw_message }}">{{ log.raw_message[:80] }}{% if log.raw_message|length > 80 %}...{% endif %}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
    </div>

</div>

<script>
    // Auto refresh
    setTimeout(function(){ location.reload(); }, 5000);
    
    // Export function
    function exportLogs() {
        window.location.href = '/api/export';
    }
    
    // Client-side filtering (optional enhancement)
    // You can implement real-time filtering here
</script>

</body>
</html>
"""

# --- LOG BUFFER ---
log_buffer = []

# --- SEVERITY MAPPING ---
SEVERITY_NAMES = {
    0: "EMERG", 1: "ALERT", 2: "CRIT", 3: "ERROR",
    4: "WARN", 5: "NOTICE", 6: "INFO", 7: "DEBUG"
}

# --- ADVANCED LOG PARSER ---
def parse_syslog_message(raw_msg, source_ip):
    """
    Advanced parser để extract tất cả fields có thể từ syslog message
    """
    log_entry = {
        'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'severity': 6,  # Default: Info
        'severity_name': 'INFO',
        'facility': 'USER',
        'source_ip': source_ip,
        'destination_ip': None,
        'hostname': None,
        'user': None,
        'interface': None,
        'action': None,
        'status': None,
        'protocol': None,
        'port_src': None,
        'port_dst': None,
        'event_id': '-',
        'category': None,
        'raw_message': raw_msg
    }
    
    # 1. Parse Priority (Facility + Severity)
    priority_match = re.match(r'^<(\d+)>', raw_msg)
    if priority_match:
        priority = int(priority_match.group(1))
        log_entry['severity'] = priority & 0x07  # Last 3 bits
        facility_num = priority >> 3  # First 5 bits
        facilities = ['KERN', 'USER', 'MAIL', 'DAEMON', 'AUTH', 'SYSLOG', 'LPR', 'NEWS',
                     'UUCP', 'CRON', 'AUTHPRIV', 'FTP', 'NTP', 'SECURITY', 'CONSOLE', 'SOLARIS',
                     'LOCAL0', 'LOCAL1', 'LOCAL2', 'LOCAL3', 'LOCAL4', 'LOCAL5', 'LOCAL6', 'LOCAL7']
        log_entry['facility'] = facilities[facility_num] if facility_num < len(facilities) else f'UNKNOWN({facility_num})'
        log_entry['severity_name'] = SEVERITY_NAMES.get(log_entry['severity'], 'UNKNOWN')
    
    # 2. Extract Hostname (sau priority và timestamp, trước process/message)
    # Cisco format: <priority>seq: *timestamp: hostname process: message
    # hoặc: <priority>timestamp hostname process: message
    
    # Remove priority nếu có
    msg_without_priority = re.sub(r'^<\d+>', '', raw_msg)
    
    # Bỏ qua sequence number và timestamp
    msg_clean = re.sub(r'^\d+:\s*\*?[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+(?:\.\d+)?:\s*', '', msg_without_priority)
    
    # Extract hostname (từ đầu tiên không phải timestamp)
    hostname_match = re.match(r'^([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*)', msg_clean.strip())
    if hostname_match:
        potential_hostname = hostname_match.group(1)
        # Loại trừ các keyword phổ biến không phải hostname
        if potential_hostname.upper() not in ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC']:
            log_entry['hostname'] = potential_hostname
    
    # 3. Extract Event Code (Cisco format: %FACILITY-SEVERITY-MNEMONIC)
    event_match = re.search(r'%([A-Z0-9_]+-\d-[A-Z0-9_]+)', raw_msg)
    if event_match:
        log_entry['event_id'] = event_match.group(1)
        
        # Categorize based on event prefix
        event_prefix = event_match.group(1).split('-')[0]
        if event_prefix in ['SEC', 'AUTH', 'AUTHPRIV', 'AUTHMGR']:
            log_entry['category'] = 'SECURITY'
        elif event_prefix in ['LINK', 'LINEPROTO', 'IF', 'PORT']:
            log_entry['category'] = 'NETWORK'
        elif event_prefix in ['SYS', 'PLATFORM', 'ENV']:
            log_entry['category'] = 'SYSTEM'
        elif event_prefix in ['CONFIG', 'CFGLOG']:
            log_entry['category'] = 'SYSTEM'
    
    # 4. Extract Interface
    interface_match = re.search(r'Interface\s+([A-Za-z]+\d+(?:/\d+)*(?:\.\d+)?)', raw_msg, re.IGNORECASE)
    if interface_match:
        log_entry['interface'] = interface_match.group(1)
    
    # 5. Extract User
    user_patterns = [
        r'[Uu]ser(?:name)?[:\s]+([a-zA-Z0-9_.-]+)',
        r'by\s+([a-zA-Z0-9_.-]+)\s+on',
        r'from\s+user\s+([a-zA-Z0-9_.-]+)'
    ]
    for pattern in user_patterns:
        user_match = re.search(pattern, raw_msg)
        if user_match:
            log_entry['user'] = user_match.group(1)
            break
    
    # 6. Extract Action (PERMIT, DENY, ACCEPT, DROP, etc.)
    action_keywords = ['PERMIT', 'DENY', 'DENIED', 'ACCEPT', 'DROP', 'FORWARD', 'BLOCK', 'ALLOW']
    for keyword in action_keywords:
        if keyword in raw_msg.upper():
            log_entry['action'] = keyword if keyword in ['PERMIT', 'DENY', 'ACCEPT', 'DROP'] else keyword
            break
    
    # 7. Extract Status (UP, DOWN, SUCCESS, FAILED, etc.)
    status_patterns = [
        (r'changed state to (up|down)', lambda m: m.group(1).upper()),
        (r'(up|down)', lambda m: m.group(1).upper()),
        (r'(success|successful)', lambda m: 'SUCCESS'),
        (r'(fail|failed|failure)', lambda m: 'FAILED'),
        (r'(active|inactive)', lambda m: m.group(1).upper())
    ]
    for pattern, extractor in status_patterns:
        status_match = re.search(pattern, raw_msg, re.IGNORECASE)
        if status_match:
            log_entry['status'] = extractor(status_match)
            break
    
    # 8. Extract Protocol
    protocols = ['TCP', 'UDP', 'ICMP', 'SSH', 'HTTPS', 'HTTP', 'FTP', 'TELNET', 'SNMP', 'BGP', 'OSPF']
    for proto in protocols:
        if proto in raw_msg.upper():
            log_entry['protocol'] = proto
            break
    
    # 9. Extract IPs and Ports
    # Destination IP
    dest_ip_match = re.search(r'(?:to|dst|destination)[:\s]+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', raw_msg, re.IGNORECASE)
    if dest_ip_match:
        log_entry['destination_ip'] = dest_ip_match.group(1)
    
    # Source Port
    src_port_match = re.search(r'(?:src|source)\s+port[:\s]+(\d+)', raw_msg, re.IGNORECASE)
    if src_port_match:
        log_entry['port_src'] = src_port_match.group(1)
    
    # Destination Port
    dst_port_match = re.search(r'(?:dst|destination)\s+port[:\s]+(\d+)', raw_msg, re.IGNORECASE)
    if dst_port_match:
        log_entry['port_dst'] = dst_port_match.group(1)
    
    # Generic port extraction (port:xxxx)
    if not log_entry['port_dst']:
        port_match = re.search(r'port[:\s]+(\d+)', raw_msg, re.IGNORECASE)
        if port_match:
            log_entry['port_dst'] = port_match.group(1)
    
    # 10. Auto-categorize if not already set
    if not log_entry['category']:
        msg_upper = raw_msg.upper()
        if any(word in msg_upper for word in ['LOGIN', 'LOGOUT', 'AUTH', 'PASSWORD', 'CREDENTIAL']):
            log_entry['category'] = 'AUTH'
        elif any(word in msg_upper for word in ['LINK', 'INTERFACE', 'PORT', 'CONNECTION']):
            log_entry['category'] = 'NETWORK'
        elif any(word in msg_upper for word in ['ATTACK', 'THREAT', 'INTRUSION', 'VIRUS', 'MALWARE']):
            log_entry['category'] = 'SECURITY'
        else:
            log_entry['category'] = 'SYSTEM'
    
    return log_entry

# --- SYSLOG SERVER ---
def start_syslog_server():
    """Syslog listener on UDP port 514"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((HOST_IP, SYSLOG_PORT))
    print(f"[*] Blue Team SIEM Dashboard listening on {HOST_IP}:{SYSLOG_PORT}")
    print(f"[*] Log storage: {LOG_FILE}")

    while True:
        try:
            data, addr = sock.recvfrom(4096)
            raw_msg = data.decode('utf-8', errors='ignore')
            source_ip = addr[0]

            # Parse log with advanced parser
            log_entry = parse_syslog_message(raw_msg, source_ip)

            # Add to buffer
            log_buffer.insert(0, log_entry)
            if len(log_buffer) > MAX_LOGS_DISPLAY:
                log_buffer.pop()

            # Save to file (CSV-like format for easy parsing)
            with open(LOG_FILE, 'a', encoding='utf-8') as f:
                log_line = '|'.join([
                    log_entry['timestamp'],
                    str(log_entry['severity']),
                    log_entry['facility'],
                    log_entry['source_ip'],
                    log_entry.get('destination_ip') or '-',
                    log_entry.get('hostname') or '-',
                    log_entry.get('user') or '-',
                    log_entry.get('interface') or '-',
                    log_entry.get('action') or '-',
                    log_entry.get('status') or '-',
                    log_entry.get('protocol') or '-',
                    log_entry.get('port_src') or '-',
                    log_entry.get('port_dst') or '-',
                    log_entry['event_id'],
                    log_entry.get('category') or '-',
                    log_entry['raw_message'].replace('\n', ' ').replace('|', '¦')
                ])
                f.write(log_line + '\n')
            
            # Console output
            severity_color = {
                0: '\033[91m', 1: '\033[91m', 2: '\033[91m', 3: '\033[91m',
                4: '\033[93m', 5: '\033[96m', 6: '\033[92m', 7: '\033[95m'
            }
            reset = '\033[0m'
            color = severity_color.get(log_entry['severity'], reset)
            
            print(f"{color}[{log_entry['severity_name']}]{reset} "
                  f"{log_entry['source_ip']:15} | "
                  f"{log_entry['event_id']:20} | "
                  f"{log_entry['category']:10} | "
                  f"{log_entry['raw_message'][:60]}")
            
        except Exception as e:
            print(f"[!] Error processing log: {e}")

# --- CALCULATE STATISTICS ---
def calculate_stats():
    """Calculate statistics from log buffer"""
    if not log_buffer:
        return {
            'unique_sources': 0,
            'unique_users': 0,
            'unique_interfaces': 0
        }
    
    sources = set()
    users = set()
    interfaces = set()
    
    for log in log_buffer:
        sources.add(log['source_ip'])
        if log.get('user'):
            users.add(log['user'])
        if log.get('interface'):
            interfaces.add(log['interface'])
    
    return {
        'unique_sources': len(sources),
        'unique_users': len(users),
        'unique_interfaces': len(interfaces)
    }

# --- FLASK ROUTES ---
@app.route('/')
def index():
    """Main dashboard page"""
    stats = calculate_stats()
    return render_template_string(HTML_TEMPLATE, logs=log_buffer, stats=stats)

@app.route('/api/logs')
def api_logs():
    """API endpoint to get logs as JSON"""
    return jsonify({
        'logs': log_buffer,
        'count': len(log_buffer),
        'stats': calculate_stats()
    })

@app.route('/api/export')
def api_export():
    """Export logs to JSON file"""
    from flask import Response
    import json
    
    export_data = {
        'exported_at': datetime.now().isoformat(),
        'total_logs': len(log_buffer),
        'logs': log_buffer,
        'statistics': calculate_stats()
    }
    
    json_str = json.dumps(export_data, indent=2, ensure_ascii=False)
    
    return Response(
        json_str,
        mimetype='application/json',
        headers={
            'Content-Disposition': f'attachment; filename=logs_export_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        }
    )

@app.route('/api/filter')
def api_filter():
    """Filter logs based on query parameters"""
    filters = {
        'source_ip': request.args.get('source_ip'),
        'user': request.args.get('user'),
        'interface': request.args.get('interface'),
        'severity': request.args.get('severity'),
        'category': request.args.get('category'),
        'search': request.args.get('search')
    }
    
    filtered_logs = log_buffer
    
    # Apply filters
    if filters['source_ip']:
        filtered_logs = [log for log in filtered_logs if filters['source_ip'] in log['source_ip']]
    
    if filters['user']:
        filtered_logs = [log for log in filtered_logs if log.get('user') and filters['user'].lower() in log['user'].lower()]
    
    if filters['interface']:
        filtered_logs = [log for log in filtered_logs if log.get('interface') and filters['interface'].lower() in log['interface'].lower()]
    
    if filters['severity']:
        filtered_logs = [log for log in filtered_logs if str(log['severity']) == filters['severity']]
    
    if filters['category']:
        filtered_logs = [log for log in filtered_logs if log.get('category') and filters['category'].lower() in log['category'].lower()]
    
    if filters['search']:
        search_term = filters['search'].lower()
        filtered_logs = [log for log in filtered_logs if search_term in log['raw_message'].lower()]
    
    return jsonify({
        'logs': filtered_logs,
        'count': len(filtered_logs)
    })

# --- MAIN ---
if __name__ == '__main__':
    print("="*70)
    print("  BLUE TEAM SIEM LOG ANALYZER")
    print("="*70)
    print(f"  Syslog Port: {SYSLOG_PORT}")
    print(f"  Web Dashboard: http://localhost:5000")
    print(f"  API Endpoint: http://localhost:5000/api/logs")
    print(f"  Log File: {LOG_FILE}")
    print("="*70)
    
    # Start Syslog server in background thread
    syslog_thread = threading.Thread(target=start_syslog_server, daemon=True)
    syslog_thread.start()
    
    # Start Flask web server
    try:
        app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
    except KeyboardInterrupt:
        print("\n[*] Shutting down gracefully...")
        print(f"[*] Total logs captured: {len(log_buffer)}")