import sys
import os
from netmiko import ConnectHandler

# --- SETUP ĐƯỜNG DẪN IMPORT ---
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from inventory.device_loader import load_devices

# --- BỘ LUẬT ACL ---
ACL_CONFIG = [
    'no ip access-list extended BANK_SECURITY',
    'ip access-list extended BANK_SECURITY',
    'remark --- ALLOW MANAGEMENT ---',
    'permit ip 192.168.243.0 0.0.0.255 any',
    'permit ip 192.168.20.0 0.0.0.63 any',
    'remark --- ALLOW BASIC SERVICES ---',
    'permit udp any any eq domain',
    'permit tcp any any eq domain',
    'permit tcp any any eq www',
    'permit tcp any any eq 443',
    'permit icmp any any',
    'remark --- DENY ALL & LOG ---',
    'deny ip any any log',
    'exit',
    'interface Ethernet0/1', 'ip access-group BANK_SECURITY in', 'exit',
    'interface Ethernet0/2', 'ip access-group BANK_SECURITY in', 'exit',
    'do write'
]

def main():
    # 1. Load thiết bị có role là 'firewall' từ CSV
    firewalls = load_devices(role_filter='firewall')
    
    if not firewalls:
        print("Error: No firewall found in inventory.")
        return

    fw = firewalls[0] # Lấy con firewall đầu tiên
    
    print(f"=== DEPLOYING ACL TO {fw['host']} ===")
    try:
        conn = ConnectHandler(**fw)
        conn.enable()
        print("    [>] Pushing ACL configurations...")
        output = conn.send_config_set(ACL_CONFIG, read_timeout=60)
        print("    [+] SUCCESS: Firewall ACL updated.")
        conn.disconnect()
    except Exception as e:
        print(f"    [!] FAILED: {e}")

if __name__ == "__main__":
    main()