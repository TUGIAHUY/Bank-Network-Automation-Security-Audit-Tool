import sys
import os
import time
from netmiko import ConnectHandler

# Setup import path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from inventory.device_loader import load_devices
from utils.colors import Col

CHECKS = [
    ("AAA Service Enable", "aaa new-model"),
    ("AAA Auth Login", "aaa authentication login VPN_AUTH"),
    ("AAA Authz Network", "aaa authorization network VPN_GROUP"),
    ("Crypto ISAKMP Policy", "crypto isakmp policy"),
    ("VPN User Group", "crypto isakmp client configuration group BANK_REMOTE_GROUP"),
    ("IP Address Pool", "ip local pool VPN_POOL"),
    ("Crypto Map Global", "crypto map VPN_MAP"),
]

def print_row(item, status, note=""):
    s_col = f"{Col.GREEN}[ PASS ]{Col.ENDC}" if status else f"{Col.FAIL}[ FAIL ]{Col.ENDC}"
    print(f"| {item:<35} | {s_col} | {note:<30} |")

def main():
    gateways = load_devices(role_filter='gateway')
    if not gateways: return

    gw = gateways[0]
    print(f"{Col.HEADER}=== AUDITING VPN GATEWAY: {gw['host']} ==={Col.ENDC}")
    
    try:
        conn = ConnectHandler(**gw)
        conn.enable()
        
        full_config = conn.send_command("show running-config", read_timeout=60)
        int_config = conn.send_command("show run interface Ethernet0/0")
        
        print("-" * 80)
        
        # Check từng mục
        for name, keyword in CHECKS:
            if keyword in full_config:
                print_row(name, True, "Configured")
            else:
                print_row(name, False, "Missing Config")
                
        # Check Interface riêng
        if "crypto map VPN_MAP" in int_config:
            print_row("Interface e0/0 Map", True, "Applied")
        else:
            print_row("Interface e0/0 Map", False, "Not Applied!")
            
        print("-" * 80)
        conn.disconnect()
        
    except Exception as e:
        print(f"{Col.FAIL}Connection Error: {e}{Col.ENDC}")

if __name__ == "__main__":
    main()