import sys
import os
from netmiko import ConnectHandler

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from inventory.device_loader import load_devices
from utils.colors import Col

ACL_CHECKS = [
    ("ACL Created", "ip access-list extended BANK_SECURITY"),
    ("Permit Mgmt", "permit ip 192.168.243.0 0.0.0.255 any"),
    ("Permit Web", "permit tcp any any eq www"),
    ("Deny Log", "deny ip any any log"),
]

def print_row(item, status, note=""):
    s_col = f"{Col.GREEN}[ PASS ]{Col.ENDC}" if status else f"{Col.FAIL}[ FAIL ]{Col.ENDC}"
    print(f"| {item:<35} | {s_col} | {note:<30} |")

def main():
    fws = load_devices(role_filter='firewall')
    if not fws: return

    fw = fws[0]
    print(f"{Col.HEADER}=== AUDITING FIREWALL: {fw['host']} ==={Col.ENDC}")

    try:
        conn = ConnectHandler(**fw)
        conn.enable()
        full_config = conn.send_command("show running-config")
        
        print("-" * 80)
        # Check Rules
        for name, keyword in ACL_CHECKS:
            if keyword in full_config:
                print_row(name, True, "Active")
            else:
                print_row(name, False, "Missing Rule")

        # Check Interface Binding
        for intf in ['Ethernet0/1', 'Ethernet0/2']:
            out = conn.send_command(f"show run interface {intf}")
            if "ip access-group BANK_SECURITY in" in out:
                print_row(f"Int {intf} Binding", True, "Applied (Inbound)")
            else:
                print_row(f"Int {intf} Binding", False, "CRITICAL: Not Applied")
        
        print("-" * 80)
        conn.disconnect()
        
    except Exception as e:
        print(f"{Col.FAIL}Error: {e}{Col.ENDC}")

if __name__ == "__main__":
    main()