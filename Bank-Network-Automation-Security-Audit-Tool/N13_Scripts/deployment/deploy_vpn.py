import sys
import os
from netmiko import ConnectHandler

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from inventory.device_loader import load_devices

VPN_COMMANDS = [
    'aaa new-model',
    'aaa authentication login default local',
    'aaa authentication login VPN_AUTH local',
    'aaa authorization network VPN_GROUP local',
    'username nhanvien_vpn privilege 1 secret Cisco@123',
    'ip local pool VPN_POOL 192.168.254.1 192.168.254.50',
    'crypto isakmp policy 10',
    'encryption aes 256', 'hash sha', 'authentication pre-share', 'group 14', 'lifetime 86400', 'exit',
    'crypto isakmp client configuration group BANK_REMOTE_GROUP',
    'key CiscoKey123', 'pool VPN_POOL', 'exit',
    'crypto ipsec transform-set TSET_AES_SHA esp-aes 256 esp-sha-hmac', 'mode tunnel', 'exit',
    'crypto dynamic-map DYN_MAP 10',
    'set transform-set TSET_AES_SHA', 'reverse-route', 'exit',
    'crypto map VPN_MAP 10 ipsec-isakmp dynamic DYN_MAP',
    'crypto map VPN_MAP client authentication list VPN_AUTH',
    'crypto map VPN_MAP isakmp authorization list VPN_GROUP',
    'crypto map VPN_MAP client configuration address respond',
    'interface Ethernet0/0', 'crypto map VPN_MAP', 'exit',
    'do write'
]

def main():
    gateways = load_devices(role_filter='gateway')
    if not gateways:
        print("Error: No Gateway found.")
        return

    router = gateways[0]
    print(f"=== DEPLOYING VPN TO GATEWAY {router['host']} ===")
    try:
        conn = ConnectHandler(**router)
        conn.enable()
        print("    [>] Configuring VPN Phase 1 & 2...")
        conn.send_config_set(VPN_COMMANDS, read_timeout=60)
        print("    [+] SUCCESS: VPN Gateway configured.")
        conn.disconnect()
    except Exception as e:
        print(f"    [!] FAILED: {e}")

if __name__ == "__main__":
    main()