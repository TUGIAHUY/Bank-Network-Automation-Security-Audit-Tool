import sys
import os
from netmiko import ConnectHandler

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from inventory.device_loader import load_devices

SYSLOG_SERVER = '192.168.243.1'
SYSLOG_CMDS = [
    f'logging host {SYSLOG_SERVER}',
    'logging trap debugging',
    'service timestamps log datetime msec',
    'logging on',
    'do write'
]

def main():
    # Load TẤT CẢ thiết bị (không lọc role)
    all_devs = load_devices(role_filter=None)
    
    print(f"=== DEPLOYING SYSLOG TO {len(all_devs)} DEVICES ===")
    
    for dev in all_devs:
        print(f"[-] Connecting to {dev['host']} ({dev.get('role', 'unknown')})...")
        try:
            conn = ConnectHandler(**dev)
            conn.enable()
            output = conn.send_config_set(SYSLOG_CMDS)
            
            # Xử lý lỗi cú pháp nhẹ (cho IOU)
            if "% Invalid" in output:
                conn.send_config_set([f'logging {SYSLOG_SERVER}', 'logging trap debugging'])
                
            print(f"    [+] DONE")
            conn.disconnect()
        except Exception as e:
            print(f"    [!] FAIL: {e}")

if __name__ == "__main__":
    main()