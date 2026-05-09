import csv
import os

def load_devices(role_filter=None):
    """
    Đọc file inventory.csv và trả về list các dict thiết bị.
    :param role_filter: (str) Lọc theo vai trò (ví dụ: 'firewall', 'gateway').
                        Nếu None thì lấy tất cả.
    """
    devices = []
    # Lấy đường dẫn tuyệt đối đến file csv nằm cùng thư mục với script này
    base_path = os.path.dirname(os.path.abspath(__file__))
    csv_path = os.path.join(base_path, 'inventory.csv')

    try:
        with open(csv_path, mode='r', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            for row in reader:
                # 1. Chuyển delay thành số nguyên (Netmiko yêu cầu int)
                if row['global_delay_factor']:
                    row['global_delay_factor'] = int(row['global_delay_factor'])
                
                # 2. Lấy role ra để kiểm tra
                dev_role = row.pop('role', None)

                # 3. Lọc: Nếu không filter hoặc role trùng khớp thì lấy
                if role_filter is None or dev_role == role_filter:
                    devices.append(row)
                    
        return devices
    except FileNotFoundError:
        print(f"[!] LOI: Khong tim thay file {csv_path}")
        return []