# Bank Network Automation & Security Audit Tool

Dự án tự động hóa mạng và kiểm toán bảo mật cho hệ thống ngân hàng mô phỏng (Bank Network Simulation). 

Công cụ này sử dụng **Python** và **Netmiko** để thực hiện cấu hình tự động (Infrastructure as Code) và kiểm tra tuân thủ bảo mật (Security Compliance Auditing) theo chuẩn thiết kế.

## Tính năng chính (Key Features)

### 1. Automation Deployment (Triển khai tự động)
* **VPN Gateway:** Cấu hình tự động IPsec VPN Site-to-Site/Remote Access.
* **Firewall ACL:** Đẩy bộ luật Access Control List (ACL) để chặn traffic không mong muốn và bảo vệ vùng Core.
* **Syslog:** Đồng bộ hóa cấu hình logging cho toàn bộ thiết bị về Server trung tâm.

### 2. Security Auditing (Kiểm toán bảo mật)
* **Config Compliance:** Tự động quét cấu hình `running-config` để phát hiện sai sót (Thiếu lệnh mã hóa, thiếu policies).
* **Active Check:** Kiểm tra trạng thái áp dụng trên Interface (Inbound/Outbound).
* **Report:** Xuất báo cáo trạng thái Pass/Fail trực quan.

---

## Cấu trúc dự án (Project Structure)

```text
Bank_NetOps_Automation/
├── inventory/
│   ├── inventory.csv           # Cơ sở dữ liệu thiết bị (IP, User, Role)
│   └── device_loader.py        # Module xử lý đọc dữ liệu đầu vào
├── deployment/                 # Scripts thực thi cấu hình (Write)
│   ├── deploy_vpn.py           # Cấu hình VPN Gateway
│   ├── deploy_acl.py           # Cấu hình Firewall Rules
│   └── deploy_syslog.py        # Cấu hình Syslog Logging
├── auditing/                   # Scripts kiểm tra hệ thống (Read/Verify)
│   ├── audit_vpn.py            # Kiểm tra tuân thủ VPN
│   └── audit_fw.py             # Kiểm tra tuân thủ Firewall
├── utils/
│   └── colors.py               # Định dạng màu sắc giao diện CLI
├── requirements.txt            # Danh sách thư viện cần thiết
└── README.md                   # Tài liệu hướng dẫn

```

## Cấu hình cơ bản tiền Automation
```text
configure terminal

! --- 1. Đặt Hostname (Bắt buộc) ---
hostname <TEN_THIET_BI>

! --- 2. Cấu hình IP Management (Để Python kết nối được) ---
! Nếu là Router/L3 Switch:
interface Ethernet0/0
 description MGMT_LINK
 no switchport
 ip address 192.168.243.XXX 255.255.255.0  <-- Thay IP tương ứng
 no shutdown
 exit

! Nếu là L2 Switch:
interface vlan 1
 ip address 192.168.243.XXX 255.255.255.0  <-- Thay IP tương ứng
 no shutdown
 exit
ip default-gateway 192.168.243.129

! --- 3. Cấu hình định tuyến (Để thấy máy chạy code) ---
! Nếu là Router:
ip route 0.0.0.0 0.0.0.0 192.168.243.129

! --- 4. Bật SSH (QUAN TRỌNG NHẤT) ---
ip domain-name bank.local
crypto key zeroize rsa
crypto key generate rsa general-keys modulus 1024
! (Nhấn Yes nếu được hỏi, đợi thông báo SSH Enabled)

! --- 5. Tạo User Automation ---
username admin privilege 15 secret cisco
line vty 0 4
 transport input ssh
 login local
 exit
do write
```
