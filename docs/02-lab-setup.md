# Dựng Elastic Stack

## Mục tiêu
Dựng máy chủ Elasticsearch và Kibana trên Ubuntu Server để làm nền tảng SIEM.

## Cấu hình máy ảo

| Thành phần | Giá trị |
|---|---|
| Phần mềm ảo hóa | VMware Workstation Pro |
| Hệ điều hành | Ubuntu Server 24.04 LTS |
| RAM | 6 GB |
| CPU | 4 nhân |
| Ổ đĩa | 60 GB |
| Mạng | Card 1: NAT, Card 2: Host-only |

## Các bước thực hiện

### 1. Cài Elasticsearch
Thêm kho gói Elastic 9.x và cài đặt:

```bash
sudo apt-get update && sudo apt-get install -y elasticsearch
sudo systemctl enable --now elasticsearch
```

Elasticsearch tự bật bảo mật và sinh mật khẩu cho tài khoản `elastic`.

![Elasticsearch đang chạy](../images/setup/elasticsearch-running.png)

*Hình 1: Elasticsearch ở trạng thái active (running)*

### 2. Cài Kibana
Cài Kibana, cho phép truy cập từ máy thật bằng `server.host: "0.0.0.0"`,
rồi kết nối với Elasticsearch bằng enrollment token.

![Trang chủ Kibana](../images/setup/kibana-home.png)

*Hình 2: Trang chủ Kibana sau khi đăng nhập*

## Vấn đề gặp phải

### Địa chỉ IP của hai card mạng
- **Hiện tượng:** Máy ảo có hai IP, một dải 192.168.1.x và một dải 192.168.44.x.
- **Nguyên nhân:** Hai card mạng thuộc hai chế độ khác nhau (NAT và Host-only).
- **Cách xử lý:** Dùng `ip a` để xác định IP của card host-only, dùng IP đó để truy cập Kibana.

## Kết quả
Kibana truy cập được qua cổng 5601 từ máy thật.