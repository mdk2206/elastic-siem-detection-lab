# Thu log từ máy Windows

## Mục tiêu
Cài Fleet Server và Elastic Agent để log Security của máy Windows chảy về Elasticsearch,
sẵn sàng cho việc viết rule phát hiện ở các giai đoạn sau.

## Máy trong lab

| Máy | Hệ điều hành | Vai trò | RAM | Mạng |
|---|---|---|---|---|
| elastic-server | Ubuntu Server 24.04 LTS | Elasticsearch, Kibana, Fleet Server | 6 GB | NAT + Host-only (192.168.44.128) |
| win-victim | Windows 10 Pro | Máy nạn nhân, nơi chạy tấn công mô phỏng | 4 GB | NAT + Host-only(192.168.44.129) |

Cả hai máy chạy trên VMware Workstation Pro. Log được gửi qua mạng Host-only.

## Các bước thực hiện

### 1. Cài Fleet Server
Trong Kibana, vào Fleet, chọn Add Fleet Server rồi dùng chế độ Quick Start:

- Name: `fleet-server`
- URL: `https://192.168.44.128:8220`

Chạy các lệnh Kibana sinh ra trên `elastic-server`, dùng gói **TAR (Linux x86_64)**
vì gói này nâng cấp được qua Fleet. Quick Start dùng chứng chỉ tự ký, phù hợp với lab.

### 2. Tạo Agent Policy cho Windows
Tạo policy `windows-victim-policy`. Policy có sẵn integration **System** (v3.5.1),
thu các kênh Windows Event Log gồm Application, Security và System.

Chưa thêm Elastic Defend vào policy này, vì công cụ đó sẽ chặn các bài tấn công mô phỏng
ở giai đoạn sau và che mất việc tự viết rule.

### 3. Cài Elastic Agent trên Windows
Trên máy Windows, mở PowerShell bằng quyền Administrator, dán lệnh lấy từ
Fleet, Agents, Add agent, tab Windows, và thêm cờ `--insecure` vì Fleet Server dùng chứng chỉ tự ký:

```powershell
.\elastic-agent.exe install --url=https://192.168.44.128:8220 --enrollment-token=<TOKEN> --insecure
```

Sau khi cài, đổi tên máy thành `win-victim` để tên hiển thị trong log dễ nhận:

```powershell
Rename-Computer -NewName "win-victim" -Restart
```
![Hai agent ở trạng thái Healthy](../images/logs/fleet-agents-healthy.png)
*Hình 1: Fleet Server (elastic-server) và agent Windows (win-victim) đều Healthy, phiên bản 9.6.0*

### 4. Kiểm tra log về đủ
Tạo sự kiện đăng nhập thất bại: khóa màn hình Windows rồi nhập sai mật khẩu nhiều lần.

```powershell
rundll32.exe user32.dll,LockWorkStation
```

Trong Kibana, mở Discover, chọn data view `logs-*` và tìm bằng KQL:

```
event.code : "4625"
```
![Event 4625 trong Discover](../images/logs/discover-windows-4625.png)
*Hình 2: Các sự kiện đăng nhập thất bại từ win-victim hiện trong Kibana Discover*

## Kết quả
Log Security của Windows 10 Pro về Kibana thành công. Các trường quan trọng quan sát được:

| Trường | Giá trị | Ý nghĩa |
|---|---|---|
| `data_stream.dataset` | `system.security` | Log đến từ kênh Security của Windows |
| `event.code` | `4625` | Mã sự kiện đăng nhập thất bại |
| `event.action` | `logon-failed` | Elastic tự gắn nhãn hành động |
| `event.category` | `authentication` | Nhóm sự kiện xác thực |
| `host.name` | `win-victim` | Máy sinh ra sự kiện |
| `winlog.event_data.LogonType` | `2` | Đăng nhập tương tác trực tiếp tại máy |

## Vấn đề gặp phải

### Output mặc định trong Fleet bị khóa, không sửa được
- **Hiện tượng:** Output `default` có biểu tượng ổ khóa, nút sửa không dùng được.
- **Nguyên nhân:** Output được cấu hình sẵn trong `/etc/kibana/kibana.yml`.
- **Cách xử lý:** Sửa địa chỉ trong `xpack.fleet.outputs` (phần `hosts`), rồi khởi động lại Kibana.

## Bước tiếp theo
- Thu log từ máy Linux (`auth.log`, SSH).
- Mô phỏng tấn công bằng Atomic Red Team (giai đoạn 3).