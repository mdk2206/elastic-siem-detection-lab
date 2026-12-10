# Thu log từ máy Windows và Linux

## Tổng quan
Tài liệu này ghi lại quá trình đưa log xác thực từ hai máy nạn nhân (Windows và Linux)
về Elasticsearch bằng Fleet Server và Elastic Agent, rồi kiểm tra log đã về đủ trong Kibana
bằng cách tạo các lần đăng nhập thất bại có chủ đích.

**Kết quả:** cả hai máy gửi log thành công. Windows cho ra Event 4625 từ kênh Security,
Linux cho ra các bản ghi `ssh_login` thất bại từ `/var/log/auth.log`.

## Môi trường lab

| Máy | Hệ điều hành | Vai trò | RAM | Mạng |
|---|---|---|---|---|
| elastic-server | Ubuntu Server 24.04 LTS | Elasticsearch, Kibana, Fleet Server | 6 GB | NAT + Host-only (192.168.44.128) |
| win-victim | Windows 10 Pro | Máy nạn nhân chính | 4 GB | NAT + Host-only(192.168.44.129) |
| linux-victim | Ubuntu Server 24.04 LTS | Máy nạn nhân phụ | 2 GB | NAT + Host-only (192.168.44.130) |

Các máy chạy trên VMware Workstation Pro. Card NAT dùng để tải gói cài đặt,
card Host-only dùng cho đường truyền log giữa các máy trong lab.

## Phần chung: Fleet Server

### 1. Sửa địa chỉ Output mặc định của Fleet
Output `default` trong Fleet được cấu hình sẵn trong `kibana.yml` khi kết nối Kibana bằng
enrollment token, nên bị khóa trên giao diện và đang trỏ tới IP không dùng cho lab.
Địa chỉ này cần là IP Host-only của máy chủ để các máy nạn nhân gửi log tới được.
Sửa trực tiếp trong file cấu hình, phần `hosts` của `xpack.fleet.outputs`:

```bash
sudo cp /etc/kibana/kibana.yml /etc/kibana/kibana.yml.bak
sudo nano /etc/kibana/kibana.yml
sudo systemctl restart kibana
```

### 2. Cài Fleet Server
Trong Kibana, vào Fleet, chọn Add Fleet Server rồi dùng chế độ Quick Start:

- Name: `fleet-server`
- URL: `https://192.168.44.128:8220`

Chạy các lệnh Kibana sinh ra trên `elastic-server`, dùng gói **TAR (Linux x86_64)**
vì chỉ gói TAR mới nâng cấp được qua Fleet. Quick Start dùng chứng chỉ tự ký,
phù hợp với môi trường lab nhưng không dành cho production.

## Phần A: Máy Windows

### 3. Tạo Agent Policy
Tạo policy `windows-victim-policy`. Policy có sẵn integration **System** (v3.5.1),
thu các kênh Windows Event Log gồm Application, Security và System.

Chưa thêm Elastic Defend vào policy. Công cụ đó chủ động chặn mã độc, sẽ ngăn các bài
mô phỏng tấn công ở giai đoạn sau và che mất việc tự viết rule phát hiện.

### 4. Cài Elastic Agent
Kiểm tra máy Windows tới được Fleet Server:

```powershell
Test-NetConnection 192.168.44.128 -Port 8220
```

Kết quả phải có `TcpTestSucceeded : True`. Sau đó mở PowerShell bằng quyền Administrator,
dán lệnh lấy từ Fleet, Agents, Add agent, tab Windows, và thêm cờ `--insecure`
vì Fleet Server dùng chứng chỉ tự ký:

```powershell
.\elastic-agent.exe install --url=https://192.168.44.128:8220 --enrollment-token=<TOKEN> --insecure
```

Đổi tên máy để tên hiển thị trong log dễ nhận:

```powershell
Rename-Computer -NewName "win-victim" -Restart
```

### 5. Kiểm tra log Windows về đủ
Khóa màn hình và nhập sai mật khẩu nhiều lần để sinh sự kiện đăng nhập thất bại:

```powershell
rundll32.exe user32.dll,LockWorkStation
```

Trong Kibana, mở Discover, chọn data view `logs-*` và tìm bằng KQL:

```
event.code : "4625"
```

![Event 4625 trong Discover](../images/logs/discover-windows-4625.png)

*Hình 1: Các sự kiện đăng nhập thất bại từ win-victim trong Kibana Discover*

## Phần B: Máy Linux

### 6. Tạo Agent Policy
Tạo policy `linux-victim-policy`. Integration **System** thu log xác thực
(`/var/log/auth.log`) và log hệ thống của Ubuntu. Chưa thêm Elastic Defend.

### 7. Cài Elastic Agent
Kiểm tra mạng và file log trên máy Linux:

```bash
ping -c 3 192.168.44.128
nc -vz 192.168.44.128 8220
ls -l /var/log/auth.log
```

Sau đó chạy các lệnh lấy từ Fleet, Agents, Add agent, tab **Linux x86_64** (gói TAR),
thêm cờ `--insecure`:

```bash
sudo ./elastic-agent install --url=https://192.168.44.128:8220 --enrollment-token=<TOKEN> --insecure
```

### 8. Kiểm tra log Linux về đủ
Từ máy thật, SSH vào máy Linux và cố ý nhập sai mật khẩu:

```powershell
ssh khangg@192.168.44.130
```

Trong Kibana, mở Discover và tìm bằng KQL:

```
data_stream.dataset : "system.auth" and event.outcome : "failure"
```

![Log SSH thất bại từ linux-victim](../images/logs/discover-linux-auth.png)

*Hình 2: Các bản ghi đăng nhập SSH thất bại từ linux-victim trong Kibana Discover*

## Trạng thái agent

![Ba agent ở trạng thái Healthy](../images/logs/fleet-agents-healthy.png)

*Hình 3: Fleet Server (elastic-server), win-victim và linux-victim đều Healthy, phiên bản 9.6.0*

## Kết quả

### Các trường quan sát được trên Windows

| Trường | Giá trị | Ý nghĩa |
|---|---|---|
| `data_stream.dataset` | `system.security` | Log từ kênh Security của Windows |
| `event.code` | `4625` | Mã sự kiện đăng nhập thất bại |
| `event.action` | `logon-failed` | Hành động do Elastic gắn nhãn |
| `event.category` | `authentication` | Nhóm sự kiện xác thực |
| `host.name` | `win-victim` | Máy sinh ra sự kiện |
| `winlog.event_data.LogonType` | `2` | Đăng nhập tương tác trực tiếp tại máy |

### Các trường quan sát được trên Linux

| Trường | Giá trị | Ý nghĩa |
|---|---|---|
| `data_stream.dataset` | `system.auth` | Log xác thực của Linux |
| `event.action` | `ssh_login`, `authentication_failure` | Hành động đăng nhập SSH và lỗi xác thực PAM |
| `event.outcome` | `failure` | Kết quả thất bại |
| `user.name` | `khangg` | Tài khoản bị thử |
| `source.ip` | `192.168.44.1` | IP nguồn của lần thử |
| `system.auth.ssh.method` | `password` | Phương thức xác thực |
| `process.name` | `sshd` | Tiến trình sinh log |

## Quan sát
- Windows và Linux dùng các trường khác nhau để mô tả cùng một loại sự kiện. Windows nhận biết
  bằng `event.code` (4625), còn Linux dùng `event.action` kết hợp `event.outcome`.
  Rule phát hiện brute force phải viết riêng cho từng hệ điều hành.
- Một lần nhập sai mật khẩu SSH sinh ra nhiều bản ghi trong Kibana, không phải một bản ghi
  cho mỗi lần thử. Quan sát được ba loại: bản ghi PAM (`event.action: authentication_failure`),
  bản ghi sshd (`event.action: ssh_login`) và dòng gộp "message repeated N times" do rsyslog tạo.
  Dòng gộp không có `event.action` và `event.outcome`, nên bị loại khi lọc
  `event.outcome : "failure"`. Ngoài ra có bản ghi "PAM N more authentication failures"
  đại diện cho nhiều lần thất bại trong một dòng. Rule brute force trên Linux cần chọn
  đúng loại bản ghi để đếm, tránh đếm thiếu hoặc đếm trùng.
- Log Linux ghi giờ UTC (`+00:00`), Kibana hiển thị theo múi giờ của trình duyệt,
  nên khi đối chiếu bằng mắt có thể thấy chênh lệch.

## Vấn đề gặp phải

### Output mặc định trong Fleet bị khóa, không sửa được
- **Hiện tượng:** Output `default` có biểu tượng ổ khóa, nút sửa không dùng được.
- **Nguyên nhân:** Output được cấu hình sẵn trong `/etc/kibana/kibana.yml`.
- **Cách xử lý:** Sửa địa chỉ trong `xpack.fleet.outputs` (phần `hosts`), rồi khởi động lại Kibana.


### Truy vấn báo lỗi cú pháp trong Discover
- **Hiện tượng:** Báo "Expected ':'..." khi tìm `event.code`.
- **Nguyên nhân:** Dán câu truy vấn kiểu ES|QL vào ô tìm kiếm của giao diện Classic,
  ô này chỉ hiểu KQL.
- **Cách xử lý:** Dùng KQL, ví dụ `event.code : "4625"`.

## Bước tiếp theo
- Mô phỏng tấn công bằng Atomic Red Team (giai đoạn 3).
- Viết rule phát hiện brute force trên cả hai hệ điều hành (giai đoạn 4).