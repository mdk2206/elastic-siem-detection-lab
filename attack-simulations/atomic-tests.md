# Danh sách mô phỏng tấn công

Đây là "công thức" để chạy lại các bài mô phỏng trên `win-victim` và `linux-victim`.
Kết quả quan sát được ghi riêng trong [docs/04-attack-simulation.md](../docs/04-attack-simulation.md).

## Nguyên tắc an toàn
- Chỉ chạy trên máy ảo cô lập, luôn chụp snapshot trước khi bắt đầu.
- Đọc `-ShowDetails` trước khi chạy bất kỳ bài test nào của Atomic Red Team.
- Luôn chỉ định `-TestNumbers`. Chạy `Invoke-AtomicTest <mã>` không kèm số sẽ chạy toàn bộ các bài của kỹ thuật đó.
- Dọn dẹp ngay sau mỗi bài (`-Cleanup` hoặc lệnh xóa thủ công) và kiểm tra bằng `net user`.
- Không dùng mật khẩu thật. Khi bật ghi dòng lệnh, mật khẩu trong lệnh `net user` hiện nguyên văn trong log.

# Phần A: Windows (`win-victim`)

## Chuẩn bị môi trường

### 1. Snapshot
Trong VMware, chụp snapshot `win-victim` trước khi cài công cụ (`03-windows-before-art`)
và sau khi cài xong (`03-windows-art-ready`).

### 2. Windows Defender
Defender chặn script cài Atomic Red Team (cơ chế AMSI). Trên máy ảo cô lập, thực hiện:

```powershell
Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
```

Sau đó tắt **Real-time protection** bằng giao diện Windows Security. Lệnh
`Set-MpPreference -DisableRealtimeMonitoring $true` không có hiệu lực khi Tamper Protection đang bật.
Kiểm tra:

```powershell
Get-MpPreference | Select-Object DisableRealtimeMonitoring
```

Kết quả phải là `True`. Windows có thể tự bật lại bảo vệ, nên kiểm tra trước mỗi lần chạy.

### 3. Cài Atomic Red Team

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

Nếu báo thiếu module `powershell-yaml` hoặc thiếu thư mục `atomics`:

```powershell
Install-Module -Name powershell-yaml -Scope AllUsers -Force
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Import-Module powershell-yaml
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicsfolder.ps1' -UseBasicParsing)
Install-AtomicsFolder
```

Kiểm tra:

```powershell
Invoke-AtomicTest T1136.001 -ShowDetailsBrief
```

Thư viện trong lab có 354 thư mục kỹ thuật. Thư mục `T1070.001` không có trong bản đã tải,
nên kỹ thuật xóa log được chạy bằng lệnh Windows trực tiếp.

### 4. Bật ghi log chi tiết
Mặc định Windows không ghi Event 4688 và không ghi kèm dòng lệnh.

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
auditpol /get /subcategory:"Process Creation","User Account Management","Security Group Management"
```

Cả ba dòng phải có **Success**.

### 5. Nạp công cụ mỗi khi mở PowerShell mới
Mở PowerShell bằng quyền Administrator rồi chạy:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Import-Module powershell-yaml
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
```

## Quy trình cho mỗi kỹ thuật

| Bước | Việc làm |
|---|---|
| 1 | Chạy `Get-Date`, ghi lại giờ |
| 2 | Chạy lệnh mô phỏng |
| 3 | Chờ 1 đến 2 phút để agent gửi log |
| 4 | Trong Kibana Discover, tìm bằng KQL (có điều kiện `data_stream.dataset`) |
| 5 | Ghi lại mã event và tên trường quan trọng |
| 6 | Dọn dẹp và kiểm tra bằng `net user` |

## Danh sách kỹ thuật Windows

| # | Kỹ thuật | Mã ATT&CK | Cách chạy |
|---|---|---|---|
| 1 | Brute force | T1110.001 | Vòng lặp `net use` (thủ công) |
| 2 | Tạo tài khoản local, bài 4 | T1136.001 | Atomic Red Team, test 4 (command prompt) |
| 3 | Tạo tài khoản local, bài 5 | T1136.001 | Atomic Red Team, test 5 (PowerShell) |
| 4 | Thêm user vào nhóm admin | T1098 | Lệnh `net localgroup` (thủ công) |
| 5 | Liệt kê tài khoản | T1087.001 | Lệnh `net user`, `whoami /all` (thủ công) |
| 6 | Xóa Windows Event Log | T1070.001 | Lệnh `wevtutil` (thủ công) |

## Chi tiết từng kỹ thuật Windows

### 1. Brute force (T1110.001)
Thử 10 mật khẩu sai vào chính máy bằng tài khoản không tồn tại:

```powershell
Get-Date
1..10 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:nguoila "SaiMatKhau$_" 2>$null }
```

Dọn dẹp: không cần.

### 2. Tạo tài khoản, bài 4 (T1136.001)
Liệt kê các bài test hiện có:

```powershell
Invoke-AtomicTest T1136.001 -ShowDetailsBrief
```

Thư viện trong lab có bốn bài (4, 5, 8, 9). Bài 4 tạo tài khoản `T1136.001_CMD` bằng `net user`.

```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4 -ShowDetails
Get-Date
Invoke-AtomicTest T1136.001 -TestNumbers 4
Invoke-AtomicTest T1136.001 -TestNumbers 4 -Cleanup
net user
```

### 3. Tạo tài khoản, bài 5 (T1136.001)
Bài 5 chạy `New-LocalUser -Name "T1136.001_PowerShell" -NoPassword` và cần quyền Administrator.

```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 5 -ShowDetails
Get-Date
Invoke-AtomicTest T1136.001 -TestNumbers 5
Get-LocalUser T1136.001_PowerShell
Invoke-AtomicTest T1136.001 -TestNumbers 5 -Cleanup
```

Dùng `Get-LocalUser` thay cho `net user` để lệnh kiểm tra không sinh thêm bản ghi 4688
của `net.exe` lẫn vào kết quả.

### 4 và 5. Thêm vào nhóm admin (T1098) và liệt kê tài khoản (T1087.001)
Hai kỹ thuật chạy liền trong một đợt:

```powershell
Get-Date
net user labtest "LabTest#12345" /add
net localgroup administrators labtest /add
net user
whoami /all
net localgroup administrators labtest /delete
net user labtest /delete
```

### 6. Xóa log (T1070.001)
Chạy cuối cùng, sau khi chờ 2 đến 3 phút để agent gửi hết log trước đó:

```powershell
Get-Date
wevtutil cl Security
```

Lệnh này xóa Security log trên máy Windows. Các sự kiện đã được agent gửi trước đó vẫn nằm trong Elasticsearch.

# Phần B: Linux (`linux-victim`)

## Chuẩn bị
Chụp snapshot `linux-victim` trước khi mô phỏng (`03-linux-before-attack`).

## 7. SSH brute force (T1110.001)
Khác với Windows (tấn công cục bộ), kỹ thuật này mô phỏng **từ máy thật** tới `linux-victim`,
qua mạng Host-only, gần với tấn công thật hơn.

Trên máy Windows, OpenSSH Client đọc mật khẩu từ bàn phím thật, nên không dẫn được mật khẩu
qua pipe một cách đáng tin cậy. Cách mô phỏng dùng trong lab là gõ tay nhiều lần:

```powershell
Get-Date
ssh nguoila@192.168.44.130
```

Gõ một mật khẩu sai, Enter, lặp lại khi SSH hỏi lại (tối đa 3 lần mỗi kết nối), để SSH tự ngắt
kết nối. Gọi lại lệnh bằng phím mũi tên lên và lặp lại toàn bộ vài lần để có đủ dữ liệu.

Lặp lại với một tài khoản có thật trên `linux-victim` (lấy bằng lệnh `whoami` khi SSH vào bằng
mật khẩu đúng), để mô phỏng kiểu tấn công khác: kẻ tấn công đã biết tên tài khoản, chỉ dò mật khẩu.

```powershell
Get-Date
ssh khangg@192.168.44.130
```

Dọn dẹp: không cần, không có tài khoản nào được tạo.

## Truy vấn KQL dùng để kiểm tra

### Windows

| Mục đích | Truy vấn |
|---|---|
| Đăng nhập thất bại | `data_stream.dataset : "system.security" and event.code : "4625"` |
| Tạo tài khoản | `data_stream.dataset : "system.security" and event.code : "4720"` |
| Bật tài khoản | `data_stream.dataset : "system.security" and event.code : "4722"` |
| Thêm, gỡ khỏi nhóm | `data_stream.dataset : "system.security" and event.code : ("4732" or "4733")` |
| Xóa tài khoản | `data_stream.dataset : "system.security" and event.code : "4726"` |
| Dòng lệnh chứa chuỗi | `data_stream.dataset : "system.security" and event.code : "4688" and process.command_line : *<chuỗi>*` |
| Xóa log | `data_stream.dataset : "system.security" and event.code : "1102"` |

### Linux

| Mục đích | Truy vấn |
|---|---|
| Mọi lần đăng nhập thất bại | `data_stream.dataset : "system.auth" and host.name : "linux-victim" and event.outcome : "failure"` |
| Dò tài khoản không tồn tại | thêm `and message : "invalid user"` |
| Dò mật khẩu tài khoản thật | thêm `and user.name : "khangg"` |

Luôn thêm điều kiện `data_stream.dataset`, vì có sự kiện mang mã 4625 nhưng không thuộc
log Security (xem mục Vấn đề gặp phải trong báo cáo).