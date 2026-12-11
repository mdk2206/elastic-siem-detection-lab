# Mô phỏng tấn công trên Windows

## Mục tiêu
Tạo ra hành vi tấn công thật trên máy `win-victim` khi **chưa có rule phát hiện nào**, rồi ghi lại
Elastic quan sát được gì: những sự kiện nào có trong log, trường dữ liệu nào đáng dùng, và có
cảnh báo nào được sinh ra hay không. Kết quả này là mốc "trước" để so sánh với giai đoạn viết rule.

Cách chạy lại từng bài nằm trong [attack-simulations/atomic-tests.md](../attack-simulations/atomic-tests.md).

## Tóm tắt kết quả

| Kỹ thuật | Mã ATT&CK | Sự kiện quan sát được | Cảnh báo |
|---|---|---|---|
| Brute force | T1110.001 | 4625 × 10 | Không (chưa có rule) |
| Tạo tài khoản, bài 4 (cmd) | T1136.001 | 4688 × 3, 4720, 4722 | Không (chưa có rule) |
| Tạo tài khoản, bài 5 (PowerShell) | T1136.001 | 4688 × 1, 4720, 4722 | Không (chưa có rule) |
| Thêm user vào nhóm admin | T1098 | 4688, 4732 × 2, 4733 × 2, 4726 | Không (chưa có rule) |
| Liệt kê tài khoản | T1087.001 | Chỉ 4688 | Không (chưa có rule) |
| Xóa Security log | T1070.001 | 4688, 1102 | Không (chưa có rule) |

## Môi trường và phương pháp
- Máy nạn nhân: `win-victim` (Windows 10 Pro), có Elastic Agent gửi log về Elasticsearch.
- Công cụ: Atomic Red Team (Invoke-AtomicRedTeam và thư viện atomics) cho hai bài tạo tài khoản,
  các kỹ thuật còn lại chạy bằng lệnh Windows trực tiếp.
- Windows Defender Real-time protection được tắt trên máy ảo cô lập này để chạy được công cụ mô phỏng.
- Đã bật ghi Process Creation kèm dòng lệnh (Event 4688), User Account Management và Security Group Management.
- Quy trình mỗi kỹ thuật: ghi giờ, chạy lệnh, chờ 1 đến 2 phút, tìm trong Discover bằng KQL, ghi lại
  sự kiện và trường dữ liệu, rồi dọn dẹp.

## Xác nhận chưa có rule phát hiện nào

![Không có rule nào đang bật](../images/alerts/no-rules-enabled.png)

*Hình 1: Security, Rules không có rule nào đang bật*

![Không có alert nào](../images/alerts/no-alerts-before-rules.png)

*Hình 2: Security, Alerts không có cảnh báo nào trong suốt thời gian mô phỏng*

## Kết quả chi tiết

### 1. Brute force (T1110.001)
Lệnh: vòng lặp 10 lần `net use \\127.0.0.1\IPC$` với tài khoản `nguoila` (không tồn tại) và mật khẩu sai.

Truy vấn:

```
data_stream.dataset : "system.security" and event.code : "4625"
```

| Quan sát | Giá trị |
|---|---|
| Số sự kiện | 10 bản ghi `4625`, `event.action: logon-failed` |
| Thời gian | Từ 13:37:51 đến 13:38:15, tổng khoảng 24 giây, mỗi lần cách nhau khoảng 2,3 đến 3,3 giây |
| `user.name` | `nguoila` (tài khoản bị thử) |
| `winlog.event_data.LogonType` | `3` (đăng nhập qua mạng) |
| `source.ip` | `127.0.0.1` |

![Event 4625 do brute force](../images/logs/discover-bruteforce-4625.png)

*Hình 3: 10 sự kiện đăng nhập thất bại của tài khoản nguoila*

### 2. Tạo tài khoản bằng command prompt (T1136.001, bài 4)
Bài test tạo tài khoản `T1136.001_CMD` bằng `net user /add`. Chuỗi sự kiện ngày 11/12/2026:

| Giờ | Event | Nội dung |
|---|---|---|
| 13:58:21.084 | 4688 | `cmd.exe /c net user /add "T1136.001_CMD" "T1136.001_CMD!"` |
| 13:58:21.114 | 4688 | `net user /add "T1136.001_CMD" "T1136.001_CMD!"` |
| 13:58:21.135 | 4688 | `net1 user /add "T1136.001_CMD" "T1136.001_CMD!"` |
| 13:58:21.149 | 4720 | Tài khoản được tạo (`added-user-account`) |
| 13:58:21.163 | 4722 | Tài khoản được bật (`enabled-user-account`) |

Dọn dẹp lúc 14:06:08 cũng để lại ba bản ghi 4688 (`cmd.exe`, `net`, `net1`) với lệnh `net user /del`.

Trường quan trọng của Event 4720:

| Trường | Giá trị | Ý nghĩa |
|---|---|---|
| `user.name` | `khang` | Người thực hiện |
| `user.target.name` | `T1136.001_CMD` | Tài khoản mới được tạo |
| `winlog.event_data.UserAccountControl` | Account Disabled, Password Not Required, Normal Account | Trạng thái lúc vừa tạo |
| `related.user` | `khang`, `T1136.001_CMD` | Gom cả người tạo và tài khoản mới |
| `process.command_line` (ở 4688) | Dòng lệnh đầy đủ | Chứa cả mật khẩu của tài khoản mới |

![Event 4720 bài 4](../images/logs/discover-t1136-4720.png)

*Hình 4: Sự kiện tạo tài khoản T1136.001_CMD*

![Chi tiết Event 4720](../images/logs/discover-t1136-4720-detail.png)

*Hình 5: Chi tiết Event 4720, user.name là người tạo còn user.target.name là tài khoản mới*

![Dòng lệnh của bài 4](../images/logs/discover-t1136-4688-cmdline.png)

*Hình 6: Event 4688 ghi lại dòng lệnh khi tạo (13:58) và khi xóa (14:06) tài khoản*

### 3. Tạo tài khoản bằng PowerShell (T1136.001, bài 5)
Bài test chạy `New-LocalUser -Name "T1136.001_PowerShell" -NoPassword`. Chuỗi sự kiện:

| Giờ | Event | Nội dung |
|---|---|---|
| 14:48:00.735 | 4688 | `powershell.exe & {New-LocalUser -Name "T1136.001_PowerShell" -NoPassword}` |
| 14:48:01.065 | 4720 | Tài khoản được tạo |
| 14:48:01.068 | 4722 | Tài khoản được bật, chỉ 3 mili-giây sau khi tạo |

Event 4720 có `UserAccountControl` giống hệt bài 4 (Account Disabled, Password Not Required, Normal Account).

![Event 4688 bài 5](../images/logs/discover-t1136-bai5-4688.png)

*Hình 7: Event 4688 ghi lại lệnh New-LocalUser*

![Event 4720 bài 5](../images/logs/discover-t1136-bai5-4720.png)

*Hình 8: Sự kiện tạo tài khoản T1136.001_PowerShell*

Cả ba tài khoản test (`T1136.001_CMD`, `T1136.001_PowerShell`, `labtest`) đều có Event 4722 ngay sau 4720:

![Event 4722](../images/logs/discover-t1136-4722-enabled.png)

*Hình 9: Event 4722 cho cả ba tài khoản test*

**So sánh hai cách tạo tài khoản:**

| | Bài 4 (command prompt) | Bài 5 (PowerShell) |
|---|---|---|
| Event 4720 | Có | Có |
| Event 4722 | Có | Có |
| Số bản ghi 4688 | 3 (`cmd.exe`, `net`, `net1`) | 1 (`powershell.exe`) |
| Dòng lệnh | `net user /add <tên> <mật khẩu>` | `New-LocalUser -Name <tên> -NoPassword` |
| Mật khẩu hiện trong log | Có | Không có mật khẩu |
| `UserAccountControl` ở 4720 | Disabled, Password Not Required | Giống bài 4 |

### 4. Thêm user vào nhóm admin (T1098) và liệt kê tài khoản (T1087.001)
Chuỗi lệnh chạy lúc 18:32 với tài khoản `labtest`:

| Giờ | Event | Nội dung |
|---|---|---|
| 18:32:31.920 | 4688 | `net.exe user labtest LabTest#12345 /add` (kèm bản ghi `net1`) |
| 18:32:31.948 | 4720 | Tạo tài khoản `labtest` |
| 18:32:31.964 | 4732 | Thêm vào nhóm **Users** (`group.name: Users`) |
| 18:32:37.914 | 4688 | `net.exe localgroup administrators labtest /add` (kèm bản ghi `net1`) |
| 18:32:37.927 | 4732 | Thêm vào nhóm **Administrators** |
| 18:32:43.089 | 4688 | `net.exe user` (liệt kê tài khoản) |
| 18:32:49.118 | 4688 | `whoami.exe /all` |
| 18:32:54.732 | 4688 | `net.exe localgroup administrators labtest /delete` (kèm bản ghi `net1`) |
| 18:32:54.751 | 4733 | Gỡ khỏi nhóm Administrators |
| 18:33:01.627 | 4688 | `net.exe user labtest /delete` (kèm bản ghi `net1`) |
| 18:33:01.642 | 4733 | Gỡ khỏi nhóm Users |
| 18:33:01.643 | 4726 | Xóa tài khoản `labtest` (`deleted-user-account`) |

Quan sát riêng cho hai kỹ thuật:

- Event 4732 và 4733 chỉ có `group.name` (tên nhóm). **Tên tài khoản được thêm vào nhóm không xuất hiện,
  chỉ có SID.** `user.name` ở các sự kiện này là người thực hiện, còn `user.target.name` là dấu `-`.
- Kỹ thuật liệt kê (T1087.001) không sinh sự kiện nào ngoài 4688.

![Sự kiện tài khoản và nhóm](../images/logs/discover-t1098-account-group-events.png)

*Hình 10: Các sự kiện 4720, 4732, 4733, 4726 của tài khoản labtest*

![Dòng lệnh net và whoami](../images/logs/discover-t1098-t1087-cmdline.png)

*Hình 11: Dòng lệnh net user, net localgroup và whoami được ghi lại trong 4688*

### 5. Xóa Security log (T1070.001)
Thư viện atomics trong lab không có bài `T1070.001`, nên kỹ thuật chạy bằng lệnh Windows trực tiếp:

```powershell
wevtutil cl Security
```

| Giờ | Event | Nội dung |
|---|---|---|
| 18:49:06.197 | 4688 | `"C:\WINDOWS\system32\wevtutil.exe" cl Security` |
| 18:49:06.234 | 1102 | `audit-log-cleared`, `user.name: khang` |

Lệnh `wevtutil` chạy trực tiếp nên chỉ có một bản ghi 4688 (không qua `cmd.exe`).
Security log trên máy bị xóa nhưng cả hai bản ghi trên vẫn truy vấn được trong Elasticsearch,
vì agent đã gửi chúng trước khi log cục bộ bị xóa.

![Event 1102](../images/logs/discover-clear-log-1102.png)

*Hình 12: Event 1102 ghi lại việc xóa Security log*

![Dòng lệnh wevtutil](../images/logs/discover-clear-log-4688-wevtutil.png)

*Hình 13: Event 4688 ghi lại lệnh wevtutil cl Security*

## Trạng thái cảnh báo
Trong suốt quá trình mô phỏng, Security, Rules không có rule nào đang bật và Security, Alerts không có
cảnh báo nào (Hình 1 và 2). Elasticsearch đã nhận đủ log của sáu kỹ thuật, nhưng
**cả sáu kỹ thuật đều không bị phát hiện**. Đây là mốc "trước khi có rule" cho giai đoạn 4.

## Quan sát rút ra cho việc viết rule

1. **Sự kiện hệ quả bền hơn dòng lệnh.** Hai cách tạo tài khoản khác nhau đều để lại cặp 4720 và 4722
   giống nhau, trong khi dòng lệnh trong 4688 khác nhau (`net user /add` và `New-LocalUser`).
   Rule dựa trên dòng lệnh phải có nhiều mẫu, còn rule dựa trên 4720 bắt được cả hai cách.
2. **Một lệnh sinh nhiều bản ghi 4688.** Lệnh `net user` sinh ba bản ghi (`cmd.exe`, `net`, `net1`)
   hoặc hai bản ghi (`net`, `net1`) khi chạy trực tiếp. Rule dựa trên dòng lệnh có thể bắn nhiều
   cảnh báo cho một hành vi, cần chọn một tiến trình để bắt hoặc gộp cảnh báo.
3. **Phải lọc nhóm khi bắt T1098.** Mỗi tài khoản mới được tự động thêm vào nhóm `Users` và sinh
   Event 4732, nên chỉ lọc `event.code : "4732"` sẽ bắn cảnh báo ở mọi lần tạo tài khoản.
   Rule cần điều kiện `group.name : "Administrators"`. Tương tự với 4733.
4. **Event 4732 không có tên thành viên.** Chỉ có SID, nên muốn biết tài khoản nào được nâng quyền
   phải đối chiếu với dòng lệnh trong 4688 hoặc với SID.
5. **Cờ `Account Disabled` trong 4720 chỉ là trạng thái lúc vừa tạo.** Tài khoản được bật bằng
   Event 4722 chỉ vài mili-giây sau. Rule không nên coi cờ này là dấu hiệu vô hại.
   Cờ `Password Not Required` xuất hiện ở cả hai cách tạo tài khoản nên là một dấu hiệu bổ sung đáng cân nhắc.
6. **Ý nghĩa của `user.name` thay đổi theo loại sự kiện.** Ở 4625, `user.name` là tài khoản bị thử.
   Ở 4720, 4732 và 4726, `user.name` là người thực hiện còn `user.target.name` là đối tượng bị tác động.
   Trường `related.user` gom cả hai vai trò.
7. **Brute force trải ra theo thời gian.** 10 lần thử kéo dài khoảng 24 giây, nên ngưỡng quá ngắn
   (ví dụ 10 lần trong 10 giây) sẽ bỏ sót. Ngưỡng tính theo phút phù hợp hơn.
8. **Phải lọc theo dataset.** Có sự kiện mang mã 4625 nhưng không thuộc log Security
   (xem mục Vấn đề gặp phải), nên truy vấn và rule cần cả `data_stream.dataset : "system.security"`.
9. **Event 4688 rất nhiều nhiễu.** Truy vấn `event.code : "4688"` trả về 389 bản ghi trong 15 phút,
   phần lớn là tiến trình hệ thống (Edge, RuntimeBroker, tiến trình do tài khoản `WIN-VICTIM$` chạy).
   Rule dựa trên 4688 phải lọc theo dòng lệnh hoặc tiến trình cụ thể.
10. **Liệt kê tài khoản (T1087.001) chỉ phát hiện được qua dòng lệnh.** Các lệnh này cũng do quản trị
    viên hợp pháp chạy thường xuyên nên có nguy cơ báo nhầm cao, cần tinh chỉnh ở giai đoạn 5.
11. **Bật ghi dòng lệnh làm lộ mật khẩu.** Mật khẩu trong lệnh `net user ... /add` (`T1136.001_CMD!`,
    `LabTest#12345`) hiện nguyên văn trong log. Đây là mật khẩu thử, nhưng với dữ liệu thật thì đây là rủi ro.
12. **Dòng lệnh vẫn còn sau khi log cục bộ bị xóa.** Bản ghi 4688 của `wevtutil cl Security` và Event 1102
    vẫn truy vấn được trong Elasticsearch. Việc này nhờ agent gửi log liên tục, và không đảm bảo trong mọi tình huống
    (ví dụ kẻ tấn công dừng agent trước khi xóa log).

## Hạn chế
- Brute force chạy cục bộ nhắm vào `127.0.0.1` nên `source.ip` là `127.0.0.1` và `LogonType` là 3.
  Chưa mô phỏng tấn công từ máy khác trong mạng.
- Bài tạo tài khoản bằng PowerShell được chạy qua Atomic Red Team, công cụ mở một tiến trình
  `powershell.exe` riêng cho lệnh test. Chưa kiểm chứng việc gõ `New-LocalUser` trực tiếp vào một cửa sổ
  PowerShell đang mở có sinh bản ghi 4688 tương tự hay không.
- Policy của agent chưa thu nhật ký PowerShell Operational và Sysmon, nên nội dung lệnh PowerShell
  chỉ thấy được qua `process.command_line` của 4688.
- Windows Defender bị tắt trên máy nạn nhân, nên kết quả không phản ánh một máy có bảo vệ.
- Chỉ mô phỏng trên một máy Windows và một lần chạy cho mỗi kỹ thuật.

## Vấn đề gặp phải

### Defender chặn script cài Atomic Red Team
- **Hiện tượng:** Lệnh `IEX (IWR ...)` báo "This script contains malicious content and has been blocked by your antivirus software". Lệnh `Get-MpThreatDetection` ghi nhận hai phát hiện qua AMSI trên `powershell.exe`.
- **Nguyên nhân:** Defender kiểm tra nội dung script đang chạy trong bộ nhớ. Ngoại lệ theo thư mục `C:\AtomicRedTeam` không đủ để cho qua.
- **Cách xử lý:** Trên máy ảo cô lập có snapshot, tắt Real-time protection rồi cài lại.


### Thiếu module powershell-yaml và chính sách thực thi chặn script
- **Hiện tượng:** `Import-Module` báo module `powershell-yaml` chưa được nạp. Sau khi cài module, báo "running scripts is disabled on this system".
- **Nguyên nhân:** Bộ cài dừng giữa chừng nên module chưa có, và Execution Policy mặc định của Windows chặn file `.psm1`.
- **Cách xử lý:** Cài lại bằng `Install-Module powershell-yaml -Scope AllUsers`, rồi `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` (chỉ có hiệu lực trong cửa sổ hiện tại).

### Thư viện atomics thiếu bài T1070.001
- **Hiện tượng:** `Invoke-AtomicTest T1070.001` báo file `T1070.001.yaml` không tồn tại. Thư mục `T1070*` chỉ có `T1070`, `.003`, `.004`, `.005`, `.006`, `.008`.
- **Nguyên nhân:** Không phải do Defender (không có phát hiện nào nhắc tới thư mục này). Thư viện đã tải không chứa bài này.
- **Cách xử lý:** Chạy trực tiếp `wevtutil cl Security`, cho cùng hành vi và cùng bằng chứng trong log.

### Truy vấn 4625 lẫn một sự kiện không phải đăng nhập thất bại
- **Hiện tượng:** Tìm `event.code : "4625"` trả về 11 bản ghi thay vì 10. Bản ghi thừa có `event.action: None` và nội dung "The EventSystem sub system is suppressing duplicate event log entries...".
- **Nguyên nhân:** Sự kiện này mang mã 4625 nhưng không thuộc dataset `system.security`.
- **Cách xử lý:** Thêm điều kiện `data_stream.dataset : "system.security"`, khi đó còn đúng 10 bản ghi.

### Truy vấn 4688 trả về quá nhiều bản ghi
- **Hiện tượng:** Tìm `event.code : "4688"` trả về 389 bản ghi trong 15 phút.
- **Nguyên nhân:** Windows ghi 4688 cho mọi tiến trình được tạo, kể cả tiến trình hệ thống.
- **Cách xử lý:** Lọc theo `process.command_line` (ví dụ `*T1136.001_CMD*`), theo `user.name`, hoặc theo khoảng thời gian ngắn quanh lúc chạy lệnh.

## Bước tiếp theo
- Mô phỏng SSH brute force từ máy ngoài vào máy Linux (giai đoạn 3, phần Linux).
- Viết rule phát hiện cho từng kỹ thuật, bắt đầu từ các sự kiện hệ quả (4625, 4720, 4732, 1102) và bổ sung
  mẫu dòng lệnh khi cần (giai đoạn 4).