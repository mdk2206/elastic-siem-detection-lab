# Bảng ánh xạ rule và MITRE ATT&CK

Theo dõi tiến độ viết rule cho từng kỹ thuật đã mô phỏng ở giai đoạn 3.

| Kỹ thuật | Mã ATT&CK | Rule trong Kibana | Loại rule | Trạng thái | Kiểm thử |
|---|---|---|---|---|---|
| Brute force (Windows) | T1110.001 | SIGMA - Windows Brute Force Logon Failures (correlation) | Threshold | Hoạt động | Alert bắn đúng, risk score 47 |
| Tạo tài khoản local | T1136.001 | SIGMA - Windows Local Account Created | Query | Hoạt động | Alert bắn cho cả 2 cách tạo (cmd và PowerShell), risk score 21 |
| Thêm vào nhóm admin | T1098 | SIGMA - Windows Account Added to Administrators Group | Query | Hoạt động | Alert chỉ bắn cho nhóm Administrators, không báo nhầm nhóm Users, risk score 73 |
| Liệt kê tài khoản | T1087.001 | SIGMA - Windows Account Discovery Commands | Query | Hoạt động | 3 alert đúng (whoami, net user, net1 user), không báo nhầm lệnh /add |
| Xóa Security log | T1070.001 | — | — | Chưa làm | — |
| SSH brute force (Linux) | T1110.001 | — | — | Chưa làm | — |

## Chi tiết rule đã hoàn thành

### SIGMA - Windows Brute Force Logon Failures
- **Index patterns:** `logs-*`, `winlogbeat-*`
- **Custom query:** `event.code: 4625`
- **Query language:** Lucene
- **Rule type:** Threshold
- **Threshold:** Results aggregated by `host.name` >= 6
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Credential Access (TA0006) → Brute Force (T1110) → Password Guessing (T1110.001)
- **Kết quả kiểm thử:** Chạy 10 lần `net use` sai mật khẩu trên `win-victim`, rule bắn 1 alert,
  `kibana.alert.threshold_result.count: 10`, `host.name: win-victim`, risk score 47.

### SIGMA - Windows Local Account Created
- **Index patterns:** `logs-*`, `winlogbeat-*` (cùng 7 mẫu mặc định khác do `siem_rule_ndjson` tự sinh)
- **Custom query:** `event.code:4720`
- **Query language:** Lucene
- **Rule type:** Query
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Persistence (TA0003) → Create Account (T1136) → Local Account (T1136.001)
- **Kết quả kiểm thử:** Chạy riêng hai bài tạo tài khoản (Atomic Red Team test 4 và 5), rule bắn
  2 alert riêng biệt, `user.target.name` đúng là `T1136.001_CMD` và `T1136.001_PowerShell`,
  risk score 21 cho cả hai. Xác nhận một rule dựa trên Event 4720 bắt được cả hai cách tạo
  tài khoản mà không cần viết riêng theo dòng lệnh.

### SIGMA - Windows Account Added to Administrators Group
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `event.code:4732 AND group.name:Administrators`
- **Query language:** Lucene
- **Rule type:** Query
- **Severity:** High, risk score 73
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Persistence (TA0003) → Account Manipulation (T1098)
- **Kết quả kiểm thử:** Chạy chuỗi lệnh tạo tài khoản rồi thêm vào nhóm Administrators. Discover
  ghi nhận 2 bản ghi Event 4732 (Administrators và Users tự động), nhưng rule chỉ bắn 1 alert,
  đúng cho lần thêm vào Administrators. Xác nhận điều kiện `group.name` lọc chính xác, tránh
  báo nhầm ở mọi lần tạo tài khoản mới.

### SIGMA - Windows Account Discovery Commands
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `(event.code:4688 AND process.name:whoami.exe) OR (event.code:4688 AND process.command_line:*\ user* AND process.command_line:*net* AND (process.command_line:(*\"\ user OR *\ user)))`
- **Query language:** Lucene
- **Rule type:** Query
- **Severity:** Low, risk score 21
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Discovery (TA0007) → Account Discovery (T1087) → Local Account (T1087.001)
- **Kết quả kiểm thử:**
  - Chạy `net user` và `whoami /all`: rule bắn đúng 3 alert (`whoami.exe`, `net1.exe` kết thúc
    bằng "user", `net.exe` kết thúc bằng "user").
  - Chạy `net user labtest2 "LabTest#99999" /add` rồi `/delete`: rule **không** bắn thêm alert
    nào, xác nhận điều kiện phân biệt được lệnh liệt kê (không tham số) với lệnh tạo tài khoản
    (có tham số) — chỉ rule T1136.001 (Local Account Created) bắn đúng cho hành vi tạo tài khoản.