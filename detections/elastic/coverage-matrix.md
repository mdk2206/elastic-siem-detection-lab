# Bảng ánh xạ rule và MITRE ATT&CK

Theo dõi tiến độ viết rule cho từng kỹ thuật đã mô phỏng ở giai đoạn 3. Toàn bộ 6 kỹ thuật đã có rule hoạt động.

| Kỹ thuật | Mã ATT&CK | Rule trong Kibana | Loại rule | Trạng thái | Kiểm thử |
|---|---|---|---|---|---|
| Brute force (Windows) | T1110.001 | SIGMA - Windows Brute Force Logon Failures (correlation) | Threshold | Hoạt động | Alert bắn đúng, Medium, risk score 47, threshold_result.count: 10 |
| Tạo tài khoản local | T1136.001 | SIGMA - Windows Local Account Created | Query | Hoạt động | Alert bắn cho cả 2 cách tạo (cmd và PowerShell), risk score 21 |
| Thêm vào nhóm admin | T1098 | SIGMA - Windows Account Added to Administrators Group | Query | Hoạt động | Chỉ bắn khi group.name là Administrators, không báo nhầm nhóm Users, High, risk score 73 |
| Liệt kê tài khoản | T1087.001 | SIGMA - Windows Account Discovery Commands | Query | Hoạt động, đã tinh chỉnh | 3 alert đúng (whoami, net user, net1 user), không báo nhầm lệnh tạo tài khoản có tham số |
| Xóa Security log | T1070.001 | SIGMA - Windows Security Log Cleared | Query | Hoạt động | Alert bắn đúng 1 lần, High, risk score 73, không gặp lỗi kỹ thuật nào |
| SSH brute force (Linux) | T1110.001 | SIGMA - Linux SSH Brute Force | Threshold (correlation) | Hoạt động | Alert bắn đúng, Medium, risk score 47, threshold_result.count: 8, group theo source.ip |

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
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `event.code:4720`
- **Query language:** Lucene
- **Rule type:** Query
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Persistence (TA0003) → Create Account (T1136) → Local Account (T1136.001)
- **Kết quả kiểm thử:** Chạy riêng hai bài tạo tài khoản (Atomic Red Team test 4 và 5), rule bắn
  2 alert riêng biệt, `user.target.name` đúng là `T1136.001_CMD` và `T1136.001_PowerShell`,
  risk score 21 cho cả hai.

### SIGMA - Windows Account Added to Administrators Group
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `event.code:4732 AND group.name:Administrators`
- **Query language:** Lucene
- **Rule type:** Query
- **Severity:** High, risk score 73
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Persistence (TA0003) → Account Manipulation (T1098)
- **Kết quả kiểm thử:** Discover ghi nhận 2 bản ghi Event 4732 (Administrators và Users tự động),
  nhưng rule chỉ bắn 1 alert, đúng cho lần thêm vào Administrators.

### SIGMA - Windows Account Discovery Commands
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `(event.code:4688 AND process.name:whoami.exe) OR (event.code:4688 AND process.command_line:*\ user* AND process.command_line:*net* AND (process.command_line:(*\"\ user OR *\ user)))`
- **Query language:** Lucene
- **Rule type:** Query
- **Severity:** Low, risk score 21
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Discovery (TA0007) → Account Discovery (T1087) → Local Account (T1087.001)
- **Kết quả kiểm thử:** 3 alert đúng (whoami.exe, net.exe, net1.exe), xác nhận không báo nhầm khi
  chạy `net user labtest2 ... /add`.

### SIGMA - Windows Security Log Cleared
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `event.code:1102`
- **Query language:** Lucene
- **Rule type:** Query
- **Severity:** High, risk score 73
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Defense Evasion (TA0005) → Indicator Removal (T1070) → Clear Windows Event Logs (T1070.001)
- **Kết quả kiểm thử:** Chạy `wevtutil cl Security`, rule bắn đúng 1 alert, `user.name: khang`,
  không gặp lỗi kỹ thuật nào trong suốt quá trình viết và import.

### SIGMA - Linux SSH Brute Force
- **Index patterns:** `apm-*-transaction*`, `auditbeat-*`, `endgame-*`, `filebeat-*`, `logs-*`, `packetbeat-*`, `traces-apm*`, `winlogbeat-*`, `-*elastic-cloud-logs-*`
- **Custom query:** `event.action:ssh_login AND event.outcome:failure`
- **Query language:** Lucene
- **Rule type:** Threshold
- **Threshold:** Results aggregated by `source.ip` >= 5
- **Schedule:** chạy mỗi 1 phút, look-back thêm 1 phút
- **MITRE ATT&CK:** Credential Access (TA0006) → Brute Force (T1110) → Password Guessing (T1110.001)
- **Kết quả kiểm thử:** Gõ tay nhiều lần sai mật khẩu SSH từ máy thật, rule bắn 1 alert, Medium,
  `source.ip: 192.168.44.1`, `kibana.alert.threshold_result.count: 8`. Chỉ lọc bản ghi
  `ssh_login` (từ sshd), loại bản ghi PAM `authentication_failure` vì không có `user.name`,
  tránh đếm thiếu dữ liệu nhóm.