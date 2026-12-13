# Bảng ánh xạ rule và MITRE ATT&CK

Theo dõi tiến độ viết rule cho từng kỹ thuật đã mô phỏng ở giai đoạn 3.

| Kỹ thuật | Mã ATT&CK | Rule trong Kibana | Loại rule | Trạng thái | Kiểm thử |
|---|---|---|---|---|---|
| Brute force (Windows) | T1110.001 | SIGMA - Windows Brute Force Logon Failures (correlation) | Threshold | Hoạt động | Alert bắn đúng, risk score 47 |
| Tạo tài khoản local | T1136.001 | — | — | Chưa làm | — |
| Thêm vào nhóm admin | T1098 | — | — | Chưa làm | — |
| Liệt kê tài khoản | T1087.001 | — | — | Chưa làm | — |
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