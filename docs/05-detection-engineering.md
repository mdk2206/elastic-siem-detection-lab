# Viết và kiểm thử rule phát hiện

## Mục tiêu
Chuyển các quan sát ở giai đoạn 3 (mô phỏng tấn công khi chưa có rule) thành rule phát hiện
thật trong Kibana, kiểm thử bằng cách chạy lại đúng kỹ thuật tấn công, và ghi lại quá trình
gỡ lỗi khi rule chưa khớp dữ liệu thật.

## Công cụ
- **sigma-cli** (phiên bản 4.1.2) và **pySigma-backend-elasticsearch** để viết rule theo
  chuẩn Sigma rồi chuyển sang định dạng Kibana có thể import.
- Rule Sigma lưu trong [detections/sigma/](../detections/sigma/), file đã chuyển đổi lưu trong
  [detections/elastic/](../detections/elastic/).
- Bảng theo dõi tiến độ: [detections/elastic/coverage-matrix.md](../detections/elastic/coverage-matrix.md).

## Quy trình cho mỗi rule
1. Viết rule Sigma dựa trên dữ liệu thật đã quan sát ở giai đoạn 3.
2. Chuyển đổi bằng `sigma convert`, chọn pipeline phù hợp (ví dụ `ecs_windows`).
3. Import file NDJSON vào Kibana (Security, Rules, Import rule).
4. Kiểm tra và chỉnh lại cấu hình rule cho khớp dữ liệu thật trong Discover.
5. Bật rule, chạy lại đúng kỹ thuật tấn công từ `attack-simulations/atomic-tests.md`.
6. Xem Security, Alerts có bắn đúng không. Có thì chụp ảnh và ghi nhận; sai thì quay lại bước 4.

## Rule 1: Windows Brute Force Logon Failures (T1110.001)

### Viết rule Sigma
Dựa trên quan sát ở giai đoạn 3: 10 sự kiện `event.code: 4625` trong khoảng 24 giây.
Vì cú pháp đếm theo kiểu cũ (`condition: selection | count() by Computer > 5`) đã bị loại bỏ
khỏi chuẩn Sigma hiện tại, rule được viết theo **Sigma Correlations**: một rule định nghĩa sự
kiện cơ sở, một rule correlation đếm số lần xảy ra. Xem file đầy đủ tại
[detections/sigma/win-bruteforce-t1110.yml](../detections/sigma/win-bruteforce-t1110.yml).

### Chuyển đổi

```powershell
sigma convert -t lucene -f siem_rule_ndjson -p ecs_windows detections\sigma\win-bruteforce-t1110.yml -s
```

Pipeline `ecs_windows` (tìm bằng `sigma list pipelines lucene`) ánh xạ `EventID` sang `event.code`
và thêm điều kiện `winlog.channel:Security`.

### Import và các lỗi gặp phải khi triển khai

Quá trình từ lúc import đến khi rule bắn alert đúng gặp bốn lỗi liên tiếp, mỗi lỗi được chẩn
đoán và sửa trước khi chuyển sang lỗi kế tiếp.

#### Lỗi 1: File NDJSON có BOM, Kibana từ chối import
- **Hiện tượng:** "Unexpected token '', ...{"id": "1"}... is not valid JSON".
- **Nguyên nhân:** Windows PowerShell 5.1 tự chèn ký tự ẩn BOM vào đầu tệp khi lưu bằng
  `Out-File -Encoding utf8`, khiến trình đọc JSON của Kibana từ chối ngay ký tự đầu tiên.
- **Cách xử lý:** Xuất tệp theo chuẩn UTF-8 No-BOM bằng cách dùng trực tiếp cờ `-o` của
  `sigma convert`, hoặc ghi qua `[System.Text.UTF8Encoding]::new($false)`.

#### Lỗi 2: Cấu trúc correlation không tương thích với import rule của Kibana
- **Hiện tượng:** "query: Invalid input: expected string, received object".
- **Nguyên nhân:** Khi dịch rule correlation, `sigma convert` đặt `"type": "query"` và nhét cả
  cụm object `aggs` vào trường `"query"`, trong khi Kibana bắt buộc `"query"` phải là chuỗi
  văn bản thuần (string).
- **Cách xử lý:** Đổi `"type"` sang `"threshold"`, sửa `"query"` thành chuỗi thuần
  `"(winlog.channel:Security AND event.code:4625)"`, tách điều kiện đếm sang khối `"threshold"`
  riêng rồi lưu lại dạng UTF-8 No-BOM.

#### Lỗi 3: Rule chạy thành công nhưng luôn ra 0 alert
- **Hiện tượng:** Tab Execution results cho thấy rule chạy đều mỗi phút, trạng thái Succeeded,
  nhưng "Alerts created" luôn là 0.
- **Nguyên nhân:** Pipeline `ecs_windows` dịch trường `Computer` thành
  `winlog.event_data.Computer`. Tuy nhiên, log thực tế từ Elastic Agent trên Windows không có
  trường này, mà lưu tên máy ở `host.name`. Khi gom nhóm theo một trường không tồn tại, Kibana
  gom ra 0 nhóm nên bộ đếm không bao giờ đạt ngưỡng.
- **Cách xử lý:** Kiểm tra cấu trúc bản ghi thật trong Discover và đổi trường Group by trong
  mục Threshold sang `host.name`.

#### Lỗi 4: Thiếu nguồn index và câu truy vấn quá chặt
- **Hiện tượng:** Khi chỉ giữ `logs-*` trong Index patterns và giữ điều kiện lọc
  `winlog.channel:Security AND event.code:4625`, khung Rule preview báo "No results found".
- **Nguyên nhân:** Thiếu nguồn index và điều kiện kênh bị thừa so với cấu trúc log thực tế.
- **Cách xử lý:** Bổ sung `winlogbeat-*` vào Index patterns và rút gọn Custom query về đúng
  điều kiện khớp dữ liệu trong Discover là `event.code: 4625`.

#### Lỗi phụ: lệch cửa sổ thời gian quét (look-back window)
- **Hiện tượng:** Sau khi chỉnh lịch chạy về mỗi 1 phút (quét lùi 1 phút, tổng cửa sổ 2 phút),
  các lần chạy thử lệnh `net use` trước đó đã trôi qua quá 2 phút nên nằm ngoài phạm vi quét
  của rule.
- **Cách xử lý:** Giữ lịch quét `1m` (look-back `1m`) để phản hồi nhanh trong môi trường lab,
  sau đó chạy lại vòng lặp 10 lần đăng nhập sai ngay trước chu kỳ kế tiếp để log rơi trọn vào
  cửa sổ 2 phút.

### Cấu hình cuối cùng

| Mục | Giá trị |
|---|---|
| Index patterns | `logs-*`, `winlogbeat-*` |
| Custom query | `event.code: 4625` |
| Query language | Lucene |
| Rule type | Threshold |
| Threshold | Results aggregated by `host.name` >= 6 |
| Schedule | Chạy mỗi 1 phút, look-back thêm 1 phút |
| MITRE ATT&CK | Credential Access (TA0006) → Brute Force (T1110) → Password Guessing (T1110.001) |

### Kết quả kiểm thử

Chạy lại kỹ thuật ở `attack-simulations/atomic-tests.md`:

```powershell
Get-Date
1..10 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:nguoila "SaiMatKhau$_" 2>$null }
```

Sau khoảng 2 phút, Security, Alerts bắn một alert **Medium** (risk score 47), với
`host.name: win-victim`, `kibana.alert.threshold_result.count: 10`,
`kibana.alert.threshold_result.terms.value: win-victim`.

![Alert brute force đã bắn](../images/alerts/alert-bruteforce-fired.png)

*Hình 1: Security, Alerts hiện một alert Medium cho kỹ thuật brute force*

![Chi tiết alert brute force](../images/alerts/alert-bruteforce-detail.png)

*Hình 2: Chi tiết alert, threshold_result_count khớp đúng 10 lần thử đã chạy*

![Cấu hình rule hoàn chỉnh](../images/alerts/rule-bruteforce-config.png)

*Hình 3: Cấu hình cuối cùng của rule sau khi chỉnh sửa*

## Rule 2: Windows Local Account Created (T1136.001)

### Viết rule Sigma
Khác với rule 1, kỹ thuật này không cần đếm ngưỡng: chỉ một Event 4720 là đủ đáng báo. Giai
đoạn 3 đã xác nhận cả hai cách tạo tài khoản (command prompt qua `net user`, PowerShell qua
`New-LocalUser`) đều sinh Event 4720 với cấu trúc giống nhau, nên rule chỉ cần bắt đúng
`event.code: 4720` là bắt được cả hai. File đầy đủ tại
[detections/sigma/win-account-created-t1136.yml](../detections/sigma/win-account-created-t1136.yml).

Rule viết thẳng bằng tên trường ECS thật (`event.code`) thay vì tên trường Sigma chuẩn
(`EventID`), để tránh lặp lại lỗi pipeline dịch sai trường như ở rule 1.

### Chuyển đổi

```powershell
sigma convert -t lucene -f siem_rule_ndjson detections\sigma\win-account-created-t1136.yml -s --without-pipeline -o detections\elastic\win-account-created-t1136.ndjson
```

Dùng `--without-pipeline` vì rule đã viết thẳng theo tên trường ECS thật. Dùng cờ `-o` của
`sigma convert` để ghi file UTF-8 không BOM, thay vì gọi `Out-File` hay `.NET` trực tiếp
(xem lý do ở phần Vấn đề gặp phải).

### Lỗi gặp phải khi import

#### ID trong file Sigma không đúng chuẩn UUID v4
- **Hiện tượng:** Import báo "Failed to import 1 rule" với mã 400 (`id: Invalid UUID`).
- **Nguyên nhân:** Giá trị `id` trong tệp Sigma `.yml` được đặt thủ công nên sai quy chuẩn
  UUID RFC 4122 — ký tự đầu của nhóm thứ 3 phải là `4` và ký tự đầu nhóm thứ 4 phải là
  `8`, `9`, `a` hoặc `b`, trong khi giá trị tự gõ tay không tuân theo cấu trúc này.
- **Cách xử lý:** Sinh UUID hợp lệ bằng `[guid]::NewGuid()` trong PowerShell thay vì tự gõ
  tay, thay `id` trong file `.yml`, convert lại, rồi import lại.

#### Gọi .NET trực tiếp với đường dẫn tương đối bị lỗi
- **Hiện tượng:** `[System.IO.File]::WriteAllLines("detections\elastic\...")` báo
  "Could not find a part of the path 'C:\Users\PC\detections\elastic\...'".
- **Nguyên nhân:** Gọi thẳng phương thức `.NET` không dùng thư mục hiện tại của PowerShell
  làm gốc cho đường dẫn tương đối, khác với các cmdlet PowerShell thông thường.
- **Cách xử lý:** Dùng cờ `-o` sẵn có của `sigma convert` để ghi file, thay vì gọi `.NET`
  trực tiếp. Kiểm tra file không có BOM bằng
  `[System.IO.File]::ReadAllBytes(...)[0..2]`, ba byte đầu phải là `123 34 105` (ký tự `{"i`).

### Cấu hình cuối cùng

| Mục | Giá trị |
|---|---|
| Index patterns | `logs-*`, `winlogbeat-*` (cùng 7 mẫu mặc định khác do `siem_rule_ndjson` tự sinh) |
| Custom query | `event.code:4720` |
| Query language | Lucene |
| Rule type | Query |
| Schedule | Chạy mỗi 1 phút, look-back thêm 1 phút |
| MITRE ATT&CK | Persistence (TA0003) → Create Account (T1136) → Local Account (T1136.001) |

### Kết quả kiểm thử

Chạy lần lượt hai bài test từ `attack-simulations/atomic-tests.md`:

```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4
# chờ, kiểm tra, dọn dẹp, rồi:
Invoke-AtomicTest T1136.001 -TestNumbers 5
```

Rule bắn **2 alert riêng biệt**, mỗi alert ứng với một lần tạo tài khoản:

| Giờ | `user.target.name` | `user.name` | Risk score |
|---|---|---|---|
| 16:11:42.641 | `T1136.001_CMD` | `khang` | 21 |
| 16:13:42.633 | `T1136.001_PowerShell` | `khang` | 21 |

![Hai alert tạo tài khoản](../images/alerts/alert-t1136-fired.png)

*Hình 4: Security, Alerts hiện 2 alert riêng biệt cho hai cách tạo tài khoản*

![Chi tiết alert tạo tài khoản](../images/alerts/alert-t1136-detail.png)

*Hình 5: Chi tiết alert, user.target.name đúng là tài khoản mới được tạo*

Kết quả này xác nhận giả thuyết từ giai đoạn 3: rule dựa trên sự kiện hệ quả (Event 4720)
**tổng quát hơn** rule dựa trên dòng lệnh, vì bắt được cả hai cách tạo tài khoản mà không
cần viết riêng mẫu cho `net user` và `New-LocalUser`.

## Rule 3: Windows Account Added to Administrators Group (T1098)

### Viết rule Sigma
Giai đoạn 3 xác nhận mọi tài khoản mới đều tự động được thêm vào nhóm `Users`, cũng sinh
Event 4732 giống hệt việc thêm vào nhóm `Administrators`. Nếu chỉ lọc `event.code: 4732`,
rule sẽ báo nhầm ở mọi lần tạo tài khoản. Rule thêm điều kiện `group.name: Administrators` để
chỉ bắt đúng hành vi nâng quyền. File đầy đủ tại
[detections/sigma/win-admin-group-t1098.yml](../detections/sigma/win-admin-group-t1098.yml).

### Chuyển đổi

```powershell
sigma convert -t lucene -f siem_rule_ndjson detections\sigma\win-admin-group-t1098.yml -s --without-pipeline -o detections\elastic\win-admin-group-t1098.ndjson
```

Lần này không gặp lỗi khi convert hay import, nhờ rút kinh nghiệm từ hai rule trước: sinh UUID
bằng `[guid]::NewGuid()` ngay từ đầu, dùng cờ `-o` để ghi file UTF-8 không BOM.

### Xác minh trường trước khi viết rule
Trước khi viết, kiểm tra lại trong Discover bằng `event.code:4732` để xác nhận trường
`group.name` tồn tại và phân biệt được hai giá trị `Administrators` và `Users`. Việc xác minh
trước này giúp tránh lặp lại lỗi field sai tên như ở rule 1.

### Cấu hình cuối cùng

| Mục | Giá trị |
|---|---|
| Custom query | `event.code:4732 AND group.name:Administrators` |
| Query language | Lucene |
| Rule type | Query |
| Severity | High, risk score 73 |
| Schedule | Chạy mỗi 1 phút, look-back thêm 1 phút |
| MITRE ATT&CK | Persistence (TA0003) → Account Manipulation (T1098) |

### Kết quả kiểm thử: kiểm chứng khả năng tránh báo nhầm

Chạy lại chuỗi lệnh T1098/T1087.001 từ giai đoạn 3:

```powershell
net user labtest "LabTest#12345" /add
net localgroup administrators labtest /add
net user
whoami /all
net localgroup administrators labtest /delete
net user labtest /delete
```

Trong Discover, tìm `event.code:4732` cho ra **2 bản ghi**: một với `group.name: Administrators`
(23:07:47), một với `group.name: Users` (23:07:41, sinh tự động khi tạo tài khoản `labtest`).

![Hai bản ghi 4732 trong Discover](../images/logs/discover-4732-users-vs-admin.png)

*Hình 6: Event 4732 sinh ra ở cả hai trường hợp: tự động (Users) và thủ công (Administrators)*

Tuy nhiên, Security, Alerts chỉ bắn **1 alert**, đúng cho lần thêm vào `Administrators`:

![Alert thêm vào nhóm Administrators](../images/alerts/alert-t1098-fired.png)

*Hình 7: Chỉ một alert T1098 bắn ra, cùng lúc với alert T1136.001 của việc tạo tài khoản labtest*

![Chi tiết alert T1098](../images/alerts/alert-t1098-detail.png)

*Hình 8: group.name: Administrators xác nhận điều kiện lọc hoạt động đúng*

Kết quả này chứng minh điều kiện `group.name: Administrators` **lọc chính xác**: rule không
báo nhầm ở sự kiện tự động thêm vào nhóm `Users`, chỉ báo đúng hành vi nâng quyền thật sự.
Đây là ví dụ cụ thể về việc viết rule phải dựa trên quan sát dữ liệu thật từ giai đoạn 3, thay
vì chỉ lọc theo mã sự kiện.

## Rule 4: Windows Account Discovery Commands (T1087.001)

### Bối cảnh
Giai đoạn 3 xác nhận kỹ thuật này chỉ sinh Event 4688, không có sự kiện hệ quả riêng như các
rule trước, nên rule bắt buộc dựa vào tiến trình và dòng lệnh. Đây cũng là kỹ thuật có nguy cơ
báo nhầm cao nhất, vì quản trị viên hợp pháp cũng chạy `net user` và `whoami /all` thường xuyên.

### Viết rule Sigma
File đầy đủ tại
[detections/sigma/win-account-discovery-t1087.yml](../detections/sigma/win-account-discovery-t1087.yml).
Rule gồm hai nhánh gộp bằng `or`:
- `selection_whoami`: `event.code: 4688` và `process.name: whoami.exe`.
- `selection_netuser`: `event.code: 4688` kèm điều kiện trên `process.command_line` để chỉ bắt
  `net user` hoặc `net1 user` **không có tham số**, loại trừ trường hợp có `/add`, `/delete`
  hay tên tài khoản phía sau.

### Lỗi gặp phải khi xác minh dữ liệu

#### Truy vấn dò cụm từ không khớp vì dấu ngoặc kép trong dòng lệnh
- **Hiện tượng:** Truy vấn `process.command_line : "whoami /all"` trong Discover trả về
  "No results match your search criteria", dù chắc chắn đã chạy lệnh này nhiều lần ở giai đoạn 3.
- **Nguyên nhân:** Giá trị thật của trường là `"C:\WINDOWS\system32\whoami.exe" /all` — có dấu
  ngoặc kép bao quanh đường dẫn đầy đủ. Cụm từ chính xác `"whoami /all"` không khớp với chuỗi
  này. Bỏ hẳn điều kiện command_line và lọc theo `process.name : "whoami.exe"` (trường keyword)
  mới ra kết quả.
- **Cách xử lý:** Với lệnh có đường dẫn đầy đủ cố định (whoami.exe), lọc theo `process.name` là
  cách đáng tin cậy hơn thay vì dò chuỗi trong `process.command_line`.

### Cấu hình cuối cùng

| Mục | Giá trị |
|---|---|
| Custom query | `(event.code:4688 AND process.name:whoami.exe) OR (event.code:4688 AND process.command_line:*\ user* AND process.command_line:*net* AND (process.command_line:(*\"\ user OR *\ user)))` |
| Query language | Lucene |
| Rule type | Query |
| Severity | Low, risk score 21 |
| Schedule | Chạy mỗi 1 phút, look-back thêm 1 phút |
| MITRE ATT&CK | Discovery (TA0007) → Account Discovery (T1087) → Local Account (T1087.001) |

### Kết quả kiểm thử

**Bước 1 — chạy lệnh liệt kê:**

```powershell
net user
whoami /all
```

Rule bắn đúng **3 alert**: `whoami.exe` (parent `powershell.exe`), `net1.exe` (parent `net.exe`,
do `net.exe` tự động gọi `net1.exe` bên dưới), và `net.exe` (parent `powershell.exe`).

![Bốn alert, ba từ rule T1087.001](../images/alerts/alert-t1087-fired.png)

*Hình 9: Ba alert liệt kê tài khoản cộng với một alert có sẵn từ rule T1136.001*

![Chi tiết alert whoami](../images/alerts/alert-t1087-detail.png)

*Hình 10: process.command_line xác nhận "C:\WINDOWS\system32\whoami.exe" /all*

**Bước 2 — kiểm chứng không báo nhầm lệnh tạo tài khoản:**

```powershell
Get-Date
net user labtest2 "LabTest#99999" /add
net user labtest2 /delete
```

Kết quả: chỉ xuất hiện thêm **1 alert mới** từ rule **"SIGMA - Windows Local Account Created"**
(rule T1136.001, đúng vai trò của nó vì đây là Event 4720). **Không có alert nào mới từ rule
T1087.001.** Điều này xác nhận điều kiện lọc "không có tham số" hoạt động đúng: lệnh `net user`
đơn thuần bị bắt, còn `net user labtest2 ... /add` thì không.

![Cấu hình rule hoàn chỉnh](../images/alerts/rule-t1087-config.png)

*Hình 11: Cấu hình cuối cùng của rule T1087.001*

### Quan sát
Rule này minh họa rõ sự đánh đổi giữa độ nhạy và false positive đã dự đoán từ giai đoạn 3: để
phân biệt được `net user` (liệt kê) với `net user ... /add` (tạo tài khoản), rule phải viết
điều kiện dựa trên **cấu trúc câu lệnh** chứ không chỉ mã sự kiện. Mức độ báo nhầm với hoạt động
quản trị hợp pháp (admin tự kiểm tra tài khoản của mình) vẫn còn cao và cần tinh chỉnh thêm ở
giai đoạn 5, ví dụ loại trừ theo `user.name` của các tài khoản quản trị đã biết.

## Rule 5: Windows Security Log Cleared (T1070.001)

### Bối cảnh
Đây là rule cuối cùng của nhóm Windows. Dựa trên Event 1102, sự kiện được Windows ghi lại bất
kể công cụ nào được dùng để xóa log (wevtutil, PowerShell, hay cách khác), nên ổn định hơn so
với việc bắt theo dòng lệnh cụ thể (`wevtutil`). File đầy đủ tại
[detections/sigma/win-clearlog-t1070.yml](../detections/sigma/win-clearlog-t1070.yml).

### Viết rule Sigma và chuyển đổi
Rule chỉ cần một điều kiện duy nhất:

```yaml
detection:
  selection:
    event.code: 1102
  condition: selection
```

```powershell
sigma convert -t lucene -f siem_rule_ndjson detections\sigma\win-clearlog-t1070.yml -s --without-pipeline -o detections\elastic\win-clearlog-t1070.ndjson
```

Rule import và chạy đúng ngay từ lần đầu, không gặp lỗi nào. Khác với bốn rule trước (lỗi BOM,
UUID sai chuẩn, field group-by sai, truy vấn khớp sai cụm từ), rule này đơn giản và không cần
đếm ngưỡng hay lọc theo trường phụ, nên không có bề mặt để phát sinh lỗi tương tự.

### Cấu hình cuối cùng

| Mục | Giá trị |
|---|---|
| Custom query | `event.code:1102` |
| Query language | Lucene |
| Rule type | Query |
| Severity | High, risk score 73 |
| Schedule | Chạy mỗi 1 phút, look-back thêm 1 phút |
| MITRE ATT&CK | Defense Evasion (TA0005) → Indicator Removal (T1070) → Clear Windows Event Logs (T1070.001) |

### Kết quả kiểm thử

```powershell
Get-Date
wevtutil cl Security
```

Sau khoảng 1 phút, rule bắn đúng **1 alert**, High, risk score 73, `host.name: win-victim`,
`user.name: khang`.

![Alert xóa log đã bắn](../images/alerts/alert-t1070-fired.png)

*Hình 12: Security, Alerts hiện một alert High cho việc xóa Security log*

![Chi tiết alert xóa log](../images/alerts/alert-t1070-detail.png)

*Hình 13: Chi tiết alert, user.name xác nhận người thực hiện hành vi*

![Cấu hình rule hoàn chỉnh](../images/alerts/rule-t1070-config.png)

*Hình 14: Cấu hình cuối cùng của rule T1070.001*

### Quan sát
Rule dựa trên sự kiện hệ quả đơn giản (chỉ một điều kiện, không cần group-by hay dò chuỗi dòng
lệnh) là rule **ít rủi ro lỗi nhất** trong cả năm rule đã viết cho Windows. Điều này củng cố bài
học xuyên suốt giai đoạn 4: ưu tiên sự kiện hệ quả ổn định hơn là dựa vào dòng lệnh hay trường
phụ dễ sai lệch giữa các cách thực hiện khác nhau.

Đến đây, cả năm kỹ thuật Windows mô phỏng ở giai đoạn 3 đều đã có rule phát hiện hoạt động.


## Rule 6: Linux SSH Brute Force (T1110.001)

### Bối cảnh
Rule cuối cùng của giai đoạn 4, và là rule duy nhất cho Linux. Cách tiếp cận khác hẳn các rule
Windows: không có `event.code`, phải dùng cặp `event.action`/`event.outcome`. Giai đoạn 3 xác
nhận cả hai kiểu tấn công (dò tài khoản không tồn tại và dò mật khẩu tài khoản thật) đều có
`event.action: ssh_login` và `source.ip` ổn định, nên một rule nhóm theo `source.ip` bắt được
cả hai mà không cần phân biệt theo tài khoản. File đầy đủ tại
[detections/sigma/linux-sshbruteforce-t1110.yml](../detections/sigma/linux-sshbruteforce-t1110.yml).

Rule chỉ lọc bản ghi `event.action: ssh_login` (từ sshd), loại bỏ bản ghi
`authentication_failure` (từ PAM) vì giai đoạn 3 đã xác nhận bản ghi đó không có `user.name`,
tránh dữ liệu nhóm bị thiếu hoặc đếm sai.

### Lỗi gặp phải khi import (lặp lại và sửa đúng lỗi của rule 1)

#### Cấu trúc correlation không tương thích với import rule của Kibana
- **Hiện tượng:** Import báo lỗi 400 — `query: Invalid input: expected string, received object`.
- **Nguyên nhân:** `sigma convert` xuất rule đếm ngưỡng dưới dạng `"type": "query"` và gói cả
  điều kiện lọc lẫn bộ đếm (`bool`, `aggs`) vào một object JSON bên trong trường `"query"`,
  trong khi Kibana yêu cầu `"query"` phải là chuỗi ký tự thuần túy.
- **Cách xử lý:** Chỉnh sửa tệp `.ndjson` theo đúng định dạng Threshold rule của Kibana, lưu ở
  chuẩn UTF-8 không BOM, rồi import lại:
  1. Đổi `"type": "query"` thành `"type": "threshold"`.
  2. Thay object trong `"query"` bằng chuỗi Lucene thuần:
     `"event.action:ssh_login AND event.outcome:failure"`.
  3. Thêm khối đếm ngưỡng riêng: `"threshold": {"field": ["source.ip"], "value": 5}`.

Đây là lỗi giống hệt lỗi gặp phải ở Rule 1 (Windows Brute Force). Việc nhận ra và sửa đúng ngay
không cần dò lại từ đầu cho thấy giá trị của việc ghi lại quy trình xử lý lỗi chi tiết ở các
rule trước.

### Cấu hình cuối cùng

| Mục | Giá trị |
|---|---|
| Custom query | `event.action:ssh_login AND event.outcome:failure` |
| Query language | Lucene |
| Rule type | Threshold |
| Threshold | Results aggregated by `source.ip` >= 5 |
| Schedule | Chạy mỗi 1 phút, look-back thêm 1 phút |
| Severity | Medium, risk score 47 |
| MITRE ATT&CK | Credential Access (TA0006) → Brute Force (T1110) → Password Guessing (T1110.001) |

### Kết quả kiểm thử

Gõ tay nhiều lần sai mật khẩu SSH từ máy thật tới `linux-victim`, theo cách đã dùng ở giai đoạn 3
(OpenSSH Client trên Windows không nhận mật khẩu qua pipe, phải gõ tay):

```powershell
ssh nguoila@192.168.44.130
```

Sau khoảng 1 đến 2 phút, rule bắn **1 alert**, Medium, risk score 47,
`kibana.alert.threshold_result.count: 8`, `source.ip: 192.168.44.1`.

![Alert SSH brute force đã bắn](../images/alerts/alert-sshbruteforce-fired.png)

*Hình 15: Security, Alerts hiện một alert Medium cho SSH brute force*

![Chi tiết alert SSH brute force](../images/alerts/alert-sshbruteforce-detail.png)

*Hình 16: threshold_result.count: 8, source.ip khớp đúng máy thật dùng để mô phỏng*

![Cấu hình rule hoàn chỉnh](../images/alerts/rule-sshbruteforce-config.png)

*Hình 17: Cấu hình cuối cùng, nhóm theo source.ip, ngưỡng >= 5*

### Quan sát
Vì rule nhóm theo `source.ip` thay vì `user.name`, nó phát hiện "có một nguồn đang brute force",
không phân biệt tấn công nhắm vào tài khoản cụ thể nào. Đây là lựa chọn phù hợp cho trường hợp
dò nhiều tài khoản khác nhau từ cùng một nguồn — kiểu tấn công brute force thực tế phổ biến hơn
là chỉ dò một tài khoản duy nhất.

## Kết luận chung cho giai đoạn 4

Toàn bộ 6 kỹ thuật mô phỏng ở giai đoạn 3 đều đã có rule phát hiện hoạt động đúng trong Kibana.
Quá trình viết 6 rule này rút ra một số nguyên tắc chung, áp dụng được cho mọi rule viết sau này:

1. **Luôn xác minh field thật trong Discover trước khi viết rule**, không tin tưởng hoàn toàn
   vào pipeline tự động của công cụ chuyển đổi. Rule 1 (brute force Windows) từng mất nhiều
   vòng sửa lỗi vì tin vào field do pipeline `ecs_windows` tạo ra (`winlog.event_data.Computer`)
   trong khi dữ liệu thật dùng `host.name`.
2. **Ưu tiên sự kiện hệ quả (4720, 4722, 4732, 1102, ssh_login) hơn là dòng lệnh cụ thể**, vì
   cùng một hành vi có thể thực hiện bằng nhiều cách khác nhau (net user vs New-LocalUser) nhưng
   đều sinh ra cùng một sự kiện hệ quả. Rule dựa trên dòng lệnh chỉ nên dùng khi không có lựa
   chọn nào khác (như T1087.001, kỹ thuật chỉ sinh Event 4688).
3. **Một hành động có thể sinh nhiều bản ghi log** (net.exe gọi net1.exe; sshd và PAM cùng ghi
   một lần thất bại), nên rule phải chọn đúng loại bản ghi để đếm, tránh đếm trùng hoặc đếm
   thiếu do một số bản ghi không có đủ trường cần thiết.
4. **Một sự kiện có thể xảy ra ở nhiều ngữ cảnh khác nhau** (Event 4732 vừa tự động khi tạo tài
   khoản, vừa thủ công khi nâng quyền), nên rule phải thêm điều kiện phụ để phân biệt đúng ngữ
   cảnh nguy hiểm, không chỉ dựa vào mã sự kiện.
5. **Sinh UUID bằng công cụ (`[guid]::NewGuid()`), không tự gõ tay**, để tránh sai chuẩn
   RFC 4122 khiến Kibana từ chối import.
6. **Rule Correlation (Threshold) do `sigma-cli` xuất ra cần sửa tay** trước khi import, vì
   công cụ gói cả điều kiện đếm vào trường `"query"` dạng object, không tương thích với định
   dạng Kibana yêu cầu (`"query"` phải là string, điều kiện đếm nằm trong khối `"threshold"`
   riêng). Lỗi này lặp lại giống hệt ở cả hai rule dùng Correlation (Rule 1 và Rule 6).
7. **"Rule chạy thành công" không đồng nghĩa "rule đúng".** Execution results báo Succeeded
   ngay cả khi field group-by sai hoàn toàn và không bao giờ bắn alert nào.

### Bảng so sánh trước và sau khi có rule (đầy đủ)

| Kỹ thuật | Trước (giai đoạn 3) | Sau (giai đoạn 4) |
|---|---|---|
| T1110.001 Windows brute force | Không có alert | Có alert, Medium, risk score 47 |
| T1136.001 Tạo tài khoản (cmd và PowerShell) | Không có alert | Có alert cho cả 2 cách, risk score 21 |
| T1098 Thêm vào nhóm Administrators | Không có alert | Có alert, High, risk score 73, không báo nhầm nhóm Users |
| T1087.001 Liệt kê tài khoản | Không có alert | Có alert cho whoami/net user, không báo nhầm lệnh tạo tài khoản |
| T1070.001 Xóa Security log | Không có alert | Có alert, High, risk score 73 |
| T1110.001 SSH brute force (Linux) | Không có alert | Có alert, Medium, risk score 47 |

## Tinh chỉnh rule: giảm báo nhầm cho T1087.001 (giai đoạn 5)

### Mục tiêu
Rule "SIGMA - Windows Account Discovery Commands" có nguy cơ báo nhầm cao nhất trong 6 rule,
vì quản trị viên hợp pháp (`khang`, tài khoản duy nhất trong lab) cũng chạy `whoami /all` và
`net user` thường xuyên. Mục tiêu là loại trừ hành vi quen thuộc của tài khoản đã xác minh,
trong khi vẫn giữ khả năng phát hiện nếu tài khoản khác chạy các lệnh này.

### Cách thực hiện
Dùng tính năng **Rule exceptions** có sẵn trong Kibana, không cần sửa lại Sigma rule:

1. Mở rule, tab **Rule exceptions**, bấm **Add rule exception**.
2. Điều kiện: `user.name IS khang`.
3. Tên: "Loại trừ tài khoản quản trị viên đã xác minh".

![Rule exception đã tạo](../images/alerts/rule-t1087-exception.png)

*Hình 18: Exception user.name IS khang, áp dụng cho 1 rule*

### Kiểm chứng 1: tài khoản đã loại trừ không còn bị báo
Chạy trực tiếp lệnh liệt kê bằng chính tài khoản `khang`, không qua trung gian:

```powershell
Get-Date
whoami /all
```

Sau 2 phút, Security → Alerts không có alert mới nào từ rule T1087.001, dù Event 4688 của lần
chạy này vẫn về Kibana bình thường. Exception loại trừ đúng tài khoản đã khai báo.

### Kiểm chứng 2: tài khoản khác vẫn bị phát hiện
Để xác nhận exception không làm rule mất khả năng phát hiện hoàn toàn, tạo tài khoản thử và
chạy lệnh liệt kê dưới quyền tài khoản đó bằng `runas`:

```powershell
net user tester1 "Tester#123" /add
net localgroup "Remote Desktop Users" tester1 /add
runas /user:tester1 "whoami /all"
```

Rule vẫn bắn alert cho lần thực thi này, với một điểm đáng chú ý: `user.name` trong log không
phải `tester1` mà là `WIN-VICTIM$` (tài khoản máy).

![Alert từ lệnh chạy qua runas](../images/alerts/alert-t1087-after-tuning.png)

*Hình 19: Alert bắn ra khi chạy whoami /all qua runas dưới quyền tester1, user.name ghi nhận là WIN-VICTIM$*

**Phân tích:** khi dùng `runas` để thực thi lệnh dưới một tài khoản khác, Windows ghi Event 4688
với `user.name` phản ánh ngữ cảnh tiến trình cha theo token hệ thống, không phải tài khoản đích
(`tester1`) hay tài khoản gọi lệnh (`khang`). Vì giá trị này khác điều kiện exception, rule vẫn
báo đúng — xác nhận exception chỉ loại trừ chính xác những gì đã khai báo, không ảnh hưởng tới
các ngữ cảnh khác.

(Dọn dẹp: `net user tester1 /delete`.)

### Bảng tổng hợp kết quả tinh chỉnh

| Tình huống | user.name trong log | Kết quả |
|---|---|---|
| `khang` chạy trực tiếp `whoami /all` | `khang` | Không bắn alert (đã loại trừ) |
| `tester1` chạy `whoami /all` qua `runas` | `WIN-VICTIM$` | Vẫn bắn alert (chưa được loại trừ) |

### Quan sát
Hai kiểm chứng xác nhận exception hoạt động chính xác theo thiết kế: loại trừ đúng tài khoản
đã khai báo, không làm giảm khả năng phát hiện ở các ngữ cảnh khác. Đồng thời, kiểm chứng 2 hé
lộ một giới hạn thực tế đáng ghi nhận: **trường `user.name` trong log không phải lúc nào cũng
phản ánh đúng tài khoản thực hiện thao tác**, đặc biệt khi có cơ chế đổi ngữ cảnh tiến trình
như `runas`. Một kẻ tấn công hiểu điều này có thể cố tình dùng `runas` hoặc cơ chế tương tự để
khiến log ghi nhận dưới tài khoản máy thay vì tài khoản thật, làm giảm hiệu quả của các rule
dựa trên `user.name`.

Hướng tinh chỉnh toàn diện hơn cho một hệ thống thực tế, vượt ra ngoài phạm vi của lab:
- Kết hợp thêm điều kiện về `process.parent.name` để nhận diện chính xác hơn ngữ cảnh thực thi.
- Dùng danh sách cho phép (allowlist) ở mức rule thay vì exception đơn lẻ, nếu có nhiều tài
  khoản quản trị cần loại trừ.
- Giám sát riêng các lần chạy dưới tài khoản máy (`$`) hoặc qua `runas`, vì đây có thể là dấu
  hiệu của kỹ thuật né tránh phát hiện theo tài khoản người dùng, đáng điều tra thêm thay vì
  chỉ xem là nhiễu cần loại trừ.

## Bước tiếp theo
Tổng kết toàn bộ project trong [docs/06-results.md](06-results.md).