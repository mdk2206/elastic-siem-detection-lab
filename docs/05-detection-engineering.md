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

## Bảng so sánh trước và sau khi có rule

| Kỹ thuật | Trước (giai đoạn 3) | Sau (giai đoạn 4) |
|---|---|---|
| T1110.001 Windows brute force | Không có alert | Có alert, Medium, risk score 47 |

## Quan sát rút ra
1. **Công cụ chuyển đổi tự động (sigma-cli) không thể tin tưởng hoàn toàn.** Pipeline ánh xạ
   trường có thể dịch sai so với cấu trúc log thật của môi trường cụ thể, nên bước xác minh
   bằng Discover trước khi tin vào field group-by là bắt buộc.
2. **"Rule chạy thành công" không có nghĩa là "rule đúng".** Execution results báo Succeeded
   ngay cả khi field group-by sai hoàn toàn, vì về mặt kỹ thuật câu truy vấn vẫn chạy được,
   chỉ là không gom được nhóm nào thỏa điều kiện.
3. **Cửa sổ thời gian của rule và thời điểm chạy tấn công phải khớp nhau khi kiểm thử**, đặc
   biệt trong môi trường lab nơi muốn phản hồi nhanh bằng lịch quét ngắn.

## Bước tiếp theo
- Viết rule cho T1136.001 (tạo tài khoản local), dùng Event 4720 làm sự kiện nền, vì giai đoạn 3
  đã xác nhận cả hai cách tạo tài khoản (command prompt và PowerShell) đều sinh ra Event 4720.