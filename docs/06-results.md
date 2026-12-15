# Tổng kết project

## Mục tiêu ban đầu
Dựng một SIEM hoàn chỉnh bằng Elastic Stack, mô phỏng các kỹ thuật tấn công phổ biến trên
Windows và Linux, viết và kiểm thử rule phát hiện cho từng kỹ thuật, rồi tinh chỉnh để giảm
báo nhầm — mô phỏng đúng quy trình làm việc thực tế của một SOC Analyst / Detection Engineer.

## Kiến trúc lab

| Máy | Hệ điều hành | Vai trò | RAM |
|---|---|---|---|
| elastic-server | Ubuntu Server 24.04 LTS | Elasticsearch, Kibana, Fleet Server | 6 GB |
| win-victim | Windows 10 Pro | Máy nạn nhân chính | 4 GB |
| linux-victim | Ubuntu Server 24.04 LTS | Máy nạn nhân phụ | 2 GB |

Ba máy chạy trên VMware Workstation Pro, nối qua mạng Host-only. Elastic Agent 9.6.0 trên hai
máy nạn nhân gửi log về Elasticsearch qua Fleet Server. Chi tiết dựng lab tại
[docs/02-lab-setup.md](02-lab-setup.md) và [docs/03-log-onboarding.md](03-log-onboarding.md).

## Quy trình thực hiện

1. **Dựng SIEM** (giai đoạn 1 và 2): Elastic Stack, Fleet Server, Elastic Agent, xác nhận log
   Windows Security và Linux `auth.log` về Kibana.
2. **Mô phỏng tấn công khi chưa có rule** (giai đoạn 3): chạy 7 kỹ thuật (6 trên Windows, 1 trên
   Linux), ghi lại chính xác sự kiện nào Elastic quan sát được và trường dữ liệu nào đáng tin
   cậy. Toàn bộ 7 kỹ thuật không bị phát hiện ở bước này — mốc "trước".
3. **Viết và kiểm thử rule** (giai đoạn 4): chuyển hiểu biết từ bước 2 thành 6 rule Sigma,
   chuyển đổi sang định dạng Kibana, import, sửa lỗi, kiểm thử bằng cách chạy lại đúng kỹ thuật
   đã mô phỏng. Toàn bộ 6 rule hoạt động đúng — mốc "sau".
4. **Tinh chỉnh** (giai đoạn 5): thêm exception cho rule dễ báo nhầm nhất, phát hiện thêm một
   giới hạn thực tế trong quá trình tinh chỉnh.

## Kết quả: 6 kỹ thuật, 6 rule, toàn bộ hoạt động

| Kỹ thuật | Mã ATT&CK | Trước | Sau |
|---|---|---|---|
| Brute force (Windows) | T1110.001 | Không alert | Alert Medium, risk 47 |
| Tạo tài khoản local | T1136.001 | Không alert | Alert cho cả 2 cách tạo, risk 21 |
| Thêm vào nhóm admin | T1098 | Không alert | Alert High, risk 73, không báo nhầm nhóm Users |
| Liệt kê tài khoản | T1087.001 | Không alert | Alert Low, risk 21, đã tinh chỉnh bằng exception |
| Xóa Security log | T1070.001 | Không alert | Alert High, risk 73 |
| SSH brute force (Linux) | T1110.001 | Không alert | Alert Medium, risk 47, nhóm theo source.ip |

Chi tiết từng rule, cách viết, lỗi gặp phải và cách sửa: [docs/05-detection-engineering.md](05-detection-engineering.md).
Bảng cấu hình đầy đủ: [detections/elastic/coverage-matrix.md](../detections/elastic/coverage-matrix.md).

## Bài học kỹ thuật quan trọng nhất

1. **Sự kiện hệ quả (4720, 4722, 4732, 1102, ssh_login) đáng tin cậy hơn dòng lệnh cụ thể.**
   Hai cách tạo tài khoản khác nhau (`net user` và `New-LocalUser`) sinh cùng cặp Event 4720/4722
   nhưng khác dòng lệnh hoàn toàn; rule dựa trên sự kiện hệ quả bắt được cả hai mà không cần
   viết nhiều mẫu.
2. **Một hành động có thể sinh nhiều bản ghi log, với chất lượng dữ liệu khác nhau.** `net.exe`
   tự gọi `net1.exe`; một lần SSH thất bại sinh cả bản ghi `sshd` (có `user.name`) lẫn bản ghi
   `PAM` (không có). Rule phải chọn đúng loại bản ghi để đếm, tránh đếm trùng hoặc thiếu.
3. **Một sự kiện có thể xảy ra ở nhiều ngữ cảnh khác nhau.** Event 4732 vừa sinh ra tự động khi
   tạo tài khoản (thêm vào nhóm Users), vừa sinh ra khi nâng quyền thủ công (thêm vào
   Administrators). Rule phải thêm điều kiện phụ để phân biệt đúng ngữ cảnh nguy hiểm.
4. **Công cụ tự động không thể tin tưởng hoàn toàn.** Pipeline ánh xạ trường của `sigma-cli`
   từng dịch sai tên trường so với dữ liệu thật (`winlog.event_data.Computer` thay vì
   `host.name`), khiến rule "chạy thành công" nhưng không bao giờ bắn alert — một trạng thái
   khó phát hiện nếu không chủ động kiểm tra Execution results và đối chiếu với Discover.
5. **Tinh chỉnh rule cần kiểm chứng cả hai chiều.** Thêm exception loại trừ tài khoản `khang`
   cho rule T1087.001 được xác nhận bằng hai kiểm chứng: tài khoản đã loại trừ không còn bị báo,
   và tài khoản khác (qua `runas`) vẫn bị phát hiện. Quá trình này cũng lộ ra một giới hạn thực
   tế: khi dùng `runas` để đổi ngữ cảnh thực thi, Windows ghi `user.name` theo tài khoản máy
   thay vì tài khoản đích, cho thấy rule dựa trên `user.name` có thể bị né tránh bằng cách đổi
   ngữ cảnh tiến trình.

## Hạn chế của project

- Môi trường lab nhỏ: một máy Windows, một máy Linux, chủ yếu một tài khoản người dùng. Chưa
  có dữ liệu nền (baseline) của hoạt động bình thường trên nhiều người dùng để đánh giá tỷ lệ
  báo nhầm một cách định lượng.
- Windows Defender Real-time protection bị tắt trên `win-victim` trong suốt giai đoạn mô phỏng
  và kiểm thử rule, nên kết quả không phản ánh một máy có lớp bảo vệ endpoint hoạt động.
- Một số kỹ thuật chỉ được mô phỏng một lần hoặc vài lần, chưa đủ để đánh giá độ ổn định của
  ngưỡng threshold (ví dụ ngưỡng 5 hoặc 6 lần trong 1 phút) trên quy mô dữ liệu lớn hơn.
- Chưa thu thập log PowerShell Operational hoặc Sysmon, nên một số kỹ thuật (đặc biệt
  T1087.001) chỉ dựa được vào `process.command_line` của Event 4688, thiếu ngữ cảnh sâu hơn.
- Chỉ mô phỏng tấn công từ góc nhìn đã biết trước kỹ thuật (giả lập theo kịch bản Atomic Red
  Team hoặc lệnh thủ công), chưa có threat hunting chủ động để tìm kỹ thuật ngoài danh sách
  đã chọn.

## Hướng phát triển tiếp theo

- **Project 02**: dựng thêm Sysmon trên `win-victim` và chuyển sang Wazuh, nhắm vào các kỹ
  thuật sâu hơn mà log Windows mặc định không ghi lại được: Credential Dumping (T1003),
  Persistence qua Registry/Scheduled Task, và phát hiện PowerShell qua Script Block Logging.
- Thêm rule phát hiện cho các biến thể tấn công khác của cùng kỹ thuật, ví dụ brute force qua
  RDP thay vì SMB/SSH.
- Thử nghiệm với tập dữ liệu công khai (Security Datasets, Mordor) để kiểm thử rule trên quy mô
  dữ liệu đa dạng hơn lab cá nhân có thể tạo ra.
- Xây dựng dashboard tổng quan trong Kibana cho các alert đã tạo, phục vụ việc theo dõi nhanh.

## Kết luận
Project hoàn thành đầy đủ vòng lặp Detection Engineering: từ dựng hạ tầng thu log, mô phỏng
tấn công có kiểm soát, viết rule dựa trên dữ liệu thật quan sát được, kiểm thử bằng cách tái
hiện đúng hành vi tấn công, đến tinh chỉnh dựa trên kết quả thực tế. Toàn bộ quá trình gặp
lỗi, sửa lỗi và ghi lại minh bạch, phản ánh đúng công việc thường nhật của một Detection
Engineer hơn là một bản trình diễn suôn sẻ.