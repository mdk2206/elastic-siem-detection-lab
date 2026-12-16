# Báo cáo tổng kết: Elastic SIEM Detection Lab

**Tác giả:** Lab cá nhân | **Thời gian:** Tháng 12/2026 | **Repo:** [elastic-siem-detection-lab](../README.md)

## Tóm tắt

Project tự dựng một hệ thống SIEM hoàn chỉnh bằng Elastic Stack, mô phỏng 6 kỹ thuật tấn công
phổ biến (MITRE ATT&CK) trên môi trường Windows và Linux, sau đó viết, kiểm thử và tinh chỉnh
rule phát hiện cho từng kỹ thuật. Mục tiêu là trải nghiệm đầy đủ vòng lặp **Detection
Engineering**: quan sát dữ liệu thật, viết rule dựa trên dữ liệu đó, kiểm thử bằng cách tái
tạo đúng hành vi tấn công, và tinh chỉnh dựa trên kết quả thực tế — thay vì chỉ làm theo lý
thuyết.

## Những gì đã làm

| Giai đoạn | Nội dung |
|---|---|
| 1. Dựng SIEM | Elasticsearch, Kibana, Fleet Server trên Ubuntu Server |
| 2. Thu log | Elastic Agent trên Windows 10 Pro và Ubuntu Server, xác nhận log Security và auth.log về Kibana |
| 3. Mô phỏng tấn công | 6 kỹ thuật ATT&CK, chạy khi chưa có rule để ghi nhận baseline "trước" |
| 4. Viết và kiểm thử rule | 6 rule Sigma, chuyển đổi sang Kibana, kiểm thử bằng cách tái tấn công |
| 5. Tinh chỉnh | Thêm rule exception cho kỹ thuật dễ báo nhầm nhất, kiểm chứng hai chiều |

## Kết quả

**6/6 kỹ thuật được mô phỏng đều có rule phát hiện hoạt động**, chuyển từ "không có cảnh báo
nào" sang "cảnh báo chính xác, đúng mức độ nghiêm trọng":

| Kỹ thuật ATT&CK | Trước | Sau |
|---|---|---|
| T1110.001 — Brute force (Windows) | Không phát hiện | Alert Medium |
| T1136.001 — Tạo tài khoản local | Không phát hiện | Alert cho cả 2 cách tạo |
| T1098 — Thêm vào nhóm Administrators | Không phát hiện | Alert High, không báo nhầm nhóm Users |
| T1087.001 — Liệt kê tài khoản | Không phát hiện | Alert Low, đã tinh chỉnh giảm báo nhầm |
| T1070.001 — Xóa Security log | Không phát hiện | Alert High |
| T1110.001 — SSH brute force (Linux) | Không phát hiện | Alert Medium |

## Kỹ năng thể hiện qua project

- **Dựng hạ tầng SIEM** từ đầu: Elastic Stack, Fleet Server, quản lý agent qua policy.
- **Threat emulation** có kiểm soát bằng Atomic Red Team và các kỹ thuật thủ công, ánh xạ đúng
  MITRE ATT&CK.
- **Detection Engineering**: viết rule bằng Sigma, hiểu sự khác biệt giữa sự kiện hệ quả và
  dòng lệnh cụ thể, chọn trường dữ liệu đáng tin cậy dựa trên quan sát thật thay vì giả định.
- **Gỡ lỗi kỹ thuật thực tế**: xử lý nhiều loại lỗi khi chuyển đổi và import rule (mã hóa file,
  cấu trúc JSON không tương thích, field ánh xạ sai, UUID không hợp lệ), luôn xác minh bằng dữ
  liệu thật thay vì tin tưởng công cụ tự động.
- **Tinh chỉnh rule**: giảm báo nhầm bằng rule exception, kiểm chứng đầy đủ hai chiều (không bỏ
  sót, không loại trừ nhầm), và phát hiện giới hạn thực tế của việc tinh chỉnh dựa trên một
  trường dữ liệu đơn lẻ.
- **Tài liệu hóa minh bạch**: ghi lại đầy đủ lỗi gặp phải, nguyên nhân và cách xử lý cho từng
  bước, phản ánh đúng quy trình làm việc thực tế hơn là một bản trình diễn không có trở ngại.

## Ba phát hiện kỹ thuật đáng chú ý nhất

1. **Sự kiện hệ quả bền hơn dòng lệnh khi viết rule.** Hai cách tạo tài khoản khác nhau (dòng
   lệnh `net user` và cmdlet `New-LocalUser`) sinh ra dòng lệnh hoàn toàn khác nhau, nhưng cùng
   một cặp sự kiện hệ quả (Event 4720, 4722). Một rule dựa trên sự kiện hệ quả bắt được cả hai
   cách mà không cần viết riêng từng mẫu dòng lệnh.
2. **Cùng một mã sự kiện có thể mang ý nghĩa khác nhau tùy ngữ cảnh.** Event 4732 (thêm vào
   nhóm) xảy ra tự động ở mọi lần tạo tài khoản (nhóm Users) lẫn khi nâng quyền thủ công (nhóm
   Administrators). Rule phải thêm điều kiện phụ (`group.name`) để phân biệt đúng hành vi nguy
   hiểm, nếu không sẽ báo nhầm ở mọi lần tạo tài khoản.
3. **Dữ liệu ghi nhận danh tính có thể bị ảnh hưởng bởi ngữ cảnh thực thi.** Khi dùng `runas`
   để đổi tài khoản thực thi, Windows ghi `user.name` theo tài khoản máy thay vì tài khoản đích
   hay tài khoản gọi lệnh. Phát hiện này cho thấy rule dựa trên `user.name` đơn thuần có thể bị
   né tránh, và gợi ý hướng điều tra sâu hơn là chỉ xem đây là nhiễu cần loại trừ.

## Hạn chế và hướng phát triển tiếp theo

Project giới hạn trong một lab nhỏ (một máy Windows, một máy Linux), chưa có dữ liệu nền của
nhiều người dùng để đánh giá tỷ lệ báo nhầm một cách định lượng, và tắt Windows Defender trong
suốt quá trình kiểm thử. Hướng phát triển tiếp theo (project 02) sẽ bổ sung Sysmon và chuyển
sang Wazuh để nhắm vào các kỹ thuật sâu hơn: Credential Dumping, Persistence qua Registry hoặc
Scheduled Task, và phát hiện PowerShell qua Script Block Logging.

## Tài liệu chi tiết
- [README tổng quan](../README.md)
- [Kiến trúc lab](../docs/02-lab-setup.md) · [Thu log](../docs/03-log-onboarding.md)
- [Mô phỏng tấn công](../docs/04-attack-simulation.md)
- [Viết và kiểm thử rule](../docs/05-detection-engineering.md)
- [Tổng kết đầy đủ](../docs/06-results.md)
- [Bảng ánh xạ rule — MITRE ATT&CK](../detections/elastic/coverage-matrix.md)