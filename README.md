# Elastic SIEM Detection Lab

Dựng SIEM bằng Elastic Stack, mô phỏng tấn công trên máy Windows và Linux, rồi viết và kiểm thử
rule phát hiện trong môi trường lab riêng.

## Mục tiêu
- Dựng hệ thống SIEM hoàn chỉnh bằng Elastic Stack.
- Thu log từ máy Windows và Linux.
- Mô phỏng tấn công và viết rule phát hiện, gắn với MITRE ATT&CK.
- Tinh chỉnh rule để giảm cảnh báo sai.

## Kiến trúc lab

| Máy | Hệ điều hành | Vai trò | RAM |
|---|---|---|---|
| elastic-server | Ubuntu Server 24.04 LTS | Elasticsearch, Kibana, Fleet Server | 6 GB |
| win-victim | Windows 10 Pro | Máy nạn nhân chính, nơi chạy mô phỏng tấn công | 4 GB |
| linux-victim | Ubuntu Server 24.04 LTS | Máy nạn nhân phụ | 2 GB |

Các máy chạy trên VMware Workstation Pro, nối với nhau qua mạng Host-only.
Elastic Agent trên hai máy nạn nhân nhận cấu hình từ Fleet Server và gửi log về Elasticsearch.

![Ba agent ở trạng thái Healthy](images/logs/fleet-agents-healthy.png)

## Kết quả hiện tại

### Thu log
Log xác thực của cả hai máy đã về Kibana: Event 4625 (đăng nhập thất bại) trên Windows và các
bản ghi SSH thất bại từ `auth.log` trên Linux.

### Mô phỏng tấn công (khi chưa có rule)
Bảy kỹ thuật đã được mô phỏng trên cả hai máy nạn nhân và ghi lại. Tất cả đều để lại log trong
Elasticsearch nhưng **không có cảnh báo nào được sinh ra**, vì chưa bật rule phát hiện nào.

| Kỹ thuật | Mã ATT&CK | Máy | Sự kiện quan sát được | Cảnh báo |
|---|---|---|---|---|
| Brute force | T1110.001 | Windows | 4625 × 10 | Không |
| Tạo tài khoản (cmd và PowerShell) | T1136.001 | Windows | 4688, 4720, 4722 | Không |
| Thêm user vào nhóm admin | T1098 | Windows | 4688, 4732, 4733, 4726 | Không |
| Liệt kê tài khoản | T1087.001 | Windows | 4688 | Không |
| Xóa Security log | T1070.001 | Windows | 4688, 1102 | Không |
| SSH brute force | T1110.001 | Linux | `ssh_login`, `authentication_failure` | Không |

Điểm đáng chú ý rút ra từ dữ liệu thật:
- Hai cách tạo tài khoản khác nhau (`net user` và `New-LocalUser`) để lại cùng cặp Event 4720 và
  4722, nhưng dòng lệnh trong 4688 khác nhau, nên rule dựa trên dòng lệnh dễ bỏ sót.
- Mỗi tài khoản mới tự động được thêm vào nhóm `Users` và sinh Event 4732, nên rule phát hiện
  thêm vào nhóm admin phải lọc đúng nhóm `Administrators`.
- Trên Linux, `event.action` giống nhau (`ssh_login`) cho cả việc dò tài khoản lẫn dò mật khẩu;
  phải dựa vào nội dung log để phân biệt.
- Lệnh xóa Security log vẫn còn trong Elasticsearch dù log cục bộ đã bị xóa.

Báo cáo đầy đủ: [docs/04-attack-simulation.md](docs/04-attack-simulation.md).

## Tiến độ
- [x] Giai đoạn 1: Dựng Elastic Stack
- [x] Giai đoạn 2: Thu log từ Windows và Linux
- [x] Giai đoạn 3: Mô phỏng tấn công (Windows và Linux)
- [x] Giai đoạn 4: Viết và kiểm thử rule (6/6 kỹ thuật có rule hoạt động)
- [x] Giai đoạn 5: Tinh chỉnh và báo cáo

## Công cụ

| Công cụ | Vai trò | Trạng thái |
|---|---|---|
| VMware Workstation Pro | Chạy các máy ảo | Đang dùng |
| Elasticsearch, Kibana (9.x) | Lưu trữ, tìm kiếm và giao diện SIEM | Đang dùng |
| Fleet Server, Elastic Agent (9.6.0) | Thu log từ máy nạn nhân | Đang dùng |
| Atomic Red Team (Invoke-AtomicRedTeam) | Mô phỏng tấn công trên Windows | Đang dùng |
| Sigma | Viết rule độc lập nền tảng | Dự kiến |

## Cấu trúc repo

```
├── docs/                    Tài liệu từng giai đoạn
├── attack-simulations/      Danh sách và cách chạy các bài mô phỏng tấn công
├── images/                  Ảnh chụp màn hình dùng trong tài liệu
└── README.md
```

Các thư mục cho rule phát hiện và báo cáo tổng kết sẽ được bổ sung khi làm đến các giai đoạn tương ứng.

## Tài liệu chi tiết
- [Dựng Elastic Stack](docs/02-lab-setup.md)
- [Thu log từ máy Windows và Linux](docs/03-log-onboarding.md)
- [Mô phỏng tấn công trên Windows và Linux](docs/04-attack-simulation.md)
- [Viết và kiểm thử rule phát hiện](docs/05-detection-engineering.md)
- [Tổng kết project](docs/06-results.md)
- [Báo cáo tóm tắt](reports/project-report.md)
- [Bảng ánh xạ rule và MITRE ATT&CK](detections/elastic/coverage-matrix.md)

## Kết quả cuối cùng
Toàn bộ 6 kỹ thuật ATT&CK đã mô phỏng đều có rule phát hiện hoạt động, đã kiểm thử và tinh
chỉnh. Xem [báo cáo tóm tắt](reports/project-report.md) để biết chi tiết.

## Lưu ý
Toàn bộ thực hành diễn ra trong môi trường lab riêng, trên máy ảo do mình tự dựng.
Windows Defender Real-time protection được tắt trên máy ảo `win-victim` để chạy công cụ mô phỏng;
không làm điều này trên máy thật.