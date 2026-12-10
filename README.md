# Elastic SIEM Detection Lab

Dựng SIEM bằng Elastic Stack và thực hành viết, kiểm thử rule phát hiện tấn công
trên máy Windows và Linux trong môi trường lab riêng.

## Mục tiêu
- Dựng hệ thống SIEM hoàn chỉnh bằng Elastic Stack.
- Thu log từ máy Windows và Linux.
- Mô phỏng tấn công và viết rule phát hiện, gắn với MITRE ATT&CK.
- Tinh chỉnh rule để giảm cảnh báo sai.

## Kiến trúc lab

| Máy | Hệ điều hành | Vai trò | RAM |
|---|---|---|---|
| elastic-server | Ubuntu Server 24.04 LTS | Elasticsearch, Kibana, Fleet Server | 6 GB |
| win-victim | Windows 10 Pro | Máy nạn nhân chính | 4 GB |
| linux-victim | Ubuntu Server 24.04 LTS | Máy nạn nhân phụ | 2 GB |

Các máy chạy trên VMware Workstation Pro, nối với nhau qua mạng Host-only.
Elastic Agent trên hai máy nạn nhân nhận cấu hình từ Fleet Server và gửi log về Elasticsearch.

## Kết quả hiện tại
Log xác thực của cả hai máy đã về Kibana: Event 4625 (đăng nhập thất bại) trên Windows
và các bản ghi SSH thất bại từ `auth.log` trên Linux.

![Ba agent ở trạng thái Healthy](images/logs/fleet-agents-healthy.png)

## Tiến độ
- [x] Giai đoạn 1: Dựng Elastic Stack
- [x] Giai đoạn 2: Thu log từ Windows và Linux
- [ ] Giai đoạn 3: Mô phỏng tấn công
- [ ] Giai đoạn 4: Viết và kiểm thử rule
- [ ] Giai đoạn 5: Tinh chỉnh và báo cáo

## Công cụ

| Công cụ | Vai trò | Trạng thái |
|---|---|---|
| VMware Workstation Pro | Chạy các máy ảo | Đang dùng |
| Elasticsearch, Kibana (9.x) | Lưu trữ, tìm kiếm và giao diện SIEM | Đang dùng |
| Fleet Server, Elastic Agent (9.6.0) | Thu log từ máy nạn nhân | Đang dùng |
| Atomic Red Team | Mô phỏng tấn công | Dự kiến |
| Sigma | Viết rule độc lập nền tảng | Dự kiến |

## Cấu trúc repo

```
├── docs/        Tài liệu từng giai đoạn
├── images/      Ảnh chụp màn hình dùng trong tài liệu
└── README.md
```

Các thư mục cho rule, mô phỏng tấn công và báo cáo sẽ được bổ sung khi làm đến các giai đoạn tương ứng.

## Tài liệu chi tiết
- [Dựng Elastic Stack](docs/02-lab-setup.md)
- [Thu log từ máy Windows và Linux](docs/03-log-onboarding.md)

## Lưu ý
Toàn bộ thực hành diễn ra trong môi trường lab riêng, trên máy ảo do mình tự dựng.