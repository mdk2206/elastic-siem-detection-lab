# Elastic SIEM Detection Lab

Dựng SIEM bằng Elastic Stack và thực hành viết, kiểm thử rule phát hiện tấn công
trên máy Windows và Linux trong môi trường lab riêng.

## Mục tiêu
- Dựng hệ thống SIEM hoàn chỉnh bằng Elastic Stack.
- Thu log từ máy Windows và Linux.
- Mô phỏng tấn công và viết rule phát hiện, gắn với MITRE ATT&CK.
- Tinh chỉnh rule để giảm cảnh báo sai.

## Công cụ sử dụng

| Công cụ | Vai trò |
|---|---|
| VMware Workstation Pro | Chạy các máy ảo
| Ubuntu Server 24.04 | Máy chủ Elastic |
| Elasticsearch, Kibana | Lưu trữ, tìm kiếm và giao diện SIEM |
| Elastic Agent, Fleet | Thu log từ máy nạn nhân |
| Atomic Red Team | Mô phỏng tấn công |
| Sigma | Viết rule độc lập nền tảng |

## Tiến độ
- [x] Giai đoạn 1: Dựng Elastic Stack
- [ ] Giai đoạn 2: Thu log từ Windows và Linux
  - [x] Windows: Fleet Server, Elastic Agent, log Security về Kibana
  - [ ] Linux
- [ ] Giai đoạn 3: Mô phỏng tấn công
- [ ] Giai đoạn 4: Viết và kiểm thử rule
- [ ] Giai đoạn 5: Tinh chỉnh và báo cáo

## Tài liệu chi tiết
- [Dựng Elastic Stack](docs/02-lab-setup.md)
- [Thu log từ máy Windows](docs/03-log-onboarding.md)
