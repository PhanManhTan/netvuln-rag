# Kế hoạch triển khai AWS và thực nghiệm

Hạ tầng dùng một lab gồm 6 EC2. Giá trị phần mềm và phiên bản thay đổi theo
lượt thử, giữ nguyên device ID, IP và vai trò. Build 16 bản và pilot OpenSSH
trước đây được lưu trong [audit](../infra/aws/audit/IMPLEMENTATION.md) và
[pilot](../infra/aws/audit/PILOT.md). Lab mới vẫn cần xác minh trên AWS.

## 1. Phạm vi thực nghiệm

- Triển khai một MGMT và năm thiết bị thực hiện vai trò Router, Web, DNS, VPN Server
  và Client. MGMT cài, cấu hình và thu facts qua Ansible/SSH.
- Chạy lần lượt các phiên bản cần so sánh trên đúng host. Mỗi lượt lưu manifest
  phần mềm, phiên bản và snapshot quan sát được. Giữ trạng thái ổn định trong khi
  chạy benchmark của lượt đó.
- Knowledge base thu CVE/advisory của tám sản phẩm trong proposal, gồm các bản
  chạy trong từng lượt thử. Đáp án chuẩn gắn với host và phiên bản quan sát thực tế.

## 2. Vai trò mạng và bản cài

Ma trận ở [experiment.json](../infra/aws/experiment.json) khai báo cấu hình mặc định.
Có thể đổi nginx/Apache/HAProxy trên WEB, BIND/dnsmasq trên DNS, OpenVPN/OpenSSH
trên CLIENT hoặc đổi phiên bản đã khóa trên các máy tương ứng. OpenSSH quản trị
cổng 22 phục vụ Ansible; OpenSSH thử nghiệm kiểm tra riêng trên cổng 2222.

## 3. Triển khai

[netvuln.yaml](../infra/aws/netvuln.yaml) tạo VPC `10.10.0.0/16`, NAT Gateway,
route hai chiều qua Router và các EC2. Ansible trên MGMT thực hiện thao tác cài
và đổi phần mềm, rồi đo chức năng HTTP, DNS, VPN hoặc SSH theo cấu hình của lượt.
Lệnh đổi phiên bản và cấu hình mạng nằm trong [hướng dẫn AWS](../infra/aws/README.md).

## 4. Các mốc triển khai và audit

| Mốc | Công việc | Điều kiện nghiệm thu | Bằng chứng |
| --- | --- | --- | --- |
| P0 | Ghi yêu cầu, ma trận và thứ tự thực hiện | Ghi đủ vai trò và các lượt thử phiên bản | Tài liệu này |
| P1 | Khóa manifest triển khai và topology | Đủ host có role/IP/cổng/probe và đủ nguồn đã khóa cho mỗi bản thử; chốt route/switch và cấu hình thực nghiệm | Manifest, kiểm tra build, audit quyết định |
| P2 | Viết CloudFormation và bootstrap đủ ma trận | Template hợp lệ; sau deploy đủ 5 target, dịch vụ và luồng mạng đúng; thiếu/lỗi làm readiness thất bại | Kết quả validation, stack events, log bootstrap, version/probe results |
| P3 | Collector và Ansible/adapter | Đủ target đăng ký, đúng product/version/component/config; thử được lỗi, snapshot cũ, trùng danh tính và mất kết nối | Inventory kỳ vọng, raw facts, coverage report |
| P4 | Xây và đóng băng gold | Bản cài đã kiểm chứng + evidence đã duyệt; câu hỏi sinh đúng scope; bộ gold tách khỏi RAG | Source snapshot, bảng gold, review record, dataset hash |
| P5 | Tích hợp inventory với RAG | Hỏi từng máy/nhóm/toàn mạng, kết luận và citation gắn đúng target; thiếu dữ kiện trả chưa đủ bằng chứng | Test tích hợp và response có truy vết |
| P6 | Runner thực nghiệm và Greenbone | Một luồng tự động từ preflight tới báo cáo; không nhập tay kết quả, IP hoặc đáp án giữa lượt chạy | Run manifest, raw output, log API, kết quả chuẩn hóa, summary |
| P7 | Audit toàn quy trình và chạy đủ test set | Đủ lượt phiên bản và 100 câu đã duyệt; lỗi không bị loại để làm tăng điểm; báo cáo tái chấm được | Audit cuối, metrics, artifact hashes và báo cáo |

Trong từng mốc có thể kiểm tra trước trên số node nhỏ, nhưng phạm vi nghiệm thu
P2/P3/P7 vẫn phải đủ ma trận. Chỉ chuyển mốc khi kiểm tra liên quan đạt; sửa lỗi
và audit trong chính mốc đang làm. Việc này là kiểm soát chất lượng theo từng bước,
không tạo thêm yêu cầu xác nhận thủ công giữa các câu hỏi thực nghiệm.

Mỗi audit ghi: yêu cầu được kiểm tra, file thay đổi, môi trường/lệnh, kết quả
`passed`/`failed`/`pending`/`skipped`, artifact liên quan, hạn chế và việc còn lại.
Kiểm tra chưa chạy phải để `pending`/`skipped`, không suy ra PASS từ template.

## 5. Ground truth ít thao tác tay

1. Manifest triển khai mô tả cấu hình mong muốn. Probe bản cài độc lập xác nhận
   binary, package/build, thành phần và cấu hình thực tế trước khi tạo gold.
2. Từ CVE/advisory chính thức, lập evidence cho từng kết luận, gồm version range,
   platform/configuration cần thiết và source URL/đoạn nội dung. Ưu tiên dữ liệu
   máy đọc được khi nguồn cung cấp, nhưng vẫn kiểm tra điều kiện áp dụng.
3. Duyệt các bằng chứng/rule duy nhất rồi tái sử dụng khi sinh đáp án. Không nhập
   lại 100 đáp án bằng tay; không lấy đầu ra RAG/LLM/Greenbone làm nhãn chuẩn.
4. Dùng bảng đã duyệt để sinh câu hỏi và expected findings theo scope. Bộ sinh
   gold tách khỏi logic matcher của RAG; lưu các kết luận rõ ràng và kiểm tra
   độc lập các trường hợp biên để tránh sao chép cùng một lỗi.
5. Tách `affected`, `not_affected`, `insufficient_evidence`. Không suy không ảnh
   hưởng từ việc CVE không xuất hiện trong KB hoặc một kết quả quét.
6. Khóa dataset/evidence trước benchmark. Vòng chạy chính thức chỉ dùng bộ đã
   duyệt; thiếu gold thì dừng preflight, không nhờ LLM tự điền nhãn khi đang chấm.

Benchmark cần khai báo rõ tập CVE/ngày chốt. Nếu chọn tập CVE giới hạn, câu hỏi
phải thể hiện phạm vi đó; không chấm như đã bao phủ mọi lỗ hổng của phiên bản.
Mã ngoài tập gold cần được phân loại/xác minh thay vì tự kết luận là không tồn tại.

Dataset bên ngoài cần được kiểm tra theo product/version/component/platform,
định dạng nhiệm vụ, nguồn gốc và điều kiện sử dụng. Báo riêng dữ liệu nguyên bản
với dữ liệu đã điều chỉnh cho mạng AWS. Không giả định một bộ public bao phủ đủ
16 tổ hợp. Các câu dùng chung thiết bị/CVE không được xem là trạng thái mạng độc lập.

Review evidence là công việc chuẩn bị một lần và khi nguồn/phạm vi thay đổi.
Khâu chạy thực nghiệm không cần người sửa đáp án hoặc đọc từng câu để tiếp tục.
Kiểm tra ngữ nghĩa lời văn/citation chưa tự động xác minh được phải được báo rõ
và có tập audit riêng, không gán URL trùng thành citation correctness.

Cách diễn đạt test set trong proposal hiện là “nhóm tự viết”. Khi quy trình sinh
câu hỏi từ bảng gold được chốt, cần đồng bộ mô tả phương pháp trong tài liệu;
P0 chưa thay đổi nguồn LaTeX/PDF.

## 6. Luồng thực nghiệm tự động

Runner dự kiến điều phối tuần tự:

1. Preflight: stack/probe/collector đủ target của lượt thử, gold đã duyệt, KB và cấu hình
   model/feed được khóa. Nếu cần chuẩn bị KB/feed, hoàn tất trước khi khóa lượt chạy.
2. Chụp inventory/config snapshot; xác minh khớp trạng thái bản cài đã dùng cho gold.
3. Chạy LLM và RAG trên cùng câu hỏi, thông tin máy, model và tham số. Chỉ RAG
   nhận thêm evidence từ KB; cả hai không nhận gold labels.
4. Tự cấu hình/chạy/theo dõi Greenbone qua API quản lý, lưu raw report và kiểm tra
   quyền truy cập từng target. Không cần thao tác Web UI hay xuất XML bằng tay.
5. Kiểm tra drift cấu hình/phiên bản sau lượt chạy. Nếu thay đổi thì đánh dấu lượt
   không hợp lệ để không ghép kết quả từ những trạng thái mạng khác nhau.
6. Chuẩn hóa kết quả theo `(device_id, product_id, version, CVE)` và scope mỗi câu.
   Lưu trạng thái kết luận riêng; không tính mọi CVE được nhắc là CVE ảnh hưởng.
7. Tự chấm và xuất báo cáo, raw outputs, lỗi, coverage và manifest để tái chấm.

Lưu ý khi so sánh: lần quét Greenbone toàn mạng được lọc theo scope từng câu,
không phải thực hiện 100 lần quét. Ca không có VT hỗ trợ/lỗi truy cập được báo
coverage riêng; CVE thực sự ảnh hưởng nhưng không được phát hiện vẫn là FN.
Lưu feed/version, scan configuration, xác thực thành công hay không, QoD và mapping.

Run manifest ghi phiên bản code và dấu vết thay đổi chưa commit, stack IDs,
target identities, version/build/config hashes, inventory snapshot, KB/dataset
hashes, model/tham số, feed/scan metadata, mốc thời gian và trạng thái hoàn thành.
Resume chỉ tái sử dụng kết quả khi các đầu vào đã khóa còn khớp. Lượt thiếu kết quả
phải hiện là chưa hoàn thành; lần chạy chính thức tính câu lỗi là sai, không chỉ
chấm các cặp trả lời thành công. Giữ báo cáo phụ cho các cặp thành công nếu cần.

Các số liệu chính: Accuracy toàn câu, Precision/Recall/TP/FP/FN theo findings,
citation correctness/coverage theo evidence, CVE hallucination dựa trên xác minh
chính thức. Mã chưa xác minh và mẫu số 0 được báo riêng. Latency tách collector,
mỗi câu LLM/RAG và toàn lượt quét; giữ thông tin retry, thời gian chờ và lỗi.

## 7. Những việc cần xác minh ở P1

- Khả năng build đúng cả 16 bản trên OS/architecture đã chọn, không dựa vào
  package mặc định tình cờ có sẵn trong AMI.
- Cấu hình và vai trò server/client cụ thể, nhất là OpenVPN và OpenSSH;
  các phiên bản không tự động được gắn nhãn “có lỗi” hoặc “đã sửa”.
- Topology, route hai chiều qua FRR, lựa chọn switch/overlay và số máy phụ trợ.
- Region, loại instance, dung lượng cho scanner/KB và dự toán trước triển khai AWS.
- Các CVE có bằng chứng rõ cho test versions; phạm vi tập gold và mức bao phủ của
  dataset ngoài. Chưa có bộ ngoài nào được xác nhận bao phủ đủ 16 tổ hợp.
- Chính sách chọn 5 stable releases và nguồn advisory/CPE cho đủ 8 sản phẩm;
  không ảnh hưởng việc giữ nguyên 16 test versions trong bảng.

## 8. Nguồn kỹ thuật cho thiết kế

- [CloudFormation CreationPolicy](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-creationpolicy.html): chờ tín hiệu hoàn tất cấu hình tài nguyên.
- [VPC routing qua appliance](https://docs.aws.amazon.com/vpc/latest/userguide/route-table-options.html): route và source/destination checking.
- [Layer 2 trên EC2](https://aws.amazon.com/blogs/networking-and-content-delivery/setting-up-layer-2-networking-on-amazon-ec2/): giới hạn VPC và các cách triển khai overlay.
- [Greenbone scanning](https://docs.greenbone.net/GSM-Manual/gos-24.10/en/scanning.html): thu thập có xác thực trên Linux và thiết bị mạng.
