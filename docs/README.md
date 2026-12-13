# Tổng quan NetVuln RAG

Cập nhật ngày **12/12/2026**. Hệ thống trả lời câu hỏi về CVE cho một phiên bản phần mềm hoặc cho thiết bị trong inventory, kèm nguồn đối chiếu. Lượt thực nghiệm gần nhất chạy **QA100 v3 với 258 câu thuộc 23 case** trên Kaggle. Nó dùng snapshot NVD cho OpenSSH, BIND và nginx, cùng inventory giả lập.

Lượt đó hoàn thành đủ 258 câu. Bộ chấm ghi nhận **6/16 case NVD-only** và **0/7 case cần advisory của vendor** đạt toàn bộ paraphrase. Các case kiểm tra phiên bản BIND đang chạy trước và sau cập nhật đều đạt. Khoảng trống đáng chú ý nằm ở định tuyến câu hỏi fleet, đối chiếu component và cấu hình, cùng các kết luận cần nguồn upstream.

## Đọc theo nhu cầu

| Tài liệu | Nội dung |
| --- | --- |
| [Pipeline từ crawl đến trả lời](pipeline.md) | Crawl NVD, chuẩn hóa, embedding tài liệu và câu hỏi, tìm kiếm, sinh câu trả lời có nguồn |
| [Hệ thống và inventory](system-and-inventory.md) | Từ câu hỏi tới câu trả lời, BM25 và Qdrant chạy ở đâu, model nhận gì từ mock collector |
| [Dữ liệu QA và cách chạy](evaluation.md) | Nguồn KB, gold, các bộ câu hỏi, quy tắc chấm và lệnh tái lập |
| [Kết quả thực nghiệm](experiment-results.md) | Pilot ba chế độ, QA100 v3, thời gian và token, lỗi đã quan sát |

## Chạy test local

Từ gốc repo với `.venv` đã activate, cài nhóm thư viện test và chạy toàn bộ test suite. [Thiết lập môi trường](../README.md#1-configure-the-project)

```sh
uv pip install -e ".[test]"
pytest -q
```

## Diễn tiến công việc

| Mốc | Kết quả |
| --- | --- |
| Pilot Version Gold | Chốt gold theo CPE của NVD cho OpenSSH, BIND và nginx. Tách crawl theo sản phẩm của KB khỏi truy vấn theo phiên bản dùng để dựng đáp án. |
| Benchmark qua pipeline ứng dụng | Chuyển sang gọi `RAGChatbot.ask()` trực tiếp. Thêm `hybrid_structured` để code tạo danh sách CVE và citation từ dữ liệu đã lọc. |
| Parser và câu hỏi | Bổ sung cách hỏi Việt–Anh về năm và severity, hỏi lại khi thiếu giá trị lọc, và bỏ yêu cầu dẫn nguồn khỏi câu hỏi QA. |
| QA100 v2 và v3 | Tách trạng thái CVE thiếu CPE, xung đột nguồn và phát hiện theo từng host. Sinh gold thiết bị từ dữ liệu phiên bản dùng chung, thêm câu tiếng Việt và case ID vắng mặt trong NVD. |
| Lượt QA100 v3 trên Kaggle | Chạy cả 258 câu với Qwen3 base và `hybrid_structured`. Đã tải báo cáo, từng câu trả lời và thống kê LLM về workspace. |

## Trạng thái lưu trữ

`main` và `origin/main` đang ở commit `3f82bb4`, mốc benchmark với KB NVD độc lập. Các thay đổi sau đó, gồm QA100 v2, v3 và lượt chạy mới nhất, có trong workspace. CSV review và bản notebook local được lưu trong `artifacts/`, thư mục Git thường bỏ qua. Notebook đã chạy có bản riêng trên Kaggle. [Commit `3f82bb4`](https://github.com/PhanManhTan/netvuln-rag/commit/3f82bb42f21143500c82c4081a9726cf549a26e5) · [Notebook QA100 v3](https://www.kaggle.com/code/phanmnhtn/netvuln-qa100-v3-full-20261212)
