# Hệ thống và inventory

Chatbot nhận câu hỏi về CVE, phiên bản phần mềm hoặc thiết bị. Cả benchmark và demo dùng chung `RAGChatbot.ask()`. Benchmark gọi hàm trực tiếp trong Python. FastAPI cung cấp `POST /chat` cho demo tương tác. [Chatbot](../src/rag/generation/chatbot.py) · [API](../src/api/README.md)

```mermaid
flowchart LR
    Q[Question and optional device ID] --> A[RAGChatbot.ask]
    I[Collector inventory] --> A
    A --> P[Question parser and device scope]
    N[Frozen NVD product crawl] --> K[Normalized records, chunks and Qdrant]
    P --> R[Retriever]
    K --> R
    R --> G[Answer, verdict and citations]
    G --> E[Benchmark rubric]
    T[Gold answers] --> E
```

## Dữ liệu và truy xuất

Benchmark dùng snapshot NVD crawl theo sản phẩm cho **OpenSSH, BIND và nginx**. Pipeline chuẩn hóa CVE, CPE và các giới hạn phiên bản, tạo chunks rồi tạo embedding. KB của lượt Kaggle có **322 CVE records theo sản phẩm và 2.314 chunks**. Gold dùng để chấm câu trả lời đã sinh. [Manifest KB](../data/reference/nvd/product-kb/2026-12-11/manifest.json) · [Bộ dựng KB](../src/knowledge/product_kb.py) · [Retriever](../src/rag/retrieval/retriever.py)

| Chế độ thí nghiệm | Luồng chính |
| --- | --- |
| `vector_only` | Tìm kiếm dense trong Qdrant, giới hạn theo số CVE phân biệt. |
| `hybrid_cpe` | Dùng CPE chọn các CVE khớp phiên bản, rồi xếp hạng bằng BM25 và dense retrieval. LLM tạo câu trả lời từ evidence đã đóng gói. |
| `hybrid_structured` | Với câu liệt kê theo phiên bản, code tạo toàn bộ danh sách CVE khớp CPE và citation NVD. Qwen viết tóm tắt. Các câu semantic vẫn có thể dùng BM25 kết hợp dense. |

**BM25 chạy trong tiến trình Python trên Kaggle.** Qdrant dùng collection trong RAM của notebook. Embedding MiniLM chạy trên CPU và Qwen3 chạy trên GPU T4. Giới hạn ký tự trong chế độ structured áp dụng cho context của phần tóm tắt. Danh sách CVE khớp CPE trong câu trả lời đầy đủ có thể dài hơn `top_k`. Các CVE thiếu cấu hình CPE đi vào `unverified_cve_candidates` sau khi lọc scope và xếp hạng. [Runner QA100](../evaluation/benchmarks/qa100_benchmark.py) · [Structured answer](../src/rag/generation/structured_version_answer.py)

Parser lấy sản phẩm, phiên bản, năm công bố, severity và phiên bản CVSS được chỉ định. Với câu liệt kê phiên bản có ý định lọc mà thiếu giá trị, chatbot trả `clarification_needed`. Bộ lọc thời gian hiện hỗ trợ năm. Case B07 có ghi chú riêng vì câu hỏi giới hạn tháng 10/2025. [Parser](../src/rag/retrieval/parser.py) · [Bộ paraphrase kiểm tra parser](../tests/retrieval/test_filter_paraphrases.py)

## Lượt Kaggle dùng mock collector thế nào

Runner dựng một snapshot giả lập từ fixture và ghi vào file tạm trước từng câu có inventory. Nó làm mới thời điểm thu thập để kiểm tra đúng luồng chọn dịch vụ đang chạy. `endpoint_error` mô phỏng dữ liệu collector không đọc được ở cùng interface mà chatbot sử dụng. [Fixture](../data/curated/qa100-v2/fixtures) · [Mock inventory](../collector/mock_inventory.py) · [Runner](../evaluation/benchmarks/qa100_benchmark.py)

Trong **134 câu có fixture**, kết quả thực tế là:

| Kết quả tuyến inventory | Số câu |
| --- | ---: |
| Chọn được một dịch vụ đang chạy, `ready` | 79 |
| Có nhiều mục tiêu phù hợp, `ambiguous` | 12 |
| Đọc inventory thất bại, `unavailable` | 2 |
| Đi thẳng vào tra cứu vì chưa nhận ra ý định hỏi thiết bị | 41 |

**B04 và B05 dùng cùng câu hỏi về NS1.** Fixture của B04 báo BIND `9.18.41` đang chạy. Fixture của B05 báo `9.18.19`. Hai phiên bản quan sát được đều xuất hiện trong `response.device` của 12/12 câu tương ứng. Phiên bản từ fixture đi vào bộ lọc retrieval trước khi sinh câu trả lời. [Kết quả từng câu](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/results.jsonl)

Khi chọn được một dịch vụ, `ObservedService` giữ tên thiết bị, sản phẩm, component, phiên bản đang chạy và thời điểm thu thập. Phần kiểm tra phiên bản trong retrieval dùng sản phẩm và phiên bản. Luồng trả lời LLM thông thường thêm thông tin host và component vào prompt. Luồng tóm tắt của `hybrid_structured` nhận câu hỏi và bảng CVE, trong khi thông tin thiết bị nằm ở trường `device` của phản hồi. [Chọn dịch vụ](../src/rag/inventory.py) · [Ghép prompt](../src/rag/generation/chatbot.py)

Thông tin module và cấu hình chi tiết trong fixture chưa đi qua `ObservedService` tới bước kết luận. Ví dụ WEB01 có `mail_smtp_module_enabled: false` trong fixture, nhưng B09 chủ yếu đánh giá theo phiên bản nginx. Các câu hỏi fleet cũng chưa có `device_results` theo từng host trong lượt chạy này. [Fixture mặc định](../data/curated/qa100-v2/fixtures/default.json) · [Phân tích kết quả](experiment-results.md)

## Hạ tầng thật

Repo có tài liệu triển khai AWS sáu máy EC2, collector và Ansible. Các số liệu trong bộ docs này đến từ Kaggle với snapshot mock. Lượt đó đo pipeline hỏi đáp và xử lý inventory ở cấp ứng dụng. Kiểm tra đường truyền FastAPI, collector HTTPS và inventory thu từ AWS thuộc các lượt thực nghiệm riêng. [Triển khai AWS](../infra/aws/README.md) · [OpenSSH lab pilot](../infra/aws/audit/PILOT.md)
