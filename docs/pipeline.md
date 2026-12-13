# Pipeline NetVuln RAG

Ba bước đầu chuẩn bị knowledge base. Ba bước sau chạy khi hệ thống nhận câu hỏi.

Code chính nằm trong [`src/`](../src/). Đọc [`knowledge/`](../src/knowledge/README.md) để theo luồng dữ liệu, rồi đến [`rag/`](../src/rag/README.md) để theo luồng câu hỏi. [`api/`](../src/api/README.md) đưa chatbot ra endpoint `/chat`.

```mermaid
flowchart LR
    NVD[NVD] --> Crawl[Crawl JSON] --> Process[Chuẩn hóa và chia chunk] --> Embed[Embedding tài liệu] --> Qdrant[Qdrant]
    Question[Câu hỏi] --> Parse[Parser] -->|Khi tìm theo vector| Query[Embedding câu hỏi] --> Search[Tìm kiếm]
    Parse --> Search
    Process --> Search
    Qdrant --> Search
    Search --> Answer[Tạo câu trả lời và citation]
```

## 1. Crawl dữ liệu NVD

Crawler đọc cấu hình sản phẩm và CPE, gọi NVD CVE API và lưu từng trang JSON vào `data/raw/<product>/nvd/<run-id>/`. Manifest lưu CPE đã truy vấn, tên các trang và số bản ghi. Catalog có danh sách phiên bản thì truy vấn bằng `cpeName` và `isVulnerable`. Catalog theo sản phẩm dùng `virtualMatchString` cho CPE chính và các alias, ví dụ `f5:nginx` và `f5:nginx_open_source`. [Crawler](../src/knowledge/crawl.py) · [NVD adapter](../src/knowledge/nvd.py)

Benchmark dùng snapshot crawl **theo sản phẩm** cho KB. Các truy vấn theo từng phiên bản được lưu riêng để kiểm tra gold. [Snapshot KB](../data/reference/nvd/product-kb/2026-12-11/manifest.json) · [Cách tạo gold](evaluation.md#gold-được-tạo-và-chấm-ra-sao)

## 2. Chuẩn hóa và chia chunk

Processor chuyển JSON thô thành bản ghi `VulnerabilityRecord` theo từng CVE và sản phẩm. Bản ghi giữ mô tả, CVSS, nguồn và quy tắc phiên bản lấy từ CPE. Chunker tạo đoạn tổng quan (`overview`), phạm vi ảnh hưởng (`applicability`) và thông tin bản vá (`remediation`) khi dữ liệu có sẵn. Mỗi chunk giữ mã CVE và URL nguồn. Kết quả là `vulnerabilities.jsonl` và `chunks.jsonl`, được tham chiếu từ `data/processed/manifest.json`. [Processor](../src/knowledge/process.py) · [Chunker](../src/knowledge/chunker.py)

Đặt `CHUNK_SECTIONS`, `CHUNK_MAX_CHARS` và `CHUNK_OVERLAP_CHARS` trong `.env` để chọn loại chunk, độ dài và phần chồng lấn. Khi thử một lượt, truyền `--chunk-sections`, `--chunk-max-chars` hoặc `--chunk-overlap-chars` cho lệnh `process` hoặc `prepare`. Tham số CLI được ưu tiên. [Cấu hình chunk](../src/knowledge/README.md#create-chunks)

## 3. Embedding tài liệu và ghi vào Qdrant

Indexer đọc `chunks.jsonl`, thêm `EMBEDDING_DOCUMENT_PREFIX` vào nội dung rồi tạo một vector cho mỗi chunk. Với embedding local, SentenceTransformers mã hóa theo batch và chuẩn hóa vector. Với Qdrant Cloud Inference, Qdrant tạo vector khi ghi dữ liệu. Collection dùng cosine similarity và giữ `chunk_id`, mã CVE, sản phẩm cùng metadata để nối lại với chunk gốc. [Indexer](../src/knowledge/index.py)

## 4. Parse và embedding câu hỏi

Parser xác định ý định, sản phẩm, phiên bản, mã CVE và bộ lọc như năm công bố hoặc severity. Với câu hỏi về một thiết bị, chatbot có thể lấy sản phẩm và phiên bản đang chạy từ inventory. Khi cần tìm theo vector, retriever thêm `EMBEDDING_QUERY_PREFIX` vào câu truy vấn và mã hóa bằng cùng model dùng lúc index. Tra cứu chính xác và đối chiếu CPE có thể chạy trực tiếp trên bản ghi đã chuẩn hóa. [Parser](../src/rag/retrieval/parser.py) · [Retriever](../src/rag/retrieval/retriever.py) · [Inventory](system-and-inventory.md)

## 5. Tìm kiếm và đối chiếu phiên bản

Retriever chọn cách tìm theo ý định và chế độ chạy. [Retriever](../src/rag/retrieval/retriever.py) · [VersionMatcher](../src/rag/retrieval/version_matcher.py)

- **Câu hỏi ngữ nghĩa.** Tìm theo từ khóa với BM25 trên các chunk trong bộ nhớ và tìm theo vector với Qdrant. Reciprocal Rank Fusion (RRF) gộp hai bảng xếp hạng. `vector_only` chỉ dùng nhánh tìm theo vector.
- **Tra cứu CVE.** Tìm chunk theo ID. Nếu câu hỏi có sản phẩm và phiên bản, `VersionMatcher` đối chiếu các quy tắc phiên bản để lấy bằng chứng applicability.
- **Liệt kê CVE theo phiên bản.** `hybrid_cpe` xếp hạng các kết quả khớp CPE bằng BM25 và vector. `hybrid_structured` giữ toàn bộ kết quả khớp CPE. Các CVE thiếu CPE có thể xuất hiện trong `unverified_cve_candidates`.

## 6. LLM sinh câu trả lời và gắn nguồn

Chatbot đưa câu hỏi và các đoạn bằng chứng vào prompt, gắn nhãn nguồn như `[S1]`. System prompt yêu cầu dẫn nguồn mặc định. Chatbot kiểm tra mã CVE và nhãn nguồn model trả về, rồi lấy URL từ evidence để điền `citations`. Các trường `verdict`, `asserted_cves` và `affected_cves` ghi nhận kết luận và các mã được nêu. [Chatbot](../src/rag/generation/chatbot.py) · [Định dạng đầu ra](../src/rag/generation/answers.py)

Với câu hỏi liệt kê theo phiên bản ở chế độ `hybrid_structured`, code tạo danh sách CVE và link NVD trực tiếp từ kết quả CPE. LLM có thể viết thêm tóm tắt ngắn. `context_truncated` báo khi prompt tóm tắt chỉ chứa một phần các CVE đã xác nhận. [Structured answer](../src/rag/generation/structured_version_answer.py)

## Chạy từ thư mục gốc

Cài project bằng `uv pip install -r requirements.txt -e .` sau khi activate `.venv`. Chạy các lệnh dưới đây từ thư mục gốc. Ví dụ dùng OpenSSH, dữ liệu ở `data/` và bundle index ở `artifacts/index/points.json`. [Thiết lập môi trường](../README.md#1-configure-the-project) · [Đầu vào và đầu ra từng bước](../src/knowledge/README.md#openssh-example)

```powershell
python src/config/check.py --stage crawl
python src/knowledge/crawl.py --product openssh
python src/knowledge/process.py --product openssh --normalize-only
python src/knowledge/process.py --chunks-only
python src/knowledge/index.py --stage prepare
python src/knowledge/index.py --stage push
python src/rag/generation/chatbot.py --text "Which CVEs affect OpenSSH 9.7p1?"
```

Để kiểm tra khâu chuẩn hóa và chia chunk offline, dùng [ví dụ audit snapshot](../src/knowledge/README.md#audit-the-frozen-product-snapshot). Để tái lập thực nghiệm QA100, dùng [runner benchmark](evaluation.md#chạy-lại-và-xem-log), dựng Qdrant trong bộ nhớ và gọi chatbot trực tiếp.
