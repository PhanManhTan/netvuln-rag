# Dữ liệu QA và cách chạy thực nghiệm

## Bộ dữ liệu nào dùng cho việc gì

| Bộ dữ liệu | Quy mô | Phạm vi | File chính |
| --- | --- | --- | --- |
| QA100 v3 | 258 câu, 23 case, 46 câu tiếng Việt | CVE, biên phiên bản, câu theo thiết bị, fleet, lỗi collector, thiếu evidence, khác biệt nguồn | [Câu hỏi](../data/curated/qa100-v3/questions.jsonl) · [Đáp án](../data/curated/qa100-v3/answers.jsonl) |
| Version Gold pilot | 18 câu, 9 case | Liệt kê CVE theo phiên bản, năm và severity | [Câu hỏi](../data/reference/nvd/version-gold/2026-12-11/questions.jsonl) · [Gold CSV](../data/reference/nvd/version-gold/2026-12-11/answers.csv) |
| Version Gold expanded | 18 câu, 9 case | Cùng cấu trúc pilot với các phiên bản khác. Gold v3 dùng các bản ghi phiên bản như BIND 9.18.41 từ bộ này. | [Gold CSV](../data/reference/nvd/version-gold/2026-12-11-expanded/answers.csv) |
| OpenSSH System100 | 100 câu, 50 tình huống | Inventory OpenSSH, release đang chạy, applicability và đánh giá nâng cấp | [Bộ sinh case](../evaluation/datasets/system_cases.py) · [Kết quả đã lưu](../.kaggle-outputs/system100-v2/system-results/summary.json) |
| QA100 Revised đời đầu | 100 câu, 22 case | Lượt cũ qua FastAPI và mock collector với structured retrieval và BM25 | [Báo cáo đã lưu](../.kaggle-outputs/qa100-revised/qa-system-results/summary.json) |

Mở [CSV review QA100 v3](../artifacts/evaluation/qa-22-revised/qa100-review-v3.csv) để xem mỗi câu cạnh gold answer, tiêu chí CVE và thông tin thiết bị. Cột `case_id` nối các paraphrase cùng tình huống. `question_origin` cho biết câu từ bộ cũ hay được sinh thêm. `language` cho phép lọc tiếng Anh và tiếng Việt. CSV nằm trong `artifacts/` của workspace. File JSONL trong `data/curated/qa100-v3/` là dữ liệu đầu vào của benchmark.

## Gold được tạo và chấm ra sao

1. **Chốt evidence trước khi viết câu hỏi.** Version Gold lấy phạm vi từ snapshot NVD và các quyết định review. Corpus thật của benchmark lấy từ [crawl theo sản phẩm](../data/reference/nvd/product-kb/2026-12-11/manifest.json). Cách này tránh dựng index từ danh sách CVE đã lọc theo chính phiên bản trong đáp án.
2. **Sinh gold thiết bị từ phiên bản đang chạy.** [Bộ sinh QA100](../evaluation/datasets/qa100_gold.py) ghép [version facts](../data/curated/qa100-v3/version_facts.json) với các fixture đã review. NS1 ở B04 dùng 9.18.41 với 13 kết quả khớp CPE và 2 ứng viên thiếu CPE. NS1 ở B05 dùng 9.18.19 với 17 kết quả khớp CPE và 4 ứng viên. Fleet dùng cùng dữ liệu phiên bản với các case riêng lẻ.
3. **Yêu cầu citation ở cấp hệ thống.** Câu hỏi QA bỏ chỉ dẫn kiểu *Please cite the sources*. System prompt yêu cầu dẫn nguồn mặc định. Bộ chấm kiểm tra CVE và link phù hợp theo gold. [Yêu cầu định dạng câu trả lời](../src/rag/generation/answers.py) · [Rubric](../evaluation/scoring/qa100_rubric.py)

| Trường | Cách đọc |
| --- | --- |
| `expected_version_matches` | CPE khớp bản phát hành. Trạng thái triển khai còn phụ thuộc vào component, cấu hình và advisory. Một dòng `matches` chỉ được tính khi hệ thống cũng đưa CVE đó vào câu trả lời có cấu trúc. |
| `affected` | Gold yêu cầu câu trả lời đưa CVE vào `affected_cves` trong phạm vi đã hỏi. |
| `asserted` | Gold yêu cầu nêu CVE và dẫn nguồn. Trường này cũng dùng cho câu hỏi phân tích một CVE hoặc giải thích xung đột nguồn. |
| `unverified_missing_cpe` | Gold yêu cầu xuất CVE dưới dạng ứng viên thiếu CPE. Nếu đưa nó vào danh sách khẳng định, bộ chấm ghi sai phân loại. |
| `must_not_assert_affected` | Cấm khẳng định CVE là affected. Câu trả lời vẫn có thể nhắc mã để giải thích kết luận. |
| `minimum_supported_findings` | Chấm các phát hiện tối thiểu đã duyệt. CVE nằm ngoài danh sách tối thiểu cần được xem xét theo evidence và không tự động bị tính là false positive. |

Nhóm **16 case NVD-only** và **7 case cần advisory của vendor** được báo điểm riêng. `case_accuracy` tính tỷ lệ case đạt toàn bộ paraphrase. Báo cáo cũng tách theo nguồn câu hỏi, ngôn ngữ và độ nhất quán. Các trường cần để chấm nhưng thiếu trong phản hồi được ghi `unobserved`. Phần văn bản tự do vẫn cần đánh giá riêng. [Rubric QA100](../evaluation/scoring/qa100_rubric.py)

A05 gắn `conflict` cho CVE-2024-6387 vì snapshot NVD CPE bao gồm Portable OpenSSH 9.8p1, còn release upstream đặt bản vá ở 9.8p1. Version Gold giữ mã này để đo recall truy xuất theo snapshot, và loại nó khỏi F1 applicability trong phép chấm đã cập nhật. [Source review](../evaluation/scoring/version_gold_source_review.json)

## Chạy lại và xem log

Chạy từ thư mục gốc với `.venv` đã activate. Runner mặc định đọc `data/curated/qa100-v3`, dùng chế độ `hybrid_structured` và cần đường dẫn đến model embedding local. Ví dụ dùng MiniLM trên CPU và ghi kết quả vào một thư mục mới. [Thiết lập môi trường](../README.md#1-configure-the-project)

Ở checkout mới, tải các file MiniLM vào thư mục dùng cho benchmark.

```powershell
python -c "from huggingface_hub import snapshot_download; snapshot_download('sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2', local_dir='artifacts/index/qa100-minilm', allow_patterns=['*.json','*.txt','*.safetensors','*.model'])"
```

```powershell
$embedding = 'artifacts/index/qa100-minilm'
python evaluation/benchmarks/qa100_benchmark.py --embedding-path $embedding --embedding-device cpu --out artifacts/evaluation/qa100-v3-preflight --probe-only
```

`--probe-only` chạy toàn bộ routing, inventory và retrieval với response probe. Để chấm câu trả lời sinh bởi LLM local, khởi động Ollama, tải `qwen2.5:3b` và đặt các biến sau trong terminal chạy benchmark. [Cài đặt LLM local](../evaluation/README.md#local-llm-for-benchmarks)

```powershell
$env:LLM_PROVIDER = 'ollama'
$env:OLLAMA_URL = 'http://localhost:11434'
$env:OLLAMA_MODEL = 'qwen2.5:3b'
python evaluation/benchmarks/qa100_benchmark.py --embedding-path $embedding --embedding-device cpu --out artifacts/evaluation/qa100-v3-ollama --show-answers
```

Ví dụ trên kiểm tra luồng Ollama với model sẵn có. Khi so sánh base, SFT và RL, đặt `OLLAMA_MODEL` theo tên model tương ứng đã nạp vào Ollama và chọn một `--out` riêng cho mỗi lượt. Trên Kaggle, lượt base đã lưu chạy `Qwen/Qwen3-4B-Instruct-2507` trực tiếp trên GPU. [Notebook Kaggle bản 1](https://www.kaggle.com/code/phanmnhtn/netvuln-qa100-v3-full-20261212)

```powershell
kaggle kernels status phanmnhtn/netvuln-qa100-v3-full-20261212
kaggle kernels output phanmnhtn/netvuln-qa100-v3-full-20261212/1 -p artifacts/evaluation/qa100-v3-kaggle-copy
```

Để audit offline, chấm lại kết quả đã tải với cùng questions JSONL và answers JSONL của v3. Rubric kiểm tra ID, nội dung câu hỏi và hash case trước khi chấm.

```powershell
New-Item -ItemType Directory -Force artifacts/audit | Out-Null
python evaluation/scoring/qa100_rubric.py --answers data/curated/qa100-v3/answers.jsonl --questions data/curated/qa100-v3/questions.jsonl --results .kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/results.jsonl --output artifacts/audit/qa100-v3-rescore.json
```

Trên Linux hoặc macOS, dùng `mkdir -p artifacts/audit` trước khi chạy lệnh Python. Mở file chọn qua `--output` để xem điểm và hash đầu vào. Báo cáo QA100 v3 đã lưu có 258 câu.

Để chấm lại lượt Version Gold đã lưu, dùng gold CSV, NVD record index và file trả lời của lượt đó.

```sh
python evaluation/scoring/qa_rubric.py --answers data/reference/nvd/version-gold/2026-12-11/answers.csv --nvd data/reference/nvd/version-gold/2026-12-11/nvd-record-index.jsonl --results .kaggle-outputs/version-gold-benchmark/kaggle-v1/version-gold-results/hybrid_cpe.jsonl --output artifacts/audit/version-gold-rescore.json
```

## So sánh hiệu năng LLM

Lượt QA100 v3 lưu token vào, token ra, thời gian mỗi lần gọi model, thời gian toàn pipeline và `finish_reason`. CSV dùng một dòng mỗi câu nên nhìn được những câu mà pipeline trả lời mà không gọi LLM. Để so base, SFT, RL hoặc hệ thống bên thứ ba, dùng cùng bộ ID câu hỏi, ghi model và tokenizer, và đối chiếu cùng phạm vi đo latency. Dữ liệu chưa đo thì để trống trong bản so sánh. [CSV thống kê](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/llm-metrics/llm-metrics.csv) · [Bộ xuất metrics](../evaluation/scoring/llm_metrics.py)
