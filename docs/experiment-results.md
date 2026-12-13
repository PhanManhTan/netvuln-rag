# Kết quả thực nghiệm

## QA100 v3 trên Kaggle ngày 12/12/2026

Lượt chạy **`hybrid_structured`** dùng **Qwen3-4B-Instruct-2507 base** trên Tesla T4, embedding MiniLM đa ngôn ngữ và KB NVD độc lập. Đã xử lý đủ **258/258 câu**. Hash câu hỏi, gold và manifest KB trong báo cáo trùng với snapshot của workspace. [Notebook](https://www.kaggle.com/code/phanmnhtn/netvuln-qa100-v3-full-20261212) · [Manifest](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/manifest.json) · [Model](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/model.json)

| Nhóm | Câu đạt | Case đạt toàn bộ paraphrase | Case sai | Case thiếu trường để kết luận |
| --- | ---: | ---: | ---: | ---: |
| NVD-only | 104/177 | 6/16 | 9 | 1 |
| Cần advisory vendor | 0/81 | 0/7 | 5 | 2 |

Sáu case đạt là **A06, A11, B04, B05, B07 và B08**. Nhóm NVD-only đạt **360/360** lượt kiểm tra phiên bản và **162/210** lượt kiểm tra ứng viên thiếu CPE. 48 lượt ứng viên còn lại thiếu trường phản hồi để chấm. Trong 12 case NVD-only có thể so độ nhất quán, 8 case có các paraphrase cho cùng kết quả có cấu trúc. [Báo cáo](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/report.json)

| Chỉ số chạy | Giá trị |
| --- | ---: |
| Trạng thái pipeline | 158 `answered`, 80 `insufficient_evidence`, 20 `error` |
| Lượt gọi Qwen3 | 181 |
| Token vào / token ra | 181.753 / 29.010 |
| Latency trung bình / p95 của một lượt gọi LLM | 12,79 giây / 40,19 giây |
| Tổng thời gian gọi LLM | 38 phút 36 giây |
| Lý do dừng | 181 `stop` |

20 lỗi pipeline là `asserted_cve_missing_from_answer`. Model đã sinh xong nhưng khai báo mã trong JSON mà phần nội dung thiếu mã tương ứng. Lượt này không đo TTFT. [Kết quả từng câu](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/results.jsonl) · [Log Kaggle](../.kaggle-outputs/qa100-v3-full-20261212/netvuln-qa100-v3-full-20261212.log)

### Các lỗi cần phân biệt khi đọc điểm

| Vị trí | Quan sát từ lượt chạy |
| --- | --- |
| Fleet B01–B03 | 29/33 câu đi thẳng vào retrieval. Bốn câu còn lại vào collector nhưng nhận `ambiguous`. Cả ba case thiếu phản hồi theo từng host để chấm. |
| Parser A01-G03 và A03-G02 | Cụm `BIND release 9.18.19` và `nginx release is 1.24.0` không được nhận là phiên bản. Hai câu đi qua semantic retrieval và làm hai case rớt từ 12/12 xuống 11/12. |
| Verdict A02, A04 và A10 | Cả 36 câu trả `insufficient_evidence`. Gold kỳ vọng `not_affected` cho biên phiên bản hoặc sai sản phẩm. Các câu này không gọi LLM trong lượt chạy. |
| Component B06 và cấu hình B09 | Hệ thống nhìn đúng host và release nhưng kết luận chủ yếu theo dải phiên bản. B06 cần phân biệt ứng dụng `ssh` với daemon `sshd`. B09 cần xét module mail SMTP trong fixture. |
| Conflict và advisory vendor | A05 kỳ vọng `conflict` với hai nguồn. Lượt chạy dùng KB NVD và schema trả lời hiện chỉ nhận `affected`, `not_affected`, `insufficient_evidence`, `answered`. Các case cần bản vá chính xác hoặc tài liệu vendor được báo ở nhóm riêng. |
| Rubric C02-G01 | Regex chấm nhầm câu *“it is not possible to determine if it is fully patched”* thành khẳng định đã vá. Tóm tắt của model cũng nói không rõ phiên bản dù `response.device` có `9.8p1`. Điểm bảng trên giữ kết quả gốc. |

Lượt thử local trước khi gửi Kaggle đi đủ 258 câu với generation probe và không có exception trong runner. Bộ test repo ở lần xác minh đó có **342 test pass**. Preflight kiểm tra khả năng thực thi. Điểm chất lượng ở trên lấy từ lượt Qwen3 thật. [Báo cáo preflight local](../artifacts/evaluation/qa100-v3-full-preflight-20261212/report.json)

## Pilot Version Gold ngày 11/12/2026

Pilot trước đó dùng **18 câu trên 9 case**, chỉ tập trung vào danh sách CVE theo phiên bản, năm hoặc severity. Cả ba chế độ chạy cùng Qwen3 và KB NVD. [Notebook](https://www.kaggle.com/code/phanmnhtn/netvuln-independent-kb-20261211) · [Báo cáo pilot](../.kaggle-outputs/independent-kb-20261211/independent-kb-results/report.json)

| Chế độ | Recall@30 trước LLM | Macro-F1 theo case | CVE bắt buộc được khẳng định và dẫn đúng nguồn | Thời gian LLM trung bình |
| --- | ---: | ---: | ---: | ---: |
| `vector_only` | 27,3% | 5,6% | 2/356 | 37,38 giây |
| `hybrid_cpe` | 100% | 39,2% | 21/356 | 67,12 giây |
| `hybrid_structured` | 100% | 100% | 356/356 | 3,04 giây |

356 là số lượt CVE bắt buộc trên toàn bộ câu hỏi của pilot. Bảng dùng cùng mẫu số cho cả ba chế độ, kể cả các câu không có kết quả hợp lệ để chấm citation. Trong `hybrid_structured`, code tạo danh sách CVE và citation, còn model viết tóm tắt. Điểm 100% thuộc pilot liệt kê theo phiên bản. QA100 v3 mở rộng sang inventory, trạng thái triển khai, negative cases và yêu cầu nhiều nguồn nên dùng một bảng điểm riêng.
