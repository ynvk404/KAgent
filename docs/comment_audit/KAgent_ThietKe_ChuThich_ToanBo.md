# Thiết kế hệ thống chú thích tiếng Việt cho KAgent

Ngày khảo sát: **24/11/2026**. Trạng thái: **bản thiết kế để duyệt; chưa triển khai chú thích vào source**.

Tài liệu được lập theo `Pasted text(3).txt`, đối chiếu báo cáo `last_2_chinh.docx` đã cung cấp. Đường dẫn và tên hàm lấy từ mã nguồn đang có, không lấy từ ví dụ trong prompt. Số dòng chỉ là mốc của bản khảo sát; khi triển khai phải tìm lại bằng tên hàm và câu lệnh neo.

## Mục lục

1. [Mục tiêu và phương pháp](#1-mục-tiêu-và-phương-pháp)
2. [Kiến trúc và các luồng cần học](#2-kiến-trúc-và-các-luồng-cần-học)
3. [Quy chuẩn chú thích](#3-quy-chuẩn-chú-thích)
4. [Kiểm kê từng file](#4-kiểm-kê-từng-file)
5. [Thứ tự ưu tiên](#5-thứ-tự-ưu-tiên)
6. [Thiết kế chi tiết theo từng file](#6-thiết-kế-chi-tiết-theo-từng-file)
7. [Các bất biến phải bảo toàn](#7-các-bất-biến-phải-bảo-toàn)
8. [Đối chiếu báo cáo đồ án](#8-đối-chiếu-báo-cáo-đồ-án)
9. [Phần chưa xác minh đầy đủ](#9-phần-chưa-xác-minh-đầy-đủ)
10. [Trình tự triển khai sau phê duyệt](#10-trình-tự-triển-khai-sau-phê-duyệt)
11. [Tiêu chí nghiệm thu](#11-tiêu-chí-nghiệm-thu)
12. [Đánh giá mức độ hoàn thành](#12-đánh-giá-mức-độ-hoàn-thành)

## 1. Mục tiêu và phương pháp

Mục tiêu là giúp sinh viên mở code, nhận ra trách nhiệm của file, tìm hàm chính và giải thích các nhánh điều phối. Không yêu cầu ghi nhớ mọi hàm hoặc biến một file dài thành bản dịch từng dòng.

Phân biệt ba mức khảo sát:

| Mức | Công việc đã làm | Có thể kết luận |
| --- | --- | --- |
| Cấu trúc | Đọc AST, danh sách định nghĩa, import và token chú thích | Biết vị trí và cấu trúc; chưa đủ để khẳng định mọi hành vi |
| Luồng chính | Đọc thân các hàm điều phối, nhánh lớn và lời gọi liên quan | Thiết kế chú thích ở cấp vùng, hàm và khối quan trọng |
| Ràng buộc | Đọc thêm các điểm kiểm tra quyền, bằng chứng, lưu trạng thái và phục hồi | Ghi rõ điều kiện phải giữ; không đồng nghĩa đã kiểm chứng mọi tổ hợp lúc chạy |

Các file có thiết kế riêng ở Phần 6 đã được đọc ở mức luồng chính; giới hạn cụ thể nằm trong mục G của từng file. Các file còn lại chỉ được đánh dấu đúng mức khảo sát. Không suy ra chất lượng chú thích hoặc hành vi từ tên file, độ dài hay số lượng `if`.

Đối tượng thay đổi trong giai đoạn triển khai sau này chỉ là **token `COMMENT` thông thường của Python**. Dấu `#` trong prompt, chuỗi nhiều dòng, f-string, Markdown do hàm sinh ra và dữ liệu không phải đối tượng dịch. Trong lần này chỉ tạo tài liệu này.

## 2. Kiến trúc và các luồng cần học

| Luồng | Điểm vào và các thành phần chính | Ranh giới cần giải thích |
| --- | --- | --- |
| Khởi động | `src/cli/main.py` → `src/cli/runtime.py` → cấu hình, stores, tools, Agent | `main.py` là cửa vào mỏng; wiring chính nằm ở `runtime.py` |
| Một lượt Agent | `Agent.run()` → `run_inner()` → `_chat_for_turn()` → phản hồi LLM | Một lượt có nhiều bước; một bước có thể chứa nhiều Tool Calls |
| Lập kế hoạch | `_planner_context()` / `_workflow_request_view()` → `build_decision_plan()` | Agent tổng hợp trạng thái; Planner tạo định hướng; `guidance` đi vào ngữ cảnh LLM |
| Thực thi | `execute_tool_calls()` → `run_parsed_tool_call()` → `ToolRegistry.execute()` | Hợp đồng Skill, phạm vi và quyền thực thi là các lớp riêng |
| HTTP có kiểm soát | chuẩn bị request → review/grant → receipt/reservation → transport | Quyền được xem xét cho request cụ thể; quyền chưa đồng nghĩa đã gửi request |
| Kết quả kiểm thử | Candidate → attempt → observation/artifact → assessment → result → Coverage/Finding | Candidate là giả thuyết; kết quả confirmed và báo cáo đã lưu là hai trạng thái khác nhau |
| Ngữ cảnh và phiên | Working Context / giảm Tool output / Compaction / SessionMemory / SessionStore | Bốn cơ chế không đồng nhất; khôi phục dữ liệu không khôi phục quyền |
| Tri thức | snapshot → trích xuất có quy tắc → IntelligenceStore; tìm kiếm → định dạng → ngữ cảnh | Kinh nghiệm lưu bền không cấp quyền cho mục tiêu mới |
| Browser/Burp | CaptureStore → lựa chọn một capture → kiểm tra tính còn hiệu lực → dùng trong lượt | Capture là dữ liệu đầu vào; đọc capture không chứng minh Agent vừa thực hiện request đó |

Không thêm chú thích giải thích nội bộ toàn bộ Workflow hoặc Permission ở mỗi lời gọi trong `agent.py`. Tại đó chỉ ghi Agent lấy dữ liệu gì, gọi ai và xử lý kết quả ra sao; chi tiết đặt ở file sở hữu cơ chế.

## 3. Quy chuẩn chú thích

### Ba cấp độ

| Cấp | Cách viết | Điều kiện sử dụng |
| --- | --- | --- |
| Vùng | `# ===== ĐIỀU PHỐI VÒNG LẶP AGENT =====` | Đặt trước nhóm liên tiếp đủ lớn; không di chuyển code để gom vùng |
| Hàm | Một câu mô tả trách nhiệm và kết quả có ý nghĩa | Hàm điều phối hoặc có ràng buộc khó thấy; không lặp tên hàm bằng tiếng Việt |
| Khối | Một câu ngay trước điều kiện hoặc nhóm xử lý | Nêu lý do rẽ nhánh, ưu tiên hoặc điều kiện dừng; không bình luận từng phép gán |

Giữ khoảng cách và cấp thụt lề theo khối code. Không đánh số hàm. Một hàm dài có thể cần nhiều mốc khối, nhưng không bắt buộc mỗi nhánh đều có chú thích. Bảng khối trong Phần 6 là danh sách vị trí cần cân nhắc, không phải quota phải thêm bằng mọi giá.

### Ngôn ngữ và xử lý chú thích cũ

- Chú thích giải thích sau chuẩn hóa dùng tiếng Việt; giữ tên kỹ thuật như Candidate, Workflow, receipt, Skill khi dịch làm mất nghĩa.
- Đọc code trước, rồi quyết định giữ ý, viết lại, gộp, chuyển, bỏ hoặc bổ sung. Không mặc định giữ vị trí cũ.
- Chú thích mô tả một điều kiện riêng phải nằm sát điều kiện đó. Không chuyển cảnh báo cục bộ lên đầu file rồi làm mất phạm vi áp dụng.
- Cảnh báo về quyền, nguồn bằng chứng, đối tượng sở hữu, thời điểm `await`, hủy tác vụ và ghi dữ liệu phải giữ đầy đủ ý nghĩa; có thể cần hai câu thay vì ép ngắn.
- Giữ nguyên docstring để bảo toàn nội dung và `__doc__`; không chuyển docstring thành `#` hay ngược lại.
- Giữ nguyên shebang, khai báo encoding, `# type: ignore`, `# noqa`, `# pragma`, `# fmt` và mọi chỉ thị công cụ. Không dịch nhầm một dòng chỉ thị có tiếng Anh thành chú thích học tập.
- Các chuỗi System Prompt, thông báo lỗi, schema, log, JSON và f-string không thay đổi, kể cả có tiếng Anh hoặc dấu `#`.
- Không dùng các câu tuyệt đối như “đã an toàn”, “không thể sai”, “đã được cấp quyền” khi code mới chỉ đề xuất, kiểm tra sơ bộ hoặc dựng schema.

### Cách đọc các bảng thiết kế

`Trước X` nghĩa là đặt trước **câu lệnh/định nghĩa X trong đúng hàm đã nêu**, không phải trước mọi lần xuất hiện của X trong file. Dòng tham khảo sẽ lệch khi thêm chú thích; neo code mới là căn cứ. Tiêu đề vùng đặt trước decorator đầu tiên nếu hàm được trang trí.

Trong bảng xử lý chú thích cũ, “viết lại” luôn bao hàm đọc lại đoạn code khi triển khai. Không dùng bảng làm thao tác thay thế văn bản hàng loạt. Nếu chú thích tương đương đã có thì dùng lại hoặc gộp, tránh thêm một câu thứ hai cùng nghĩa.

## 4. Kiểm kê từng file

**Phạm vi kiểm kê:** 224 file Python trong `src/` và 8 file Python ở `scripts/`, `integrations/`, `components/`: **232 file**. Trong đó **49 file có thiết kế riêng (9 A, 40 B)**; 183 file C được ghi riêng dưới đây. Nhóm C gồm cả phần hoãn đọc sâu, không đồng nghĩa có thể bỏ qua khi thay đổi hành vi runtime.

Đếm cấu trúc của `src/`: **63,266 dòng**, **1,406 dòng COMMENT**, **16 dòng chỉ thị nhận diện theo mẫu**, **495 docstring**. Có 86 dòng COMMENT chứa ký tự ngoài ASCII; con số này không tự phân biệt được tiếng Việt với ký hiệu. Không dùng số lượng để ép thêm/bớt chú thích.

“Độ lớn cấu trúc” chỉ là số định nghĩa và khối AST, không phải đánh giá độ khó ngữ nghĩa. “Cấu trúc đã thấy” là kết quả kiểm kê, không phải khẳng định vai trò theo tên file.

| File | Dòng / COMMENT | Vai trò hoặc cấu trúc đã thấy | Ưu tiên | Độ lớn cấu trúc | Phân vùng / chuẩn hóa | Trạng thái rà soát | Lý do |
| --- | --- | --- | --- | --- | --- | --- | --- |
| src/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/agent/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/agent/action_guidance.py | 120 / 0 | Cấu trúc đã thấy: render_action_guidance. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 14 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/agent/agent.py](#file-src-agent-agent-py) | 7516 / 236 | Agent Core điều phối một lượt từ chuẩn bị ngữ cảnh, lập yêu cầu LLM, xử lý Tool Calls đến kết thúc và lưu phiên. | A | 51 định nghĩa cấp mô-đun; 788 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/agent/compaction.py](#file-src-agent-compaction-py) | 414 / 12 | Tiện ích dựng đầu vào và đọc bản tóm tắt Compaction, giữ lượt gần nhất và hợp nhất SessionMemory. | B | 11 định nghĩa cấp mô-đun; 32 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/agent/context_estimate.py](#file-src-agent-context-estimate-py) | 123 / 1 | Ước lượng dung lượng request từ messages, tools và dữ liệu provider để điều phối ngữ cảnh. | B | 6 định nghĩa cấp mô-đun; 14 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/agent/decision_planner.py](#file-src-agent-decision-planner-py) | 1563 / 58 | Đề xuất công việc theo trạng thái và metadata Skill, trả DecisionPlan hoặc None. | A | 32 định nghĩa cấp mô-đun; 108 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/agent/events.py | 228 / 1 | Cấu trúc đã thấy: BaseEvent, AssistantTextEvent, AssistantDeltaEvent, Invocation. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 15 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/agent/output_bounds.py](#file-src-agent-output-bounds-py) | 218 / 5 | Giới hạn Tool output bằng các cửa sổ phân bố và thông tin phần lược bỏ. | B | 7 định nghĩa cấp mô-đun; 25 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/agent/ownership.py](#file-src-agent-ownership-py) | 141 / 1 | Quản lý vòng đời và quyền ghi trạng thái của một lượt Agent khi có reset/resume/hủy. | B | 11 định nghĩa cấp mô-đun; 18 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/agent/sanitize.py | 218 / 0 | Cấu trúc đã thấy: strip_thinking_tags, find_first_tag, safe_prefix_length, ThinkingStreamFilter. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 18 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/agent/scope.py | 20 / 0 | Cấu trúc đã thấy: runtime_scope. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/agent/system_prompt.py](#file-src-agent-system-prompt-py) | 760 / 20 | Dựng System Prompt và định dạng dữ liệu bổ sung từ cấu hình, Target, Memory, Workflow và Engagement. | B | 9 định nghĩa cấp mô-đun; 51 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/agent/tool_results.py](#file-src-agent-tool-results-py) | 462 / 27 | Chọn dữ liệu Tool output đủ điều kiện giữ ngoài ngữ cảnh, tạo tham chiếu và kiểm tra khả năng đọc tiếp. | B | 6 định nghĩa cấp mô-đun; 76 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/agent/validation_guidance.py | 135 / 0 | Cấu trúc đã thấy: expert_attempt_preparation, render_validation_guidance. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 19 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/async_io.py | 64 / 0 | Cấu trúc đã thấy: check_worker, publication, run_sync. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/browser/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/browser/capture_mcp.py | 387 / 0 | Cấu trúc đã thấy: ParsedArgs, parse_args, print_help, text_result. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 11 định nghĩa cấp mô-đun; 44 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/browser/mcp_server.py | 386 / 0 | Cấu trúc đã thấy: ParsedArgs, parse_args, print_help, text_result. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 11 định nghĩa cấp mô-đun; 44 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/browser/redacted_view.py | 132 / 5 | Cấu trúc đã thấy: _record, _headers, request_view, request_excerpt. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 7 định nghĩa cấp mô-đun; 26 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/browser/scoped_store.py | 95 / 0 | Cấu trúc đã thấy: ScopedCaptureStore. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 10 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/browser/selection.py](#file-src-browser-selection-py) | 150 / 4 | Lựa chọn capture cho một lượt và kiểm tra baseline cùng các revision trước khi sử dụng. | B | 5 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/browser/server.py | 395 / 0 | Cấu trúc đã thấy: DataclassJSONEncoder, IngestServerOptions, IngestServerHandle, BurpBridgeState. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 14 định nghĩa cấp mô-đun; 45 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/browser/store.py](#file-src-browser-store-py) | 674 / 7 | Bộ nhớ capture có giới hạn cho request/endpoint/Burp task và dữ liệu ingest. | B | 16 định nghĩa cấp mô-đun; 75 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/cli/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/cli/headless.py | 256 / 4 | Cấu trúc đã thấy: UnavailableInput, RunSignal, EventSink, PrivateDiagnostics. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 39 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/cli/help.py | 64 / 0 | Cấu trúc đã thấy: print_help. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/cli/main.py | 39 / 2 | Cấu trúc đã thấy: _runtime, __getattr__, cli_main. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/cli/prompt_file.py | 44 / 0 | Cấu trúc đã thấy: PromptFileError, read_prompt_file. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/cli/runtime.py](#file-src-cli-runtime-py) | 1628 / 15 | Wiring chính của ứng dụng: đọc flags/config, tạo client/stores, đăng ký tools, dựng Agent, khôi phục phiên và chọn giao diện/headless. | B | 29 định nghĩa cấp mô-đun; 186 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/cli/terminal_input.py | 155 / 3 | Cấu trúc đã thấy: has_terminal, read_terminal_line, TerminalInput. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 28 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/config/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/config/config.py | 819 / 5 | Phần cấu hình/giao thức provider; thấy Backend, MCPServerConfig, PluginConfig. | C — tạm hoãn | 38 định nghĩa cấp mô-đun; 79 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/coverage/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/coverage/context.py | 144 / 6 | Cấu trúc đã thấy: CoverageContext, normalize_contextual_endpoint, project_candidate_coverage. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 27 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/coverage/store.py](#file-src-coverage-store-py) | 708 / 17 | Lưu dấu kiểm thử theo endpoint/tham số/lớp và ngữ cảnh, đồng bộ từ ValidationResult và tổng hợp báo cáo. | B | 6 định nghĩa cấp mô-đun; 63 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/engagement/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/engagement/safeguards.py | 43 / 0 | Cấu trúc đã thấy: is_session_authorization_text. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/engagement/state.py](#file-src-engagement-state-py) | 219 / 0 | Lưu phạm vi HTTP/TCP và revision của engagement. | B | 6 định nghĩa cấp mô-đun; 29 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/engagement/store.py | 105 / 0 | Cấu trúc đã thấy: EngagementStore, _same_file, _truncate, _with_marker. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 13 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/findings/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/findings/classification.py | 42 / 2 | Phần báo cáo/phân loại bổ trợ; thấy VulnClassification, _legacy_classification, classify. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/findings/cwe_enrichment.py | 94 / 2 | Phần báo cáo/phân loại bổ trợ; thấy TrustedSource, validate_payload. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 18 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/findings/cwe_review.py | 233 / 5 | Phần báo cáo/phân loại bổ trợ; thấy brief, review_finding, enrich_missing. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 32 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/findings/http_request.py | 521 / 2 | Phần báo cáo/phân loại bổ trợ; thấy finding_request_for_burp, http_request_from_curl, fallback_request. | C — tạm hoãn | 9 định nghĩa cấp mô-đun; 68 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/findings/presentation.py | 179 / 4 | Phần báo cáo/phân loại bổ trợ; thấy SummaryContext, EvidenceLink, relative_link. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 27 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| [src/findings/store.py](#file-src-findings-store-py) | 801 / 20 | Lưu báo cáo Finding chuẩn, tên không va chạm và bản xuất dẫn xuất. | B | 21 định nghĩa cấp mô-đun; 113 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/intelligence/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/intelligence/store.py](#file-src-intelligence-store-py) | 1398 / 35 | Tích lũy scenario có thể tái sử dụng từ snapshot và truy hồi tri thức phù hợp. | B | 56 định nghĩa cấp mô-đun; 150 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/llm/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/llm/core/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/llm/core/client.py](#file-src-llm-core-client-py) | 68 / 3 | Định nghĩa giao diện client chat, streaming và ping. | B | 5 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/llm/core/factory.py | 213 / 0 | Cấu trúc đã thấy: new_from_config. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 10 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/core/models.py | 188 / 4 | Cấu trúc đã thấy: list_models, _parse_models, _prefer_gemini_recommended, _prefer_openrouter_models. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 25 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/core/reasoning.py | 56 / 1 | Cấu trúc đã thấy: ReasoningLevel, ReasoningPurpose, ReasoningCapabilities, ReasoningResolution. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 5 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/core/tool_schema.py | 30 / 0 | Cấu trúc đã thấy: normalize_tool_spec. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 7 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/llm/core/types.py](#file-src-llm-core-types-py) | 148 / 34 | Các cấu trúc trao đổi LLM: Message, ToolCall, schema, ChatRequest/Response và dữ liệu provider. | B | 10 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/llm/providers/__init__.py | 268 / 10 | Phần cấu hình/giao thức provider; thấy validate_base_url, _is_loopback, kimi_locks_temperature. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 15 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/providers/anthropic.py | 224 / 0 | Phần cấu hình/giao thức provider; thấy AnthropicClient, block_to_tool_call, map_finish_reason. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 22 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/providers/gemini.py | 532 / 4 | Phần cấu hình/giao thức provider; thấy gemini_reasoning_capabilities, _emit_delta, _CompatToolCall. | C — tạm hoãn | 11 định nghĩa cấp mô-đun; 72 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/providers/openai.py | 531 / 18 | Phần cấu hình/giao thức provider; thấy _emit_delta, _kimi_thinking_requested, reasoning_replay_eligible. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 57 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/runtime/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/llm/runtime/context_budget.py](#file-src-llm-runtime-context-budget-py) | 72 / 6 | Xác định giới hạn input cứng tùy client/model và phần dự phòng output/sai số. | B | 4 định nghĩa cấp mô-đun; 6 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/llm/runtime/metrics.py | 131 / 3 | Cấu trúc đã thấy: _count, TokenUsage, openai_chat_usage, anthropic_usage. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 7 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/runtime/model_warnings.py | 65 / 0 | Cấu trúc đã thấy: model_reliability_warning, infer_model_billions, format_billions. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 5 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/runtime/probe.py | 162 / 0 | Cấu trúc đã thấy: ProbeResult, probe_tool_support, _probe_chat. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 10 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/runtime/provider_runtime.py | 257 / 5 | Phần cấu hình/giao thức provider; thấy ProviderRuntime, PreparedProviderSwitch, build_startup_runtime. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 21 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/runtime/validation_budget.py | 123 / 5 | Cấu trúc đã thấy: ValidationBudgetExceeded, ValidationBudget, BudgetTransport. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 12 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/llm/transport/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/llm/transport/errors.py | 286 / 0 | Phần cấu hình/giao thức provider; thấy ProviderControlError, provider_http_error, provider_transport_error. | C — tạm hoãn | 9 định nghĩa cấp mô-đun; 28 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/transport/http.py | 195 / 0 | Phần cấu hình/giao thức provider; thấy new_provider_async_client, new_provider_session, aborted. | C — tạm hoãn | 11 định nghĩa cấp mô-đun; 26 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/llm/transport/retry.py | 78 / 0 | Phần cấu hình/giao thức provider; thấy RetryInfo, RetryOptions, _aborted. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cơ chế quan trọng nhưng cần đợt đọc chuyên biệt; không tự diễn giải transaction/encoding |
| src/logger/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/logger/hang_diagnostics.py | 129 / 1 | Cấu trúc đã thấy: HangDiagnostics. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/logger/logger.py | 330 / 4 | Cấu trúc đã thấy: _base_logger, JsonFormatter, _safe_extra, default_log_path. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 18 định nghĩa cấp mô-đun; 25 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/logger/session_debug.py | 246 / 2 | Cấu trúc đã thấy: SessionDebugLog, DisabledSessionDebugLog, FileSessionDebugLog, SessionDebugOptions. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/logger/writer.py | 86 / 2 | Cấu trúc đã thấy: BackgroundWriter. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/memory/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/memory/store.py](#file-src-memory-store-py) | 493 / 0 | Lưu các fact bền có nguồn và tìm kiếm theo nội dung/mức liên quan. | B | 5 định nghĩa cấp mô-đun; 64 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/paths.py | 87 / 2 | Cấu trúc đã thấy: user_data_root, project_root, project_data_root, project_artifact_root. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 7 định nghĩa cấp mô-đun; 7 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/permission/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/permission/network/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/permission/network/control.py | 23 / 0 | Cấu trúc đã thấy: parse_lab_spec. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 3 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/permission/network/grants.py](#file-src-permission-network-grants-py) | 1018 / 31 | Quản lý quyền HTTP theo origin, giới hạn, thời hạn, review, receipt và reservation. | A | 15 định nghĩa cấp mô-đun; 141 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/permission/network/transport.py](#file-src-permission-network-transport-py) | 254 / 8 | Gửi HTTP qua scope/receipt/reservation, ghim địa chỉ đã kiểm tra và ghi observation theo độ đầy đủ. | B | 5 định nghĩa cấp mô-đun; 38 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/permission/permission.py | 162 / 6 | Cấu trúc đã thấy: UserControlledRefusal, PermissionReviewStale, PermissionPolicyBlocked, OperatorInputUnavailable. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 11 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/permission/runtime/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/permission/runtime/execution.py](#file-src-permission-runtime-execution-py) | 531 / 15 | Kiểm soát phạm vi và quyền cho thao tác runtime, vòng đời review/receipt và số lượng dispatch. | A | 11 định nghĩa cấp mô-đun; 81 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/permission/runtime/generic_validation.py](#file-src-permission-runtime-generic-validation-py) | 438 / 21 | Ràng buộc phép thử dự phòng vào ngữ cảnh runtime đã kiểm chứng, giới hạn tool/request và thời gian hiệu lực. | B | 5 định nghĩa cấp mô-đun; 67 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/permission/runtime/invocations.py | 151 / 4 | Cấu trúc đã thấy: ReviewTurn, ReviewGuard, capture_review, controller_admission. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 9 định nghĩa cấp mô-đun; 16 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/permission/runtime/observations.py](#file-src-permission-runtime-observations-py) | 372 / 16 | Ghi nhận và kiểm tra dữ liệu quan sát do runtime/capture bridge tạo. | B | 5 định nghĩa cấp mô-đun; 38 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/redaction/redact.py](#file-src-redaction-redact-py) | 501 / 29 | Che trường bí mật và giữ cấu trúc dữ liệu cần cho kiểm thử, với xử lý riêng theo kiểu payload và marker. | B | 14 định nghĩa cấp mô-đun; 66 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/report/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/report/builder.py | 654 / 11 | Phần báo cáo/phân loại bổ trợ; thấy origin, owned_origin, endpoint_matches_origin. | C — tạm hoãn | 17 định nghĩa cấp mô-đun; 123 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/report/model.py | 146 / 0 | Phần báo cáo/phân loại bổ trợ; thấy ReportError, Record, freeze. | C — tạm hoãn | 7 định nghĩa cấp mô-đun; 15 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/report/output.py | 177 / 5 | Phần báo cáo/phân loại bổ trợ; thấy validate_filename, default_filename, _directory. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 30 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/report/pdf.py | 184 / 3 | Phần báo cáo/phân loại bổ trợ; thấy BoundedBuffer, _font_bytes, render_pdf. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 23 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| src/session/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/session/store.py](#file-src-session-store-py) | 763 / 10 | Đọc/ghi phiên gồm hội thoại, Target, SessionMemory và Workflow theo schema. | B | 22 định nghĩa cấp mô-đun; 91 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/session/tool_results.py](#file-src-session-tool-results-py) | 378 / 13 | Lưu Tool output ngoài lịch sử bằng file riêng tư có hash, provenance và binding project/session/generation. | B | 8 định nghĩa cấp mô-đun; 53 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/skills/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/skills/artifacts.py | 63 / 0 | Cấu trúc đã thấy: target_identifier, validate_completion_artifact_template, completion_artifact_path, resolve_project_artifact. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 7 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/skills/discovery.py | 53 / 0 | Cấu trúc đã thấy: _lexical_resolve, builtin_skills_dir, skill_search_dirs. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/skills/load_skill.py](#file-src-skills-load-skill-py) | 116 / 2 | Công cụ trả playbook của một Skill hợp lệ cho Agent. | B | 1 định nghĩa cấp mô-đun; 5 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/skills/registry.py](#file-src-skills-registry-py) | 450 / 1 | Tìm và kiểm tra metadata Skill, lưu registry và materialize playbook khi cần. | B | 14 định nghĩa cấp mô-đun; 51 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/skills/reload.py | 76 / 0 | Cấu trúc đã thấy: read_snapshot, publish_snapshot, SkillReloader. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/skills/template.py | 38 / 0 | Cấu trúc đã thấy: render_skill_template. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/skills/transactions.py | 53 / 0 | Cấu trúc đã thấy: skill_changes. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/target/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/target/input_admission.py | 96 / 3 | Cấu trúc đã thấy: identity_text, canonical_endpoint, admit_input_fields. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 20 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/target/origin.py | 91 / 0 | Cấu trúc đã thấy: HTTPOrigin, _url_host. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/target/target.py](#file-src-target-target-py) | 107 / 0 | Giữ URL mục tiêu và revision của session. | B | 3 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/tools/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/common/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/common/aliases.py | 49 / 0 | Cấu trúc đã thấy: canonical_tool_name. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/approval_display.py | 33 / 0 | Cấu trúc đã thấy: redact_approval. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 1 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/arguments.py | 29 / 2 | Cấu trúc đã thấy: string_fields, positive_integer. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 6 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/ask.py | 481 / 17 | Cấu trúc đã thấy: Option, Question, AskPrompter, TCPScopePrompter. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 41 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/tools/common/browser_capture.py](#file-src-tools-common-browser-capture-py) | 396 / 0 | Cung cấp công cụ đọc/xóa capture với policy và scoped store, đồng thời nhập observation qua bridge đáng tin khi đủ điều kiện.. | B | 13 định nghĩa cấp mô-đun; 15 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/tools/common/outcome.py | 81 / 1 | Cấu trúc đã thấy: annotate_error, RecoveryReceipt, ToolOutput. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 1 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/permission_status.py | 28 / 0 | Cấu trúc đã thấy: PermissionStatusTool. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 2 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/tools/common/registry.py](#file-src-tools-common-registry-py) | 345 / 11 | Quản lý công cụ và điều phối một lời gọi tới adapter đã đăng ký. | A | 5 định nghĩa cấp mô-đun; 26 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/tools/common/runtime_metadata.py | 261 / 14 | Cấu trúc đã thấy: _counter, StreamCapture, BrokerHTTPMetadata, RuntimeMetadata. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 9 định nghĩa cấp mô-đun; 32 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/tool_display.py | 38 / 1 | Cấu trúc đã thấy: display_tool_name, browser_tool_name, title_case. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 2 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/tool_result.py | 415 / 16 | Cấu trúc đã thấy: HTTPObservationUnavailable, ReadToolResult, ReadHTTPObservation, ReadDiscoverySource. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 40 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/common/types.py | 116 / 0 | Cấu trúc đã thấy: PermissionHints, ToolSummary, Tool, SummarizableTool. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 12 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/discovery/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/discovery/common.py | 234 / 0 | Cấu trúc đã thấy: DiscoveryScope, resolve_discovery_scope, validate_relative_path, normalize_host. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 10 định nghĩa cấp mô-đun; 45 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/discovery/content.py | 696 / 6 | Cấu trúc đã thấy: NativeDiscoveryResult, ContentDiscoveryTool. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 58 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/discovery/service.py | 764 / 16 | Cấu trúc đã thấy: MissingTCPScopeError, ServiceDiscoveryTool, TCPScopeRequest, TCPScopeRequests. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 83 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/execution/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/execution/file.py | 589 / 0 | Cấu trúc đã thấy: _artifact_permission_hints, decode_utf8_capped, real_resolve, gate_sensitive_path. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 12 định nghĩa cấp mô-đun; 32 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/execution/plugin.py | 70 / 2 | Cấu trúc đã thấy: CommandPluginTool, run_plugin. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/execution/search.py | 506 / 0 | Cấu trúc đã thấy: GlobTool, GrepTool, glob_files, glob_entries. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 12 định nghĩa cấp mô-đun; 37 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/execution/sensitive.py | 138 / 4 | Cấu trúc đã thấy: is_sensitive_path, matches_path. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/tools/execution/shell.py](#file-src-tools-execution-shell-py) | 466 / 11 | Chạy command trong tiến trình của tài khoản operator, thu stdout/stderr có giới hạn và quản lý hủy/timeout theo process group. | B | 9 định nghĩa cấp mô-đun; 44 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/tools/http/__init__.py | 5 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/http/context.py | 78 / 0 | Cấu trúc đã thấy: HTTPContextStore. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 12 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/tools/http/http_tool.py](#file-src-tools-http-http-tool-py) | 870 / 49 | Chuẩn bị request HTTP, xin/nhận quyền qua policy, gửi qua transport được kiểm soát và ghi metadata kết quả. | B | 2 định nghĩa cấp mô-đun; 123 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/tools/http/private_host.py](#file-src-tools-http-private-host-py) | 386 / 0 | Phát hiện địa chỉ private/loopback/link-local và xin quyết định qua mô hình quyền sẵn có. | B | 9 định nghĩa cấp mô-đun; 41 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/tools/http/request_builder.py](#file-src-tools-http-request-builder-py) | 403 / 1 | Dựng baseline và request đột biến từ capture theo đúng vị trí đầu vào, giữ origin và chỉ chấp nhận các biến đổi được hỗ trợ. | B | 15 định nghĩa cấp mô-đun; 92 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/tools/http/web.py | 539 / 5 | Cấu trúc đã thấy: _CacheEntry, _cache_get, _cache_set, clear_web_cache. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 24 định nghĩa cấp mô-đun; 65 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/skills/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/skills/paths.py | 179 / 9 | Cấu trúc đã thấy: resolve_skill_dir, contained_in, clamp_line_limit, list_files. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 21 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/skills/payloads.py | 205 / 0 | Cấu trúc đã thấy: ReadPayloadsTool. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/skills/skill_file.py | 180 / 0 | Cấu trúc đã thấy: ReadSkillFileTool. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/tools/workflow/__init__.py | 5 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/tools/workflow/action_view.py | 40 / 0 | Cấu trúc đã thấy: ActionView. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 2 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/tools/workflow/coverage.py](#file-src-tools-workflow-coverage-py) | 546 / 2 | Công cụ truy vấn Coverage và xử lý thao tác legacy theo chính sách; runtime có Policy chặn cập nhật mark trực tiếp để giữ nguồn chuẩn từ Workflow.. | B | 1 định nghĩa cấp mô-đun; 38 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/tools/workflow/finding.py](#file-src-tools-workflow-finding-py) | 483 / 17 | Công cụ tạo báo cáo Finding từ kết quả Workflow đủ điều kiện. | A | 2 định nghĩa cấp mô-đun; 51 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/tools/workflow/workflow_tool.py](#file-src-tools-workflow-workflow-tool-py) | 2845 / 87 | Cửa công cụ để Agent đăng ký Candidate/đầu vào, bắt đầu attempt, nộp bằng chứng/kết quả và cập nhật tiến độ. | A | 3 định nghĩa cấp mô-đun; 431 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/ui/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/bridges/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/bridges/ask_bridge.py | 108 / 0 | Lớp giao diện/cầu nối; thấy AskRequest, BridgedAskPrompter. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 14 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/bridges/perm_bridge.py | 268 / 9 | Lớp giao diện/cầu nối; thấy BridgedPermissionRequest, BridgedPrompter. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 39 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/commands/cwe_handler.py | 53 / 0 | Lớp giao diện/cầu nối; thấy start_cwe_review. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 5 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/menu_window.py | 77 / 9 | Lớp giao diện/cầu nối; thấy MenuWindow, compute_menu_window. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 1 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/model_picker.py | 345 / 3 | Lớp giao diện/cầu nối; thấy backend_label, model_description, fetch_and_pick_model. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 36 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/provider_picker.py | 1037 / 0 | Lớp giao diện/cầu nối; thấy ProviderPickerRequest, mask_api_key, _prompt_custom_model. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 54 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/report_handler.py | 231 / 7 | Lớp giao diện/cầu nối; thấy _record, capture_workflow, assessment_identity. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 29 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/skills_handler.py | 189 / 0 | Lớp giao diện/cầu nối; thấy handle_skills_command. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 14 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/slash_handler.py | 1195 / 15 | Lớp giao diện/cầu nối; thấy build_help_document, build_help_text, normalize_target_url. | C — tạm hoãn | 10 định nghĩa cấp mô-đun; 133 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/commands/slash_items.py | 141 / 0 | Lớp giao diện/cầu nối; thấy SlashItem, filter_slash. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 3 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/core/admission.py | 166 / 3 | Lớp giao diện/cầu nối; thấy PendingCall, invocation_call, call_metadata. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 35 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/app.py | 2124 / 24 | Lớp giao diện/cầu nối; thấy AbortEvent, AppProps, RunAgentOptions. | C — tạm hoãn | 11 định nghĩa cấp mô-đun; 268 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/custom_provider_adapter.py | 397 / 4 | Lớp giao diện/cầu nối; thấy CustomProviderProfile, CustomProviderAdapter, InMemoryCustomProviderAdapter. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 29 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/outcomes.py | 354 / 8 | Lớp giao diện/cầu nối; thấy ProgressRecord, OutcomeFacts, _evidence_summary. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 59 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/provider_types.py | 30 / 0 | Lớp giao diện/cầu nối; thấy ProviderChange, ConfigSnapshot. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/state.py | 731 / 16 | Lớp giao diện/cầu nối; thấy TranscriptEntry, TurnDetails, AppState. | C — tạm hoãn | 32 định nghĩa cấp mô-đun; 87 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/core/terminal_size.py | 59 / 0 | Lớp giao diện/cầu nối; thấy TerminalSize, get_terminal_size, terminal_columns. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/render/color_level.py | 16 / 0 | Lớp giao diện/cầu nối; thấy no_color_requested, color_level. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/help.py | 65 / 5 | Lớp giao diện/cầu nối; thấy HelpSection, HelpDocument, render_help. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 5 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/markdown.py | 331 / 2 | Lớp giao diện/cầu nối; thấy _style, _bold, _dim. | C — tạm hoãn | 20 định nghĩa cấp mô-đun; 37 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/modal.py | 169 / 1 | Lớp giao diện/cầu nối; thấy _input_style, _modal_text. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 36 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/permissions.py | 69 / 0 | Lớp giao diện/cầu nối; thấy yolo_target_summary, permissions_summary, permissions_details. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/sanitize.py | 26 / 5 | Lớp giao diện/cầu nối; thấy sanitize_text. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/render/shell_outcome.py | 96 / 0 | Lớp giao diện/cầu nối; thấy shell_issues, ShellResultParts, _parse_shell_result. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 13 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/theme.py | 60 / 0 | Lớp giao diện/cầu nối; thấy UIPalette, light_theme. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/utils/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/utils/ping.py | 82 / 0 | Lớp giao diện/cầu nối; thấy is_pinger, PingTask. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 11 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/utils/text_field.py | 182 / 0 | Lớp giao diện/cầu nối; thấy TextFieldState, clamp, position_of. | C — tạm hoãn | 13 định nghĩa cấp mô-đun; 10 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/__init__.py | 0 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/ui/widgets/ask_modal.py | 143 / 0 | Lớp giao diện/cầu nối; thấy AskModal. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 14 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/banner.py | 328 / 0 | Lớp giao diện/cầu nối; thấy BannerData, Pill, model_pill. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 13 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/cursor_static.py | 28 / 5 | Lớp giao diện/cầu nối; thấy CursorStatic. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/details_modal.py | 22 / 1 | Lớp giao diện/cầu nối; thấy BridgeCredentialsModal. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 3 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/input_box.py | 103 / 0 | Lớp giao diện/cầu nối; thấy InputSegment, InputLine, InputBox. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 7 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/permission_modal.py | 345 / 11 | Lớp giao diện/cầu nối; thấy _sensitive_action, _framed_action, PermissionModal. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 61 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/provider_picker_modal.py | 434 / 14 | Lớp giao diện/cầu nối; thấy ProviderPickerModal. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 70 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/skills_modal.py | 366 / 4 | Lớp giao diện/cầu nối; thấy SkillsModal, truncate. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 35 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/slash_menu.py | 101 / 0 | Lớp giao diện/cầu nối; thấy SlashMenuLine, SlashMenu. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 4 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/status_bar.py | 299 / 7 | Lớp giao diện/cầu nối; thấy format_elapsed, tool_pill, phase_label. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 24 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/terminal_size.py | 22 / 0 | Lớp giao diện/cầu nối; thấy TerminalSize, read_terminal_size. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/text_input_modal.py | 123 / 1 | Lớp giao diện/cầu nối; thấy TextInputRequest, TextInputModal. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 15 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/transcript.py | 271 / 7 | Lớp giao diện/cầu nối; thấy RoleStyle, Row, RenderedLine. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 26 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/transcript_view.py | 235 / 12 | Lớp giao diện/cầu nối; thấy TranscriptView. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 34 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/ui/widgets/turn_details_modal.py | 41 / 0 | Lớp giao diện/cầu nối; thấy TurnDetailsModal. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 3 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Kiểm kê riêng; chưa thiết kế chú thích UI trong lượt học cơ chế |
| src/version.py | 27 / 0 | Cấu trúc đã thấy: get_version, describe. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 2 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/vulnerability/__init__.py | 19 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/vulnerability/taxonomy.py | 156 / 15 | Cấu trúc đã thấy: VulnerabilityDefinition, _normalize_class_name, _build_catalog, normalize_candidate_class. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 13 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/workflow/__init__.py | 23 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/workflow/assessment.py](#file-src-workflow-assessment-py) | 545 / 19 | Ràng buộc attempt, nguồn quan sát, artifact và assessment với đúng Candidate/nhiệm vụ, rồi kiểm tra tính chấp nhận của kết quả. | A | 26 định nghĩa cấp mô-đun; 107 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/workflow/discovery/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/workflow/discovery/attribution.py | 58 / 3 | Cấu trúc đã thấy: record_attributed_input. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 6 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/workflow/discovery/input_view.py | 90 / 3 | Cấu trúc đã thấy: input_provenance, ordered_inputs, input_summary, input_page. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 4 định nghĩa cấp mô-đun; 9 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/workflow/discovery/inventory.py](#file-src-workflow-discovery-inventory-py) | 422 / 5 | Quản lý bản ghi nguồn/endpoint/provenance khám phá và chiếu dữ liệu để Agent xem công việc còn chờ. | B | 12 định nghĩa cấp mô-đun; 71 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/workflow/evidence/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/workflow/evidence/artifacts.py](#file-src-workflow-evidence-artifacts-py) | 474 / 20 | Tạo và kiểm tra bản chụp bằng chứng bất biến, giới hạn đường dẫn/size và liên kết nguồn. | B | 9 định nghĩa cấp mô-đun; 80 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/workflow/evidence/errors.py | 110 / 3 | Cấu trúc đã thấy: EvidenceSubmissionError, evidence_repair_kind. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/workflow/evidence/publication.py](#file-src-workflow-evidence-publication-py) | 95 / 4 | Công bố proof snapshot hoàn chỉnh bằng primitive không ghi đè, kiểm tra namespace và chỉ dọn tệp tạm do giao dịch sở hữu. | B | 3 định nghĩa cấp mô-đun; 14 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/workflow/evidence/recovery.py](#file-src-workflow-evidence-recovery-py) | 59 / 6 | Theo dõi ngân sách sửa/nộp bằng chứng theo attempt và mang tiếp ngân sách khi tiếp tục cùng nhiệm vụ. | B | 3 định nghĩa cấp mô-đun; 8 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/workflow/evidence/review.py](#file-src-workflow-evidence-review-py) | 41 / 1 | Tạo fingerprint để nhận biết dữ liệu review thay đổi trong lúc đọc/lưu báo cáo, và lấy confirmation binding phù hợp. | B | 3 định nghĩa cấp mô-đun; 1 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/workflow/evidence/source.py | 142 / 6 | Cấu trúc đã thấy: bind_source, identity, file_version, namespace_version. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 5 định nghĩa cấp mô-đun; 20 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/workflow/ownership.py](#file-src-workflow-ownership-py) | 78 / 0 | Chụp danh tính invocation native để dữ liệu được gắn đúng Workflow, Target, scope và policy/session. | B | 4 định nghĩa cấp mô-đun; 1 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/workflow/planning/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| [src/workflow/planning/goals.py](#file-src-workflow-planning-goals-py) | 233 / 7 | Định nghĩa RequestedGoal và trích lớp lỗ hổng được yêu cầu bằng quy tắc từ taxonomy/registered class labels. | B | 7 định nghĩa cấp mô-đun; 33 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| [src/workflow/state.py](#file-src-workflow-state-py) | 2621 / 70 | Định nghĩa dữ liệu và các chuyển trạng thái Workflow: mục tiêu, đầu vào, Candidate, attempt/result, pha và nghĩa vụ hoàn tất. | A | 26 định nghĩa cấp mô-đun; 408 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| src/workflow/validation/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| src/workflow/validation/context.py | 351 / 16 | Cấu trúc đã thấy: ValidationContext, without_transient_validation_context, _url, _enriched_content_type. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 7 định nghĩa cấp mô-đun; 58 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| src/workflow/validation/probe.py | 84 / 3 | Cấu trúc đã thấy: ProbeProposal. Trách nhiệm runtime chi tiết chưa xác minh. | C — tạm hoãn | 1 định nghĩa cấp mô-đun; 7 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Cầu nối/helper hoặc ngoài phần đã đọc sâu; không đề xuất từ tên hàm |
| [src/workflow/validation/route.py](#file-src-workflow-validation-route-py) | 80 / 0 | Chọn hướng xác minh từ Registry và kiểm tra điều kiện đầu vào cơ bản của generic route. | B | 3 định nghĩa cấp mô-đun; 17 khối rẽ/lặp/try | Theo Phần 6 / có chọn lọc | Đã đọc luồng chính; xem giới hạn mục G | Trực tiếp giúp giải thích cơ chế; có thiết kế riêng |
| scripts/cleanup.py | 238 / 5 | Python hỗ trợ vận hành/tích hợp; thấy CleanupError, Deletion, validate_path. | C — tạm hoãn | 8 định nghĩa cấp mô-đun; 52 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Đã kiểm kê ngoài src; chưa thiết kế sâu phần thực nghiệm/bridge |
| scripts/experiment_profile.py | 545 / 16 | Python hỗ trợ vận hành/tích hợp; thấy regular, digest, tree. | C — tạm hoãn | 17 định nghĩa cấp mô-đun; 105 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Đã kiểm kê ngoài src; chưa thiết kế sâu phần thực nghiệm/bridge |
| scripts/resume_experiment.py | 146 / 6 | Python hỗ trợ vận hành/tích hợp; thấy ResumeError, run_name, load_profile. | C — tạm hoãn | 6 định nghĩa cấp mô-đun; 25 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Đã kiểm kê ngoài src; chưa thiết kế sâu phần thực nghiệm/bridge |
| integrations/burp/kagent_burp.py | 469 / 20 | Python hỗ trợ vận hành/tích hợp; thấy _InitializeTab, BurpExtender. | C — tạm hoãn | 2 định nghĩa cấp mô-đun; 54 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Đã kiểm kê ngoài src; chưa thiết kế sâu phần thực nghiệm/bridge |
| components/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| components/cwe_mcp/__init__.py | 1 / 0 | Đóng gói mô-đun; không có định nghĩa hàm/class cấp mô-đun. | C — tạm hoãn | 0 định nghĩa cấp mô-đun; 0 khối rẽ/lặp/try | Không cần vùng riêng | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Không có luồng chính cần chú thích |
| components/cwe_mcp/catalog.py | 191 / 3 | Phần báo cáo/phân loại bổ trợ; thấy CatalogError, text, Catalog. | C — tạm hoãn | 3 định nghĩa cấp mô-đun; 41 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |
| components/cwe_mcp/contract.py | 165 / 0 | Phần báo cáo/phân loại bổ trợ; thấy StrictModel, CorpusIdentity, Manifest. | C — tạm hoãn | 12 định nghĩa cấp mô-đun; 13 khối rẽ/lặp/try | Chưa chốt / không thêm trong đợt này | Khảo sát cấu trúc; chưa rà sâu từng nhánh | Chưa ưu tiên cho Agent Loop và kết quả kiểm thử; cần đọc sâu nếu sửa |

**Tests:** phát hiện 428 file Python trong `tests/`; dùng để định vị các nhóm regression cho triển khai sau. Chưa chạy và chưa đọc từng test trong lần lập tài liệu này, vì vậy không ghi “đã kiểm thử” hoặc đưa 428 file này vào 232 file source/vận hành.


## 5. Thứ tự ưu tiên

Nhóm A gồm chín file quyết định luồng Agent, kế hoạch, Workflow, quyền và tính hợp lệ của Finding. Nhóm B bổ sung dữ liệu/ngữ cảnh và các cơ chế liên quan; mỗi file được chọn đều có thiết kế riêng ở Phần 6. Nhóm C không cần thêm chú thích trong đợt học này hoặc cần khảo sát sâu hơn trước khi quyết định.

A/B là **ưu tiên thiết kế chú thích cho việc học**, không phải phân hạng chất lượng hay an toàn của mã nguồn. Một file B vẫn có thể chứa bất biến quan trọng. UI, trình bày, cấu hình provider và test không được tự động coi là cần chú thích chỉ vì có nhiều dòng.

Thứ tự triển khai đề xuất sau khi duyệt: Agent/Planner → Workflow và assessment → Registry/quyền/HTTP → Evidence/Finding/Coverage → ngữ cảnh/phiên/tri thức → khởi động và các cầu nối. Các cảnh báo kỹ thuật phải được kiểm tra cùng mô-đun sở hữu chúng.

## 6. Thiết kế chi tiết theo từng file

Mỗi file có bảy phần A–G. Các câu bắt đầu bằng `#` trong bảng là **nội dung đề xuất**, chưa được ghi vào source.

**Chỉ mục các file có thiết kế riêng:**

- [src/agent/agent.py](#file-src-agent-agent-py) — A
- [src/agent/decision_planner.py](#file-src-agent-decision-planner-py) — A
- [src/workflow/state.py](#file-src-workflow-state-py) — A
- [src/workflow/assessment.py](#file-src-workflow-assessment-py) — A
- [src/tools/workflow/workflow_tool.py](#file-src-tools-workflow-workflow-tool-py) — A
- [src/tools/common/registry.py](#file-src-tools-common-registry-py) — A
- [src/permission/runtime/execution.py](#file-src-permission-runtime-execution-py) — A
- [src/permission/network/grants.py](#file-src-permission-network-grants-py) — A
- [src/tools/workflow/finding.py](#file-src-tools-workflow-finding-py) — A
- [src/agent/system_prompt.py](#file-src-agent-system-prompt-py) — B
- [src/agent/context_estimate.py](#file-src-agent-context-estimate-py) — B
- [src/agent/compaction.py](#file-src-agent-compaction-py) — B
- [src/agent/tool_results.py](#file-src-agent-tool-results-py) — B
- [src/skills/registry.py](#file-src-skills-registry-py) — B
- [src/skills/load_skill.py](#file-src-skills-load-skill-py) — B
- [src/session/store.py](#file-src-session-store-py) — B
- [src/workflow/evidence/artifacts.py](#file-src-workflow-evidence-artifacts-py) — B
- [src/permission/runtime/observations.py](#file-src-permission-runtime-observations-py) — B
- [src/workflow/validation/route.py](#file-src-workflow-validation-route-py) — B
- [src/permission/runtime/generic_validation.py](#file-src-permission-runtime-generic-validation-py) — B
- [src/tools/http/http_tool.py](#file-src-tools-http-http-tool-py) — B
- [src/tools/http/private_host.py](#file-src-tools-http-private-host-py) — B
- [src/permission/network/transport.py](#file-src-permission-network-transport-py) — B
- [src/coverage/store.py](#file-src-coverage-store-py) — B
- [src/tools/workflow/coverage.py](#file-src-tools-workflow-coverage-py) — B
- [src/findings/store.py](#file-src-findings-store-py) — B
- [src/intelligence/store.py](#file-src-intelligence-store-py) — B
- [src/memory/store.py](#file-src-memory-store-py) — B
- [src/target/target.py](#file-src-target-target-py) — B
- [src/engagement/state.py](#file-src-engagement-state-py) — B
- [src/browser/selection.py](#file-src-browser-selection-py) — B
- [src/browser/store.py](#file-src-browser-store-py) — B
- [src/tools/common/browser_capture.py](#file-src-tools-common-browser-capture-py) — B
- [src/cli/runtime.py](#file-src-cli-runtime-py) — B
- [src/llm/core/client.py](#file-src-llm-core-client-py) — B
- [src/llm/core/types.py](#file-src-llm-core-types-py) — B
- [src/redaction/redact.py](#file-src-redaction-redact-py) — B
- [src/agent/ownership.py](#file-src-agent-ownership-py) — B
- [src/workflow/ownership.py](#file-src-workflow-ownership-py) — B
- [src/workflow/planning/goals.py](#file-src-workflow-planning-goals-py) — B
- [src/workflow/evidence/recovery.py](#file-src-workflow-evidence-recovery-py) — B
- [src/workflow/evidence/publication.py](#file-src-workflow-evidence-publication-py) — B
- [src/workflow/evidence/review.py](#file-src-workflow-evidence-review-py) — B
- [src/workflow/discovery/inventory.py](#file-src-workflow-discovery-inventory-py) — B
- [src/tools/http/request_builder.py](#file-src-tools-http-request-builder-py) — B
- [src/tools/execution/shell.py](#file-src-tools-execution-shell-py) — B
- [src/llm/runtime/context_budget.py](#file-src-llm-runtime-context-budget-py) — B
- [src/session/tool_results.py](#file-src-session-tool-results-py) — B
- [src/agent/output_bounds.py](#file-src-agent-output-bounds-py) — B


<a id="file-src-agent-agent-py"></a>

### 6.1 — `src/agent/agent.py` (A)

**A. Vai trò.** Agent Core điều phối một lượt từ chuẩn bị ngữ cảnh, lập yêu cầu LLM, xử lý Tool Calls đến kết thúc và lưu phiên. File gọi Planner, Workflow, Permission và các store; không tự thay thế việc cấp quyền, xác minh bằng chứng hoặc hiện thực từng công cụ.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== KIỂU DỮ LIỆU VÀ TIỆN ÍCH CHO AGENT ===== | import đầu file; trước nhóm hằng số sau import | 1–684 | Nhận diện cấu hình, trạng thái Tool Call, Skill activation và bộ lọc phản hồi. |
| # ===== KHỞI TẠO VÀ TRI THỨC ===== | class Agent | 685–1222 | Khởi tạo phụ thuộc, cấu hình, Memory và Intelligence. |
| # ===== HỢP ĐỒNG SKILL VÀ CHUẨN BỊ YÊU CẦU ===== | inject_skill() và nhóm quản lý Skill trước đó | 1224–1826 | Giới hạn công cụ, chiếu playbook vào request, nối Planner và kiểm soát dung lượng. |
| # ===== PHIÊN LÀM VIỆC VÀ MỤC TIÊU ===== | _checkpoint_workflow() và các hàm checkpoint ngay trước | 1828–2274 | Lưu/khôi phục phiên, Target và capture được chọn. |
| # ===== TRẠNG THÁI KIỂM THỬ VÀ NGỮ CẢNH PLANNER ===== | nhóm available phases; sau initialize_target_from_user_request() | 2276–3472 | Tổng hợp Workflow, mục tiêu và Candidate cho điều phối. |
| # ===== PHẠM VI VÀ THEO DÕI LƯỢT CHẠY ===== | nhóm kiểm tra TCP scope | 3474–3789 | Cầu nối khai báo phạm vi và số liệu chẩn đoán. |
| # ===== ĐIỀU PHỐI VÒNG LẶP AGENT ===== | run(), trước các decorator | 3793–4728 | Vòng đời lượt và hai nhánh có/không Tool Calls. |
| # ===== PHỤC HỒI VÀ TỔNG HỢP KẾT QUẢ ===== | _independent_recovery_candidates() | 4730–5196 | Đóng attempt, giới hạn sửa bằng chứng và phản hồi cuối. |
| # ===== GỌI LLM VÀ KIỂM SOÁT NGỮ CẢNH ===== | _chat_for_turn() | 5198–5582 | Kiểm tra request hiện hành và giảm dữ liệu công cụ khi cần. |
| # ===== ĐIỀU PHỐI CÔNG CỤ VÀ GHI NHẬN KẾT QUẢ ===== | execute_tool_calls() và tiện ích ngay trước | 5584–6502 | Chọn cách chạy, kiểm tra, thực thi và ghi kết quả. |
| # ===== STREAMING VÀ NÉN NGỮ CẢNH ===== | chat() | 6504–7002 | Giao tiếp client, Compaction và cập nhật SessionMemory. |
| # ===== HÀM HỖ TRỢ NGOÀI LỚP ===== | hàm đầu tiên sau class Agent | 7005–7516 | Lịch sử, Tool Call còn dang dở, phát sự kiện và tác vụ song song. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Agent.__init__() | Gắn client, tools, stores và trạng thái lượt. | Viết lại/gộp | # Khởi tạo Agent cùng các thành phần dùng để suy luận, thực thi và lưu trạng thái. | Không giải thích toàn bộ từng store trong constructor. |
| _workflow_request_view() | Tạo góc nhìn Workflow và định hướng cho request. | Bổ sung | # Lấy trạng thái hiện tại để chuẩn bị định hướng Planner và các thao tác LLM được thấy. | Có build_decision_plan(), action view và dữ liệu Workflow. |
| _prepare_turn_request() | Đảm bảo request còn khớp trạng thái trước gửi. | Bổ sung | # Chuẩn bị request từ trạng thái hiện hành và kiểm tra lại nếu Workflow thay đổi. | Có vòng kiểm tra độ mới; không giữ khóa qua lời gọi mạng. |
| _initialize_request_objective() | Xác định/tái dùng mục tiêu của yêu cầu. | Gộp | # Xác định mục tiêu của lượt chạy và giữ đúng phạm vi khi tiếp tục công việc cũ. | Nhận diện Whole-target, Direct và candidate_validation. |
| _planner_context() | Chiếu trạng thái thành PlannerContext. | Bổ sung | # Tổng hợp mục tiêu, Candidate và tiến độ để Planner lựa chọn công việc tiếp theo. | Hàm tổng hợp dữ liệu, không chọn Skill bằng metadata tại đây. |
| run() | Quản lý vòng đời và quyền sở hữu lượt. | Giữ ý/viết lại | # Quản lý một lượt Agent, xử lý hủy hoặc lỗi và lưu trạng thái khi kết thúc. | Decorators, busy check, try/finally. |
| run_inner() | Điều phối các bước suy luận. | Giữ ý | # Điều phối lượt Agent: chuẩn bị ngữ cảnh, gọi LLM, xử lý công cụ và quyết định tiếp tục hoặc kết thúc. | Bao gồm các chế độ; không đồng nhất Tool Calls với Whole-target. |
| execute_tool_calls() | Chọn tuần tự/song song và ghi kết quả. | Viết lại | # Điều phối nhóm Tool Calls và ghi lại kết quả của từng yêu cầu. | ask_user, stateful và song song là ba đường khác nhau. |
| run_parsed_tool_call() | Kiểm tra và chuyển một lời gọi sang registry. | Bổ sung | # Kiểm tra lời gọi công cụ theo trạng thái hiện tại rồi chuyển sang Tool Registry. | Registry/Policy giữ trách nhiệm quyền và thực thi. |
| _whole_target_synthesis() | Tổng hợp cuối không cung cấp tools. | Viết lại | # Yêu cầu LLM tổng hợp kết quả và phần chưa hoàn thành mà không gọi thêm công cụ. | Tên hàm không giới hạn mọi caller vào Whole-target. |
| apply_compaction_summary() | Chỉ nhận bản tóm tắt đủ hiệu quả. | Bổ sung | # Chỉ áp dụng bản tóm tắt khi ngữ cảnh mới đạt mức giảm cần thiết. | Không ghi SessionMemory trước khi chấp nhận phép giảm. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| run_inner() | if isinstance(opts, dict): | Chuẩn bị lượt | # Chuẩn bị cấu hình công cụ, mức suy luận và trạng thái Skill cho lượt chạy Agent. | Gom các bước chuẩn bị, không chỉ nói đổi dict. |
| run_inner() | if tools_enabled and not requested_goals_cancelled: trước initialize_target_from_user_request() | Target và quyền | # Xác định Target cần kiểm thử và đồng bộ thông tin phục vụ kiểm soát quyền. | Đồng bộ dữ liệu không phải cấp quyền. |
| run_inner() | khối gọi _initialize_request_objective() | Mục tiêu | # Khởi tạo hoặc cập nhật mục tiêu xử lý từ yêu cầu của người dùng. | Có tái dùng và hủy mục tiêu. |
| run_inner() | nhóm history / System Prompt / injections | Ngữ cảnh | # Chuẩn bị lịch sử hội thoại, System Prompt và các thông tin bổ sung cho LLM. | Không nói mọi dữ liệu là chỉ dẫn đáng tin. |
| run_inner() | view = self._workflow_request_view(...) | Workflow và tools | # Chuẩn bị thông tin Workflow và các công cụ sẽ cung cấp cho LLM. | Danh sách/schema không cấp quyền. |
| run_inner() | khối build_intelligence_context() và recall_curated_memory() | Tri thức | # Tìm tri thức và Memory phù hợp; chỉ đưa phần có nội dung vào ngữ cảnh. | Không bắt buộc học mới trước khi truy hồi. |
| run_inner() | khối kiểm tra áp lực ngữ cảnh trước ghi user message | Compaction | # Nén lịch sử khi ngữ cảnh vượt ngưỡng, trước khi thêm yêu cầu mới. | Phân biệt nén lịch sử và cắt Tool output. |
| run_inner() | khối thêm user message và tạo working | Working Context | # Lưu yêu cầu vào lịch sử và tạo Working Context cho lượt gọi LLM. | Working là dữ liệu gửi trong lượt; không phải kho bền độc lập. |
| run_inner() | khối whole_target / requested_goal_run / max_steps | Chế độ | # Xác định chế độ kiểm thử, các mục tiêu đang theo dõi và số bước tối đa. | requested_goal_run còn bao hàm candidate_validation. |
| run_inner() | for step in range(max_steps): | Agent Loop | # Mỗi bước gọi LLM rồi xử lý phản hồi để tiếp tục hoặc kết thúc lượt. | Nhiều Tool Calls cùng phản hồi vẫn một bước. |
| run_inner() | ChatRequest(...) trong vòng lặp | Lời gọi LLM | # Tạo request từ ngữ cảnh và gọi LLM với các công cụ đang được cung cấp. | _chat_for_turn còn kiểm tra độ mới và dung lượng. |
| run_inner() | has_tool_calls = ... | Rẽ nhánh | # Kiểm tra phản hồi có Tool Calls để chọn nhánh xử lý tiếp theo. | Không suy ra chế độ từ điều kiện này. |
| run_inner() | khối retry Tool Call sai định dạng trước nhánh chính | Retry có giới hạn | # Cho LLM sửa Tool Call sai định dạng trong giới hạn cho phép. | Không đặt nhãn không Tool Calls lên nhánh retry. |
| run_inner() | if not has_tool_calls: chính, khoảng dòng 4341 | Không Tool Calls | # Không có Tool Calls: xét điều kiện tiếp tục hoặc kết thúc theo trạng thái nhiệm vụ. | Không luôn return ngay. |
| run_inner() | if whole_target: bên trong nhánh không Tool Calls | Whole-target | # Whole-target: kiểm tra hoàn thành, công việc còn lại, trở ngại và giới hạn bước. | Có continuation/handoff bị chặn có giới hạn. |
| run_inner() | if requested_goal_run: sau nhánh Whole-target không Tool Calls | Có mục tiêu cụ thể | # Nhiệm vụ có mục tiêu cụ thể: kiểm tra kết quả và công việc còn có thể tiếp tục. | Thay nhãn Direct quá hẹp; gồm candidate_validation. |
| run_inner() | nhánh trả lời thông thường sau các kiểm tra mục tiêu | Phản hồi thông thường | # Yêu cầu thông thường: kết thúc bằng phản hồi của LLM hoặc thông tin bị chặn. | Không áp dụng quy trình tổng thể cho truy vấn giải thích. |
| run_inner() | nhóm xử lý Tool Calls sau nhánh không Tool Calls | Có Tool Calls | # Có Tool Calls: xử lý công cụ theo cùng cơ chế cho các chế độ kiểm thử. | Tránh có Tool Calls = Whole-target. |
| run_inner() | await self.execute_tool_calls(...) | Thực thi | # Thực thi nhóm Tool Calls và bổ sung kết quả vào ngữ cảnh cho bước sau. | Đi qua Registry và lớp quyền. |
| run_inner() | khối all_refused / ask_user thiếu phản hồi | Dừng do người dùng | # Kết thúc lượt khi toàn bộ lời gọi bị từ chối hoặc ask_user không nhận được phản hồi. | Không gọi một thao tác thất bại riêng là toàn bộ bị từ chối. |
| run_inner() | khối evidence repair sau kết quả tools | Giới hạn sửa bằng chứng | # Theo dõi việc sửa bằng chứng và dừng nhánh sửa khi hết ngân sách cho phép. | Ngân sách sửa khác max_steps và HTTP budget. |
| run_inner() | if whole_target: sau thực thi tools, khoảng dòng 4601 | Tiến độ Whole-target | # Whole-target: kiểm tra hoàn thành, bị chặn hoặc công việc còn lại sau khi chạy công cụ. | Khác nhánh phát văn bản trước công cụ. |
| run_inner() | if requested_goal_run and not whole_target: sau tools | Tiến độ mục tiêu cụ thể | # Nhiệm vụ có mục tiêu cụ thể: cập nhật tiến độ và kiểm tra trở ngại sau công cụ. | Sửa nhãn Direct thứ hai vì phạm vi rộng hơn. |
| run_inner() | các khối đạt max_steps và gọi _whole_target_synthesis() | Giới hạn bước | # Hết số bước: tổng hợp kết quả và phần chưa hoàn thành mà không cung cấp công cụ. | Phải giữ kiểm tra ở cả hai nhánh; không thêm chú thích lặp ở mỗi return. |
| _prepare_turn_request() | vòng thử lấy Workflow snapshot và kiểm tra signature | Tính hiện hành | # Lấy trạng thái dưới khóa, chuẩn bị request ngoài khóa rồi kiểm tra lại độ mới. | Không giữ khóa trong bước có thể chờ lâu; giới hạn số lần thử. |
| execute_tool_calls() | nhóm ask_user trước xử lý thông thường | Hỏi người dùng | # Ưu tiên ask_user và trả trạng thái hoãn cho các lời gọi còn lại. | Không nói tự động chạy tiếp mọi lời gọi cũ sau câu trả lời. |
| execute_tool_calls() | nhánh len<=1 hoặc công cụ trong STATEFUL_TOOLS | Tuần tự | # Chạy lần lượt khi có một lời gọi hoặc có công cụ cập nhật Skill/Workflow. | Tên tập stateful cụ thể; không hứa mọi tool thay đổi gì cũng tự nhận diện. |
| execute_tool_calls() | nhánh chạy đồng thời qua giới hạn MAX_PARALLEL_TOOLS | Song song | # Chạy các lời gọi độc lập trong giới hạn đồng thời và ghi kết quả về đúng yêu cầu. | Completion events có thể khác thứ tự lịch sử. |
| execute_tool_calls() | nhánh hủy nhóm song song | Hủy tác vụ | # Chờ các tác vụ đã nhận thực thi được thu dọn và giữ lại kết quả đã hoàn tất. | Không mất kết quả sibling khi một task bị hủy. |
| _checkpoint_workflow() | khối shield/join save | Lưu khi hủy | # Hoàn tất lần ghi đang chạy trước khi xử lý tiếp việc hủy hoặc báo lỗi lưu. | Tránh writer nền thay đổi file sau cleanup. |
| resume_saved() | khối khôi phục session và làm mới trạng thái | Khôi phục | # Khôi phục dữ liệu phiên, đồng thời loại bỏ trạng thái lượt và quyền tạm thời cũ. | Không ghi phục hồi quyền. |
| record_tool_result() | nhóm ghi history/working và Skill contract | Kết quả công cụ | # Ghi kết quả công cụ và chỉ cập nhật hợp đồng Skill khi kết quả nạp còn hợp lệ. | Không tin tên tool hoặc nội dung văn bản tự khai. |
| apply_compaction_summary() | kiểm tra projected savings trước cập nhật state | Chấp nhận Compaction | # Kiểm tra mức giảm trước khi thay lịch sử và SessionMemory bằng bản tóm tắt. | Bảo toàn thứ tự kiểm tra rồi commit. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| run_inner(), 22 chú thích Việt | Phần lớn đã đúng; hai nhãn Direct có mục tiêu chưa bao hết requested_goal_run. | Giữ ý/viết lại | Dùng “Nhiệm vụ có mục tiêu cụ thể” tại hai nhánh, giữ nhãn Whole-target riêng. | Code còn chế độ candidate_validation. |
| _initialize_request_objective(), khoảng 2958–2969 | Ba dòng giải thích và dòng # trống. | Gộp/bỏ | Gộp thành một câu trước hàm; bỏ # trống nếu không có mục đích phân vùng. | Không mất thông tin phân loại mục tiêu. |
| nhóm Skill activation / projection / stale request | Ràng buộc nhận diện Skill và request còn hiệu lực. | Viết lại tại đúng khối | Giữ rõ phiên bản Skill, quyền sở hữu lượt và thời điểm tái kiểm tra. | Không thay bằng chú thích chung ở đầu file. |
| checkpoint / task cancellation / evidence closure | Thông tin kỹ thuật về join, commit và đóng attempt. | Viết lại, giữ tại nhánh | Diễn đạt tiếng Việt nhưng giữ điều kiện hủy, trạng thái đã commit và nguồn dữ liệu. | Không thể bỏ chỉ vì khó học lượt đầu. |
| các helper cắt nội dung, hiển thị và phép gán hiển nhiên | Có thể trùng với tên hàm hoặc chú thích mức vùng. | Gộp/bỏ có chọn lọc | Chỉ giữ lý do giới hạn, bảo mật hoặc tính toàn vẹn; bỏ lời kể thao tác hiển nhiên. | Không bỏ cảnh báo về dữ liệu HTTP hoặc markers. |
| docstring, directives, prompt/f-string chứa # | Không phải chú thích giải thích được phép chuẩn hóa. | Giữ nguyên | Không dịch, không chuyển vị trí, không thay đổi nội dung. | Bảo toàn token và hành vi. |

**F. Những điểm dễ hiểu sai.**

- Có/không Tool Calls độc lập với Whole-target/Direct; nhánh retry sai định dạng không phải nhánh chính không Tool Calls.
- _whole_target_synthesis() có caller ngoài Whole-target; mục tiêu kiểm thử hoàn thành khác một lượt đã kết thúc.
- Skill allowed-tools không thay Permission; telemetry không tự điều khiển kế hoạch.
- Không thêm chú thích riêng cho khối chỉ phát văn bản trước tools; code đó vẫn giữ nguyên.
- Không nói Memory/Intelligence là chỉ thị có thẩm quyền hoặc Compaction bảo toàn tuyệt đối mọi chi tiết.

**G. Mức độ đã kiểm tra.** Đã đọc toàn bộ cấu trúc file, run_inner(), các đường request/Tool/Compaction và các cảnh báo kỹ thuật. Thiết kế đủ mốc khối cho lượt học tổng quan; chưa xác minh mọi tổ hợp provider, cancellation và Skill reload bằng thực thi. Không chạy Agent.


<a id="file-src-agent-decision-planner-py"></a>

### 6.2 — `src/agent/decision_planner.py` (A)

**A. Vai trò.** Đề xuất công việc theo trạng thái và metadata Skill, trả DecisionPlan hoặc None. Planner không gọi LLM để chấm điểm tại đây, không thực thi Tool và không cấp quyền.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== DỮ LIỆU ĐẦU VÀO VÀ KẾ HOẠCH ===== | DecisionPlan | 16–230 | Cấu trúc kế hoạch, Candidate/Goal projection, context và tín hiệu. |
| # ===== CHỌN NHÁNH LẬP KẾ HOẠCH ===== | build_decision_plan() | 232–412 | Chọn theo capture, chế độ hoặc nội dung yêu cầu. |
| # ===== KẾ HOẠCH THEO TRẠNG THÁI KIỂM THỬ ===== | build_whole_target_plan() | 416–919 | Whole-target và mục tiêu được yêu cầu. |
| # ===== ĐỊNH TUYẾN XÁC MINH CANDIDATE ===== | _startable_validation() | 922–1021 | Điều kiện bắt đầu, route và Skill chuyên biệt. |
| # ===== CHỌN CANDIDATE VÀ XẾP HẠNG SKILL ===== | select_candidate() | 1024–1416 | Lọc, chấm điểm và xử lý không đủ cơ sở. |
| # ===== TẠO NỘI DUNG ĐỊNH HƯỚNG ===== | build_checklist() / nhóm checklist | 1419–1563 | Checklist và guidance; một số nhánh tạo guidance trực tiếp. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| DecisionPlan | Lưu recommended_skill, reason, risk, checklist, guidance, candidate_id. | Giữ ý | # Kế hoạch định hướng cho Agent; không trực tiếp thực thi hoặc cấp quyền. | Agent đưa guidance vào ngữ cảnh. |
| PlannerContext / PlannerCandidate / PlannerGoal | Dữ liệu chiếu từ Workflow/Agent. | Gộp theo nhóm | # Dữ liệu trạng thái hiện tại để Planner chọn công việc, Candidate và Skill. | Không cần chú thích mỗi field. |
| build_decision_plan() | Cửa vào lập kế hoạch. | Giữ ý/viết lại | # Chọn cách lập kế hoạch theo trạng thái, chế độ và nội dung yêu cầu. | Thứ tự nhánh quyết định có phân tích văn bản hay không. |
| build_whole_target_plan() | Lấy công việc ưu tiên đầu tiên phù hợp. | Giữ ý | # Whole-target: đề xuất công việc ưu tiên đầu tiên phù hợp với trạng thái hiện tại. | Là rule ưu tiên có return sớm. |
| _requested_goal_plan() | Duyệt mục tiêu theo thứ tự yêu cầu. | Giữ ý | # Duyệt các mục tiêu còn cần xử lý trong Direct hoặc Whole-target. | Không chỉ phục vụ Direct. |
| select_candidate() | Chọn từ Candidate đã có. | Giữ ý | # Ưu tiên Candidate được chỉ định; nếu không có thì chọn theo trạng thái và độ ưu tiên. | Không phát hiện hay ghi nhận Candidate mới. |
| recommend_skill() / detect_intent() / confidence_check() | Chuỗi chấm metadata và kiểm tra cơ sở chọn. | Gộp liên kết | # Chấm mức phù hợp từ metadata và chỉ đề xuất Skill khi đủ cơ sở phân biệt. | Không phải xác suất LLM. |
| _route_plan() | Chuyển route thành guidance. | Giữ ý | # Tạo định hướng xác minh dự phòng có giới hạn hoặc nêu lý do chưa thể xử lý. | Generic không thay expert đã có mà lỗi. |
| render_guidance() | Dựng văn bản định hướng. | Giữ ý | # Tạo nội dung định hướng từ Skill, Candidate và các lưu ý của kế hoạch. | Không phải mọi DecisionPlan đều đi qua helper này. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| build_decision_plan() | nhánh không có yêu cầu; nhánh selected_capture trước whole_target | Đường vào đặc biệt | # Kiểm tra yêu cầu và ngữ cảnh capture trước khi chọn nhánh theo chế độ. | Tránh sơ đồ thiếu capture-first. |
| build_decision_plan() | if context ... whole_target | Whole-target | # Có chế độ Whole-target: lập kế hoạch từ trạng thái quy trình hiện tại. | Không dùng cùng chuỗi Skill cho mọi yêu cầu. |
| build_decision_plan() | nhánh _requested_goal_plan() ngay sau Whole-target | Mục tiêu cụ thể | # Ưu tiên mục tiêu đã ghi nhận; chỉ xét văn bản khi chưa có mục tiêu cấu trúc cần xử lý. | Có mục tiêu nhưng không có kế hoạch có thể trả None. |
| build_decision_plan() | normalize và is_purely_informational() | Yêu cầu thông tin | # Chuẩn hóa nội dung và bỏ qua truy vấn chỉ yêu cầu giải thích ở nhánh phân tích văn bản. | Không áp dụng trước mọi nhánh trạng thái. |
| build_decision_plan() | nhánh candidate_class được chỉ rõ | Yêu cầu lớp lỗ hổng | # Dùng lớp được chỉ định để đối chiếu Candidate và định hướng ghi nhận khi còn thiếu. | Không tự tạo Candidate xác thực. |
| build_decision_plan() | recommend_skill() và select_candidate() | Metadata và Candidate | # Đề xuất Skill từ tín hiệu metadata rồi chọn Candidate phù hợp nếu có. | Lựa chọn từ trạng thái đã cung cấp. |
| build_decision_plan() | nhánh candidate_validation preserve_result / retry_declined | Kết quả đã đóng | # Giữ kết quả hoặc quyết định không thử lại thay vì tự mở lại xác minh. | Bảo toàn dừng/retest contract. |
| build_decision_plan() | nhánh không đủ căn cứ và return None trước DecisionPlan cuối | Không lập kế hoạch | # Không tạo kế hoạch khi chưa có tín hiệu đủ liên quan hoặc trạng thái cần điều phối. | None không phải cấp quyền hay kết luận hệ thống không có lỗi. |
| build_whole_target_plan() | nhóm phục hồi công việc dở trước kiểm tra completed | Ưu tiên đầu | # Xét công việc đang dở và trạng thái quy trình trước các công việc mới. | Coverage không phải ưu tiên cao nhất toàn hàm. |
| build_whole_target_plan() | if context.coverage_sync_candidate_ids: | Nghĩa vụ còn tồn | # Xử lý Coverage, Finding và cleanup còn tồn theo thứ tự ưu tiên của Planner. | Ba nhóm return sớm, không gom mất thứ tự. |
| build_whole_target_plan() | ready = next(...) với validation_ready is True | Candidate đủ điều kiện | # Ưu tiên Candidate đủ điều kiện xác minh; giữ lại các đầu vào độc lập còn chờ. | Điều kiện readiness còn dựa context/source. |
| build_whole_target_plan() | discovery = next(...) dùng discovery_next_step | Khám phá và pha | # Xem khám phá bổ sung rồi chọn pha khảo sát hoặc phân tích còn cần xử lý. | Recon/Enumeration/Input Analysis theo trạng thái thực. |
| build_whole_target_plan() | nhóm chọn Skill cho pha còn thiếu | Skill không khả dụng | # Chỉ đề xuất pha có Skill phù hợp; không tự dựng playbook khi thiếu Skill. | Có đường None, không được bảo đảm luôn ra kế hoạch. |
| build_whole_target_plan() | if context.revalidation_candidate_ids ... | Xác minh lại | # Xem Candidate cần xác minh lại vì bằng chứng thiếu hoặc không còn hợp lệ. | Không tự bỏ qua điều kiện readiness. |
| build_whole_target_plan() | if context.discovery_obligation_pending or context.selected_pending_source_count: | Nguồn còn chờ | # Xử lý nguồn khám phá và đầu vào còn chờ trước công việc tiếp theo. | Giữ cả source frontier trước goals. |
| build_whole_target_plan() | goal_plan = _requested_goal_plan(context, skills, whole_target=True) | Mục tiêu và Candidate | # Xem mục tiêu người dùng rồi chọn các Candidate còn có thể xử lý. | Không coi mọi Candidate là bắt đầu được. |
| build_whole_target_plan() | if context.workflow_status == "blocked": gần cuối | Phần còn lại | # Nêu trở ngại, định hướng công việc chung hoặc không tạo kế hoạch. | Bị chặn khác hoàn thành. |
| _requested_goal_plan() | vòng duyệt goal và kiểm tra completion_action | Ưu tiên mục tiêu | # Duyệt theo thứ tự mục tiêu; với Direct, hoàn tất nghĩa vụ của Candidate trước phép thử mới. | Giữ thứ tự và khác biệt whole_target. |
| _requested_goal_plan() | if candidates: | Có Candidate | # Chọn Candidate phù hợp rồi xác định Skill hoặc hướng xác minh còn khả dụng. | Không nhầm select với record_candidate. |
| _requested_goal_plan() | route = context.goal_validation_routes.get(goal.candidate_class) | Chưa có Candidate | # Chưa có Candidate phù hợp: định hướng theo chế độ và ngữ cảnh hiện có. | Không mở rộng Direct sang khảo sát toàn mục tiêu. |
| _route_plan() | nhánh generic đủ điều kiện, không revalidation | Dự phòng có giới hạn | # Chỉ đưa hướng xác minh chung khi route và ngữ cảnh thực thi đáp ứng điều kiện. | Không dùng fallback để né lỗi nạp expert. |
| confidence_check() | lọc strong và score; so sánh các tiêu chí bằng nhau | Tin cậy | # Chỉ chọn Skill đủ điểm và có tín hiệu mạnh; giữ chưa chọn nếu các tiêu chí vẫn bằng nhau. | Không dùng thứ tự chữ cái phá hòa tùy tiện. |
| select_candidate() | nhánh id chỉ định trước xếp trạng thái/priority | Chọn đối tượng | # Tôn trọng Candidate được chỉ định trước khi xét thứ tự trạng thái và ưu tiên. | Không mô tả xếp hạng áp dụng như nhau cho ID cụ thể. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| các chú thích trước build_decision_plan và structures | Đã hữu ích, có thể trùng tiêu đề vùng. | Giữ ý/gộp | Giữ một mô tả cấu trúc và một mô tả trách nhiệm; tránh kể mọi field. | Không yêu cầu chỉnh đủ số lượng 28 hay 40. |
| build_whole_target_plan: Coverage/Finding/cleanup | Có thể bị đọc thành ưu tiên cao nhất. | Viết lại/giữ vị trí | Ghi “theo thứ tự ưu tiên của Planner”, giữ sau nhóm phục hồi. | Có xử lý trước Coverage. |
| nhóm recommend/detect/confidence | Các câu mô tả chấm điểm dễ lặp. | Gộp liên kết | Một mô tả chuỗi và mốc confidence; giữ thuật toán chi tiết cho lượt hai. | Các hàm có trách nhiệm khác nhau. |
| _unresolved_validator_plan() | Ánh xạ expert mơ hồ/không dùng được khác hòa điểm metadata. | Giữ ý/viết lại | Nêu Skill chuyên biệt không khả dụng hoặc ánh xạ chưa rõ. | Không gộp hai loại mơ hồ. |
| docstring trước build_whole_target_plan và mọi chuỗi guidance | Docstring/chuỗi cần nguyên vẹn. | Giữ nguyên | Không dịch cùng comment. | Bảo toàn __doc__ và prompt. |

**F. Những điểm dễ hiểu sai.**

- Whole-target xét nhiều nghĩa vụ theo thứ tự return; không phải chuỗi pha cố định chạy từ đầu mỗi lượt.
- requires bổ sung tín hiệu xếp hạng, không tự chạy kỹ năng phụ thuộc.
- risk trong DecisionPlan không thay Permission; guidance là phần Agent đưa trực tiếp cho LLM.
- Candidate được LLM đề nghị ghi qua Workflow Tool ở file khác; Planner chỉ chọn từ dữ liệu hiện có.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và thứ tự rule, gồm selected capture, nhánh None, route và metadata. Các trọng số/regex chi tiết cần học lượt hai; không suy đoán mọi lớp lỗ hổng có expert được cài.


<a id="file-src-workflow-state-py"></a>

### 6.3 — `src/workflow/state.py` (A)

**A. Vai trò.** Định nghĩa dữ liệu và các chuyển trạng thái Workflow: mục tiêu, đầu vào, Candidate, attempt/result, pha và nghĩa vụ hoàn tất. File giữ hợp đồng trạng thái; kiểm tra nguồn bằng chứng và ghi file thuộc assessment/tools/stores liên quan.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CHUẨN HÓA VÀ ĐỊNH DANH ===== | _text() | đầu file–242 | Định danh ổn định và dữ liệu chuẩn hóa. |
| # ===== DỮ LIỆU QUY TRÌNH KIỂM THỬ ===== | Candidate | 243–1140 | Candidate, Objective, input, pha, result. |
| # ===== CẬP NHẬT VÀ THEO DÕI WORKFLOW ===== | WorkflowState | 1142–2280 | Đăng ký, tiến độ, kết quả và nghĩa vụ. |
| # ===== SAO CHÉP VÀ KHÔI PHỤC TRẠNG THÁI ===== | __deepcopy__() trong WorkflowState | 2281–cuối | Snapshot, serialize và compatibility lịch sử. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Candidate / Objective / ValidationResult | Phân biệt đối tượng nghi vấn, nhiệm vụ và kết quả. | Gộp theo vùng | # Các bản ghi trạng thái giúp liên kết mục tiêu, Candidate và kết quả kiểm thử. | Không cần chú thích mỗi thuộc tính. |
| add_candidate() | Đăng ký hoặc hợp nhất Candidate hợp lệ. | Viết lại | # Ghi nhận Candidate và kiểm tra việc hợp nhất trước khi cập nhật trạng thái. | Không bắt đầu validation bằng registration. |
| whole_target_status() | Tổng hợp tiến độ tổng thể. | Bổ sung | # Xác định tiến độ Whole-target từ các pha, công việc còn chờ và nghĩa vụ hoàn tất. | Không suy từ một Candidate thành toàn nhiệm vụ. |
| add_validation_result() | Gắn result và chuyển trạng thái Candidate. | Bổ sung | # Ghi kết quả và cập nhật trạng thái Candidate theo outcome đã nhận. | Không tự đánh giá lỗ hổng. |
| eligible_for_finding() | Kiểm tra điều kiện trạng thái để tạo Finding. | Bổ sung | # Kiểm tra kết quả confirmed và các điều kiện liên quan trước khi cho phép tạo Finding. | Không tự lưu report. |
| from_dict() của WorkflowState | Khôi phục dữ liệu tương thích. | Viết lại | # Khôi phục lịch sử Workflow mà không biến dữ liệu cũ thành quyền hoặc bằng chứng mới. | Legacy tồn tại để đọc, không nâng quyền. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| add_candidate() | nhánh từ chối trạng thái validating khi đăng ký | Đúng lifecycle | # Đăng ký Candidate không được tự chuyển sang trạng thái đang xác minh. | Tách record/start. |
| add_candidate() | khối kiểm tra prospective merge trước mutate | Hợp nhất an toàn | # Kiểm tra dữ liệu sau hợp nhất với đầu vào liên kết và attempt đang chạy trước khi ghi. | Giữ bất biến ID và binding. |
| whole_target_status() | nhóm pha chưa hoàn tất / readiness trước tổng hợp Candidate | Ưu tiên tiến độ | # Xét các pha và dữ liệu đầu vào bắt buộc trước khi kết luận từ kết quả Candidate. | Không bỏ pha vì đã có result. |
| whole_target_status() | nhóm cleanup, Coverage, Finding và blocker | Nghĩa vụ cuối | # Chỉ coi công việc hoàn tất khi đã xử lý các nghĩa vụ còn tồn và trở ngại liên quan. | Confirmed không đủ. |
| add_validation_result() | phân outcome deferred/validated | Chuyển trạng thái | # Kết quả chưa thể kết luận giữ Candidate ở trạng thái hoãn; kết quả đã kiểm tra chuyển sang validated. | validated không đồng nghĩa confirmed. |
| add_validation_result() | dedupe result revision và mark committed | Idempotence | # Không ghi lặp cùng phiên bản kết quả; ghi nhận commit sau khi cập nhật thành công. | Force revision có đường riêng. |
| eligible_for_finding() | accepted result / evidence / coverage checks | Điều kiện Finding | # Chỉ dùng kết quả được chấp nhận, bằng chứng khớp và đồng bộ Coverage phù hợp. | Không nhận tự khai confirmed. |
| mark_finding_persisted() | kiểm tra eligibility trước lưu fingerprint | Report đã lưu | # Chỉ đánh dấu Finding đã lưu khi kết quả hiện tại còn đủ điều kiện. | Lưu file ở Store, state chỉ ghi nhận. |
| from_dict() | khôi phục producer cũ và evidence legacy | Legacy | # Giữ dữ liệu lịch sử để xem lại; không coi bằng chứng tự khai cũ là căn cứ tạo Finding. | Không invent producer/id. |
| from_dict() | khôi phục cleanup/status sau replay result | Thứ tự khôi phục | # Giữ nghĩa vụ cleanup đã lưu và khôi phục trạng thái sau khi phát lại kết quả. | Đổi thứ tự làm mất blocked/deferred. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| identity helpers; Candidate/input identity fields | None tự sinh ID và chuỗi rỗng ghim ID legacy khác nhau. | Giữ ý, viết lại tại field | # Giữ định danh lịch sử; chỉ sinh định danh khi dữ liệu cho phép. | Không rekey âm thầm. |
| Candidate dependency/discovery/tool refs | Quan hệ mô tả không phải quyền; discovery khác phân tích đầu vào. | Viết lại/gộp cục bộ | Giữ ba ý tại ba nhóm field; không dồn đầu class. | Phạm vi áp dụng khác nhau. |
| add_candidate / whole_target_status / restore | Cảnh báo hợp nhất, ưu tiên pha, retry và restore. | Giữ ý/viết lại | Dùng các mốc khối ở bảng D, giữ điều kiện legacy và cleanup. | Không loại vì khó hiểu. |
| type: ignore, docstring | Chỉ thị và tài liệu. | Giữ nguyên | Không đưa vào thay thế comment thông thường. | Bảo toàn typing/runtime. |

**F. Những điểm dễ hiểu sai.**

- validated là trạng thái đã xử lý, không đồng nghĩa confirmed.
- Coverage synced, evidence accepted, finding persisted là các điều kiện riêng.
- Discovery attribution không tự chứng minh đã thực hiện validation; retry consideration không phải thực thi.

**G. Mức độ đã kiểm tra.** Đã đọc các cấu trúc, chuyển trạng thái, completion và hydrate. Chưa xác minh mọi tổ hợp migration/dedup bằng test; không sửa quy tắc dữ liệu.


<a id="file-src-workflow-assessment-py"></a>

### 6.4 — `src/workflow/assessment.py` (A)

**A. Vai trò.** Ràng buộc attempt, nguồn quan sát, artifact và assessment với đúng Candidate/nhiệm vụ, rồi kiểm tra tính chấp nhận của kết quả. Đây là kiểm soát nguồn và tính toàn vẹn, không phải bộ kiểm thử độc lập tái chứng minh mọi lỗ hổng.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NHẬN DIỆN VÀ ĐỐI CHIẾU NGUỒN ===== | digest() | 22–200 | Hash, binding và nguồn dùng được. |
| # ===== VÒNG ĐỜI ATTEMPT ===== | start_attempt() | 203–395 | Bắt đầu, dispatch, effects và ownership. |
| # ===== KIỂM TRA ASSESSMENT VÀ BẰNG CHỨNG ===== | resolve_sources() | 398–545 | Nguồn, seal, accepted assessment và excerpt. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| start_attempt() | Tạo hoặc tái dùng attempt theo binding. | Bổ sung | # Khởi tạo attempt gắn với Candidate, mục tiêu và các request liên quan hợp lệ. | Không tự gửi request. |
| attempt_effects() | Tổng hợp tác động và cleanup còn tồn. | Giữ ý/viết lại | # Giữ các tác động và nghĩa vụ cleanup chưa được giải quyết khi tổng hợp attempt. | Không xóa nghĩa vụ chỉ vì đổi attempt. |
| resolve_sources() | Kiểm tra nguồn bằng chứng được tham chiếu. | Bổ sung | # Đối chiếu các nguồn quan sát với attempt và kiểm tra dữ liệu còn đầy đủ. | Không tin source ID do LLM tự gõ. |
| accepted_result() | Kiểm tra kết quả đã lưu còn chấp nhận được. | Bổ sung | # Kiểm tra ràng buộc và tính toàn vẹn của assessment trước khi sử dụng kết quả. | Không đổi thành “xác nhận lỗ hổng đúng”. |
| check_excerpts() | Đối chiếu trích đoạn. | Bổ sung | # Kiểm tra trích đoạn khớp nội dung và phạm vi bằng chứng đã đăng ký. | Hash/range không kiểm nghĩa tác động. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| start_attempt() | kiểm tra bounded/related request association | Phạm vi nguồn | # Chỉ liên kết request có vai trò và origin phù hợp với ngữ cảnh xác minh. | Giữ chính xác association. |
| start_attempt() | nhánh active attempt tương thích / explicit new start | Tái dùng hay mở mới | # Tái dùng attempt tương thích; lần bắt đầu mới rõ ràng phải xử lý attempt trước đó. | Không gọi resume tự tạo phiên thử vô hạn. |
| attempt_effects() | nhánh không thấy HTTP dispatch | Tác động chưa biết | # Chưa có HTTP dispatch không đủ để kết luận mọi adapter đều chưa thực hiện hành động. | Không gán no-effects thiếu bằng chứng. |
| resolve_sources() | nguồn terminal bắt buộc primary | Nguồn kết luận | # Kết quả cuối phải có nguồn chính đầy đủ và thuộc đúng attempt. | Selected capture không native observation tự động. |
| seal() | loại cleanup / mutable coverage fields | Danh tính assessment | # Niêm phong phần assessment ổn định, tách các trường tiến độ còn có thể cập nhật. | Giải thích vì sao seal không mọifield. |
| accepted_result() | nhánh legacy v1 / nhánh v2 | Tương thích | # Giữ đường đọc dữ liệu cũ; kết quả hiện hành phải khớp binding, nguồn và artifact. | Không dùng legacy để né hợp đồng v2. |
| accepted_result() | duyệt manifest và parent source | Toàn vẹn nguồn | # Kiểm tra đầy đủ các nguồn được trích dẫn, kể cả nguồn bổ sung. | Không chỉ kiểm primary rồi bỏ optional đã cited. |
| check_excerpts() | đối chiếu range/hash | Trích đoạn | # Từ chối trích đoạn không khớp dữ liệu bằng chứng đang được chấp nhận. | Không sửa text để làm khớp. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| source validation diagnostics | Không đưa capture secrets vào lỗi. | Giữ ý/viết lại | # Báo lỗi nguồn mà không đưa dữ liệu nhạy cảm của capture vào thông báo. | Giữ vị trí dựng lỗi. |
| unknown effects và prior cleanup | Không suy diễn tác động; không bỏ cleanup cũ. | Giữ ý tại nhánh | Dùng hai mốc riêng tại attempt_effects(). | Hai bất biến độc lập. |
| legacy / optional cited sources / require_idle | Các giới hạn nguồn và finalize. | Giữ ý/viết lại | Giữ điều kiện legacy, toàn bộ nguồn đã trích và attempt không còn dispatch. | Không gộp thành một cảnh báo mơ hồ. |

**F. Những điểm dễ hiểu sai.**

- accepted nghĩa là thỏa hợp đồng runtime, không phải tái thực hiện phép thử.
- Quan sát thuộc attempt/session/objective phải khớp; hash khớp một file không đủ chứng minh nguồn đúng.
- Không đưa quyền từ dữ liệu restore hoặc capture vào attempt mới.

**G. Mức độ đã kiểm tra.** Đã đọc các đường start, nguồn, seal và accepted. Chưa thực thi corruption/race tests; thuật toán digest giữ nguyên.


<a id="file-src-tools-workflow-workflow-tool-py"></a>

### 6.5 — `src/tools/workflow/workflow_tool.py` (A)

**A. Vai trò.** Cửa công cụ để Agent đăng ký Candidate/đầu vào, bắt đầu attempt, nộp bằng chứng/kết quả và cập nhật tiến độ. File kiểm tra hợp đồng, gọi state/assessment/stores; không tự phát hiện lỗ hổng chỉ từ tên Candidate.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== HỢP ĐỒNG CÁC THAO TÁC WORKFLOW ===== | describe_action_contract() và bảng hợp đồng trước nó | đầu file–635 | Schema, điều phối action và commit. |
| # ===== GHI NHẬN CANDIDATE VÀ ĐẦU VÀO ===== | nhóm candidate proposal | 637–1263 | Đăng ký, liên kết nguồn và input. |
| # ===== KIỂM TRA VÀ BẮT ĐẦU XÁC MINH ===== | nhóm admission trước validation_handoff() | 1265–1624 | Readiness, route và start attempt. |
| # ===== BẰNG CHỨNG VÀ KẾT QUẢ XÁC MINH ===== | nhóm evidence registration | 1626–2138 | Artifact, assessment, result và Coverage. |
| # ===== TIẾN ĐỘ VÀ TRUY VẤN WORKFLOW ===== | nhóm completion | 2140–2845 | Pha, mục tiêu, review và dữ liệu truy vấn. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| run() / _run() | Dispatch action và ghi nhận commit. | Viết lại | # Kiểm tra yêu cầu Workflow rồi chuyển đến thao tác tương ứng. | Một câu ở run; không lặp schema. |
| _record_candidate() | Kiểm tra và ghi Candidate đề nghị. | Bổ sung | # Ghi Candidate từ dữ liệu Agent cung cấp sau khi kiểm tra nguồn, liên kết đầu vào và ngữ cảnh. | Không tuyên bố tool tự nhận diện nghi vấn. |
| _start_validation() | Mở attempt khi admission đạt. | Bổ sung | # Chỉ bắt đầu xác minh khi Candidate, route, quyền sở hữu và ngữ cảnh còn hợp lệ. | Các lớp thực thi vẫn kiểm tra quyền. |
| _record_result() | Chấp nhận assessment/result và kết thúc attempt. | Bổ sung | # Kiểm tra bằng chứng và assessment trước khi ghi kết quả cho attempt hiện hành. | Không chỉ đổi status. |
| _sync_coverage() | Đồng bộ result sang Coverage. | Bổ sung | # Đồng bộ Coverage từ kết quả được chấp nhận và kiểm tra lại trạng thái sau khi lưu. | Có rollback khi snapshot đổi. |
| validation_handoff() | Cung cấp điều kiện/hướng xử lý. | Bổ sung | # Chuẩn bị thông tin cần thiết để bắt đầu xác minh; chưa thực thi phép thử. | Handoff không là quyền. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| _run() | kiểm tra action/fields trước dispatch | Hợp đồng | # Từ chối action hoặc tham số không đúng hợp đồng trước khi thay đổi Workflow. | Schema mô tả không thay validation. |
| _record_candidate() | kiểm tra nguồn và linked input | Nguồn Candidate | # Kiểm tra Candidate thuộc mục tiêu hiện hành và có liên kết đầu vào phù hợp. | Không tin prose. |
| _record_candidate() | xét route expert/generic trước add_candidate() | Khả năng xử lý | # Ghi hướng xác minh còn khả dụng mà không tự chạy Skill hay phép thử. | Ghi nhận ≠ validate. |
| _start_validation() | nhánh explicit retest / retry decline | Bắt đầu lại | # Chỉ mở lại phép thử theo điều kiện retest; không bỏ qua quyết định không thử lại. | Không tựreopen kết quả. |
| _start_validation() | admission theo pha/input/artifact | Readiness | # Kiểm tra các pha và dữ liệu đầu vào cần thiết trước khi mở attempt. | Không chỉ có Candidate là đủ. |
| _start_validation() | kiểm tra lại sau các await và trước start_attempt() | Trạng thái hiện hành | # Sau bước chờ, kiểm tra lại Candidate, mục tiêu và route trước khi commit attempt. | Tránh TOCTOU. |
| _start_validation() | nhánh generic proposal/bound context | Dự phòng | # Ràng buộc phép thử chung vào ngữ cảnh đã được kiểm chứng. | Không fallback vô giới hạn. |
| khối đăng ký EvidenceArtifact | kiểm tra proof path và chụp dữ liệu | Artifact | # Chụp bằng chứng thành artifact bất biến và liên kết với nguồn được chấp nhận. | Filepath tự khai không đủ. |
| khối đăng ký EvidenceArtifact | snapshot trước/sau await | Đổi nguồn giữa chừng | # Kiểm tra lại nguồn sau thao tác chờ để không nhận bằng chứng đã thay đổi. | Không bỏ điều kiện concurrent. |
| _record_result() | từ chối trường runtime identity do caller cung cấp | Danh tính | # Danh tính attempt và bằng chứng do runtime xác lập, không lấy từ trường tự khai. | Ngăn giả liên kết. |
| _record_result() | nhánh retry cùng revision đã đóng | Ghi lặp | # Chỉ nhận lại kết quả đã đóng khi assessment trùng khớp theo hợp đồng. | Không thành một phép thử mới. |
| _record_result() | terminal / active attempt / required fields | Kết quả cuối | # Kết quả cuối phải thuộc attempt hiện hành và có đủ assessment cùng nguồn bắt buộc. | Không nhận confirmed thiếu dữ liệu. |
| _record_result() | not-confirmed và điều kiện phép thử/oracle | Kết luận âm tính | # Chỉ nhận kết luận không xác nhận khi phép thử và cơ sở đánh giá đáp ứng điều kiện. | Không gọi thiếubằngchứng là not-confirmed. |
| _record_result() | kiểm tra excerpt, nguồn cha và recheck sau đọc artifact | Chấp nhận evidence | # Đối chiếu bằng chứng và kiểm tra lại binding sau các bước đọc trước khi ghi kết quả. | Read snapshot không đủ nếu trạng thái đổi. |
| _record_result() | seal và add_validation_result() | Commit | # Gắn danh tính runtime, niêm phong assessment rồi ghi kết quả và đóng attempt phù hợp. | Không đồng nhất lưu result và lưu Finding. |
| _sync_coverage() | confirmed/ not-confirmed mapping | Ý nghĩa Coverage | # Ánh xạ kết quả xác nhận thành failed và kết quả không xác nhận thành passed trong phạm vi đã thử. | passed không phải an toàn toàn ứng dụng. |
| _sync_coverage() | recheck và rollback sau ensure_validation_mark | Đồng bộ | # Nếu trạng thái đổi trong lúc lưu, hoàn tác dấu Coverage vừa tạo thay vì gắn sai kết quả. | Bảo toàn bản ghi khác. |
| nhóm phase readiness / review_no_candidate | review và completion artifact | Không có Candidate | # Chỉ ghi đã xem xét không có Candidate khi nguồn và pha liên quan đã đủ điều kiện. | Không tạo âm tính từ im lặng củaLLM. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| action contracts và schema strings | Chuỗi cung cấp cho LLM. | Giữ nguyên | Không dịch chúng như comment. | Ràng buộc prompt/schema không trong phạm vi. |
| start/result/evidence commit | Ràng buộc runtime identity, recheck sau await, nguồn bằng chứng. | Viết lại giữ ý | Giữ cảnh báo tại từng điểm kiểm tra; không gộp thành một tiêu đề vùng. | Mất vị trí sẽ làm sai phạm vi. |
| comments lặp thao tác field/set đơn giản | Ít giá trị học. | Gộp/bỏ | Chỉ giữ mốc registration, admission, evidence, result và progress. | Không chú thích từng action nhỏ. |
| type: ignore và docstrings | Không là đối tượng dịch. | Giữ nguyên | Giữ nội dung và vị trí. | Không làm đổi typing. |

**F. Những điểm dễ hiểu sai.**

- Candidate do Agent đề nghị và tool kiểm tra/ghi; tool không tự kết luận lỗ hổng.
- Tool Workflow cập nhật trạng thái; request HTTP vẫn do tool/transport/permission thực hiện.
- cleanup, Coverage và Finding là các nghĩa vụ sau/ngoài một result.
- Không sửa prompt/action contract dù chúng chứa tiếng Anh.

**G. Mức độ đã kiểm tra.** Đã đọc các đường dispatch, Candidate, admission/start, evidence, result và Coverage, cùng nhóm progress. Thiết kế bám nhánh lớn; chưa kiểm thử tất cả action và tình huống cạnh tranh.


<a id="file-src-tools-common-registry-py"></a>

### 6.6 — `src/tools/common/registry.py` (A)

**A. Vai trò.** Quản lý công cụ và điều phối một lời gọi tới adapter đã đăng ký. Registry giữ cổng kiểm tra tham số và quyền; việc gửi HTTP, chạy tiến trình hoặc ghi Workflow do tool/policy tương ứng đảm nhiệm.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== GIAO DIỆN THỰC THI CÓ KIỂM SOÁT ===== | _ExecutionPrompter | 35–101 | Giới hạn capability cho lần gọi. |
| # ===== ĐĂNG KÝ VÀ MÔ TẢ CÔNG CỤ ===== | Registry | 104–183 | Đăng ký, tra cứu, schema. |
| # ===== KIỂM TRA VÀ ĐIỀU PHỐI THỰC THI ===== | execute() | 185–345 | Review, dispatch, cleanup. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Registry.execute() | Đầu vào chung của một Tool Call. | Viết lại | # Kiểm tra lời gọi, chuẩn bị review và điều phối công cụ đã đăng ký. | Không chỉ là lookup theo tên. |
| _execute() | Thực thi theo loại adapter và quyết định quyền. | Bổ sung | # Thực thi công cụ qua policy phù hợp và kết thúc trạng thái dispatch trong mọi trường hợp. | AuthorizedExecutionTool có đường riêng. |
| _ExecutionPrompter | Prompter ràng buộc với tool/cache key. | Giữ ý | # Chỉ chuyển tiếp quyết định phù hợp với công cụ và lần gọi đang được kiểm soát. | Không tạo quyền chung cho các tool khác. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| execute() | tra cứu tool và freeze_for_execution / deepcopy args | Đóng băng thao tác | # Cố định adapter và tham số trước khi kiểm tra và xin phép. | Không approveAexecuteB. |
| execute() | validate_args trước policy.prepare() | Tham số | # Kiểm tra tham số trước khi mở bước review quyền. | Không tốn review cho input sai. |
| execute() | try/finally finish_review | Vòng đời review | # Kết thúc review kể cả khi công cụ lỗi hoặc lượt bị hủy. | Không để stale review. |
| _execute() | isinstance AuthorizedExecutionTool | Adapter tự quản trị | # Công cụ có cơ chế thực thi được cấp quyền phải dùng đúng đường run_authorized. | Không rơi xuống đường run ungated. |
| _execute() | requires_permission_for(args) / permission hints | Quyền theo thao tác | # Xác định quyền theo thao tác và tham số thực tế trước khi thực thi. | Không chỉ dùng tên tool. |
| _execute() | YOLO / session cache / review guard | Chính sách phê duyệt | # Áp dụng chính sách phê duyệt hiện hành rồi kiểm tra quyết định còn đúng ngữ cảnh. | YOLO không bỏ scope/policy. |
| _execute() | dispatch_receipt / start / finally stop | Dispatch | # Chỉ bắt đầu dispatch với receipt hợp lệ và luôn giải phóng trạng thái sau thực thi. | Review approval khác dispatch. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| cache hints / one-shot wrapper | Giới hạn tool/key và hiệu lực quyết định. | Giữ ý/viết lại | Giữ sát wrapper/branch; không viết “đã được cấp mọi quyền”. | Capability cục bộ. |
| dispatch cleanup và authorized adapter | Không bypass đường riêng. | Giữ ý | Dùng mốc bảng D và giữ điều kiện cụ thể. | An toàn quan trọng hơn giảm số comment. |
| schema/docstrings/directives | Dữ liệu hợp đồng. | Giữ nguyên | Không dịch. | Không thuộc COMMENT thông thường. |

**F. Những điểm dễ hiểu sai.**

- Tool được đăng ký và xuất schema chưa có nghĩa được phép chạy.
- Đọc Tool result không khả dụng khác tham số JSON không hợp lệ.
- Registry không biến YOLO thành chính sách quyền bền.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file, các protocol dùng tại dispatch và cổng Policy. Chưa thực thi adapter hoặc Permission UI.


<a id="file-src-permission-runtime-execution-py"></a>

### 6.7 — `src/permission/runtime/execution.py` (A)

**A. Vai trò.** Kiểm soát phạm vi và quyền cho thao tác runtime, vòng đời review/receipt và số lượng dispatch. Policy là lớp runtime; không phải bộ chỉ dẫn trong prompt và không phải sandbox hệ điều hành.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== REVIEW VÀ RECEIPT THỰC THI ===== | ExecutionReceipt | 28–70 | Dữ liệu quyết định và danh tính thao tác. |
| # ===== CHÍNH SÁCH THỰC THI ===== | ExecutionPolicy | 73–488 | Phạm vi, review, dispatch và thu hồi. |
| # ===== GẮN POLICY VỚI LẦN GỌI ===== | policy_for() | 491–531 | Tìm/bind Policy theo invocation. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| validate() | Kiểm tra điều kiện thực thi theo tool/args. | Bổ sung | # Kiểm tra phạm vi, giới hạn hiện hành và khả năng thực thi của công cụ. | Không xin quyền trong lời mô tả. |
| prepare() | Lập review cho thao tác đã kiểm tra. | Bổ sung | # Chuẩn bị review sau khi kiểm tra thao tác; chưa bắt đầu thực thi. | Tách review/dispatch. |
| start() / stop() | Nhận/giải phóng dispatch. | Bổ sung | # Bắt đầu dispatch với receipt hợp lệ và theo dõi đến khi thao tác kết thúc. | start có quota/expiry/context. |
| require_path() / require_network() | Kiểm tra tài nguyên tương ứng. | Gộp theo chức năng | # Kiểm tra đường dẫn hoặc đích mạng theo phạm vi và ràng buộc hiện hành. | Không chú thích mọi nhánh định dạngpath. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| require_path() | proof path / protected roots / regular file checks | File | # Giữ thao tác trong vùng dữ liệu được phép và kiểm tra kiểu tệp cùng ràng buộc đường dẫn. | Không coi lexicalprefix đủ. |
| validate() | probe stopped / generic boundary / revocation | Kiểm tra tổng | # Từ chối thao tác khi phiên bị dừng, quyền bị thu hồi hoặc vượt ranh giới xác minh. | Khác lỗi tool. |
| validate() | retired plugin / external scanner branches | Adapter ngừng hỗ trợ | # Không thực thi adapter đã ngừng hỗ trợ và không chuyển sang chạy trên host. | Bảo toàn khôngfallback. |
| prepare() | pending/denied/budget checks | Review | # Chỉ tạo review khi thao tác còn hợp lệ và trong giới hạn. | Không gọi prepare là dispatch. |
| finish_review() | guard kiểm tra ticket hiện hành | Review cũ | # Không để cleanup của review cũ xóa review mới. | Tránh race. |
| start() | reject review ticket / binding recheck | Receipt | # Chỉ nhận receipt thực thi; kiểm tra lại binding, hạn dùng và trạng thái trước dispatch. | ReviewTicket không ExecutionReceipt. |
| start() | consume used / active invocation | Ngân sách | # Ghi nhận admission và tiêu thụ hạn mức trước khi chuyển điều khiển sang công cụ. | Admission không chứng minh transportđãgửi. |
| execution_is_current() | kiểm tra context receipt | Phạm vi sử dụng | # Receipt chỉ có hiệu lực trong thao tác và ngữ cảnh đã được ràng buộc. | Không tái dùng mởdispatchmới. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| review vs dispatch; cancellation; denied state | Các bất biến vòng đời quyền. | Giữ ý/viết lại | Đặt tại prepare/start/finish tương ứng, giữ đầy đủ điều kiện. | Không gom mất thờiđiểm. |
| temporary state persist/restore | Quyền và dữ liệu phiên có vòng đời khác nhau. | Giữ ý | Ghi rõ không khôi phục quyền tạm thời từ lịch sử. | Không học authorization. |
| directives/docstrings/error strings | Giữ cấu trúc và thông báo. | Giữ nguyên | Không thay. | Ngoài phạmvi. |

**F. Những điểm dễ hiểu sai.**

- Policy cấp/kiểm tra capability runtime, không tạo cách ly tiến trình.
- Hạn mức dispatch khác số HTTP request, khác max_steps.
- Được cho phép một thao tác không có nghĩa quyền cho nguồn/targetkhác.

**G. Mức độ đã kiểm tra.** Đã đọc các kiểm tra path/network, review và start/stop. Không kiểm thử live policy, cancellation hay file race.


<a id="file-src-permission-network-grants-py"></a>

### 6.8 — `src/permission/network/grants.py` (A)

**A. Vai trò.** Quản lý quyền HTTP theo origin, giới hạn, thời hạn, review, receipt và reservation. File quyết định khả năng dispatch; transport mới thực sự gửi dữ liệu và ghi nhận tình trạng phản hồi.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== GIỚI HẠN VÀ CHỨNG TỪ QUYỀN HTTP ===== | HTTPLimits | 42–257 | Grant, receipt, ticket và reservation khác vai trò. |
| # ===== VÒNG ĐỜI QUYỀN VÀ NGÂN SÁCH ===== | HTTPPermissions | 258–559 | Scope, reset/refresh, revoke và budgets. |
| # ===== REVIEW VÀ CẤP RECEIPT ===== | authorize_adapter() | 562–938 | Kiểm tra adapter/capture và xin quyết định. |
| # ===== ĐẶT CHỖ VÀ TIÊU THỤ QUYỀN ===== | _check_receipt() | 940–1018 | Kiểm tra, reserve và chờ capacity. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| HTTPGrant / HTTPReceipt / HTTPReviewTicket / HTTPReservation | Các pha của quyền HTTP. | Gộp cấu trúc | # Phân biệt quyền đã cấp, bước review, receipt của request và chỗ thực thi đang giữ. | Không chú thích tất cảfield. |
| authorize() | Review và trả capability cho request. | Bổ sung | # Xét quyền cho request HTTP cụ thể và trả receipt khi đủ điều kiện. | Không gửirequest. |
| reserve() | Tiêu thụ quyền và giữ capacity. | Bổ sung | # Kiểm tra receipt rồi giữ ngân sách và chỗ thực thi cho request. | Phải atomic với state. |
| reserve_when_ready() | Chờ capacity đã được cấp. | Bổ sung | # Chờ chỗ thực thi trong giới hạn mà không tự tạo lần phê duyệt mới. | Không chờ vôhạn. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| reset()/_refresh_yolo() | nhóm bảo toàn budget đang dùng | Vòng đời | # Đổi trạng thái quyền không tự hoàn lại ngân sách của thao tác đang chạy. | Không reset đểnéquota. |
| activate()/revoke() | scope/origin và epoch | Hiệu lực | # Gắn quyền với đúng origin và vô hiệu hóa receipt khi quyền bị thu hồi. | Sessionauthorizationkhôngxuyênscope. |
| nhóm _check / capacity / authorize_adapter | kiểm tra trước mint | Admission | # Kiểm tra quyền, giới hạn và adapter trước khi tạo receipt. | Schema/adapternamekhôngđủ. |
| nhóm capture approval | credential/capture replay approval riêng | Capture | # Quyền HTTP không tự cho phép dùng lại capture có dữ liệu cần được xem xét. | Dữ liệu đã đọc khácquyềngửilại. |
| authorize() | review slot và current guard | Review hiện hành | # Chỉ dùng quyết định review khi ngữ cảnh đang xét vẫn còn hiệu lực. | Tránhquyềnsaunhấnpause/reset. |
| nhánh xử lý Decision | ALLOW_SESSION / GRANT_LAB / ONCE / decline | Chính sách | # Áp dụng đúng phạm vi của quyết định; giữ từ chối theo chính sách hiện hành. | Không chuyển oncesessionbền. |
| _check_receipt() | stamp/expiry/request match | Receipt | # Receipt phải khớp request, phiên quyền và thời hạn trước khi dùng. | Không chỉ córeceiptID. |
| reserve() | atomic capacity/budget + persistence journal | Đặt chỗ | # Tiêu thụ hạn mức và giữ chỗ cùng nhau; hoàn tác khi ghi trạng thái thất bại. | Giữ rollback/atomic. |
| reserve_when_ready() | vòng chờ có giới hạn | Chờ | # Chỉ chờ capacity cho quyền còn hợp lệ và dừng khi hết thời gian cho phép. | Không bypassrevoke lúcchờ. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| budget reset / reservations / review slots | Ràng buộc đồng thời và hạn mức. | Giữ ý/viết lại tại nhánh | Giữ chi tiết không hoàn lại in-flight, guard và rollback. | Không rútthành “quảnlýquyền”. |
| YOLO/capture consent | YOLO và đồng ý đọc/gửi capture khác nhau. | Giữ ý | Giữ kiểm tra capture riêng và phạm vi origin. | Không hứaYOLO bỏmọiapproval. |
| directives/docstrings | Dữ liệu không thuộc thiết kế dịch. | Giữ nguyên | Không sửa. | Bảo toàn. |

**F. Những điểm dễ hiểu sai.**

- ReviewTicket không phải Receipt; Receipt không chứng minh request đã gửi; Reservation không phải quyền bền.
- Quyền HTTP exact origin gồm scheme/host/port; TCP scope là cơ chế khác.
- Không suy quyền capture từ khả năng đọc metadata.

**G. Mức độ đã kiểm tra.** Đã đọc các lớp dữ liệu, vòng đời quyền, review và reservation. Chưa chạy concurrent HTTP, kiểm thử expiry hay journal failure.


<a id="file-src-tools-workflow-finding-py"></a>

### 6.9 — `src/tools/workflow/finding.py` (A)

**A. Vai trò.** Công cụ tạo báo cáo Finding từ kết quả Workflow đủ điều kiện. Tool đối chiếu assessment/evidence, gọi FindingsStore và đánh dấu đã lưu; không tự chạy lại phép thử để xác nhận lỗ hổng.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== DỮ LIỆU VÀ ĐIỀU KIỆN TẠO FINDING ===== | ConfirmFindingTool | 41–214 | Helper, schema và thông tin kiểm tra. |
| # ===== KIỂM TRA VÀ LƯU FINDING ===== | run() | 216–483 | Binding, dữ liệu chuẩn, lưu và hậu xử lý. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| ConfirmFindingTool.run() | Kiểm tra eligibility và lưu report. | Viết lại | # Tạo Finding từ kết quả được chấp nhận và bằng chứng còn khớp trạng thái hiện tại. | Không lấy severity tựkhai thayaccepted. |
| nhóm persisted snapshot helpers | Theo dõi report ứng với result nào. | Bổ sung | # Đối chiếu Finding đã lưu với phiên bản kết quả đang được sử dụng. | Không tạo duplicatevìnotifyfail. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| run() | candidate/latest result/finding_eligible | Đủ điều kiện | # Chỉ tạo Finding khi Candidate có kết quả confirmed đủ điều kiện. | Không confirmed từtoolargs. |
| run() | review_snapshot / confirmation binding | Snapshot | # Chụp ràng buộc kết quả trước các bước đọc và lưu bất đồng bộ. | Cơsởrecheck. |
| run() | accepted assessment và evidence reads | Nguồn nội dung | # Kiểm tra assessment và bằng chứng đang dùng trước khi dựng báo cáo. | Hash/filecònkhớp. |
| run() | lấy severity/observed impact/response excerpt từ result | Thông tin xác minh | # Dùng mức độ, tác động quan sát và trích đoạn từ kết quả được chấp nhận. | LLMkhôngghiđè. |
| run() | đối chiếu target/class/path/method/parameter | Đúng Candidate | # Giữ nội dung Finding đúng mục tiêu và đối tượng đã được kiểm thử. | Không chuyểnlỗhổng. |
| run() | redaction/minimal reproduction/potential impact | Dữ liệu báo cáo | # Lưu dữ liệu tái hiện tối thiểu đã xử lý nhạy cảm và tách tác động tiềm năng. | Khônggánpotentialobserved. |
| run() | await store.save(...) và kiểm tra lại phía sau | Lưu bất đồng bộ | # Sau khi lưu, kiểm tra lại binding và bằng chứng trước khi đánh dấu đã có Finding. | Không bỏpost-await. |
| run() | mark finding persisted | Commit trạng thái | # Đánh dấu Finding đã lưu cho đúng phiên bản kết quả. | Confirmedkhácpersisted. |
| run() | CWE/export/notify sau lưu | Hậu xử lý | # Lỗi làm giàu, xuất phụ hoặc thông báo không biến bản ghi đã lưu thành chưa tồn tại. | Tránh tạo lặpvìnotifylỗi. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| eligibility comment hiển nhiên | Lặp phép kiểm tra ngay dưới. | Gộp | Giữ một mốc điều kiện trước nhóm; không chú thích assert riêng. | Vẫn giữcodeassert. |
| redaction / recheck / persisted / enrich / export / notify | Ràng buộc quan trọng. | Giữ ý/viết lại | Dùng các mốc bảng D, giữ đúng phần trước/sau lưu. | Không mấtcommitsemantics. |
| schema/docstrings/rendered report strings | Dữ liệu sản phẩm. | Giữ nguyên | Không dịch theo comments. | Ngoài phạmvi. |

**F. Những điểm dễ hiểu sai.**

- Store.save thành công và thông báo thành công khác nhau.
- Enrichment CWE không xác nhận lại phát hiện.
- Không nâng severity hoặc impact vượt bằng chứng đã chấp nhận.

**G. Mức độ đã kiểm tra.** Đã đọc toàn bộ run và hậu xử lý. Chưa thực thi lưu report hoặc test lỗi I/O; không tạo Finding thật.


<a id="file-src-agent-system-prompt-py"></a>

### 6.10 — `src/agent/system_prompt.py` (B)

**A. Vai trò.** Dựng System Prompt và định dạng dữ liệu bổ sung từ cấu hình, Target, Memory, Workflow và Engagement. Nội dung hướng dẫn không thay thế kiểm tra quyền runtime.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CẤU HÌNH VÀ MẪU SYSTEM PROMPT ===== | BuildOptions; đặt vùng trước nhóm mẫu phía đầu file | đầu file–357 | Nhận diện options và mẫu, giữ nguyên strings. |
| # ===== DỰNG PROMPT VÀ NGỮ CẢNH BỔ SUNG ===== | build_system_prompt() | 360–cuối | Chọn profile và render từng nguồn dữ liệu. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| BuildOptions | Dữ liệu cấu hình prompt. | Viết lại | # Các tùy chọn dùng để dựng System Prompt và thông tin bổ sung cho Agent. | skills là Registry; profile full/compact. |
| build_system_prompt() | Chọn mẫu và ghép dữ liệu. | Giữ ý | # Dựng System Prompt theo profile và các thành phần hiện có. | Không thiết lập grant. |
| render_memory_observation() / render_workflow() | Định dạng dữ liệu trạng thái. | Gộp nhóm | # Định dạng dữ liệu tham khảo để LLM theo dõi tiến độ, không coi chúng là quyền thực thi. | Luồng render. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| build_system_prompt() | nhánh profile full/compact | Chọn mẫu | # Chọn mẫu prompt theo profile, giữ các thông tin cần cho lượt xử lý. | Không gọi compact là base. |
| render_curated_memory()/render_memory_observation() | khối dựng dữ liệu nhớ lại | Độ tin cậy | # Đưa Memory vào phần dữ liệu tham khảo, không dùng làm chỉ thị cấp quyền. | Thesis trustboundary. |
| render_workflow() | nhóm giới hạn danh sách và trạng thái | Tiến độ | # Tóm tắt Workflow trong giới hạn ngữ cảnh và giữ dấu hiệu công việc còn tồn. | Tóm tắt không xóa state. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| BuildOptions.skills/profile | Comment gọi skills là danh sách và profile base/compact chưa khớp kiểu. | Sửa nội dung | # Dùng Registry để lấy Skill khả dụng; profile nhận full hoặc compact. | Đối chiếu annotation. |
| mẫu BASE/COMPACT, f-string có #, docstring | Nội dung prompt không là COMMENT. | Giữ nguyên | Không dịch hoặc di chuyển. | Không đổi hành vi. |

**F. Những điểm dễ hiểu sai.**

- System Prompt định hướng; Tool Registry/Policy kiểm soát thực thi.
- Render không tự lưu Memory, hoàn thành Workflow hay cấp scope.

**G. Mức độ đã kiểm tra.** Đã đọc build/render và options; không thiết kế sửa các mẫu prompt hoặc docstring.


<a id="file-src-agent-context-estimate-py"></a>

### 6.11 — `src/agent/context_estimate.py` (B)

**A. Vai trò.** Ước lượng dung lượng request từ messages, tools và dữ liệu provider để điều phối ngữ cảnh. Đây là ước lượng trước gửi, không phải số token tính phí thực tế.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== ƯỚC LƯỢNG DUNG LƯỢNG REQUEST ===== | text_tokens() | toàn file | Công thức, thành phần chi phí và tổng hợp. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| ContextEstimate | Các khoản dung lượng và tổng. | Bổ sung | # Lưu các phần dung lượng ước lượng để quyết định giảm ngữ cảnh. | Không usagebilling. |
| estimate_request() | Tổng hợp toàn request. | Bổ sung | # Ước lượng dung lượng request, tách lịch sử có thể nén khỏi các phần cố định. | System/tools/injection khác history. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| message_cost() | nhánh Gemini parts/signature và provider fields | Provider | # Tính cả dữ liệu provider và phần đóng gói, không chỉ văn bản nhìn thấy. | Opaque bytes có chi phí. |
| estimate_request() | tách system/history/incoming/injected/tools | Phần có thể giảm | # Tách các nguồn chi phí để không kỳ vọng nén lịch sử sẽ giảm mọi phần của request. | Hiểu ngưỡng compaction. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| opaque provider state comment | Thông tin kỹ thuật hữu ích. | Viết lại | # Dữ liệu provider không hiển thị vẫn có thể làm tăng dung lượng request. | Giữ tại message_cost. |
| docstrings | Không đổi. | Giữ nguyên | Không dịch. | Bảo toàn. |

**F. Những điểm dễ hiểu sai.**

- Ước lượng không chính xác tuyệt đối với tokenizer mọi model.
- Ngưỡng model lấy từ mô-đun budget, không quyết định trong file này.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file; chưa đối chiếu token usage thực tế của từng provider.


<a id="file-src-agent-compaction-py"></a>

### 6.12 — `src/agent/compaction.py` (B)

**A. Vai trò.** Tiện ích dựng đầu vào và đọc bản tóm tắt Compaction, giữ lượt gần nhất và hợp nhất SessionMemory. Agent chịu trách nhiệm gọi LLM, đánh giá mức giảm và áp dụng kết quả.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CHỌN LỊCH SỬ CHO COMPACTION ===== | SessionMemoryParsed | 16–218 | Giữ lượt hữu ích, loại trùng Workflow, giới hạn đầu vào. |
| # ===== ĐỌC VÀ HỢP NHẤT SESSION MEMORY ===== | merge_list() | 221–414 | Parse các mục tóm tắt. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| bounded_history_for_compaction() | Chọn lịch sử giới hạn cho LLM tóm tắt. | Bổ sung | # Chuẩn bị lịch sử có giới hạn sau khi xử lý dữ liệu nhạy cảm. | Không cắt raw trướcsanitize. |
| parse_compaction_summary() | Đọc các mục tóm tắt. | Bổ sung | # Đọc bản tóm tắt thành các mục SessionMemory để Agent xem xét áp dụng. | Không tựcommit. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| recent_useful_turn() | nhánh clipped provider-state answer | Lượt gần nhất | # Không giữ phản hồi bị cắt phần trạng thái provider như một câu trả lời hoàn chỉnh. | Bảo toàn replay. |
| bounded_history_for_compaction() | sanitize trước sampling | Dữ liệu | # Xử lý dữ liệu theo chính sách trước khi chọn các đoạn đưa vào tóm tắt. | Không hứa toànHTTPrawbịredact. |
| bounded_history_for_compaction() | giữ suffix và chia ngân sách | Lịch sử | # Giữ phần gần nhất và phân bổ dung lượng cho các phần lịch sử còn lại. | Không giữ đầu đơnthuần. |
| remove_workflow_duplicates() | loại dữ liệu Workflow đã có bản chính | Tránh trùng | # Giảm thông tin Workflow lặp trong bản tóm tắt; không xóa trạng thái Workflow gốc. | Hai storekhácnhau. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| provider clipping/sanitize/sampling | Bảo toàn ý nghĩa kỹ thuật. | Viết lại tại nhánh | Dùng các câu bảng D; không xóa cảnh báo. | Không đổi pipeline. |
| format strings, summary headings, docstring | Dữ liệu và parser contract. | Giữ nguyên | Không dịch cùng comments. | Không đổiformat. |

**F. Những điểm dễ hiểu sai.**

- File không tự chạy mô hình hay lưu phiên.
- SessionMemory là tóm tắt phiên; khác MemoryStore tri thức bền.

**G. Mức độ đã kiểm tra.** Đã đọc các helper và parser. Chưa kiểm thử format output từ LLM.


<a id="file-src-agent-tool-results-py"></a>

### 6.13 — `src/agent/tool_results.py` (B)

**A. Vai trò.** Chọn dữ liệu Tool output đủ điều kiện giữ ngoài ngữ cảnh, tạo tham chiếu và kiểm tra khả năng đọc tiếp. HTTP observation và EvidenceArtifact có hợp đồng riêng.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NGUỒN VÀ THAM CHIẾU KẾT QUẢ ===== | PendingResult | 28–113 | Phân loại producer và preview. |
| # ===== GIỮ VÀ ĐỌC TIẾP KẾT QUẢ ===== | ResultRetention | 116–462 | Admission, storage và capability. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| ResultRetention.admit() | Quyết định chuyển output sang dạng tham chiếu. | Bổ sung | # Chỉ giữ ngoài ngữ cảnh kết quả có nguồn và chính sách đọc tiếp phù hợp. | Không áp dụng mọi output. |
| source_provenance() | Nhận diện nguồn từ adapter cụ thể. | Bổ sung | # Xác định nguồn kết quả từ adapter đã biết, không dựa vào nội dung tự khai. | Không tạo attestation từ tên. |
| validate_source() / validate_capability() | Kiểm tra đọc nội dung đã giữ. | Bổ sung | # Kiểm tra quyền và trạng thái nguồn hiện hành trước khi đọc kết quả đã giữ. | Ref không là quyền. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| source_provenance() | nhóm loại preserve/state/finding/proof | Loại trừ | # Giữ đường xử lý riêng cho dữ liệu trạng thái, Finding, bằng chứng và HTTP observation. | Không gom cùng tr_. |
| retain_native_discovery() | storage failure/partial outputs | Nguồn khám phá | # Giữ thông tin kết quả chưa đầy đủ và dùng nội dung inline khi không lưu được tham chiếu. | Không giảcomplete. |
| admit() | threshold/envelope/storage fail | Lợi ích và lỗi | # Chỉ thay bằng tham chiếu khi đạt điều kiện; lỗi lưu không được làm mất dữ liệu gốc. | Checkpointstrictpolicygiữ. |
| validate_source() | live Skill/policy/provenance/objective checks | Đọc lại | # Đọc tiếp chỉ khi nguồn, Skill và ngữ cảnh hiện hành còn cho phép. | Không phục hồi authorization từ ref. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| strict checkpoint / source identity / generation | Ràng buộc giữ/đọc dữ liệu. | Giữ ý/viết lại | Giữ tại admission/capability, không thay bằng mô tả cắt output. | Ngăn lẫn ref/source. |
| preview/envelope strings và docstring | Nội dung giao thức. | Giữ nguyên | Không dịch. | Ngoài COMMENT. |

**F. Những điểm dễ hiểu sai.**

- tr_ Tool result không đồng nhất obs_ HTTP observation.
- Retention giảm Working Context; Compaction tóm tắt lịch sử, hai cơ chế khác nhau.

**G. Mức độ đã kiểm tra.** Đã đọc đường admission và quyền đọc. Storage primitive được thiết kế riêng ở session/tool_results.py.


<a id="file-src-skills-registry-py"></a>

### 6.14 — `src/skills/registry.py` (B)

**A. Vai trò.** Tìm và kiểm tra metadata Skill, lưu registry và materialize playbook khi cần. Planner dùng metadata; load_skill cung cấp nội dung; quyền thực thi thuộc hệ thống runtime.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== METADATA VÀ DANH SÁCH SKILL ===== | SkillTriggers | 49–190 | Kiểu dữ liệu và registry. |
| # ===== ĐỌC VÀ KIỂM TRA SKILL ===== | parse_skill() | 204–450 | Metadata, hợp đồng và materialization. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Skill / SkillTriggers | Nội dung Skill và tín hiệu định tuyến. | Bổ sung | # Lưu playbook cùng metadata dùng để lựa chọn và kiểm tra Skill. | Không là quyền. |
| Registry.load_dir() | Khảo sát thư mục và nạp Skill. | Bổ sung | # Tìm Skill trong các thư mục cấu hình và chỉ đưa metadata hợp lệ vào Registry. | Có hidden/template exclusions. |
| parse_skill() | Parse/validate metadata và body. | Bổ sung | # Kiểm tra metadata và hợp đồng công cụ khi đọc một Skill. | Body khôngdịch. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| Registry.load_dir() | bỏ hidden/_ directories và kiểm tra SKILL.md | Khám phá | # Bỏ thư mục ẩn hoặc mẫu và chỉ nạp tài liệu Skill đúng cấu trúc. | Không coi _template làskill. |
| list_enabled()/validators_for_class() | disabled/manual/stage filters | Khả dụng | # Phân biệt Skill có trong Registry với Skill hiện được phép đề xuất cho xác minh. | Registeredkhácenabled. |
| parse_skill() | metadata/tools validation | Hợp đồng | # Từ chối metadata không hợp lệ thay vì tự suy ra quyền hoặc công cụ còn thiếu. | Không fallback tựdo. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| ordinary comments hầu như không có | Không cần tự tạo chú thích từng trường. | Bổ sung chọn lọc | Dùng mốc vùng, Registry.load và parse_skill. | Tập trunggiátrịhọc. |
| type: ignore; materialized f-string '# Skill' | Chỉ thị và chuỗi. | Giữ nguyên | Không dịch. | Đúng token. |

**F. Những điểm dễ hiểu sai.**

- Metadata requires dùng trong xếp hạng không tự chạy prerequisite.
- Skill đã nạp không miễn Permission.

**G. Mức độ đã kiểm tra.** Đã đọc loader/parser/filters. Không sửa Skill Markdown; thay đổi runtime Skill sau này cần đọc contract và test riêng.


<a id="file-src-skills-load-skill-py"></a>

### 6.15 — `src/skills/load_skill.py` (B)

**A. Vai trò.** Công cụ trả playbook của một Skill hợp lệ cho Agent. Thành công nạp Skill được Agent sử dụng để cập nhật hợp đồng; tool này không thực thi các bước kiểm thử trong playbook.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NẠP PLAYBOOK THEO YÊU CẦU ===== | LoadSkillTool | toàn class | Schema, kiểm tra và trả nội dung. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| LoadSkillTool.run() | Kiểm tra và trả Skill. | Bổ sung | # Nạp playbook của Skill khả dụng sau khi kiểm tra tên và điều kiện sử dụng. | Không tựchạySkill. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| run() | không có / disabled / manual-only | Điều kiện nạp | # Từ chối Skill không có, bị tắt hoặc không phù hợp với cách kích hoạt hiện tại. | Không fallbackgenericvìloadlỗi. |
| context_reduction_policy()/run() | body đầy đủ vs thông tin hiển thị | Nội dung | # Giữ playbook đầy đủ cho Agent dù phần hiển thị có thể ngắn hơn. | UIackkhácbody. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| comment về full body / short acknowledgment | Thông tin cần bảo toàn. | Viết lại | Dùng câu bảng D. | Không giảnlượcbody. |
| policy prefix strings/docstring | Hướng dẫn runtime trong string. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Nạp playbook khác thực thi; Agent và Registry còn kiểm tra khi gọi tool.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file; không nạp hoặc chạy Skill thật.


<a id="file-src-session-store-py"></a>

### 6.16 — `src/session/store.py` (B)

**A. Vai trò.** Đọc/ghi phiên gồm hội thoại, Target, SessionMemory và Workflow theo schema. Không phục hồi quyền tạm thời; dữ liệu đầu vào phiên vẫn phải qua kiểm tra hiện hành khi dùng.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CẤU TRÚC VÀ ĐỌC PHIÊN ===== | SessionMemory | 39–449 | Parse, hydrate và load. |
| # ===== LƯU PHIÊN VÀ SNAPSHOT ===== | save() | 451–763 | Đóng băng payload, worker write và context snapshot. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| load() | Đọc và tái tạo dữ liệu phiên. | Bổ sung | # Đọc dữ liệu phiên và khôi phục các phần trạng thái theo schema hiện hành. | Không rightsrestore. |
| save() | Chụp payload và ghi an toàn khi hủy. | Bổ sung | # Chụp dữ liệu phiên trước khi chờ và hoàn tất worker ghi đang chạy. | Không share mutablepayload. |
| _joined_thread() | Chờ worker bất chấp hủy lặp. | Giữ ý | # Chờ worker hoàn tất trước khi trả trạng thái hủy cho caller. | Không backgroundwrite bấtngờ. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| load() | messages/target/workflow/engagement reconstruction | Dữ liệu | # Khôi phục nội dung phiên; quyền thực thi sẽ được xét lại bởi runtime. | Không tin lịch sửauthorization. |
| save() | snapshot trước await | Snapshot | # Cố định payload trước lần chờ đầu tiên để dữ liệu không đổi trong lúc ghi. | Concurrency. |
| _joined_thread() | shield/join loop | Hủy | # Không kết thúc thao tác lưu khi worker còn có thể thay đổi file. | Cancel-safety. |
| serialize | nhánh dữ liệu HTTP lab được giữ theo policy | Dữ liệu nguồn | # Áp dụng chính sách lưu từng loại dữ liệu; không tự cắt mất HTTP lab đang được phép giữ. | Không overclaimallredacted. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| snapshot before await; bounded lab HTTP; controller limitations | Thông tin kỹ thuật hữu ích. | Giữ ý/viết lại tại đúng khối | Giữ đủ điều kiện freeze payload, chính sách HTTP và dữ liệu do controller quản lý. | Không gom câu “lưu an toàn”. |
| docstrings/JSON fields/strings | Hợp đồng phiên. | Giữ nguyên | Không dịch. | Không migration. |

**F. Những điểm dễ hiểu sai.**

- Lịch sử có một approval không nghĩa approval còn hiệu lực.
- Context snapshot là tài liệu quan sát, không phải dữ liệu cấp quyền.

**G. Mức độ đã kiểm tra.** Đã đọc load/save/serialize/worker và compatibility chính. Chưa test crash/cancellation hoặc tạo session.


<a id="file-src-workflow-evidence-artifacts-py"></a>

### 6.17 — `src/workflow/evidence/artifacts.py` (B)

**A. Vai trò.** Tạo và kiểm tra bản chụp bằng chứng bất biến, giới hạn đường dẫn/size và liên kết nguồn. Artifact khác file tự khai và khác Observation.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== ĐỊNH DANH VÀ NGUỒN BẰNG CHỨNG ===== | check_proof_references() | 30–203 | Hash, path guard và nguồn capture. |
| # ===== CHỤP VÀ KIỂM TRA ARTIFACT ===== | EvidenceArtifact | 204–474 | Snapshot, read và verify. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| EvidenceArtifact | Bản chụp và metadata bằng chứng. | Bổ sung | # Đại diện bản chụp bằng chứng có định danh nội dung và liên kết nguồn. | Không toàn bộtraffic. |
| capture_immutable_snapshot() | Tạo snapshot được ràng buộc. | Bổ sung | # Tạo bản chụp bằng chứng sau khi kiểm tra đường dẫn, nguồn và giới hạn dữ liệu. | No-symlink/immutability. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| capture_immutable_snapshot() | path/source/permission checks | Nguồn | # Chỉ chụp từ đường dẫn và nguồn đang được phép sử dụng. | Metadata cachekhôngrights. |
| capture_immutable_snapshot() | hash/size/existing content checks | Bất biến | # Giữ nội dung theo hash và từ chối dữ liệu thay đổi hoặc vượt giới hạn. | Không overwrite. |
| verify_evidence_reads() | đối chiếu các read đã được cho phép trong thao tác | Quyền đọc | # Chỉ dùng các lần đọc bằng chứng đã được kiểm tra trong thao tác hiện tại. | Không reusableapproval. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| cache; unbuffered reads; path guard not namespace lease | Bất biến tinh tế. | Giữ ý/viết lại | Giữ phân biệt cache dữ liệu với quyền, đọc chính xác và kiểm tra namespace hiện hành. | Không bỏ vìhelper nhỏ. |
| docstrings/directives | Không đổi. | Giữ nguyên | Không dịch. | Ngoài phạmvi. |

**F. Những điểm dễ hiểu sai.**

- Hash bảo vệ nội dung, không tự chứng minh phép thử đúng.
- Artifact availability không đồng nghĩa actor có quyền đọc hoặc gửi lại dữ liệu.

**G. Mức độ đã kiểm tra.** Đã đọc đường snapshot/read/verify. Primitive publication có thiết kế riêng; chưa test file race.


<a id="file-src-permission-runtime-observations-py"></a>

### 6.18 — `src/permission/runtime/observations.py` (B)

**A. Vai trò.** Ghi nhận và kiểm tra dữ liệu quan sát do runtime/capture bridge tạo. Observation mang thông tin producer, ownership và độ đầy đủ; không phải chuỗi LLM tự khai.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== DỮ LIỆU QUAN SÁT RUNTIME ===== | Observation | 44–85 | Metadata nguồn và nội dung. |
| # ===== GHI NHẬN VÀ XÁC MINH NGUỒN ===== | ObservationStore | 86–372 | Persist, capture, import và verify. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| capture() / capture_output() | Ghi observation từ adapter. | Bổ sung | # Ghi dữ liệu quan sát cùng nguồn, trạng thái thực thi và giới hạn nội dung. | HTTP và process envelope khác nhau. |
| import_capture() | Nhập capture qua bridge có kiểm tra. | Bổ sung | # Nhập capture được phép dùng và giữ rõ đây là dữ liệu nhập, không phải request vừa chạy. | Không gán native producer. |
| verify() / register_verifier() | Kiểm tra observation trước dùng. | Bổ sung | # Kiểm tra danh tính nguồn và tính toàn vẹn trước khi dùng observation làm căn cứ. | Không tin obs_ID đơnthuần. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| persist() | redacted derivative và raw hash riêng | Dữ liệu lưu | # Lưu biểu diễn tối thiểu theo chính sách và phân biệt hash nguồn với hash dữ liệu đã xử lý. | Không lẫn basis. |
| capture_output() | process completion/truncation | Output tiến trình | # Ghi tình trạng hoàn tất và cắt nội dung của tiến trình; không coi đây là HTTP primary. | Evidence contract. |
| import_capture() | scope/trusted bridge checks | Nguồn nhập | # Kiểm tra nguồn capture và phạm vi trước khi ghi observation nhập. | Không quyền tựphát. |
| nhóm verify | legacy/corruption/source checks | Sử dụng lại | # Không nâng dữ liệu lịch sử hoặc nguồn không khớp thành quan sát runtime hợp lệ. | Restorekhácauthority. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| generic binding / stable hash / representation errors | Cảnh báo quan trọng. | Giữ ý/viết lại | Giữ rõ binding, biểu diễn được băm và lỗi lưu/biểu diễn. | Không che lỗi persistence. |
| docstrings/metadata field strings | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Output command hoàn tất không bảo đảm toàn response HTTP đầy đủ.
- Observation có thể memory-only hoặc persisted; phải báo đúng trạng thái.

**G. Mức độ đã kiểm tra.** Đã đọc capture/import/verify và đường persist. Chưa chạy adapter hoặc kiểm thử nguồn bị sửa.


<a id="file-src-workflow-validation-route-py"></a>

### 6.19 — `src/workflow/validation/route.py` (B)

**A. Vai trò.** Chọn hướng xác minh từ Registry và kiểm tra điều kiện đầu vào cơ bản của generic route. Không thực thi Skill hoặc cấp quyền chạy request.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CHỌN HƯỚNG XÁC MINH ===== | ValidationRoute | toàn file | Expert, ambiguous, unavailable, generic và admission. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| resolve_validation_route() | Chọn route theo lớp Candidate. | Bổ sung | # Ưu tiên expert khả dụng có ánh xạ duy nhất; chỉ xét generic khi không có ánh xạ chuyên biệt. | Không fallback khi expertdisabled. |
| generic_admission() | Kiểm tra điều kiện chung ban đầu. | Bổ sung | # Kiểm tra Candidate và ngữ cảnh đủ điều kiện đi tiếp theo generic route. | Không final dispatchgate. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| resolve_validation_route() | nhiều / disabled / load_errors validators | Không dùng được | # Ánh xạ mơ hồ hoặc Skill chuyên biệt không khả dụng phải được nêu thành trở ngại. | Không đổi thành generic. |
| generic_admission() | objective/origin/input/phases checks | Điều kiện | # Chỉ cho đi tiếp khi đối tượng, phạm vi và dữ liệu kiểm thử phù hợp. | Whole-target cóphacầnhoànthành. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| chú thích thường ít hoặc không có | Không cần phủ mọi return. | Bổ sung chọn lọc | Hai mốc hàm và hai mốc điều kiện đủ cho lượt một. | File ngắnnhưngcốtlõi. |
| docstrings/route values | Giữ hợp đồng. | Giữ nguyên | Không dịch. | Không đổi labels. |

**F. Những điểm dễ hiểu sai.**

- Route hợp lệ chưa có nghĩa request được phê duyệt.
- Không có shipped expert cho mọi vulnerabilityclass.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và đối chiếu Planner/Workflow call sites.


<a id="file-src-permission-runtime-generic-validation-py"></a>

### 6.20 — `src/permission/runtime/generic_validation.py` (B)

**A. Vai trò.** Ràng buộc phép thử dự phòng vào ngữ cảnh runtime đã kiểm chứng, giới hạn tool/request và thời gian hiệu lực. Không cung cấp playbook expert và không bỏ cổng Registry.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NGỮ CẢNH PHÉP THỬ CÓ GIỚI HẠN ===== | BoundProbe | đầu file–136 | Dữ liệu ràng buộc và trạng thái đang chạy. |
| # ===== KIỂM TRA VÀ THEO DÕI PHÉP THỬ ===== | bind_probe_context() | 137–438 | Compile, admit, validate và begin/end. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| GenericValidationBoundary | Ranh giới runtime của generic validation. | Bổ sung | # Giới hạn phép thử chung vào Candidate và request đã được kiểm chứng. | Không từproseLLM. |
| compile_probe() | Chuyển proposal thành probe ràng buộc. | Bổ sung | # Kiểm tra phép thử đề xuất và tạo ràng buộc theo request thực tế. | Không dispatch. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| restricted() | in-flight objective changes | Hiệu lực | # Giữ ràng buộc của thao tác đang chạy ngay cả khi mục tiêu phiên thay đổi. | Không mởquyền tạm. |
| compile_probe() | method/location/content/header checks | Phép thử | # Từ chối phương thức, vị trí đầu vào và dữ liệu request vượt hợp đồng cho phép. | Không nói mọiPOSTan toàn. |
| admit_probe()/validate_http() | same context/binding checks | Đối chiếu | # Request thực tế phải khớp ngữ cảnh đã ràng buộc trước khi thực hiện. | Không chỉ candidateclass. |
| begin_http()/recheck_http()/end_http() | vòng đời phép thử | Tác vụ | # Theo dõi phép thử trong suốt thời gian chạy và kiểm tra lại trước hành động tiếp theo. | Ephemeralrightsnotpersist. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| expert selection / verified context / in-flight comments | Không suy expert đang chạy từ Skilllist/status. | Giữ ý/viết lại | Giữ điều kiện bắt đầu có cấu trúc thành công và ngữ cảnh runtime. | Tránhnới generic. |
| docstrings/proposal data strings | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Generic không phải đường vượt qua thiếu/lỗi Skill chuyên biệt.
- Context được xác minh không do LLM tự ghi vào Memory.

**G. Mức độ đã kiểm tra.** Đã đọc boundary và kiểm tra request chính. Chưa test tất cả media type và tình huống đổi objective.


<a id="file-src-tools-http-http-tool-py"></a>

### 6.21 — `src/tools/http/http_tool.py` (B)

**A. Vai trò.** Chuẩn bị request HTTP, xin/nhận quyền qua policy, gửi qua transport được kiểm soát và ghi metadata kết quả. Không chỉ là wrapper gọi httpx trực tiếp.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== HỢP ĐỒNG VÀ CHUẨN BỊ REQUEST HTTP ===== | HTTPTool | 56–347 | Args, capture replay, request diff và summary. |
| # ===== THỰC THI HTTP CÓ KIỂM SOÁT ===== | run_authorized() | 348–870 | Invocation, dispatch, observation và Coverage liên quan. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| prepare() / _prepare_with_diff() | Dựng request được review. | Bổ sung | # Chuẩn bị request thực tế và phần thay đổi trước khi xét quyền. | Host/length/authkhớp. |
| run_authorized() | Đường thực thi Registry lựa chọn. | Bổ sung | # Thực thi HTTP qua đường có kiểm soát quyền và transport hiện hành. | Không ungatedfallback. |
| _dispatch() | Gửi và ghi thông tin phản hồi. | Bổ sung | # Gửi request đã được chấp nhận và ghi nhận phản hồi cùng giới hạn thực thi. | Không nói mọiresponsecomplete. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| _prepare_with_diff() | materialize headers/body/auth trước approval | Thao tác được duyệt | # Cố định request được xem xét quyền, gồm các header và nội dung thực sự sẽ gửi. | ReviewAexecuteB. |
| _resolve_baseline()/_recheck_capture() | capture baseline và scope revisions | Capture | # Kiểm tra lại baseline và quyền dùng capture trước khi phát request. | Metadata đủkhôngreplayrights. |
| _execute_invocation() / _dispatch() | grant/receipt/transport path | Dispatch | # Đi qua quyền HTTP và transport được kiểm soát trước khi gửi. | Không directhttpx bypass. |
| _dispatch() | response/timeout/cancel/truncation | Kết quả | # Phân biệt phản hồi đầy đủ, bị cắt, timeout và hủy khi ghi kết quả. | Không biếnpartialthànhnegative. |
| nhóm Coverage | liên kết request với Coverage | Theo dõi | # Ghi thông tin kiểm thử theo hợp đồng Coverage; không coi số request là số kết luận. | Coverage semanticsriêng. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| baseline/diff/transport/partial output warnings | Ràng buộc kỹ thuật. | Giữ ý/viết lại tại nhánh | Giữ đúng request fingerprint, capture revision và điều kiện partial. | Không chỉ dịchdocstrings. |
| schema/error/summary strings | Giao diện tool. | Giữ nguyên | Không đổi. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- HTTPTool.prepare không có nghĩa đã gửi request.
- Tool result dùng cho suy luận khác assessment cuối của Candidate.

**G. Mức độ đã kiểm tra.** Đã đọc đường chuẩn bị, thực thi và cổng liên quan; chưa kiểm chứng mọi nhánh header/cookie/auth bằng request thật.


<a id="file-src-tools-http-private-host-py"></a>

### 6.22 — `src/tools/http/private_host.py` (B)

**A. Vai trò.** Phát hiện địa chỉ private/loopback/link-local và xin quyết định qua mô hình quyền sẵn có. Cache cho origin được khai báo phải giữ đúng origin; không coi hostname lab là sự cho phép ngầm.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== KIỂM TRA ĐÍCH HTTP NỘI BỘ ===== | parse_http_url() | 21–143 | Parse origin và cổng hỏi quyền. |
| # ===== NHẬN DIỆN ĐỊA CHỈ PRIVATE ===== | private_host_reason() | 146–386 | DNS, IPv4, IPv6 và dạng nhúng. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| gate_private_request() | Kiểm tra và hỏi quyền private host. | Bổ sung | # Kiểm tra đích private và chỉ dùng quyết định phù hợp với origin đang được xét. | Không blanketRFC1918authorized. |
| same_authorized_origin() | So sánh origin đã khai báo. | Bổ sung | # Chỉ nhận origin khớp scheme, host và cổng hiệu lực đã được khai báo. | Không match riênghostname. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| gate_private_request() | nhánh cache/authorized origin | Cache cục bộ | # Chỉ dùng cache private-host cho đúng origin được khai báo. | Không lanhost/portkhác. |
| gate_private_request() | sau await quyết định | Hiện hành | # Kiểm tra quyết định còn hiệu lực trước khi tiếp tục. | Stalereview. |
| private_host_reason() | DNS và embedded addresses | Phân loại | # Kiểm tra cả địa chỉ literal và kết quả phân giải, gồm các dạng IPv4 nhúng. | Không chỉstartswith. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| các nhóm giải thích range/address | Có thể quá vụn nhưng nhiều trường hợp đặc biệt cần giữ. | Gộp có chọn lọc | Giữ cảnh báo về alias/DNS/IPv6; bỏ kể lại thao tác parse hiển nhiên. | Không làm mất coverageprivate. |
| docstrings/directives | Giữ nguyên. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Private address không tự được phép; private-host gate không bảo đảm sandbox SSRF hoàn chỉnh.
- Đổi scheme/port là origin khác.

**G. Mức độ đã kiểm tra.** Đã đọc gate và phân loại địa chỉ; không thực hiện DNS hoặc truy cập đích.


<a id="file-src-permission-network-transport-py"></a>

### 6.23 — `src/permission/network/transport.py` (B)

**A. Vai trò.** Gửi HTTP qua scope/receipt/reservation, ghim địa chỉ đã kiểm tra và ghi observation theo độ đầy đủ. Transport giữ quản lý tài nguyên trong suốt request/stream.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== KẾT NỐI HTTP THEO QUYỀN HIỆN HÀNH ===== | pin_request() | 35–254 | Ghim đích, gửi có kiểm soát và TCP budget. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| pin_request() | Chọn IP đã xét và giữ Host/SNI. | Bổ sung | # Ghim kết nối vào địa chỉ đã được kiểm tra mà vẫn giữ Host và SNI phù hợp. | Không DNSrebind từURLmới. |
| governed_send() | Đường gửi và ghi phản hồi. | Bổ sung | # Giữ receipt và reservation trong khi gửi, đọc và ghi nhận kết quả HTTP. | Không giải phóngsớm. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| governed_send() | receipt/reservation trước send | Điều kiện gửi | # Chỉ gửi khi request còn được phép và đã giữ chỗ thực thi. | Reviewkhácreserve. |
| governed_send() | stream read / EOF / partial | Đầy đủ | # Chỉ đánh dấu phản hồi đầy đủ khi đọc đến kết thúc; giữ rõ dữ liệu bị cắt hoặc gián đoạn. | Không len>0=complete. |
| governed_send() | finally close/release và lỗi persist | Thu dọn | # Đóng tài nguyên và trả reservation kể cả lỗi; phân biệt lỗi lưu observation với lỗi mạng. | Không che persistence. |
| socket_budget() | TCPscope | TCP | # Kiểm tra phạm vi TCP riêng khi thao tác cần quyền socket. | HTTPgrantkhôngmởmọiport. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| pin/EOF/cancel/release comments | Giữ bảo đảm kỹ thuật. | Viết lại tại nhánh | Giữ Host/SNI, độ đầy đủ và lifetime reservation. | Không gộp thành sendHTTP. |
| docstrings | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Timeout có thể đã gửi một phần; không mô tả như chưa có hành động.
- Permission cache không thay kiểm tra receipt lúc dispatch.

**G. Mức độ đã kiểm tra.** Đã đọc đường send/stream/socket. Chưa chạy mạng hoặc thử timeout/cancellation.


<a id="file-src-coverage-store-py"></a>

### 6.24 — `src/coverage/store.py` (B)

**A. Vai trò.** Lưu dấu kiểm thử theo endpoint/tham số/lớp và ngữ cảnh, đồng bộ từ ValidationResult và tổng hợp báo cáo. Không phải bộ đếm request hay tuyên bố an toàn toàn mục tiêu.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== BẢN GHI VÀ NẠP COVERAGE ===== | CoverageEntry | 35–199 | Context, load và quarantine. |
| # ===== CẬP NHẬT VÀ TỔNG HỢP ===== | mark() | 200–530 | Canonical marks, list, untested và summary. |
| # ===== GHI COVERAGE ===== | nhóm save queue | 531–708 | Lưu và bảo toàn cập nhật. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| ensure_validation_mark() | Đồng bộ dấu theo kết quả. | Bổ sung | # Tạo hoặc đối chiếu Coverage theo kết quả và đúng ngữ cảnh Candidate. | Không downgradecanonical. |
| untested() | Tìm tổ hợp chưa có dấu trong tập được cấp. | Bổ sung | # Tìm tổ hợp chưa được ghi nhận trong danh sách đầu vào đã cung cấp. | Không tựdiscovery. |
| summary() | Đếm/tổng hợp dấu có ngữ cảnh. | Bổ sung | # Tổng hợp Coverage và tránh đếm lặp các biểu diễn tương đương. | Không đếmHTTPrequests. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| mark() | không override validation-managed tuple | Nguồn chuẩn | # Không ghi đè dấu do kết quả xác minh quản lý bằng cập nhật thủ công. | Canonicalauthority. |
| ensure_validation_mark() | context/candidate consistency | Đúng ngữ cảnh | # Giữ Candidate và ngữ cảnh đầy đủ khi đối chiếu; không nhập nhầm bản ghi khác. | Không collapse sibling. |
| rollback_validation_projection() | rollback matching mark | Hoàn tác | # Chỉ hoàn tác dấu thuộc lần đồng bộ đang được kiểm tra. | Không xóa updatekhác. |
| load() | invalid legacy / quarantine | Dữ liệu cũ | # Tách dữ liệu hỏng khỏi các dấu được sử dụng để tổng hợp tiến độ. | Không silently trust. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| context/dedup/managed mark/persistence | Cảnh báo về ý nghĩa dấu và cập nhật. | Giữ ý/viết lại | Giữ sát nhánh dữ liệu và queue; không thay bằng “đánh dấu đã test”. | Tránh mấtcanonical. |
| JSON fields/docstrings | Giữ hợp đồng. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- passed là kết quả không xác nhận trong phạm vi phép thử, không chứng nhận ứng dụng an toàn.
- Số Coverage mark không bằng số payload/request.

**G. Mức độ đã kiểm tra.** Đã đọc update/query và cấu trúc lưu; chi tiết mọi lỗi worker/legacy cần xác minh thêm khi triển khai. Không ghi Coverage.


<a id="file-src-tools-workflow-coverage-py"></a>

### 6.25 — `src/tools/workflow/coverage.py` (B)

**A. Vai trò.** Công cụ truy vấn Coverage và xử lý thao tác legacy theo chính sách; runtime có Policy chặn cập nhật mark trực tiếp để giữ nguồn chuẩn từ Workflow.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CÔNG CỤ TRUY VẤN COVERAGE ===== | CoverageTool | đầu file–454 | Action routing, list/untested/summary. |
| # ===== GIỚI HẠN VÀ PHÂN TRANG KẾT QUẢ ===== | nhóm pagination helpers | 455–546 | Giữ trạng thái trang còn thiếu. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| run() | Chọn action và kiểm tra chính sách. | Bổ sung | # Xử lý yêu cầu Coverage theo chế độ runtime và nguồn cập nhật được phép. | Không tựđánhgiálỗhổng. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| run() | mark khi có policy | Nguồn cập nhật | # Trong runtime có Policy, không nhận mark trực tiếp thay cho kết quả Workflow. | Legacy standalonekhác. |
| run_untested() | endpoint/class combinations từ args | Tập xét | # Chỉ tìm phần chưa kiểm tra trong các tổ hợp đã được cung cấp. | Không tựquét. |
| pagination helpers | complete/truncated metadata cuối | Độ đầy đủ | # Giữ thông tin còn dữ liệu chưa hiển thị khi giới hạn hoặc phân trang kết quả. | Không ngộnhận trangcuối. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| tail metadata/completeness | Thông tin quan trọng cho Agent. | Giữ ý/viết lại | Giữ dấu hiệu còn dữ liệu ở phần xuất kết quả. | Không bỏ vìformathelper. |
| schema và rendered strings | Không dịch. | Giữ nguyên | Giữ nguyên. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Read tool không là cơ chế tạo conclusion.
- Các nhánh legacy không đại diện runtime mặc định.

**G. Mức độ đã kiểm tra.** Đã đọc action routing và pagination. Không gọi tool hay thay Coverage.


<a id="file-src-findings-store-py"></a>

### 6.26 — `src/findings/store.py` (B)

**A. Vai trò.** Lưu báo cáo Finding chuẩn, tên không va chạm và bản xuất dẫn xuất. Eligibility/assessment do tool và Workflow kiểm tra trước; Store không tái kiểm thử lỗ hổng.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== DỮ LIỆU VÀ QUẢN LÝ FINDING ===== | Finding | 52–276 | Cấu trúc và đọc/xuất/phân loại. |
| # ===== GHI BÁO CÁO KHÔNG GHI ĐÈ ===== | save() | 277–431 | Worker, khóa và tạo file. |
| # ===== DỰNG NỘI DUNG BÁO CÁO ===== | render() | 432–801 | Markdown và đọc metadata, giữ strings. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Store.save() | Lưu canonical Finding. | Bổ sung | # Lưu Finding với tên không va chạm và giữ rõ kết quả commit khi tác vụ bị hủy. | Không ghiđèreport. |
| _write_once_for_candidate() / _write() | Ghi bản canonical trong worker. | Bổ sung | # Tạo bản báo cáo mới trong giao dịch lưu và không thay file đã tồn tại. | Collision-safe. |
| render() | Dựng Markdown. | Bổ sung | # Dựng nội dung báo cáo từ dữ liệu Finding đã được chuẩn bị. | Khôngnângimpact. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| save() | snapshot và worker lock | Snapshot | # Cố định dữ liệu báo cáo trước khi worker ghi và đọc lại bản canonical. | Khôngracepayload. |
| save() | join khi cancelled | Hủy | # Chờ worker kết thúc rồi phản ánh đúng việc báo cáo đã được lưu hay chưa. | Không giảrollback. |
| _write() | exclusive/collision-safe filename | Không ghi đè | # Chọn tên mới và tạo file theo cơ chế không ghi đè báo cáo có sẵn. | Không đơnthuần slug. |
| export_summary()/classification | derivative vs canonical | Dẫn xuất | # Giữ bản báo cáo chuẩn làm căn cứ khi cập nhật hoặc xuất dữ liệu dẫn xuất. | Exportlỗikhôngretest. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| collision/worker/commit/classification technical groups | Cần giữ ý. | Viết lại tại điểm commit | Giữ lifetime worker, identity và phân biệt canonical/derivative. | Không dịch máy. |
| rendered Markdown/docstrings | Đầu ra sản phẩm. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- CWE classification không tự xác nhận lỗ hổng hoặc thay evidence.
- Thông tin do tool chọn từ assessment không nên bị Store tự suy diễn thêm.

**G. Mức độ đã kiểm tra.** Đã đọc save/write và ranh giới export; chưa xác minh mọi classification migration hoặc lỗi filesystem.


<a id="file-src-intelligence-store-py"></a>

### 6.27 — `src/intelligence/store.py` (B)

**A. Vai trò.** Tích lũy scenario có thể tái sử dụng từ snapshot và truy hồi tri thức phù hợp. Trích xuất chủ yếu bằng quy tắc/regex trong file; không phải lời gọi LLM bí mật.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== SCENARIO VÀ ĐIỀU KIỆN TRI THỨC ===== | IntelligenceScenario | 75–419 | Schema, authorization filters, locks. |
| # ===== LƯU VÀ TRUY HỒI TRI THỨC ===== | IntelligenceStore | 420–807 | Search, persistence và học snapshot. |
| # ===== TRÍCH XUẤT VÀ CHẤM MỨC PHÙ HỢP ===== | extract_scenarios() | 808–1398 | Rule/regex, scoring và format. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| _learn_snapshot() | Trích xuất và lưu tri thức từ snapshot. | Giữ ý/viết lại | # Trích xuất kinh nghiệm dùng lại được từ snapshot đã xử lý dữ liệu nhạy cảm. | Không họcapproval. |
| extract_scenarios() | Trích xuất bằng quy tắc. | Bổ sung | # Nhận diện scenario từ nội dung và bằng chứng theo các quy tắc có sẵn. | Không tínhnăngtựsuyraLLM. |
| search() | Xếp hạng scenario phù hợp. | Bổ sung | # Tìm và xếp hạng tri thức phù hợp sau khi lọc điều kiện sử dụng. | Agent chọn5/6ởcaller. |
| format_intelligence_context() | Định dạng tri thức. | Bổ sung | # Định dạng các scenario đã chọn thành dữ liệu tham khảo cho Agent. | Không searchhoặcgrant. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| _learn_snapshot() | redact và extract theo role trước append | Học | # Xử lý dữ liệu theo nguồn trước khi trích xuất và loại trùng khi lưu. | Không gom rolelẫnauthority. |
| extract_scenarios() | các nhóm mẫu/regex và eligibility | Trích xuất | # Chỉ tạo scenario khi dữ liệu khớp quy tắc và đủ điều kiện lưu tri thức. | Không đồngnhấttextclaimvớievidence. |
| guidance_eligibility()/session_authority_claim() | phát hiện chỉ dẫn/quyền phiên | Không học quyền | # Không biến phạm vi, lời cho phép hay câu trả lời trong phiên thành quyền dùng về sau. | Cốt lõisafetymemory. |
| search() | filter origin/eligibility/history và rank/diversity | Truy hồi | # Lọc scenario còn phù hợp rồi xếp hạng và hạn chế kết quả trùng nhau. | Không vectorsearchnếukhôngcó. |
| persistence | cross-process lock và fingerprint | Lưu | # Đối chiếu phiên bản dữ liệu trong vùng khóa trước khi cập nhật kho tri thức. | Khônglostupdates. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| authorization/authority/role filters; lock/persistence warnings | Ràng buộc kỹ thuật hữu ích. | Giữ ý/viết lại | Giữ tại filter/transaction tương ứng; không gom lên đầu file. | Nguồn khácvai. |
| regex/pattern strings/scenario text/docstrings | Dữ liệu thuật toán. | Giữ nguyên | Không dịch. | Không đổikếtquảextract. |

**F. Những điểm dễ hiểu sai.**

- Store.search không hard-code chính sách Agent tối đa 5/điểm 6; caller áp dụng lựa chọn đó.
- Rule extraction không chứng minh mọi scenario đúng trong mọi target.
- Nhớ kinh nghiệm không nhớ quyền cho targetmới.

**G. Mức độ đã kiểm tra.** Đã đọc schema, học/truy hồi, authority filter và nhóm scoring/extraction. Từng regex chi tiết và mọi nhánh lưu khi cạnh tranh cần lượt sâu; không tạo tri thức.


<a id="file-src-memory-store-py"></a>

### 6.28 — `src/memory/store.py` (B)

**A. Vai trò.** Lưu các fact bền có nguồn và tìm kiếm theo nội dung/mức liên quan. Khác SessionMemory; không lưu các approval, scope và quyền tạm thời như sự cho phép lâu dài.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== FACT VÀ KHO MEMORY ===== | MemoryFact | 47–303 | Thêm, đọc, tìm và xóa fact. |
| # ===== CHỈ MỤC VÀ NGỮ CẢNH NHỚ LẠI ===== | nhóm index helpers | 304–493 | Index và format recall. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| MemoryStore.add() | Lọc và lưu fact. | Bổ sung | # Chỉ lưu fact phù hợp sau khi lọc quyền phiên và xử lý dữ liệu nhạy cảm. | Không durableauthorization. |
| search() | Truy hồi fact. | Bổ sung | # Tìm fact theo nội dung và mức liên quan để bổ sung ngữ cảnh. | Không cấpquyền. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| add() | is_session_authorization_text() | Loại quyền | # Không lưu lời cho phép, phạm vi hoặc câu trả lời của phiên thành fact cấp quyền. | Nguồnfilterởengagement. |
| add() | redact/atomic write | Lưu dữ liệu | # Xử lý dữ liệu nhạy cảm trước khi lưu fact theo cơ chế ghi hiện có. | Không thay persistence. |
| search() | token scoring/recency | Tìm kiếm | # Xếp fact theo tín hiệu nội dung và độ mới rồi giới hạn phần nhớ lại. | Không gọi embeddings. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| ít COMMENT thường | Không cần chú thích mọi helper. | Bổ sung chọn lọc | Mốc add/search và filter quyền đủ cho lượt học một. | Tên helperđãrõ. |
| frontmatter strings/docstrings | Schema và nội dung. | Giữ nguyên | Không dịch. | Không đổi dữ liệu. |

**F. Những điểm dễ hiểu sai.**

- Memory fact không làm người dùng đã ủy quyền target hiện tại.
- Forget là thao tác lưu trữ; không tự thu hồi grant runtime.

**G. Mức độ đã kiểm tra.** Đã đọc add/load/search/index. Chưa kiểm thử hỏng file hoặc đồng bộ nhiều writer.


<a id="file-src-target-target-py"></a>

### 6.29 — `src/target/target.py` (B)

**A. Vai trò.** Giữ URL mục tiêu và revision của session. Target cung cấp dữ liệu cho prompt/policy; bản thân đặt URL không cấp scope hay quyền thực thi.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== MỤC TIÊU CỦA PHIÊN ===== | TargetSnapshot | toàn file | Origin, revision và serialize. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Target | Trạng thái mục tiêu hiện hành. | Bổ sung | # Lưu mục tiêu hiện tại và phiên bản để các thành phần phát hiện khi mục tiêu đổi. | Không làgrant. |
| set_base_url() / clear() | Thay đổi và tăng revision. | Bổ sung | # Cập nhật mục tiêu và tăng phiên bản khi dữ liệu mục tiêu thay đổi. | Callerssyncrightsriêng. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| set_base_url() | kiểm tra URL mới khác URL cũ | Revision | # Chỉ thay phiên bản khi mục tiêu thay đổi để vô hiệu hóa dữ liệu phụ thuộc. | Không needcommentmọiaccessor. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| comments đơn giản/không có | Không cần tăng mật độ. | Bổ sung tối thiểu | Một mốc class và một mốc thay đổi mục tiêu. | File ngắnrõ. |
| docstrings/serialized keys | Không đổi. | Giữ nguyên | Không dịch. | Bảo toàn. |

**F. Những điểm dễ hiểu sai.**

- Target, Engagement scope và HTTP grant là ba lớp khác nhau.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file; không thay Target của phiên.


<a id="file-src-engagement-state-py"></a>

### 6.30 — `src/engagement/state.py` (B)

**A. Vai trò.** Lưu phạm vi HTTP/TCP và revision của engagement. Quản lý grant HTTP liên quan nhưng thêm origin hoặc port vào scope không tự hoàn tất mọi bước approval.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CHUẨN HÓA PHẠM VI TCP ===== | normalize_tcp_ip() | 16–63 | IP và port hợp lệ. |
| # ===== PHẠM VI ENGAGEMENT ===== | EngagementState | 64–219 | HTTP origins, TCP scopes và serialize. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| EngagementState | Trạng thái scope. | Bổ sung | # Lưu phạm vi HTTP và TCP của phiên để kiểm tra thao tác có nằm trong giới hạn khai báo. | Scopekhácpermission. |
| is_in_scope() / require_in_scope() / tcp_allows() | Đối chiếu đích với scope. | Bổ sung | # Kiểm tra đích có nằm trong phạm vi hiện tại, không thay thế bước xét quyền thực thi. | Neo tên thật phải dùng phương thức hiện có. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| add_origin()/remove_origin()/reset_to_origin() | thay đổi revision | Thay đổi scope | # Tăng phiên bản khi phạm vi đổi để các kiểm tra đang chờ nhận biết trạng thái mới. | Chốngstale. |
| TCP scope methods | IP/port exact checks | TCP | # Chỉ cho phạm vi TCP theo IP và cổng đã khai báo. | Không suyHTTPgrant. |
| from_dict() | khôi phục scope data | Khôi phục | # Khôi phục dữ liệu phạm vi và giữ quyền tạm thời theo vòng đời riêng. | Không resurrectgrant. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| ít hoặc không có COMMENT | Không cần dịch máy. | Bổ sung chọn lọc | Mốc class, revision và distinction scope/right. | Giátrịhọc. |
| docstrings/keys | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Private network không mặc nhiên in scope.
- Origin có scheme/host/port; TCP scope dùng IP/cổng.

**G. Mức độ đã kiểm tra.** Đã đọc chuẩn hóa, methods scope và serialize. Không thay scope hiện tại.


<a id="file-src-browser-selection-py"></a>

### 6.31 — `src/browser/selection.py` (B)

**A. Vai trò.** Lựa chọn capture cho một lượt và kiểm tra baseline cùng các revision trước khi sử dụng. Lựa chọn capture là dữ liệu ngữ cảnh, không là quyền replay.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== LỰA CHỌN CAPTURE CHO LƯỢT CHẠY ===== | SelectedCapture | 64–150 | Readable list, selection, validation và observation text. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| CaptureSelection.create() | Chụp lựa chọn và các stamp. | Bổ sung | # Tạo lựa chọn capture gắn với mục tiêu, phạm vi và trạng thái quyền hiện tại. | Một-turnbinding. |
| validate() | Kiểm tra lựa chọn còn hiệu lực. | Bổ sung | # Kiểm tra lại lựa chọn trước khi dùng để tránh baseline hoặc quyền đã thay đổi. | Không chỉ tồn tạiID. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| readable_burp_requests() | source/target/scope/policy filters | Danh sách | # Chỉ đưa capture thuộc nguồn và phạm vi đang được phép đọc vào danh sách. | Không liệtkêmọicapture. |
| validate() | target/scope/permission/policy revision + baseline | Hiệu lực | # Từ chối lựa chọn khi stamp, baseline hoặc dữ liệu nguồn không còn khớp. | Không tựthaycapture. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| comments hiện có về snapshot/authority nếu có | Giữ ý đúng scope. | Giữ ý/viết lại | Diễn đạt ở create/validate, không lặp mọi field. | Không authoritytừselection. |
| docstrings/context strings | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Capture có thể từ proxy/nhập; không chứng minh Agent vừa thực hiện request.
- Selection validation không bỏ bước cấp quyền gửi lại.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và các call sites Agent chính; không mở capture thật.


<a id="file-src-browser-store-py"></a>

### 6.32 — `src/browser/store.py` (B)

**A. Vai trò.** Bộ nhớ capture có giới hạn cho request/endpoint/Burp task và dữ liệu ingest. Store giữ bản ghi và baseline; lớp scoped/policy kiểm soát truy cập.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== DỮ LIỆU CAPTURE VÀ ENDPOINT ===== | CapturedHeader | đầu file–175 | Các cấu trúc capture. |
| # ===== TIẾP NHẬN VÀ TRUY XUẤT CAPTURE ===== | CaptureStore | 176–430 | Ingest, baseline, list/get/snapshot. |
| # ===== BURP TASK VÀ GIỚI HẠN BỘ NHỚ ===== | nhóm Burp task/issue methods | 431–674 | Task, issue, pruning. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| ingest() | Hợp nhất event thành capture. | Bổ sung | # Tiếp nhận và hợp nhất dữ liệu capture, giữ rõ phần còn thiếu. | Không fabricatecomplete. |
| resolve_baseline() | Tìm baseline đúng phiên bản. | Bổ sung | # Chỉ trả baseline khớp định danh và nội dung đang được giữ. | Storekhônggrant. |
| _prune_if_needed() | Giới hạn bộ nhớ. | Bổ sung | # Loại dữ liệu cũ theo giới hạn kho capture. | Khônghứabềnvững. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| ingest() | merge event không có raw bytes | Đầy đủ | # Không coi event thiếu raw bytes là đã khôi phục baseline đầy đủ. | Không tựlấpbody. |
| _baseline_ref() | nonce/generation/digest | Baseline | # Gắn baseline với phiên bản capture để nhận biết dữ liệu đã đổi. | Không chỉ requestid. |
| nhóm task/issue | pending/completed/limited states | Trạng thái nguồn | # Giữ trạng thái task và giới hạn dữ liệu riêng với kết luận kiểm thử. | Burpissuekhôngruntimeconfirmed. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| merge/signature/eviction technical groups | Ý nghĩa cần giữ. | Viết lại tại nhóm | Giữ điều kiện thiếu dữ liệu và baseline revision; gộp thao tác list hiển nhiên. | Không quảngcáobền. |
| docstrings/JSON field strings | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Store không áp mọi access control; dùng ScopedCaptureStore/Policy ở caller.
- Capture bị evict có thể không còn đọc được dù metadata lịch sử tồn tại.

**G. Mức độ đã kiểm tra.** Đã đọc ingest/baseline/list/task/prune. Chưa kiểm thử giao thức Burp bridge.


<a id="file-src-tools-common-browser-capture-py"></a>

### 6.33 — `src/tools/common/browser_capture.py` (B)

**A. Vai trò.** Cung cấp công cụ đọc/xóa capture với policy và scoped store, đồng thời nhập observation qua bridge đáng tin khi đủ điều kiện.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CẦU NỐI CAPTURE CÓ KIỂM SOÁT ===== | BaseCaptureTool | 41–70 | Bind Policy và scoped view. |
| # ===== CÔNG CỤ TRUY VẤN VÀ QUẢN LÝ CAPTURE ===== | BrowserCaptureStatusTool | 72–396 | Status, endpoints, requests, get và clear. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| BaseCaptureTool.bind_execution_policy() | Tạo view ràng buộc policy. | Bổ sung | # Gắn policy cho lần gọi và truy cập capture qua view giới hạn phạm vi. | Không broadrawstore. |
| BrowserCaptureGetTool.run() | Đọc capture theo điều kiện. | Bổ sung | # Đọc capture còn hợp lệ và chỉ tạo observation qua đường bridge đã kiểm tra. | Không LLM tựattest. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| BrowserCaptureGetTool.run() | expected baseline check | Nguồn | # Đối chiếu baseline được chỉ định trước khi trả dữ liệu capture. | Không silently latest. |
| BrowserCaptureGetTool.run() | trusted adapter/scoped store/import observation | Observation | # Chỉ nhập observation khi nguồn bridge, policy và scoped store đáp ứng hợp đồng. | Không chỉ dựatên. |
| BrowserCaptureClearTool | permission requirement | Xóa | # Xóa capture phải đi qua cơ chế quyền của thao tác này. | Không quyềnđọc=xóa. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| COMMENT thường ít/không có | Không thêm cho mỗi schema. | Bổ sung chọn lọc | Giữ mốc bind, get và clear. | Đủ học ranhgiới. |
| schema/docstrings/strings | Không dịch. | Giữ nguyên | Giữ nguyên. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Đọc metadata khác đọc traffic hoặc quyền replay.
- Clear không chỉ ảnh hưởng dòng hiển thị.

**G. Mức độ đã kiểm tra.** Đã đọc tool classes và bridge checks; không đọc/xóa capture đang có.


<a id="file-src-cli-runtime-py"></a>

### 6.34 — `src/cli/runtime.py` (B)

**A. Vai trò.** Wiring chính của ứng dụng: đọc flags/config, tạo client/stores, đăng ký tools, dựng Agent, khôi phục phiên và chọn giao diện/headless. Không coi mọi thành phần khởi động đều là health check thực tế.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== THAM SỐ VÀ DỮ LIỆU KHỞI ĐỘNG ===== | ParsedFlags | đầu file–516 | Parse flags và helper. |
| # ===== KHỞI TẠO CÁC THÀNH PHẦN RUNTIME ===== | main() | 517–1012 | Config/client, Skills, stores, policy và tools. |
| # ===== CHẠY VÀ KHÔI PHỤC PHIÊN ===== | khối tạo Agent trong main() | 1013–1628 | Resume, scope, TUI/headless và cleanup. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| parse_flags() | Đọc lựa chọn CLI. | Bổ sung | # Đọc tham số khởi động và kiểm tra các tổ hợp tùy chọn trước khi dựng runtime. | Không commenttừngflag. |
| main() | Tạo và nối thành phần. | Bổ sung | # Khởi tạo runtime, nối các mô-đun và chọn cách chạy Agent. | Khácmain.pythin. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| main() | nhóm Registry Skill và các Store | Phụ thuộc | # Khởi tạo Skill và các kho dữ liệu dùng chung cho Agent cùng công cụ. | Không tạo mỗiToolstorekhác. |
| main() | ToolRegistry và register tools | Công cụ | # Đăng ký adapter cùng Policy và các bridge cần dùng. | Registeredkhácauthorized. |
| main() | AgentOptions / Agent(...) | Agent | # Truyền các thành phần đã chuẩn bị vào Agent Core. | Không nội bộAgentLoop. |
| main() | resume/session/target scope setup | Khôi phục | # Nạp dữ liệu phiên và thiết lập phạm vi theo thông tin hiện hành. | Không khôiphụctemporarygrants. |
| main() | headless/TUI branches | Cách chạy | # Chọn chế độ giao tiếp; các nhánh cùng dùng Agent và cổng thực thi runtime. | Không bắt buộcluônTUI. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| startup readiness / provider wiring / session setup | Nhiều ràng buộc không thuộc UI thuần. | Giữ ý/viết lại tại nhóm | Giữ nguồn trạng thái thật và thứ tự runtime; chưa dịch callback UI hàng loạt. | Không môphỏnghealth. |
| docstrings/flags/help/errors | Nội dung giao diện. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- main.py chỉ lazy-import runtime; chú thích kiến trúc phải trỏ đúng file.
- Provider config/switch là cơ chế riêng chưa thiết kế sâu trong đợt này.

**G. Mức độ đã kiểm tra.** Đã đọc luồng khởi tạo và kết nối chính, các nhánh run/resume. Chưa rà mọi callback provider/UI; không khởi động chương trình.


<a id="file-src-llm-core-client-py"></a>

### 6.35 — `src/llm/core/client.py` (B)

**A. Vai trò.** Định nghĩa giao diện client chat, streaming và ping. Adapter provider hiện thực giao thức; Agent chỉ sử dụng giao diện phù hợp.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== GIAO DIỆN CLIENT LLM ===== | Client | 11–68 | Chat, capabilities, streaming, ping. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Client / StreamingClient | Giao diện chat và streaming. | Gộp | # Giao diện chung để Agent gọi mô hình mà không phụ thuộc cách mã hóa từng provider. | Không triển khaiHTTPởđây. |
| Pinger | Khả năng kiểm tra kết nối. | Gộp | # Giao diện ping tùy chọn của client. | Không mọiClienthỗtrợ. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| Client.reasoning_capabilities() | trả None khi chưa xác định | Khả năng | # Chưa có mô tả khả năng suy luận không đồng nghĩa mô hình chắc chắn không hỗ trợ. | None giữ cách xử lý hiện có của provider. |
| is_streaming()/is_pinger() | kiểm tra giao diện tương ứng | Tùy chọn | # Chỉ dùng khả năng tùy chọn khi client đáp ứng giao diện tương ứng. | Không needchi tiếtdoctrine. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| separator nhiều dòng quanh Pinger | Có thể gọn hơn. | Gộp | Một tiêu đề vùng hoặc một câu trước Pinger. | Giảmrối. |
| docstrings | Giữ nguyên. | Giữ nguyên | Không dịch. | Bảo toàn__doc__. |

**F. Những điểm dễ hiểu sai.**

- Giao diện chat không tự bảo đảm output Tool Call hợp lệ.
- Ping thành công không chứng minh task Agent sẽ thành công.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file; không gọi provider.


<a id="file-src-llm-core-types-py"></a>

### 6.36 — `src/llm/core/types.py` (B)

**A. Vai trò.** Các cấu trúc trao đổi LLM: Message, ToolCall, schema, ChatRequest/Response và dữ liệu provider. Chúng mô tả request/response, không tự thực thi tools.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== THÔNG ĐIỆP VÀ LỜI GỌI CÔNG CỤ ===== | FunctionCall | 19–104 | Message, provider metadata, ToolSpec. |
| # ===== YÊU CẦU VÀ PHẢN HỒI LLM ===== | ChatRequest | 105–148 | Tính nhất quán tùy chọn và Response. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| Message / ToolCall | Hội thoại và yêu cầu công cụ. | Gộp | # Thông điệp LLM và Tool Call được trao đổi dưới dạng dữ liệu có cấu trúc. | Khôngexecutedaction. |
| ChatRequest / ChatResponse | Dữ liệu một lần gọi mô hình. | Bổ sung | # Gói ngữ cảnh, công cụ và tùy chọn gửi mô hình cùng phản hồi nhận về. | Không lifecycletask. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| ChatRequest.__post_init__() | reasoning/thinking reconciliation | Tùy chọn | # Giữ các tùy chọn suy luận nhất quán trước khi adapter mã hóa request. | Không commentmỗifield. |
| parsed_args() | Kiểm tra JSON object | Tham số | # Chỉ nhận tham số công cụ là JSON object; kiểm tra schema chi tiết ở lớp thực thi. | Parsekhácvalidtool. |
| Message | trước reasoning_content | Trạng thái provider | # Giữ trạng thái suy luận riêng với câu trả lời hiển thị và dùng đúng hợp đồng replay của provider. | DeepSeek cần replay ở lượt tiếp theo có tools; không đưa trường riêng sang adapter khác. |
| Message | trước tool_status và nhóm tool_runtime | Metadata nội bộ | # Trạng thái công cụ do controller quản lý; adapter chỉ mã hóa các trường thuộc giao thức đã hỗ trợ. | Không biến metadata nội bộ thành nội dung provider tùy ý. |
| Message | trước tool_result_refs và tool_result_scope | Tham chiếu dữ liệu | # Tham chiếu giúp giảm ngữ cảnh, không phải bằng chứng hoặc quyền đọc hay thực thi. | Giữ ranh giới descriptor và authority. |
| Message | trước skill_activation và skill_admission_required | Skill khi lưu/khôi phục | # Lưu dấu vết Skill để xem lại; khôi phục không cấp lại quyền nạp, còn ràng buộc truy cập vẫn phải giữ. | Không nâng provenance lịch sử thành live admission. |
| Message | trước http_response_sources và http_runtime_stamp | Nguồn HTTP | # Giữ nguồn nội dung HTTP như dữ liệu lịch sử; dấu kiểm tra hiện hành chỉ dùng tạm trong runtime. | Provenance không cấp quyền thực thi/bằng chứng; stamp không lưu vào session. |
| Message | trước provider_state_provider và gemini_parts | Replay và hiển thị | # Giữ trạng thái riêng đúng provider và model; các phần có chữ ký chỉ dùng replay, không đưa vào bản xuất hiển thị. | Không làm mất ràng buộc về exact replay và rendered artifacts. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| English separators | Có thể thay bằng hai vùng tiếng Việt. | Gộp | Theo hai vùng đề xuất. | Không mỗi dataclassmộtbanner. |
| provider metadata/docstrings | Payload replay cần giữ. | Giữ nguyên | Không đổi data/strings/docstrings. | Không vỡproviderreplay. |
| COMMENT tại Message.reasoning_content–gemini_parts | Các cảnh báo replay, controller-only, archive-only, transient và no-authority. | Viết lại tại từng nhóm field | Dùng các câu tương ứng ở bảng D; giữ nguyên toàn bộ field và dữ liệu. | “Giữ payload” không thay thế việc bảo toàn ý nghĩa từng cảnh báo. |

**F. Những điểm dễ hiểu sai.**

- Message.tool_calls là đề xuất, không chứng minh công cụ đã chạy.
- Không bỏ thought signatures hoặc provider fields vì không hiển thị.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và liên hệ Agent; chưa kiểm tra adapter encoding mọi provider.


<a id="file-src-redaction-redact-py"></a>

### 6.37 — `src/redaction/redact.py` (B)

**A. Vai trò.** Che trường bí mật và giữ cấu trúc dữ liệu cần cho kiểm thử, với xử lý riêng theo kiểu payload và marker. Là cơ chế giảm dữ liệu nhạy cảm, không bảo đảm nhận ra mọi bí mật tùy ý.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NHẬN DIỆN VÀ XỬ LÝ TRƯỜNG NHẠY CẢM ===== | _is_secret_field() | đầu file–241 | Form, multipart, request context, payload. |
| # ===== QUY TẮC VÀ GIAO DIỆN REDACTION ===== | nhóm patterns trước Redactor | 242–501 | Regex, apply và evidence/HTTP credentials. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| redact_payload() | Che bí mật theo cấu trúc. | Bổ sung | # Xử lý dữ liệu có cấu trúc trước khi áp dụng các quy tắc che chuỗi. | Không regexmọithứ. |
| Redactor.apply() | Áp dụng quy tắc văn bản. | Bổ sung | # Che dữ liệu nhạy cảm đã nhận diện và giữ các marker phục vụ kiểm thử. | Không xóapayloadSQLi. |
| http_credential_redactor() | Che credentials HTTP theo quy tắc. | Bổ sung | # Xử lý thông tin xác thực HTTP theo chính sách redaction hiện có. | Không toànbodybịẩn. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| redact_payload() | parse JSON trước regex | Thứ tự | # Ưu tiên cấu trúc dữ liệu để tránh bỏ sót trường bí mật do cách biểu diễn. | Không textreplacehàngloạt. |
| Redactor.apply() | already redacted / injection marker checks | Bảo toàn | # Giữ marker đã che và chuỗi kiểm thử hợp lệ để không làm sai bằng chứng. | Không mọi token-lookingstringsecret. |
| apply_evidence() | chính sách evidence | Bằng chứng | # Áp dụng quy tắc hiện có cho bằng chứng, không suy bí mật từ mọi giá trị băm công khai. | Không inventpolicy. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| structured payload / marker / hash comments | Thông tin cần giữ. | Viết lại tại nhóm | Giữ thứ tự parse và ngoại lệ marker/hash. | Bảo toànýnghĩabằngchứng. |
| regex/string/f-string/docstring | Dữ liệu thuật toán. | Giữ nguyên | Không dịch. | Không thaykếtquảredact. |

**F. Những điểm dễ hiểu sai.**

- Redaction là best-effort theo quy tắc, không bảo đảm sạch tuyệt đối.
- Nguồn HTTP lab có chính sách giữ dữ liệu riêng; không thêm lời hứa che mọi nội dung.

**G. Mức độ đã kiểm tra.** Đã đọc pipeline và quy tắc chính; chưa kiểm chứng tất cả secret formats hoặc thực thi redaction trên dữ liệu người dùng.


<a id="file-src-agent-ownership-py"></a>

### 6.38 — `src/agent/ownership.py` (B)

**A. Vai trò.** Quản lý vòng đời và quyền ghi trạng thái của một lượt Agent khi có reset/resume/hủy. Ownership ở đây là quyền sở hữu tác vụ, không là Permission để truy cập target.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NHẬN DIỆN LƯỢT AGENT HIỆN HÀNH ===== | TurnOwner | 15–55 | Owner, generation và initial setup. |
| # ===== THU HỒI VÀ CHỜ TÁC VỤ ===== | join() | 58–141 | Retire, checkpoint, decorator và await. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| TurnOwner.current() | Kiểm tra owner/state/generation còn hiện hành. | Bổ sung | # Kiểm tra lượt chạy còn sở hữu đúng trạng thái Workflow hiện tại. | Không toolpermission. |
| await_owned() | Chờ LLM cùng điều kiện retire. | Bổ sung | # Chờ tác vụ trong phạm vi lượt hiện hành và thu dọn các tác vụ con khi kết thúc. | Không callbackcũ mutate. |
| checkpoint() | Chặn owner cũ publish. | Bổ sung | # Chỉ cho lượt còn hiệu lực công bố checkpoint của phiên đang sở hữu. | Khóa lifecycle. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| retire() | if _turn.get() is owner: | Không tự chờ | # Callback của lượt đang chạy không được chờ ngược lại chính tác vụ cha. | Giữ tránhdeadlock. |
| join() | vòng shield khi hủy lặp | Chờ hoàn tất | # Chờ tác vụ cũ kết thúc kể cả khi caller tiếp tục nhận yêu cầu hủy. | Không bỏchild. |
| await_owned() | check trước/sau wait và finally | Tính hiện hành | # Kiểm tra quyền sở hữu trước và sau bước chờ, rồi hủy và chờ các tác vụ con còn lại. | Resetrace. |
| adopt_initial_state() | kiểm tra owner rồi cập nhật generation | Khởi tạo đồng bộ | # Chấp nhận thiết lập mục tiêu đồng bộ ban đầu khi lượt vẫn sở hữu đúng trạng thái. | Không adoptbấtkỳstate. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| retire(), comment reset callback | Cảnh báo tránh tự chờ. | Viết lại giữ vị trí | Dùng câu đầu bảng D. | Phạm vilàownerhiệnhành. |
| docstrings | Thông tin kỹ thuật. | Giữ nguyên | Không dịch. | Giữ __doc__. |

**F. Những điểm dễ hiểu sai.**

- Ownership token không cấp quyền HTTP/shell.
- Việc chờ tác vụ cũ là bảo toàn trạng thái, không tiếp tục nhiệm vụ đã hủy.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file, decorator và các điểm kiểm tra owner.


<a id="file-src-workflow-ownership-py"></a>

### 6.39 — `src/workflow/ownership.py` (B)

**A. Vai trò.** Chụp danh tính invocation native để dữ liệu được gắn đúng Workflow, Target, scope và policy/session. Không thay cổng quyền Registry/network.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== QUYỀN SỞ HỮU DỮ LIỆU WORKFLOW ===== | WorkflowOwner | 17–78 | Capture, current và decorator invocation. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| WorkflowOwner.capture() | Chụp state và revision. | Bổ sung | # Chụp ngữ cảnh sở hữu để đối chiếu khi công cụ native trả dữ liệu. | Không executiongrant. |
| WorkflowOwner.current() | Đối chiếu identity/revisions. | Bổ sung | # Chỉ nhận dữ liệu khi Workflow, mục tiêu, phạm vi và policy vẫn khớp lần gọi. | Không chỉ sessionid. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| invocation() | set token / finally reset | Phạm vi invocation | # Gắn owner trong thời gian gọi và khôi phục context khi kết thúc. | Không ròcontext. |
| current() | state/objective/target/scope/policy checks | Hiện hành | # Kiểm tra cả danh tính đối tượng và phiên bản để tránh ghi kết quả vào nhiệm vụ mới. | Kiểm tra trạng thái giữa lúc kiểm tra và sử dụng. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| không có COMMENT giải thích thông thường | Docstring đã phân biệt authority. | Bổ sung tối thiểu | Hai câu hàm và một mốc context; không chép lại docstring dài. | Không tăngmậtđộ. |
| docstring đầu file | Ownership không authority. | Giữ nguyên | Không dịch; thêm comment ngắn khi cần. | Giữ thôngtinkỹthuật. |

**F. Những điểm dễ hiểu sai.**

- current=True xác nhận nơi được ghi, không cho phép hành động tiếp theo.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và liên hệ native handoff; chưa thử concurrent invocations.


<a id="file-src-workflow-planning-goals-py"></a>

### 6.40 — `src/workflow/planning/goals.py` (B)

**A. Vai trò.** Định nghĩa RequestedGoal và trích lớp lỗ hổng được yêu cầu bằng quy tắc từ taxonomy/registered class labels. Không chấm Skill bằng triggers/requires.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== MỤC TIÊU KIỂM THỬ ĐƯỢC YÊU CẦU ===== | GoalStatus | 15–145 | Trạng thái, ID và bản ghi goal. |
| # ===== TRÍCH XUẤT LỚP TỪ YÊU CẦU ===== | extract_requested_classes() | 148–233 | Clauses, action/informational/negation và alias. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| RequestedGoal | Mục tiêu theo vulnerability class. | Bổ sung | # Lưu lớp cần kiểm thử cùng tiến độ và Candidate được liên kết. | Không một Candidatechắcchắn. |
| extract_requested_classes() | Tìm lớp từ yêu cầu có hành động. | Gộp/chuyển | # Trích các lớp được yêu cầu kiểm thử, bỏ phần chỉ giải thích và nội dung bị phủ định. | ThayhaiViệtcũtrướcdocstringbằngcâutrướchàm. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| extract_requested_classes() | xây matches từ VULNERABILITIES và registered_classes | Nguồn nhãn | # Dùng taxonomy và nhãn lớp đã đăng ký, không dùng triggers của Skill để suy mục tiêu. | Tránh trộnPlanner. |
| extract_requested_classes() | for offset, clause in clauses: | Ngữ nghĩa yêu cầu | # Xét từng mệnh đề, bỏ yêu cầu giải thích và các đề cập bị phủ định. | Regexheuristic khôngNLUfull. |
| extract_requested_classes() | for match in _STRUCTURED_CLASS_RE.finditer(clause): | Nhãn cấu trúc | # Giữ nhãn candidate_class rõ ràng dù không có động từ hành động trong mệnh đề. | Vẫn bỏ informational/negationtheocode. |
| extract_requested_classes() | sorted spans/overlap removal | Trùng alias | # Ưu tiên cụm khớp dài và giữ thứ tự xuất hiện để không tạo thêm lớp từ alias ngắn. | Không alphabeticalgoals. |
| RequestedGoal.__post_init__() | no_candidate cần review_artifact_ref | Kết luận không có Candidate | # Trạng thái không có Candidate phải kèm tài liệu xem xét theo hợp đồng. | Không imlặng=âm. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 153–154, hai dòng Việt nêu file và nhiệm vụ, có lỗi promp | Dài/lặp đường dẫn và nằm trước docstring. | Gộp/chuyển | Dùng câu trước extract_requested_classes(); giữ docstring nguyên. | Không cần nhắc lại filename. |
| 195–202, structured labels và longest match | Ý nghĩa hữu ích. | Viết lại giữ tại khối | Dùng hai câu tương ứng bảng D. | Không mất ưu tiên. |
| type: ignore[arg-type] | Chỉ thị typing. | Giữ nguyên | Không dịch. | Bắtbuộc. |

**F. Những điểm dễ hiểu sai.**

- Mục tiêu trích từ câu không là Candidate đã phát hiện.
- Regex không bảo đảm hiểu mọi câu tiếng Việt; không chú thích như bộ hiểu ngôn ngữ hoàn chỉnh.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và mẫu regex; chưa đánh giá độ bao phủ ngôn ngữ bằng thực nghiệm.


<a id="file-src-workflow-evidence-recovery-py"></a>

### 6.41 — `src/workflow/evidence/recovery.py` (B)

**A. Vai trò.** Theo dõi ngân sách sửa/nộp bằng chứng theo attempt và mang tiếp ngân sách khi tiếp tục cùng nhiệm vụ. Không cấp quyền thực thi hay quyền nhận result.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NGÂN SÁCH SỬA BẰNG CHỨNG ===== | MAX_EVIDENCE_RECOVERY_RETRIES | 9–59 | Giới hạn, restore và continuation. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| restored_budgets() | Kiểm tra dữ liệu ngân sách cũ. | Bổ sung | # Khôi phục ngân sách hợp lệ mà không cấp thêm lượt sửa do metadata hỏng. | Không resetfree. |
| carry_continuation_budget() | Kế thừa ngân sách cùng binding. | Viết lại | # Tiếp tục cần quyền và quan sát mới theo hợp đồng; không làm mới ngân sách sửa của cùng nhiệm vụ. | Retest rõ ràng có ràng buộc Candidate hoặc mục tiêu khác. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| nhóm hằng số | MAX_TERMINAL_REPAIR_TURNS | Giới hạn riêng | # Giới hạn các lượt sửa kết quả cuối; không thay số bước Agent hay hạn mức kiểm thử thông thường. | Repair may3turns. |
| restored_budgets() | if not valid: closure_args={} | Metadata hỏng | # Metadata phụ bị hỏng không được tạo lại ngân sách nộp bằng chứng. | Không freshretry. |
| carry_continuation_budget() | keys = (...) và đối chiếu old | Cùng công việc | # Chỉ mang tiếp ngân sách khi Candidate, phiên, mục tiêu và origin cùng ràng buộc. | Resumefreshright butnotretry. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 11–12;31;50–52 | Giới hạn riêng, metadata hỏng và resume/retest. | Viết lại tại ba khối | Dùng bảng D; giữ rõ resume cần quyền/observation mới theo hợp đồng hiện hành. | Không mấtývềfreshrights. |
| docstrings | Giữ nguyên. | Giữ nguyên | Không dịch. | Bảo toàn. |

**F. Những điểm dễ hiểu sai.**

- Ngân sách sửa không phải quyền request; dừng/resume không làm mới số lần nộp.
- Retest phải có binding khác theo hợp đồng.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và caller Agent; không thay ngân sách phiên.


<a id="file-src-workflow-evidence-publication-py"></a>

### 6.42 — `src/workflow/evidence/publication.py` (B)

**A. Vai trò.** Công bố proof snapshot hoàn chỉnh bằng primitive không ghi đè, kiểm tra namespace và chỉ dọn tệp tạm do giao dịch sở hữu. Cần giữ đầy đủ cảnh báo hệ thống file.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CÔNG BỐ BẰNG CHỨNG KHÔNG GHI ĐÈ ===== | _rename_noreplace() | 19–95 | Primitive, directory identity và publish. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| publish() | Ghi snapshot và atomic publish. | Bổ sung | # Ghi bản chụp hoàn chỉnh rồi công bố mà không thay bằng chứng đã tồn tại. | Khôngrenameoverwritefallback. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| _directory() | O_PATH/O_RDONLY lựa chọn access | Quyền thư mục | # Chỉ thư mục đích cần descriptor đọc để fsync; thư mục cha chỉ cần quyền đi qua. | Giữleastprivilege. |
| _directory() | validate() canonical edges | Namespace | # Kiểm tra các liên kết thư mục vẫn trỏ đúng inode đã mở. | Detachedfdnotenough. |
| publish() | write loop/flush/fchmod/fsync trước rename | Tính hoàn chỉnh | # Hoàn tất dữ liệu và chế độ chỉ đọc trước khi công bố tên cuối. | Khôngpartialfinal. |
| publish() | finally identity==owned trước unlink | Thu dọn | # Chỉ xóa inode tạm do lần gọi này sở hữu, kể cả khi lỗi hoặc bị hủy. | Không unlinksubstitute. |
| _rename_noreplace() | renameat2 unavailable | Nền tảng | # Từ chối khi không có primitive công bố không ghi đè phù hợp. | Không fallbackyếu. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 38–39;87–88 | Quyền descriptor và ownership cleanup. | Viết lại giữ phạm vi | Dùng hai câu tương ứng bảng D. | Không chuyển lênđầu làm mấtđiềukiện. |
| docstring đầu file | Single-link/no-clobber semantics. | Giữ nguyên | Không dịch hoặc lược. | Thông tinkỹthuậtquantrọng. |

**F. Những điểm dễ hiểu sai.**

- Atomic publish không tự xác nhận nội dung chứng minh lỗ hổng.
- Không đề xuất refactor dùng ghi đè/replace để đơn giản comment.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file; không gọi filesystem primitive hoặc tạo proof.


<a id="file-src-workflow-evidence-review-py"></a>

### 6.43 — `src/workflow/evidence/review.py` (B)

**A. Vai trò.** Tạo fingerprint để nhận biết dữ liệu review thay đổi trong lúc đọc/lưu báo cáo, và lấy confirmation binding phù hợp. Digest là dấu đối chiếu, không là quyền hay chứng minh độc lập.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== ĐỐI CHIẾU TRẠNG THÁI KHI LƯU KẾT QUẢ ===== | digest() | 11–41 | Snapshot và confirmation binding. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| review_snapshot() | Fingerprint Candidate/result/evidence/position. | Bổ sung | # Chụp dấu đối chiếu trạng thái review, gồm phiên bản kết quả và bằng chứng liên quan. | Retestidenticalvẫnkhácposition. |
| confirmation_binding() | Binding v2 hoặc lịch sử. | Bổ sung | # Lấy binding của assessment hiện hành hoặc dấu đối chiếu tương thích với dữ liệu cũ. | Không inventlegacybinding. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| review_snapshot() | identity.pop("status") | Trường tự đổi | # Không dùng status làm căn cứ đổi snapshot vì thao tác ghi kết quả tự cập nhật trường này. | Giữ đúng phạmvi. |
| confirmation_binding() | assessment_contract_version >= 2 | Tương thích | # Ưu tiên binding đã được runtime ghi cho assessment hiện hành. | Không rehypothesize. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| inline comment dòng24 | Đúng ý, cần tiếng Việt tự nhiên. | Viết lại tại dòng/khối | Dùng câu bảng D; có thể chuyển lên ngay trước pop. | Không dịchcảdocstring. |
| docstrings | Cảnh báo no authority/legacy. | Giữ nguyên | Không thay. | Bảo toàn __doc__. |

**F. Những điểm dễ hiểu sai.**

- Fingerprint không cấp proof/classification authority.
- Không thay fingerprint cũ bằng một thuật toán mới trong đợt comment.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file và call sites Finding/Workflow chính.


<a id="file-src-workflow-discovery-inventory-py"></a>

### 6.44 — `src/workflow/discovery/inventory.py` (B)

**A. Vai trò.** Quản lý bản ghi nguồn/endpoint/provenance khám phá và chiếu dữ liệu để Agent xem công việc còn chờ. Dữ liệu nguồn được liên kết có kiểm tra; metadata không tự cấp quyền đọc traffic.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NGUỒN VÀ QUAN HỆ KHÁM PHÁ ===== | EndpointRecord | 62–200 | EndpointRecord, SourceRecord, ProvenanceRecord. |
| # ===== KHÔI PHỤC VÀ NHẬN DỮ LIỆU NGUỒN ===== | restore_discovery() | 203–320 | Hydrate và handoff native/HTTP/capture. |
| # ===== TÓM TẮT VÀ PHÂN TRANG NGUỒN ===== | source_summary() | 323–422 | Metadata tối thiểu và cursor. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| native_handoff() | Nhận native discovery đã ràng buộc owner. | Bổ sung | # Ghi nguồn và endpoint từ kết quả native thuộc đúng Workflow hiện hành. | Không gánprovenancetừLLM. |
| observation_handoff() | Nhận HTTP/capture source metadata. | Bổ sung | # Liên kết dữ liệu HTTP hoặc capture đã kiểm tra với kho nguồn khám phá. | Không replayauthority. |
| discovery_page() | Góc nhìn bounded/read-only. | Bổ sung | # Trả một trang metadata nguồn khám phá và chỉ rõ khi còn dữ liệu chưa hiển thị. | Không đọcrawtraffic. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| restore_discovery() | xử lý corrupt new records | Tính nhất quán | # Không giữ đồ thị nguồn hợp lệ một phần nếu dữ liệu hỏng làm thiếu công việc liên quan. | No-candidatereviewcannotignore. |
| native_handoff() | owner.current() và Whole-target | Phạm vi | # Chỉ nhận handoff khi nguồn thuộc lượt hiện hành và nhiệm vụ Whole-target phù hợp. | Không staleproducer. |
| native_handoff() | verified rows/limitations/partial/retained fallback | Đầy đủ | # Chỉ nhận endpoint đã được xác minh và giữ các giới hạn hoặc tình trạng chưa hoàn tất. | Partialkhácdone. |
| source_summary() | media_types selection | Tối thiểu dữ liệu | # Chỉ trả media type và metadata cần chọn nguồn; không lộ header tùy ý hoặc nội dung traffic. | Giữ Location/cookies/bodytitle restrictions. |
| discovery_page() | binding/cursor verification | Cursor | # Cursor chỉ dùng cho đúng ảnh chụp danh sách; dữ liệu đổi phải đọc lại từ đầu. | Cursor khôngcontentrights. |
| discovery_page() | vòng giới hạn16KiB | Giới hạn | # Giảm số hàng để giữ ngân sách trang và báo rõ phần dữ liệu còn lại. | Không truncateimlặng. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| historical extractor identity | Không thay nguồn extractor bằng manual attribution. | Giữ ý/viết lại tại field | # Giữ danh tính extractor lịch sử; attribution thủ công không tự đặt nguồn này. | Authorityboundary. |
| corrupt graph/media-only warnings | Quan trọng. | Viết lại tại hai khối | Theo bảng D, bảo toàn toàn bộ ý. | Không gom mấtphạmvi. |
| docstrings/JSON/cursor format | Không đổi. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Endpoint ghi nhận chưa có nghĩa đã phân tích input hoặc đã validation.
- Source được processed/partial không tự cấp quyền đọc nội dung.

**G. Mức độ đã kiểm tra.** Đã đọc cấu trúc và restore/handoff/page. Chưa kiểm thử cursor mutation hoặc nguồn corrupt.


<a id="file-src-tools-http-request-builder-py"></a>

### 6.45 — `src/tools/http/request_builder.py` (B)

**A. Vai trò.** Dựng baseline và request đột biến từ capture theo đúng vị trí đầu vào, giữ origin và chỉ chấp nhận các biến đổi được hỗ trợ. Dựng request chưa là quyền replay.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== DỮ LIỆU BASELINE VÀ BIẾN ĐỔI ĐẦU VÀO ===== | validate_host() | 27–306 | Header, raw capture và JSON/form/multipart helpers. |
| # ===== DỰNG REQUEST TỪ CAPTURE ===== | validate_capture_binding() | 309–403 | Binding, baseline và mutation. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| build_captured_request() | Dựng request thay một đầu vào. | Bổ sung | # Tạo request kiểm thử từ baseline và chỉ thay vị trí đầu vào đã xác định. | Không arbitrarybody. |
| validate_capture_binding() | Đối chiếu metadata với Candidate. | Bổ sung | # Đối chiếu method, origin và đường dẫn capture với Candidate. | Metadata khôngrights. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| build_captured_request() | encoding/location checks trước phân nhánh | Hỗ trợ | # Từ chối kiểu mã hóa hoặc vị trí biến đổi chưa được hỗ trợ thay vì suy đoán. | Header/cookieunsupported. |
| build_captured_request() | query/path/JSON/form/multipart branches | Vị trí | # Thay đúng vị trí và lần xuất hiện được chỉ định theo định dạng đầu vào. | Không bừa replaceall. |
| build_captured_request() | raw/XML cần exact old_value và unique match | Không mơ hồ | # Với raw hoặc XML, chỉ thay khi xác định được duy nhất giá trị và vị trí hợp lệ. | Không chọntrúngngẫu nhiên. |
| build_captured_request() | HTTPOrigin.from_url(url) != ... | Giữ đích | # Không cho phép biến đổi đầu vào làm thay đổi origin của request. | Scopeinvariant. |
| _replace_multipart() | delimiter boundary check | Dữ liệu nhị phân | # Chỉ nhận dòng phân cách multipart hợp lệ; chuỗi giống tiền tố trong tệp không phải delimiter. | Cảnhbáocụthể. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 287, multipart prefix comment | Đúng kỹ thuật. | Viết lại giữ vị trí | Dùng câu cuối bảng D. | Không chuyển lênglobal. |
| docstrings/regex/payload/header strings | Không đổi. | Giữ nguyên | Không dịch. | Không thay request. |

**F. Những điểm dễ hiểu sai.**

- Một request dựng thành công vẫn cần capture approval và HTTP permission.
- Không hỗ trợ header/cookie mutation không được chú thích thành hỗ trợ mọi vị trí.

**G. Mức độ đã kiểm tra.** Đã đọc nhánh dựng request và kiểm tra binding; helpers JSON/form/multipart đã khảo sát cấu trúc và điều kiện chính, cần đọc sâu edge case khi triển khai.


<a id="file-src-tools-execution-shell-py"></a>

### 6.46 — `src/tools/execution/shell.py` (B)

**A. Vai trò.** Chạy command trong tiến trình của tài khoản operator, thu stdout/stderr có giới hạn và quản lý hủy/timeout theo process group. Đây là host execution có kiểm soát, không phải sandbox OS hay executor plugin đã nghỉ.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CÔNG CỤ THỰC THI LỆNH ===== | ShellTool | 59–181 | Freeze, args và quyền. |
| # ===== CHẠY VÀ THU DỌN TIẾN TRÌNH ===== | run_with_capture() | 183–415 | Spawn, output pipes, timeout, abort và process group. |
| # ===== GIỚI HẠN OUTPUT ===== | HeadTailBuffer | 417–466 | Giữ đầu/cuối dữ liệu. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| ShellTool.run() | Gọi runtime command. | Bổ sung | # Chạy lệnh đã qua cổng quyền và trả output cùng thông tin thực thi. | Không sandboxclaim. |
| run_with_capture() | Chạy và thu output. | Bổ sung | # Theo dõi tiến trình cùng các luồng output và thu dọn đầy đủ khi dừng. | Không proc.waitonly. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| run_with_capture() | spawning = asyncio.create_task(...) | Spawn khi hủy | # Lấy được handle tiến trình trước khi xử lý hủy để không bỏ sót nhóm tiến trình đã khởi chạy. | Bảo toànshields. |
| run_with_capture() | except OSError as exc | Lỗi chưa khởi chạy | # Giữ nguyên loại lỗi spawn và ghi nhận chưa khởi chạy từ chính ranh giới tạo tiến trình. | Không parseerrortext. |
| run_with_capture() | completion = asyncio.gather(proc.wait(), stdout_task, stderr_task) | Đã hoàn tất | # Chỉ coi lệnh kết thúc khi tiến trình và các pipe output đều đã hoàn tất. | Childinheritedpipes. |
| terminate() | finally kill_process_group(...SIGKILL) | Tiến trình con | # Tiếp tục xử lý tiến trình con còn sống dù tiến trình trưởng đã thoát. | Không leaderexit=cleanup. |
| terminate_owned() | vòng shield/join | Hủy lặp | # Không giải phóng thao tác khi nhóm tiến trình và các bộ đọc output còn đang thu dọn. | Không sớm receiptstop. |
| recorded() | RuntimeMetadata và Observation persistence | Độ đầy đủ | # Ghi riêng trạng thái tiến trình, độ đầy đủ output và khả năng lưu observation. | No conflationexit/retention. |
| HeadTailBuffer.push()/render() | head/tail/total | Cắt output | # Giữ phần đầu và cuối, đồng thời báo tổng lượng dữ liệu để nhận biết nội dung bị cắt. | Không wholetraffic. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 242–244;261–262;287–289;300;313–314 | Các cảnh báo cancellation/process ownership quan trọng. | Viết lại đủ ý tại từng khối | Dùng bảng D; không gộp thành “xử lý hủy”. | Mỗi điểm bảo vệkhácnhau. |
| description/schema/error strings/docstrings | Nội dung tool. | Giữ nguyên | Không dịch. | Không đổi execution. |

**F. Những điểm dễ hiểu sai.**

- Lệnh đã được phép vẫn chạy với quyền tài khoản operator.
- Exit code, output EOF, truncation và persistence là các chiều khác nhau.
- Không thêm fallback từ plugin/external executor đã nghỉ sang ShellTool.

**G. Mức độ đã kiểm tra.** Đã đọc tool và vòng đời run_with_capture/process cleanup. Không spawn tiến trình kiểm thử, không chạy shell tool.


<a id="file-src-llm-runtime-context-budget-py"></a>

### 6.47 — `src/llm/runtime/context_budget.py` (B)

**A. Vai trò.** Xác định giới hạn input cứng tùy client/model và phần dự phòng output/sai số. Khác ngưỡng proactive Compaction và khác usage đo sau request.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== NGÂN SÁCH INPUT CHO REQUEST LLM ===== | InputBudget | 14–72 | Override, model limits và capacity error. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| resolve_input_budget() | Chọn input limit theo client. | Bổ sung | # Ưu tiên giới hạn input được adapter cấu hình rõ ràng, nếu có. | Không displaynameinference. |
| resolve_model_input_budget() | Dự phòng output và safety. | Bổ sung | # Tính phần input còn lại từ giới hạn model đã biết và các khoản dự phòng. | Unknownreturnunknown. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| resolve_input_budget() | explicit > 0 | Override | # Override gắn với client hiện tại là giới hạn input, không phải tổng context window. | Tránh subtracttwice. |
| resolve_model_input_budget() | provider/base_url checks | Nguồn giới hạn | # Chỉ dùng giới hạn đã nhận diện đúng provider và endpoint; tên hiển thị không đủ. | Custom != official. |
| resolve_model_input_budget() | if window is None | Chưa biết | # Giữ trạng thái chưa biết khi không xác định được giới hạn phù hợp. | Không bịa universalcap. |
| resolve_model_input_budget() | output và safety trước return | Dự phòng | # Chừa dung lượng output và phần dự phòng sai số trước khi tính input limit. | DeepSeekunsetceiling +5%. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| override/Kimi default/DeepSeek max/safety comments | Ý nghĩa và lý do dự phòng phải giữ. | Viết lại cục bộ | Giữ rõ input-only override, default riêng, output ceiling và dự phòng 5% là heuristic. | Không cố chứngminhchuẩntoken. |
| docstrings/error strings | Thông tin không dịch. | Giữ nguyên | Giữ nguyên. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- ContextCapacityError là từ chối cục bộ trước gửi, không lỗi API transient.
- Giới hạn cứng không đồng nghĩa ngưỡng auto_compact.

**G. Mức độ đã kiểm tra.** Đã đọc toàn file; dùng cấu hình đang có, không xác minh API model mới hoặc đổi hard-coded limits.


<a id="file-src-session-tool-results-py"></a>

### 6.48 — `src/session/tool_results.py` (B)

**A. Vai trò.** Lưu Tool output ngoài lịch sử bằng file riêng tư có hash, provenance và binding project/session/generation. Quyền đọc nội dung phải được caller xét trước; ref không tự cấp quyền.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== THAM CHIẾU KẾT QUẢ CÔNG CỤ ===== | ResultReference | 48–92 | Schema reference. |
| # ===== KHO KẾT QUẢ CÓ RÀNG BUỘC ===== | ToolResultStore | 95–378 | Directory binding, put, provenance, resolve và cleanup. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| put() | Ghi output không ghi đè. | Bổ sung | # Lưu kết quả cùng provenance và chỉ trả ref sau khi giao dịch ghi hoàn tất. | Atomic no-replace. |
| provenance() | Chỉ đọc header trước sensitive gate. | Bổ sung | # Chỉ đọc metadata giới hạn trước khi caller kiểm tra quyền đọc nội dung. | Không bufferedprefetch. |
| resolve() | Đọc payload và xác minh binding/hash. | Bổ sung | # Đọc kết quả khi binding và tính toàn vẹn còn khớp ref được yêu cầu. | Không rerun action tựđộng. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| _directory() | no-follow từng component và khóa inode | Namespace | # Mở thư mục không theo symlink và khóa theo inode đang giữ thay vì tên khóa có thể bị thay. | Khôngpathname lockonly. |
| _directory() | validate_binding() các cạnh canonical | Đường dẫn hiện hành | # Kiểm tra đường dẫn chuẩn vẫn trỏ tới các descriptor đã mở. | Detachedfdnotproof. |
| put() | rollback identity check | Hoàn tác | # Chỉ dọn inode do giao dịch này tạo, không xóa artifact đã bị thay bằng tệp khác. | Ownershipcleanup. |
| put() | atomic no-replace publication | Công bố | # Công bố kết quả không ghi đè và dọn liên kết tạm trước khi trả ref. | Không leakpartial. |
| provenance() | os.read(opened, 1) bounded exact delimiter | Metadata | # Đọc chính xác tới dấu phân cách để không nạp payload trước cổng dữ liệu nhạy cảm. | Bufferprefetchsecurity. |
| resolve() | before/after stat và project/session/generation/hash | Toàn vẹn | # Từ chối kết quả đổi trong lúc đọc hoặc không khớp phiên, thế hệ và hash. | Không chỉ refsyntax. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 24;122;148–150;157–158;228–229;253–254;286–287 | Các giới hạn index, namespace, transaction và prefetch. | Giữ ý/viết lại đúng vị trí | Giữ giới hạn index độc lập payload cùng các mốc bảng D. | Không lược thôngtinkhóbằngcâuchung. |
| docstrings/error strings | Dữ liệu API. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Mất retained output không cho phép tự chạy lại hành động có tác động.
- provenance kiểm tra header không đồng nghĩa đã cho phép đọc payload.

**G. Mức độ đã kiểm tra.** Đã đọc cấu trúc, directory security, put/provenance/resolve và cleanup ở mức luồng chính. Chưa thử filesystem races hoặc storage corruption.


<a id="file-src-agent-output-bounds-py"></a>

### 6.49 — `src/agent/output_bounds.py` (B)

**A. Vai trò.** Giới hạn Tool output bằng các cửa sổ phân bố và thông tin phần lược bỏ. Đây là biểu diễn hữu hạn, không phải kiểm chứng dữ liệu hoặc tóm tắt LLM.

**B. Phân vùng theo thứ tự code.** Tiêu đề đề xuất đặt trước neo đầu vùng, giữ nguyên thứ tự hàm.

| Vùng / tiêu đề tiếng Việt | Neo đặt tiêu đề | Phạm vi | Mục đích |
| --- | --- | --- | --- |
| # ===== CHỌN CỬA SỔ VÀ GIỚI HẠN OUTPUT ===== | _weighted_window_lengths() | toàn file | Tính cửa sổ, phần lược bỏ và budget. |

**C. Chú thích trước hàm hoặc cấu trúc quan trọng.**

| Vị trí | Nhiệm vụ | Hành động | Chú thích đề xuất | Căn cứ |
| --- | --- | --- | --- | --- |
| bound_recent_tool_result() | Giới hạn output gần đây. | Bổ sung | # Giới hạn kết quả bằng các cửa sổ phân bố và giữ thông tin phần nội dung bị lược. | Không semantic summary. |
| bound_distributed_content() | Giới hạn nội dung chung. | Bổ sung | # Chọn các đoạn phân bố trong ngân sách và thể hiện khoảng bị bỏ. | Không tokenizerexact. |

**D. Chú thích bên trong các hàm và nhánh chính.**

| Hàm | Đặt trước câu lệnh / khối | Ý nghĩa | Chú thích đề xuất | Vì sao cần |
| --- | --- | --- | --- | --- |
| bound_recent_tool_result() | marker presentation check | Dữ liệu không tin cậy | # Marker hiển thị không chứng minh nội dung đầu vào đã được giới hạn. | Chống tựkhai marker. |
| bound_recent_tool_result() | nhánh overlap/gap search | Độ ổn định biểu diễn | # Khi các cửa sổ chồng nhau, xét các khoảng trống để giữ nguồn ổn định theo ngân sách. | Giữ ý technicalcliff. |
| _proportional_reductions() | chia giảm theo budget | Ngân sách | # Phân bổ lượng giảm cho các phần thay vì cắt hết một phần ngay từ đầu. | Đủ mức học tổngquát. |

**E. Xử lý các nhóm chú thích cũ.**

| Vị trí / nhóm hiện có | Nội dung cần bảo toàn hoặc vấn đề | Hành động | Diễn đạt / xử lý dự kiến | Căn cứ |
| --- | --- | --- | --- | --- |
| 144;161–164 | Marker không authority và xử lý cửa sổ overlap. | Viết lại giữ ý | Dùng bảng D; chi tiết tính toán học lượt hai. | Không xóa cảnhbáomarker. |
| omission marker strings | Đầu ra biểu diễn. | Giữ nguyên | Không dịch. | NgoàiCOMMENT. |

**F. Những điểm dễ hiểu sai.**

- Output có marker chưa chắc đã qua bộ giới hạn.
- Cắt dữ liệu không đồng nghĩa bằng chứng còn đủ điều kiện kết luận.

**G. Mức độ đã kiểm tra.** Đã đọc thuật toán cửa sổ và comments; chưa kiểm thử các kích thước biên.


## 7. Các bất biến phải bảo toàn

| Nhóm | Ý nghĩa bắt buộc giữ trong chú thích | Cách diễn đạt phải tránh |
| --- | --- | --- |
| Phạm vi | HTTP theo exact origin; TCP theo IP/cổng khai báo; Target không tự là grant | “Mạng private thì được phép”; “đổi Target là có mọi quyền” |
| Quyền | Review, receipt, reservation và dispatch có vai trò, thời điểm riêng; YOLO vẫn kiểm tra scope | “YOLO bỏ mọi kiểm tra”; “đã review tức request đã gửi” |
| Skill | Playbook, metadata, allowed-tools và Permission là các lớp khác nhau | “Nạp Skill là chạy Skill”; “requires tự thực thi phụ thuộc” |
| Planner | Có thể không chọn Skill hoặc trả None; chỉ cung cấp định hướng | “Planner trực tiếp chạy tool/cấp quyền” |
| Agent Loop | Tool Calls độc lập với chế độ; không tools vẫn có thể tiếp tục | “Không Tool Calls là hoàn thành”; “có tools là Whole-target” |
| Candidate | Ghi nghi vấn khác mở attempt, ghi result và lưu Finding | “Candidate là lỗ hổng xác nhận”; “validated luôn là confirmed” |
| Bằng chứng | Nguồn, ownership, manifest, artifact, độ đầy đủ và binding phải khớp | “Có ID/hash là đủ”; “LLM ghi confirmed là được nhận” |
| Tác động | Quan sát thực tế tách khỏi tác động tiềm năng; dùng assessment được chấp nhận | Tự nâng severity hoặc gọi tác động tiềm năng là đã chứng minh |
| Đồng thời | Chụp dữ liệu trước chờ, kiểm tra lại sau await; không giữ khóa qua mạng | “Snapshot một lần là đủ”; bỏ cảnh báo stale/ownership |
| Hủy tác vụ | Join worker/process/children trước khi trả hủy hoặc nhả receipt khi hợp đồng yêu cầu | “Cancelled là chưa chạy”; “parent thoát thì mọi child đã dừng” |
| Dữ liệu nguồn | Process completion, HTTP EOF, truncation, retention, persistence là các chiều riêng | “Có output là response đầy đủ”; “lỗi lưu nghĩa request chưa chạy” |
| Phục hồi | Dữ liệu lịch sử không tạo lại quyền tạm thời; resume không làm mới ngân sách sửa | “Đã cho phép ở phiên cũ thì hiện tại vẫn được phép” |
| Ngữ cảnh | Retention Tool output, cắt biểu diễn, LLM Compaction và SessionMemory khác nhau | “Tất cả đều là nén lịch sử”; “cắt xong bằng chứng vẫn đủ” |
| Dữ liệu bền | Memory/Intelligence không học scope, approval hoặc ask_user thành quyền | “Nhớ lời cho phép để lần sau khỏi xin” |
| Bí mật | Giữ chính sách redaction, loại dữ liệu và hash basis hiện có | “Mọi bí mật đều đã loại”; “mọi HTTP body luôn bị che” |
| Thực thi | Native shell chạy với quyền operator; plugin đã nghỉ không fallback host | “Có sandbox OS”; “executor lỗi thì chạy thẳng” |
| Provider | Giữ trạng thái riêng theo provider/model và replay đúng dạng khi cần | “Chỉ text hiển thị mới tốn context”; bỏ private provider fields |
| Token đặc biệt | Giữ docstring, string, f-string, prompt, shebang, encoding và typing/lint directives | Dịch dấu # trong chuỗi, đổi schema, biến docstring thành comment |

Không được chép cảnh báo vào bảng này rồi xóa khỏi nơi áp dụng trong code. Khi triển khai, ý nghĩa phải còn ở đúng khối và điều kiện tương ứng.

## 8. Đối chiếu báo cáo đồ án

Nguồn là bản **last_2_chinh.docx** mới nhất đã nhận diện trong tài liệu được cung cấp. Không dùng số mục nhắc nhầm trong các lượt trao đổi trước để thay số mục của báo cáo hiện tại.

| Mục báo cáo | Trọng tâm học | File/thành phần trong thiết kế | Phạm vi đáp ứng |
| --- | --- | --- | --- |
| 2.3 — Kiến trúc | Trách nhiệm và cách nối các thành phần | Agent, system_prompt, Planner, runtime, stores và Registry | Nhận diện vùng và cầu nối |
| 2.4.1 — Quy trình tổng thể | Từ yêu cầu đến thao tác và phản hồi | Agent.run/run_inner, WorkflowTool, Registry | Vòng đời và đầu vào/đầu ra |
| 2.4.2 — Ngữ cảnh và phiên | Lịch sử, Working Context, SessionMemory, Compaction | Agent, compaction, context_estimate, context_budget, session/store | Phân biệt dữ liệu và thời điểm cập nhật |
| 2.4.3 — Xử lý công cụ | Một/nhiều Tool Calls, kiểm tra và kết quả | execute_tool_calls, run_parsed_tool_call, Registry, Policy | ask_user/tuần tự/song song và các cổng |
| 2.5.1(a), Hình 2.7 | Agent Loop và điều kiện dừng/tiếp tục | Agent, ownership và Workflow state | Có/không Tool Calls; chế độ và max_steps |
| 2.5.1(b), Hình 2.8 | Planner theo trạng thái và metadata | decision_planner, goals, route, Agent._planner_context | Whole-target, mục tiêu cụ thể, metadata, route, None |
| 2.5.2, Hình 2.9–2.10 | Skills và hai luồng Intelligence | skills/registry, load_skill, intelligence/store, Agent | Học snapshot riêng với search/format/inject |
| 2.5.3 | Công cụ và quyền | Registry, execution, grants, transport, HTTP, private_host, shell | Scope/review/receipt/dispatch và quyền theo thao tác |
| 2.5.4 | Phiên, bộ nhớ và giới hạn ngữ cảnh | SessionStore, MemoryStore, Compaction và retention | Khôi phục dữ liệu không phục hồi quyền |
| 2.5.5, Hình 2.11–2.13 | Candidate/result/evidence/Coverage/Finding | WorkflowTool, state, assessment, artifacts, stores | Vòng đời và ràng buộc kết quả |
| 3.2.1–3.2.2 | Tổ chức code và wiring | cli/runtime.py; main.py là cửa vào mỏng | Chỉ định vị hiện thực, không phân tích thực nghiệm |
| 3.3.2 | Burp integration | CaptureStore/selection/tools; kiểm kê integrations/burp | Chưa thiết kế sâu bridge bên ngoài |

Các điểm cần diễn đạt khi bảo vệ:

- Hiện thực còn có chế độ **candidate_validation**. Hai nhãn “Direct có mục tiêu” trong Agent cần mở rộng khi điều kiện thực tế là requested_goal_run.
- run_inner() điều phối các chế độ nhưng không sở hữu nội bộ thuật toán mọi mô-đun.
- Agent đưa DecisionPlan.guidance vào request. Không được khẳng định toàn bộ object DecisionPlan luôn được gửi nguyên vẹn.
- Kiểm tra assessment bảo vệ hợp đồng nguồn, dữ liệu và trạng thái; không phải phép thử độc lập tự chứng minh ngữ nghĩa mọi lỗ hổng.
- Coverage passed có phạm vi phép thử; một Candidate confirmed không làm Whole-target tự hoàn thành.
- Chưa phát hiện mâu thuẫn lớn cần sửa báo cáo từ các đường đã đọc. Những khác biệt về tên chế độ và file wiring cần diễn đạt chính xác; không mở rộng kết luận này tới phần chưa đối chiếu sâu.

## 9. Phần chưa xác minh đầy đủ

| Phần | Đã kiểm tra | Còn thiếu / tác động |
| --- | --- | --- |
| 49 file có thiết kế riêng | Vai trò, luồng chính, mốc vùng/hàm/nhánh và nhóm cảnh báo | Trước sửa cần đọc lại từng COMMENT/call site ở phiên bản mới; không thay thế hàng loạt |
| 183 file C | Cấu trúc AST, định nghĩa cấp mô-đun và số COMMENT | Chưa đủ cơ sở viết lại mọi chú thích bên trong |
| UI — 49 file | Kiểm kê từng file và nhận diện cầu nối | Chưa thiết kế chú thích UI; khi mở rộng phải tách presentation khỏi runtime |
| Provider/config/transport LLM | Điểm nối Client/types và context budget | Chưa thiết kế encode/replay, switch/rollback/cancellation và transaction đồng thời |
| Helper Workflow/Permission | Định vị và đọc tại call site cần thiết | validation/context.py, evidence/source.py, invocations.py, action_view.py cần đợt riêng nếu chuẩn hóa toàn bộ |
| Tool file/search/discovery/web | Định vị adapter và đường Registry/native metadata | Chưa thiết kế mọi ràng buộc path, sensitive files, DNS và scan limits |
| Report/CWE/Burp bridge | Kiểm kê và điểm tích hợp | Chưa rà sâu PDF, enrichment, giao thức bridge hoặc corpus |
| Scripts thực nghiệm/cleanup | Kiểm kê, không chạy | Không chuẩn hóa hàng loạt; cleanup cần xem xét riêng |
| Tests | Đếm và định vị thư mục | Chưa chạy hoặc đọc từng test; không tuyên bố đã kiểm thử |
| Tổ hợp đồng thời | Đọc guard/await/commit quan trọng | Chưa thực nghiệm mọi lỗi I/O, race, timeout, cancellation và provider response |

Tài liệu **đủ làm cơ sở duyệt và triển khai từng vùng cho 49 file**, không phải chứng nhận đã chuẩn hóa hay xác minh sâu toàn repository. File C chưa đọc sâu không được triển khai bằng mẫu comment chung.

## 10. Trình tự triển khai sau phê duyệt

1. **Chốt một đợt nhỏ.** Bắt đầu Agent/Planner; việc duyệt tài liệu chưa tự cấp phép sửa mọi file ở các đợt sau.
2. **Chụp baseline của đợt.** Lấy Git status, hash từng file, encoding/newline, token COMMENT, AST và token còn lại. Không dùng HEAD ghi đè công việc người dùng.
3. **Đọc lại vùng sắp sửa.** Đối chiếu logic/call sites và cảnh báo; cập nhật thiết kế nếu mã nguồn đã đổi.
4. **Đặt vùng và mốc hàm.** Giữ thứ tự code; đặt trước decorator đầu tiên, không chen làm thay đổi cấu trúc.
5. **Xử lý mốc khối.** Đặt đúng nhánh/thụt lề; gộp hoặc bỏ phần trùng; giữ cảnh báo tại điều kiện áp dụng. Không ép thêm mọi mốc trong bảng nếu code đã rõ.
6. **Giữ phần ngoài phạm vi.** Không sửa docstrings, chuỗi, f-strings, prompts, directives hoặc whitespace câu lệnh. Không formatter và không sửa lỗi code ngoài nhiệm vụ.
7. **Kiểm tra đợt nhỏ.** Parse/compile trong bộ nhớ; so token/AST/chuỗi/docstrings/directives; kiểm tra diff đúng file. Nếu có sai khác code, chỉ hoàn tác chính phần chỉnh của đợt.
8. **Ghi kết quả đối chiếu khi được yêu cầu.** Nêu giữ/viết lại/gộp/chuyển/bỏ/thêm, vị trí mới và giới hạn; không commit/push tự động.
9. **Tiếp tục theo trách nhiệm.** Workflow/assessment → quyền/HTTP → Evidence/Finding/Coverage → ngữ cảnh/phiên/tri thức → runtime/helper. File C cần thiết kế riêng trước khi mở rộng.

## 11. Tiêu chí nghiệm thu

### Tài liệu hiện tại

- Kiểm kê 232 file source/hỗ trợ, gồm cả UI.
- Có 49 thiết kế độc lập đủ A–G: 9 A và 40 B.
- Có câu chú thích và neo bên trong hàm; không chỉ một câu trước mỗi hàm dài.
- Có phương án xử lý chú thích cũ, bất biến, đối chiếu báo cáo và phần chưa xác minh.
- Chỉ tạo Markdown được yêu cầu; không sửa Python/prompt/dữ liệu/Git index.
- Không chạy Agent, provider, công cụ kiểm thử mục tiêu hoặc cleanup.

### Đợt sửa COMMENT sau này

| Kiểm tra | Điều kiện đạt | Giới hạn |
| --- | --- | --- |
| Cú pháp | ast.parse() và compile() trong bộ nhớ thành công | Không chứng minh runtime không có lỗi |
| Token thực thi | NAME/NUMBER/STRING/OP và cấu trúc câu lệnh không đổi | Không so tọa độ dòng tuyệt đối sau thêm comment |
| AST | Nội dung giống nhau sau bỏ vị trí; docstrings nguyên vẹn | Với type_comments=True, chuẩn hóa TypeIgnore.lineno và kiểm directive riêng |
| Chuỗi/docstrings | Nguyên văn literal, f-string, prompt và docstring không đổi | AST bằng nhau chưa đủ chứng minh biểu diễn token giống hệt |
| Chỉ thị | Giữ nguyên nội dung, scope và câu lệnh liên quan | Không dịch do có tiếng Anh |
| Git diff | Chỉ COMMENT được duyệt thay đổi; không unrelated work | Phải phân biệt thay đổi có sẵn từ baseline |
| Chất lượng | Tìm được trách nhiệm, nhánh và đầu vào/đầu ra; không trùng/dày đặc | Không đánh giá bằng số comment |
| Cảnh báo | Đủ điều kiện, thời điểm và phạm vi áp dụng | Không dồn mọi cảnh báo lên đầu file |
| Encoding/newline | Giữ nguyên ngoài phần được duyệt | Tránh formatter/chuyển toàn file |
| Thực thi | Không cần chạy live cho comment-only patch | Chỉ regression liên quan khi có lý do và phạm vi phù hợp |

### Bằng chứng kiểm tra trong phiên này


| Kiểm tra | Kết quả thực tế |
| --- | --- |
| Phạm vi tạo file | Chỉ tạo tài liệu docs/comment_audit/KAgent_ThietKe_ChuThich_ToanBo.md và thư mục chứa; không sửa source |
| Hash gộp src trước và sau | Đều là 50d68e057e3650da1736c1e99b880aa645382b3d41014fbf0df4f4d2b72b44a7 |
| Hash gộp 660 file Python trước và sau | Đều là 1d6a7ea95d2aea0af13fe96e125c6c3ef986d4cb15b95cda5a2395bb85c00e35 |
| Phạm vi 660 file | src: 224; scripts: 3; integrations: 1; components: 4; tests: 428 |
| Cú pháp | ast.parse() và compile() trong bộ nhớ thành công cho 232 file source/hỗ trợ; không tạo pyc |
| Giới hạn kiểm tra cú pháp | Không chạy Agent, test suite, provider hay công cụ trên target; không kết luận chương trình không có lỗi runtime |
| Git status trong phạm vi | Hai file agent.py/decision_planner.py đã có trạng thái M từ trước; file Markdown là untracked mới |
| Git diff --check hai file có thay đổi cũ | Phát hiện 9 vị trí whitespace cuối dòng có sẵn: agent.py 4318/4689; decision_planner.py 242/252/256/295/658/671/1241. Không sửa ngoài phạm vi |
| Giới hạn Git | Lệnh diff --stat hết thời gian sau 15 giây; status có cảnh báo UNC ở .git/sequencer/todo nhưng vẫn trả kết quả. Không dùng kết quả thiếu này để tuyên bố worktree sạch |
| Cấu trúc Markdown | Có đủ 12 phần, 232 dòng kiểm kê file, 49 thiết kế đủ A–G và 49 mục liên kết; các bảng cùng số cột |
| Tên hàm | Đã đối chiếu các tên hàm đề xuất với định nghĩa; các lời gọi sang mô-đun khác và phương thức thư viện được phân biệt |
| Tính toàn vẹn mã | Hash nội dung Python không đổi, bao gồm code, COMMENT, docstring, string, f-string và prompt nằm trong Python; đây là bằng chứng trực tiếp cho phạm vi 660 file đã băm |
| Thao tác không thực hiện | Không sửa COMMENT trong source, không formatter, không cài package, không chạy cleanup, không commit/push và không sửa Git index |

Cách tính hash có thể tái lập: sắp xếp đường dẫn Python trong từng thư mục theo thứ tự src → scripts → integrations → components → tests, bỏ __pycache__, băm SHA-256 trên chuỗi nối **đường dẫn tương đối UTF-8 + byte NUL + SHA-256 nội dung dạng hex**. Hash src riêng dùng danh sách đường dẫn src được sắp xếp, nối **đường dẫn tương đối UTF-8 + byte NUL + nội dung nguyên byte**.

Hai hash dùng hai cách kết hợp khác nhau nên không so trực tiếp với nhau. Mỗi hash được so với baseline cùng công thức trước khi lập tài liệu. Với source không đổi byte, không cần dùng AST tương đương để suy đoán liệu code có bị sửa trong lần này hay không.


## 12. Đánh giá mức độ hoàn thành

Đã chuyển kế hoạch tổng quan thành **thiết kế cụ thể cho 49 file**, đồng thời kiểm kê riêng 224 file Python trong src và 8 file hỗ trợ/tích hợp. A ưu tiên các nhánh điều phối; B có thiết kế riêng theo cơ chế và độ phức tạp; C có lý do không thêm hoặc tạm hoãn.

Các mốc được chọn theo trách nhiệm và điều kiện thực tế, không lấy vị trí chú thích cũ làm khuôn. Không đề xuất dịch docstring, dữ liệu hoặc chỉ thị đặc biệt. Cảnh báo về quyền, nguồn bằng chứng, tính hiện hành, lưu dữ liệu và hủy tác vụ là yêu cầu bắt buộc khi triển khai.

**Chưa chuẩn hóa chú thích trong source.** Sau khi đọc tài liệu, người dùng quyết định file/vùng được triển khai. Không tự mở rộng sang C hoặc file chưa được duyệt.

