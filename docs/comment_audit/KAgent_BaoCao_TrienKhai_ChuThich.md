# Báo cáo triển khai chú thích tiếng Việt KAgent

Căn cứ: Pasted text(5).txt; ngày thực hiện 24/11/2026.

## Phạm vi và tiến độ

Đã hoàn thành **49/49 file** trong danh sách A/B được duyệt. Không mở rộng C/UI/tests.

Baseline là working tree trước khi sửa từng file, không phải Git HEAD. Khi tiếp tục đã đối chiếu hash của 8 file hoàn tất với báo cáo lần trước; các phần chưa làm được chụp lại trước khi sửa. Giữ nguyên các thay đổi cũ của người dùng.

## Danh sách toàn bộ file được duyệt

| File | Nhóm | Trạng thái | COMMENT trước → sau | Kiểm tra |
| --- | --- | --- | --- | --- |
| src/agent/agent.py | A | Hoàn thành | 236 → 232 | Token/AST/cú pháp/diff đạt |
| src/agent/decision_planner.py | A | Hoàn thành | 58 → 62 | Token/AST/cú pháp/diff đạt |
| src/workflow/state.py | A | Hoàn thành | 70 → 91 | Token/AST/cú pháp/diff đạt |
| src/workflow/assessment.py | A | Hoàn thành | 19 → 34 | Token/AST/cú pháp/diff đạt |
| src/tools/workflow/workflow_tool.py | A | Hoàn thành | 87 → 105 | Token/AST/cú pháp/diff đạt |
| src/tools/common/registry.py | A | Hoàn thành | 11 → 19 | Token/AST/cú pháp/diff đạt |
| src/permission/runtime/execution.py | A | Hoàn thành | 15 → 29 | Token/AST/cú pháp/diff đạt |
| src/permission/network/grants.py | A | Hoàn thành | 31 → 45 | Token/AST/cú pháp/diff đạt |
| src/tools/workflow/finding.py | A | Hoàn thành | 17 → 21 | Token/AST/cú pháp/diff đạt |
| src/agent/system_prompt.py | B | Hoàn thành | 20 → 18 | Token/AST/cú pháp/diff đạt |
| src/agent/context_estimate.py | B | Hoàn thành | 1 → 5 | Token/AST/cú pháp/diff đạt |
| src/agent/compaction.py | B | Hoàn thành | 12 → 11 | Token/AST/cú pháp/diff đạt |
| src/agent/tool_results.py | B | Hoàn thành | 27 → 25 | Token/AST/cú pháp/diff đạt |
| src/skills/registry.py | B | Hoàn thành | 1 → 8 | Token/AST/cú pháp/diff đạt |
| src/skills/load_skill.py | B | Hoàn thành | 2 → 2 | Token/AST/cú pháp/diff đạt |
| src/session/store.py | B | Hoàn thành | 10 → 16 | Token/AST/cú pháp/diff đạt |
| src/workflow/evidence/artifacts.py | B | Hoàn thành | 20 → 19 | Token/AST/cú pháp/diff đạt |
| src/permission/runtime/observations.py | B | Hoàn thành | 16 → 17 | Token/AST/cú pháp/diff đạt |
| src/workflow/validation/route.py | B | Hoàn thành | 0 → 3 | Token/AST/cú pháp/diff đạt |
| src/permission/runtime/generic_validation.py | B | Hoàn thành | 21 → 19 | Token/AST/cú pháp/diff đạt |
| src/tools/http/http_tool.py | B | Hoàn thành | 49 → 33 | Token/AST/cú pháp/diff đạt |
| src/tools/http/private_host.py | B | Hoàn thành | 0 → 4 | Token/AST/cú pháp/diff đạt |
| src/permission/network/transport.py | B | Hoàn thành | 8 → 8 | Token/AST/cú pháp/diff đạt |
| src/coverage/store.py | B | Hoàn thành | 17 → 16 | Token/AST/cú pháp/diff đạt |
| src/tools/workflow/coverage.py | B | Hoàn thành | 2 → 6 | Token/AST/cú pháp/diff đạt |
| src/findings/store.py | B | Hoàn thành | 20 → 19 | Token/AST/cú pháp/diff đạt |
| src/intelligence/store.py | B | Hoàn thành | 35 → 37 | Token/AST/cú pháp/diff đạt |
| src/memory/store.py | B | Hoàn thành | 0 → 7 | Token/AST/cú pháp/diff đạt |
| src/target/target.py | B | Hoàn thành | 0 → 2 | Token/AST/cú pháp/diff đạt |
| src/engagement/state.py | B | Hoàn thành | 0 → 4 | Token/AST/cú pháp/diff đạt |
| src/browser/selection.py | B | Hoàn thành | 4 → 6 | Token/AST/cú pháp/diff đạt |
| src/browser/store.py | B | Hoàn thành | 7 → 11 | Token/AST/cú pháp/diff đạt |
| src/tools/common/browser_capture.py | B | Hoàn thành | 0 → 6 | Token/AST/cú pháp/diff đạt |
| src/cli/runtime.py | B | Hoàn thành | 15 → 23 | Token/AST/cú pháp/diff đạt |
| src/llm/core/client.py | B | Hoàn thành | 3 → 4 | Token/AST/cú pháp/diff đạt |
| src/llm/core/types.py | B | Hoàn thành | 34 → 17 | Token/AST/cú pháp/diff đạt |
| src/redaction/redact.py | B | Hoàn thành | 29 → 19 | Token/AST/cú pháp/diff đạt |
| src/agent/ownership.py | B | Hoàn thành | 1 → 6 | Token/AST/cú pháp/diff đạt |
| src/workflow/ownership.py | B | Hoàn thành | 0 → 3 | Token/AST/cú pháp/diff đạt |
| src/workflow/planning/goals.py | B | Hoàn thành | 7 → 5 | Token/AST/cú pháp/diff đạt |
| src/workflow/evidence/recovery.py | B | Hoàn thành | 6 → 7 | Token/AST/cú pháp/diff đạt |
| src/workflow/evidence/publication.py | B | Hoàn thành | 4 → 4 | Token/AST/cú pháp/diff đạt |
| src/workflow/evidence/review.py | B | Hoàn thành | 1 → 3 | Token/AST/cú pháp/diff đạt |
| src/workflow/discovery/inventory.py | B | Hoàn thành | 5 → 10 | Token/AST/cú pháp/diff đạt |
| src/tools/http/request_builder.py | B | Hoàn thành | 1 → 6 | Token/AST/cú pháp/diff đạt |
| src/tools/execution/shell.py | B | Hoàn thành | 11 → 13 | Token/AST/cú pháp/diff đạt |
| src/llm/runtime/context_budget.py | B | Hoàn thành | 6 → 7 | Token/AST/cú pháp/diff đạt |
| src/session/tool_results.py | B | Hoàn thành | 13 → 13 | Token/AST/cú pháp/diff đạt |
| src/agent/output_bounds.py | B | Hoàn thành | 5 → 7 | Token/AST/cú pháp/diff đạt |

## Kiểm chứng sau từng file

So token ngoài COMMENT, AST có docstring/type comments sau bỏ vị trí, chỉ thị và liên hệ token, phần source vật lý sau bỏ COMMENT thường, cú pháp trong bộ nhớ và diff hai chiều. Không chạy Agent, formatter hoặc kiểm thử mục tiêu.

## Kết quả theo file

### src/agent/agent.py

Tổ chức các vùng theo thứ tự thực tế của Agent Core; làm rõ ngữ cảnh, hợp đồng Skill, Planner/Workflow, vòng lặp, thực thi công cụ, bằng chứng và Compaction. Gộp các chú thích kỹ thuật dài, bảo toàn các điều kiện về quyền, ownership, lưu phiên và xử lý hủy.

- COMMENT: 236 → 232. Viết lại: 158; bỏ/gộp: 58; mốc bổ sung: 54.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 10a510ae58d6f0ba67360d27b917cc2d6e1e8845170a514c96ef7a956afb62e5.
- Hash sau sửa: 221dee4403ed02665f5fe44c4bd3b600e425b6731fe756f62bba9212369764fc.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 157 | # ===== QUY ƯỚC, GIỚI HẠN VÀ KIỂU DỮ LIỆU DÙNG CHUNG ===== |
| 234 | # Markdown có thể tiếp dòng trích dẫn mà không lặp dấu >. |
| 235 | # Dòng trống mới phân tách chỉ dẫn tiếp theo của operator. |
| 472 | # Provenance tạm của controller, không phải dữ liệu provider, phiên lưu hay proof. |
| 479 | # Trạng thái do controller quản lý cho ngữ cảnh hiện tại; không lưu bền hoặc suy từ marker. |
| 480 | # original giữ biểu diễn adapter trả về sau xử lý thông tin nhạy cảm. |
| 686 | # ===== KHỞI TẠO VÀ CẤU HÌNH AGENT ===== |
| 689 | # Kết nối LLM, công cụ và các kho trạng thái; tạo ngữ cảnh điều phối cho phiên. |
| 741 | # Gắn Target với controller ngay cả khi không bật adapter HTTP. |
| 974 | # ===== BỘ NHỚ PHIÊN VÀ TRI THỨC TÁI SỬ DỤNG ===== |
| 1170 | # Tìm kinh nghiệm phù hợp với yêu cầu và trạng thái hiện tại để bổ sung vào ngữ cảnh. |
| 1204 | # Chụp dữ liệu hiện tại rồi trích xuất kinh nghiệm qua IntelligenceStore. |
| 1209 | # Chụp snapshot trước create_task vì coroutine có thể bắt đầu sau reset hoặc resume. |
| 1230 | # ===== KÍCH HOẠT SKILL VÀ GIỚI HẠN CÔNG CỤ ===== |
| 1263 | # Nạp hướng dẫn và ghi nhận Skill do người dùng chọn cho lượt xử lý tiếp theo. |
| 1342 | # Loại hợp đồng Skill không còn phù hợp; không khôi phục quyền từ tên Skill đã lưu. |
| 1350 | # Tên Skill có sẵn trong API bộ nhớ chưa rõ nguồn; không đoán là do người hay mô hình kích hoạt. |
| 1372 | # Không dựng hợp đồng Skill hiện hành từ văn bản; metadata cũ chỉ giữ để xem lịch sử. |
| 1386 | # Kiểm tra giới hạn công cụ của Skill; kiểm soát quyền thực thi vẫn do Permission đảm nhận. |
| 1437 | # Giữ lỗi namespace an toàn thay vì đổi thành mất cache; lookup không đưa giá trị caller vào chẩn đoán. |
| 1441 | # Công cụ đọc dữ liệu dẫn xuất kế thừa giới hạn của Skill đang hoạt động. |
| 1442 | # Ranh giới generic validation đã được kiểm tra ở trên. |
| 1459 | # Giữ schema để các thao tác đọc và thao tác cần quyền được phân biệt theo tham số thật khi gọi. |
| 1535 | # ===== CHUẨN BỊ NGỮ CẢNH VÀ KIỂM TRA YÊU CẦU LLM ===== |
| 1548 | # Băm nội dung schema thật vì đối tượng tool công khai có thể bị sửa tại chỗ mà không đăng ký lại. |
| 1549 | # Việc tính chi phí schema không thay cổng quyền. |
| 1573 | # Projection và request làm việc dùng cùng thứ tự; dữ liệu quan sát dẫn xuất vẫn là dữ liệu người dùng. |
| 1574 | # Không nâng chúng thành chỉ dẫn của operator hoặc system. |
| 1606 | # Chụp dữ liệu Workflow, lấy định hướng Planner và giới hạn công cụ cho yêu cầu sắp gửi. |
| 1625 | # Snapshot sao chép bản ghi chuẩn, không sao chép Future đang chờ trong khóa sống. |
| 1626 | # Bản chụp này không thực hiện cập nhật hoặc sở hữu khóa đó. |
| 1649 | # Ưu tiên attempt do runtime sở hữu thay vì thứ tự ID hoặc cờ validating lịch sử. |
| 1650 | # Handoff hiện hành kiểm tra lại quyền sở hữu. |
| 1682 | # Dùng cùng phép chiếu có giới hạn, đặt handoff hiện hành trước các phần còn lại. |
| 1683 | # Tiếp tục, resume và Compaction đều dựng lại; không lưu binding này vào phiên. |
| 1693 | # Bản ghi khác nguồn hoặc được khôi phục chỉ là dữ liệu quan sát, không tạo quyền. |
| 1750 | # Làm mới tại đúng vị trí injection cũ, không thêm sau yêu cầu operator hoặc hướng dẫn sửa phản hồi. |
| 1751 | # Giữ nguyên thông điệp người dùng kết thúc request để không đổi thứ tự chỉ dẫn. |
| 1763 | # Làm mới ngữ cảnh theo trạng thái hiện tại; kiểm tra lại sau bước thu gọn ngoài khóa. |
| 1772 | # Tổng hợp có thể diễn ra sau khi runtime đóng attempt; bỏ gợi ý hành động cũ khỏi request không có tools. |
| 1802 | # Lấy ngân sách từ client đang hoạt động; đổi provider thành công hoặc rollback tự chọn đúng chính sách. |
| 1810 | # Thu gọn ngữ cảnh khi cần và chặn yêu cầu vượt giới hạn đầu vào đã biết. |
| 1814 | # Lưu batch đã xong theo chế độ của request tiếp theo thực tế. |
| 1815 | # Hoàn tất lần lưu này kể cả khi bị hủy trong lúc chờ ghi. |
| 1830 | # Tại cổng gửi request chỉ được giảm phần Tool text đủ điều kiện. |
| 1836 | # ===== LƯU PHIÊN, CHECKPOINT VÀ KHÔI PHỤC TRẠNG THÁI ===== |
| 1848 | # Lưu các cập nhật Workflow đã cam kết và chờ tác vụ ghi kết thúc trước khi bàn giao. |
| 1881 | # Tool đã nhả khóa cập nhật khi hủy; dựng dữ liệu và chụp snapshot dưới cùng khóa đó. |
| 1882 | # Vẫn lưu khi chưa có receipt và giữ Coverage còn chờ để thử đồng bộ lại; không lấy khóa thêm lần nữa. |
| 1887 | # Chỉ shield là chưa đủ: phải chờ writer, kể cả hủy lặp, rồi mới xóa nguồn tạm. |
| 1894 | # Đọc kết quả writer đã xong để lỗi lưu không bỏ qua việc xử lý hủy. |
| 1960 | # Khôi phục dữ liệu phiên, đồng thời tạo lại trạng thái điều phối và kiểm soát quyền hiện hành. |
| 2103 | # ===== ĐỒNG BỘ TARGET VÀ CAPTURE ĐƯỢC CHỌN ===== |
| 2112 | # Đổi Target và cập nhật phạm vi, cache quyền cùng ngữ cảnh liên quan khi cần. |
| 2169 | # Thay lựa chọn capture thất bại phải xóa trạng thái đang chờ của nguồn trước. |
| 2195 | # Gắn yêu cầu Workflow với capture đã chọn; từ chối tham chiếu không khớp. |
| 2259 | # Nhận diện chỉ dẫn Target từ yêu cầu operator; không lấy URL trong trích dẫn làm chỉ dẫn. |
| 2263 | # URL ở dòng sau có thể là đối số của chỉ dẫn Target được nêu rõ. |
| 2288 | # ===== ĐÁNH GIÁ TIẾN ĐỘ VÀ ĐIỀU KIỆN HOÀN THÀNH ===== |
| 2323 | # Định tuyến và điều kiện thực thi là hai bước riêng; xem kết quả đã review không cần proposal đang chạy. |
| 2380 | # Đọc trạng thái Whole-target để phân biệt công việc khả thi, trở ngại và điều kiện hoàn tất. |
| 2477 | # Đối chiếu mục tiêu với Candidate và kết quả hợp lệ để cập nhật tiến độ. |
| 2496 | # Chỉ liên kết lại bản ghi thuộc mục tiêu này hoặc Candidate được chọn rõ trong candidate_validation. |
| 2658 | # Vẫn có thể hoàn tất lưu Coverage/Finding; thêm probe không giải quyết tác động hoặc cleanup chưa rõ. |
| 2669 | # Công việc được giao ngoài các lớp đã nêu vẫn là nghĩa vụ; không mở lại lớp có goal đã bị hủy. |
| 2698 | # Các lỗi này chỉ xuất hiện sau kiểm tra owner, proof, attempt hoàn tất và artifact. |
| 2699 | # Lỗi khác phải qua admission xác minh hoặc sửa bằng chứng thông thường. |
| 2700 | # Không lưu kết quả chưa đáng tin chỉ để hoàn tất nghĩa vụ. |
| 2761 | # candidate_validation được tạo từ yêu cầu kiểm thử lại Candidate rõ ràng. |
| 2762 | # Whole-target tiếp tục không được dùng raw request để vượt Planner có cấu trúc. |
| 2905 | # ===== NHẬN DIỆN NHIỆM VỤ VÀ KẾT NỐI DECISION PLANNER ===== |
| 2940 | # Candidate ở mức path hoặc không có tham số chỉ đại diện phép thử endpoint. |
| 2941 | # Không để nó bao luôn request mang query hoặc body đầu vào riêng. |
| 2967 | # Nhận diện Direct, Whole-target hoặc xác minh Candidate; tiếp tục hay tạo mục tiêu theo yêu cầu. |
| 2984 | # Câu dừng có điều kiện, chọn lọc hoặc chỉ giải thích không tạo assessment mới. |
| 2985 | # Hủy toàn mục tiêu được xử lý riêng. |
| 3015 | # Chỉ tái dùng mục tiêu Direct được sở hữu khi toàn bộ tập capture đúng tập vừa chọn. |
| 3016 | # Giữ quy tắc loại trùng và liên kết, không để mục tiêu không liên quan tiếp quản. |
| 3200 | # Tên hàm giữ tương thích caller cũ; kiểm tra hiện tại áp dụng cho cả expert. |
| 3203 | # Tổng hợp Skill, mục tiêu, Candidate và tiến độ Workflow thành dữ liệu đầu vào của Planner. |
| 3404 | # Metadata hiển thị lấy từ kế hoạch đã tạo, không lấy từ văn bản mô hình tự kể. |
| 3418 | # Cập nhật định hướng Planner trong ngữ cảnh Whole-target; không thực thi hoặc cấp quyền. |
| 3458 | # Cập nhật định hướng cho nhiệm vụ có mục tiêu cụ thể ngoài Whole-target. |
| 3483 | # ===== CẬP NHẬT PHẠM VI VÀ NGỮ CẢNH QUYỀN ===== |
| 3519 | # Nhận quyết định phạm vi TCP có kiểm tra hiệu lực; cập nhật phạm vi chưa cấp quyền thực thi. |
| 3568 | # Theo quy tắc /scope, lỗi lưu không hoàn tác thay đổi scope đang có hiệu lực của operator. |
| 3569 | # Không phát lại approval để thử lưu. |
| 3598 | # Reset rõ ràng loại metadata lịch sử ngay cả khi scope không đổi. |
| 3599 | # Thao tác này không thay quota/grant HTTP native hoặc admission shell thông thường. |
| 3646 | # ===== SỰ KIỆN, THỐNG KÊ VÀ CHẨN ĐOÁN ===== |
| 3673 | # Chẩn đoán tùy chọn không được làm thay đổi luồng điều khiển Agent. |
| 3781 | # Chẩn đoán không thay kết quả runtime, kể cả khi lượt bị hủy. |
| 3803 | # ===== ĐIỀU PHỐI LƯỢT XỬ LÝ VÀ VÒNG LẶP AGENT ===== |
| 3804 | # Quản lý vòng đời lượt chạy, gọi run_inner() và lưu trạng thái trước khi kết thúc. |
| 3822 | # Nhận lựa chọn sau kiểm tra busy và trước mọi lần chờ, kể cả lưu phiên. |
| 3823 | # Bản giữ chỗ mang lựa chọn tới khi ngữ cảnh đầy đủ được chuẩn bị. |
| 3844 | # Tiếp tục chặn đổi runtime khi checkpoint lỗi còn cần thử lưu lại. |
| 3845 | # Chỉ bỏ dữ liệu gốc sau khi lưu thành công. |
| 3915 | # Giữ revision đã commit ở trạng thái cần lưu lại và bảo toàn lỗi hủy gốc nếu checkpoint cuối lỗi. |
| 3960 | # Hết hiệu lực theo lượt giữ nguyên quy tắc cũ; Skill bị loại giữa lượt vẫn giữ ranh giới admission rỗng. |
| 3972 | # Yêu cầu có thể đổi Target; kiểm tra lại capture đã nhận trước lập kế hoạch, admission hoặc khởi tạo mục tiêu. |
| 3978 | # Khởi tạo hoặc cập nhật mục tiêu xử lý theo yêu cầu của người dùng. |
| 4012 | # Chuẩn bị lượt thực tế một lần và dùng lại snapshot cho các projection phía sau. |
| 4013 | # Projection không tìm lại, cập nhật Workflow, phát Planner event hoặc đọc artifact. |
| 4038 | # Dữ liệu Workflow đã nằm trong snapshot cố định; dữ liệu catalog giữ vòng đời carried-context riêng. |
| 4047 | # Cổng nhận request thực tế mới công bố áp lực ngữ cảnh; projection chỉ điều khiển nén để tránh báo lặp. |
| 4049 | # Ngưỡng lợi ích nén lịch sử không được chặn thử phục hồi trước khi cổng input cứng từ chối request. |
| 4050 | # Chỉ giảm phần ngữ cảnh cố định thì không phục hồi được bằng nén lịch sử. |
| 4070 | # Dựng lại từ trạng thái đã chấp nhận với cùng snapshot ngữ cảnh; usage tính phí không phải số ước lượng. |
| 4118 | # Sửa manifest có giới hạn riêng với ngân sách HTTP/tool. |
| 4119 | # Thiếu bước xác minh đã khai báo dùng loại lỗi khác và giữ luồng xác minh thông thường. |
| 4159 | # Inventory bị chặn cần quyết định operator và handoff đúng trạng thái, chưa tổng hợp không có tools ngay. |
| 4160 | # Hai bước trong ngân sách sẵn có cho phép hỏi rồi áp dụng câu trả lời hoặc ghi dữ liệu. |
| 4161 | # Không làm mới ngân sách HTTP hoặc proof. |
| 4254 | # Yêu cầu sửa Tool Call sai định dạng một lần trước khi đi vào hai nhánh xử lý chính. |
| 4419 | # Nhiệm vụ có mục tiêu cụ thể: kiểm tra kết quả và các mục tiêu còn cần xử lý. |
| 4490 | # Tool Calls cho biết phản hồi này là trung gian sau khi đã đọc đầy đủ phản hồi provider. |
| 4491 | # Phát phần văn bản đã đệm trước khi chạy công cụ. |
| 4500 | # Trước khi dựng request mới, xử lý gián đoạn dùng snapshot đã chốt cho bước kế tiếp. |
| 4501 | # Không ước lượng lại từ toàn Registry tại thời điểm này. |
| 4558 | # Đăng ký proof có thể xảy ra trước bước xác minh độc lập; vẫn đếm số lần bị từ chối. |
| 4559 | # Chỉ bắt đầu đếm lượt sửa kết quả cuối khi assessment thực sự bị từ chối. |
| 4563 | # Workflow đã xác định bước xác minh độc lập được khai báo trước: tạm dừng đếm lượt sửa. |
| 4564 | # Giữ bản ghi và ngân sách nộp đã dùng tới lần nộp kế tiếp. |
| 4593 | # Từ chối hoặc lỗi Policy của batch không phải lỗi bằng chứng riêng của attempt. |
| 4594 | # Đóng theo trạng thái thực tế và không tiếp tục vượt qua việc từ chối này. |
| 4662 | # Nhiệm vụ có mục tiêu cụ thể: cập nhật tiến độ và kiểm tra trở ngại sau khi chạy công cụ. |
| 4671 | # Assessment chưa kết luận vừa ghi vẫn có thể được sửa bằng bằng chứng sẵn có trong giới hạn. |
| 4672 | # Không chặn phục hồi chỉ vì Candidate không còn status validating. |
| 4716 | # Tổng hợp bắt buộc không chứng minh nhiệm vụ đã hoàn thành. |
| 4717 | # Mục tiêu Direct đã đạt trạng thái cuối được chấp nhận ở trên vẫn là đánh giá thành công. |
| 4733 | # ===== GIỚI HẠN SỬA BẰNG CHỨNG VÀ KẾT THÚC ATTEMPT ===== |
| 4847 | # Ghi nhận attempt chưa kết luận được nếu còn đúng chủ thể xử lý và đủ điều kiện cam kết. |
| 4869 | # Review đang chờ, hủy và tạm dừng vẫn có thể tiếp tục; không phải từ chối cuối cùng. |
| 4870 | # Không biến chúng thành kết quả chưa giải quyết của attempt. |
| 4898 | # Từ chối thực tế hoặc thiếu đầu vào khác với thiếu proof đủ điều kiện. |
| 4899 | # Hết ngân sách không tự xác định outcome hoặc tình trạng cleanup. |
| 4915 | # Chỉ dùng mã cố định; không đưa response body, credentials hoặc nội dung exception vào chẩn đoán. |
| 4933 | # Operator dừng dùng kết quả lượt thông thường; Task.cancel vẫn phải truyền tiếp sau checkpoint chống hủy. |
| 4958 | # ===== GHI NHẬN PHẢN HỒI VÀ TỔNG HỢP KẾT QUẢ ===== |
| 5058 | # Tổng hợp kết quả và việc còn dang dở mà không cấp công cụ; dùng cả ngoài Whole-target. |
| 5074 | # Tổng hợp có giới hạn, có đệm và không tools này cũng phục vụ Direct. |
| 5075 | # Lượt ngắn có thể tạm dừng trong cửa sổ sửa bền hiện có; giữ owner, nguồn và đồng hồ retry để tiếp tục. |
| 5076 | # Dừng cứng ngoài cửa sổ đó, kể cả max_steps thông thường, cần ghi trạng thái kết thúc phù hợp. |
| 5084 | # Runtime có thể đã commit closure sau projection cuối có tools; bản tổng hợp phải thấy kết quả mới. |
| 5085 | # Không dùng góc nhìn validating hoặc bằng chứng đã cũ. |
| 5138 | # Hướng dẫn retry chỉ dùng cục bộ; phản hồi sai không vào lịch sử/ngữ cảnh, UI hoặc cơ chế Tool Call. |
| 5202 | # ===== GỬI YÊU CẦU LLM VÀ KIỂM SOÁT DUNG LƯỢNG NGỮ CẢNH ===== |
| 5203 | # Chuẩn bị và kiểm tra request, gọi LLM rồi ghi số liệu của lời gọi. |
| 5326 | # Giảm ngữ cảnh cũng là thay đổi trạng thái; admission lặp vẫn kiểm dung lượng nhưng chỉ báo áp lực một lần. |
| 5349 | # Thu gọn đầu ra công cụ theo ngân sách ngữ cảnh, giữ tham chiếu và giới hạn đọc lại. |
| 5389 | # Lược traffic, không lược các ID do controller cấp cần cho chốt proof. |
| 5390 | # Quyền truy cập đầu ra và sổ Workflow thuộc owner vẫn là căn cứ kiểm soát. |
| 5412 | # Giữ nguyên trang dữ liệu đọc còn gần; lược trang cũ theo cả trang, không tạo mảnh body dễ gây hiểu nhầm. |
| 5413 | # Lịch sử giữ nguyên dữ liệu và lần đọc mới vẫn qua phân trang do producer kiểm soát. |
| 5423 | # Không giữ chuỗi bản gốc không giới hạn trong bộ giảm ngữ cảnh tạm. |
| 5480 | # Preview khôi phục không có bản gốc đáng tin trong runtime này. |
| 5481 | # Không tạo preview của preview hoặc đọc kho dữ liệu trong bộ guard. |
| 5535 | # Ước lượng làm tròn riêng từng message; giữ kế hoạch giảm theo tỷ lệ. |
| 5536 | # Mỗi bản thay thế tự quyết điều kiện dừng trước khi đụng kết quả tiếp theo. |
| 5556 | # Metadata redirect có thể nằm ngoài mọi cửa sổ nội dung được giữ. |
| 5557 | # Dành chỗ cho nó trong ngân sách kết quả hiện có, kể cả mức sàn. |
| 5566 | # Marker lược bỏ có chi phí byte khác nội dung bị thay; tính cả chi phí hiển thị trước khi giảm kết quả khác. |
| 5567 | # Mỗi lần thử tiếp đều có giới hạn. |
| 5585 | # ===== ĐIỀU PHỐI VÀ THỰC THI TOOL CALLS ===== |
| 5590 | # Xử lý ask_user riêng; chạy tuần tự với công cụ trạng thái, còn lại có thể chạy đồng thời. |
| 5714 | # Tính cả lượt sửa thành công trước khi xóa đồng hồ; bước xác minh tạm dừng và closure controller không tăng số lượt. |
| 5720 | # Xóa ngân sách sửa khi đã commit, kể cả closure của controller hoặc lời gọi thành công trước trong cùng batch tuần tự. |
| 5730 | # Mỗi lần nộp sửa đều được tính, kể cả vướng lỗi schema khác. |
| 5731 | # Bước xác minh còn thiếu riêng biệt không làm mới ngân sách retry đã tiêu thụ. |
| 5738 | # Retest mới có ngân sách riêng; tiếp tục chỉ mang ngân sách đã dùng, không mang quyền thực thi. |
| 5795 | # Sự kiện hiển thị theo thời điểm hoàn tất thật; lịch sử/state commit một lần theo thứ tự yêu cầu. |
| 5807 | # Mapper chờ thu dọn sibling bị hủy trước khi trả; các thao tác đã xong vẫn thuộc checkpoint lượt này. |
| 5808 | # Giữ chúng cả khi sibling chậm hơn hoặc bộ nhận sự kiện làm gián đoạn batch. |
| 5878 | # Kiểm tra tham số và hợp đồng Skill, chuyển qua Registry rồi chuẩn hóa kết quả thực thi. |
| 5985 | # Chỉ gắn công việc khám phá đã chọn trước khi chờ; xác minh sibling và ghi trạng thái không tiêu thụ kế hoạch này. |
| 5986 | # Kết quả cần được đánh giá lại, không tự nâng thành ngữ cảnh đã xác minh. |
| 6003 | # Producer native đã chốt các hàng hoàn tất trước khi hủy truyền ra. |
| 6004 | # Giữ đúng receipt hủy đi kèm trong checkpoint của lượt. |
| 6024 | # Escape chỉ hủy một đề nghị quyền; hủy task thực sự vẫn truyền tiếp và thu dọn các sibling. |
| 6075 | # Envelope shell là output; giữ một bản đã xử lý nhạy cảm, gồm stdout, thay vì dùng nó làm mô tả lỗi. |
| 6085 | # Chỉ phát mã chẩn đoán; nội dung result/exception có thể chứa traffic hoặc bí mật chưa gắn nhãn. |
| 6086 | # Một sự kiện bao quát cả lỗi được raise và lỗi có kiểu trong kết quả. |
| 6130 | # ===== ĐƯA KẾT QUẢ CÔNG CỤ VÀO SỰ KIỆN, LỊCH SỬ VÀ NGỮ CẢNH ===== |
| 6149 | # Raw ToolCallResult chỉ dùng tạm cho controller và binding observation. |
| 6150 | # Chỉ event, lịch sử và ngữ cảnh nhận góc nhìn đã xử lý này. |
| 6163 | # Phần hiển thị/chẩn đoán chỉ nhận metadata nguồn và status, không tạo thêm kho body. |
| 6164 | # Giữ nguyên kết quả tool cùng bản gốc hiện có. |
| 6170 | # Tiền tố hiển thị không được che dòng header khỏi mẫu sanitizer, kể cả Basic credentials ngắn. |
| 6183 | # Giữ envelope kết quả UI hiện có; event metadata mô tả góc nhìn đó. |
| 6184 | # Dữ liệu cho mô hình và lịch sử có bản tóm tắt riêng. |
| 6231 | # Chỉ đưa nội dung HTTP vào phân tích khi xác minh được nguồn, phiên, quyền và bảo vệ bí mật nội bộ. |
| 6301 | # Che credential hạ tầng đã biết được ưu tiên hơn giữ nguyên nội dung gửi ra. |
| 6302 | # Raw Observation và hash body vẫn giữ chính xác. |
| 6377 | # Tạo thông điệp kết quả, cập nhật Skill khi hợp lệ và ghi vào lịch sử cùng Working Context. |
| 6400 | # Raw observation vẫn đọc được qua các cổng quyền gốc. |
| 6423 | # Lần load cũ đã hoàn tất chỉ là lịch sử, không còn thẩm quyền sau reload, disable, reset hoặc đổi scope. |
| 6475 | # Scope đổi qua callback operator trong lượt; Working Context phải thấy cùng trạng thái chính thức như history. |
| 6483 | # API tool độc lập vẫn giữ ranh giới admission và lưu theo chế độ có tools. |
| 6484 | # Agent Loop hoãn admission tới request kế tiếp thực tế; UI đã nhận event đầy đủ sau xử lý nhạy cảm. |
| 6485 | # Event UI không tính vào ngữ cảnh LLM; chỉ bản gốc hiện hành do controller quản lý mới được giảm. |
| 6494 | # Lỗi retention, schema hoặc lưu trữ không được đổi trạng thái thành công của công cụ. |
| 6497 | # ===== NHẬN PHẢN HỒI LLM VÀ THU GỌN LỊCH SỬ ===== |
| 6683 | # Kích hoạt thu gọn lịch sử và ghi nhận thành công, bỏ qua hoặc lỗi của lần thu gọn. |
| 6840 | # Chỉ dùng trường controller có kiểu; không lấy lý do hoặc bản tóm tắt văn bản tự do. |
| 6898 | # Dựng Memory và lịch sử mới; chỉ áp dụng bản tóm tắt khi mức giảm ngữ cảnh đạt yêu cầu. |
| 7001 | # ===== HÀM HỖ TRỢ LỊCH SỬ, SỰ KIỆN VÀ XỬ LÝ ĐỒNG THỜI ===== |
| 7124 | # Bổ sung kết quả bị gián đoạn cho Tool Call còn thiếu để lịch sử giữ đúng cặp gọi và trả. |
| 7278 | # Bản tóm tắt có thể giữ con trỏ truy hồi, không tạo preview của preview hoặc nạp payload đã giữ. |
| 7279 | # Liên kết lời gọi/kết quả và outcome ở message có cấu trúc; chỉ mục đọc tiếp vẫn còn dù LLM bỏ hết con trỏ. |
| 7443 | # Giới hạn số tác vụ đồng thời, giữ thứ tự kết quả và chờ dọn tác vụ khi xảy ra lỗi hoặc hủy. |
| 7482 | # Controller sở hữu việc hủy; hủy parent lặp không được ngắt cleanup tiến trình hoặc quyền của worker nhiều lần. |


### src/agent/decision_planner.py

Tổ chức vùng dữ liệu, tín hiệu metadata, cửa vào lập kế hoạch, kế hoạch theo Workflow, route xác minh và dựng guidance. Gộp chú thích Capture và lớp chỉ định; sửa các câu trùng hoặc có dấu chấm thừa, giữ các điều kiện ưu tiên, bảo toàn kết quả và phá hòa metadata.

- COMMENT: 58 → 62. Viết lại: 26; bỏ/gộp dòng cũ: 10; mốc bổ sung: 14.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: fc33ffc3d7d89baad983e2099e55d6878d0920691e2588f86686dc68f0486e16.
- Hash sau sửa: 8385820970bf538f9ac37b2e1b2c8a588f59d7f5eb691e2e7aba0c988f797076.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 16 | # ===== DỮ LIỆU NGỮ CẢNH VÀ KẾ HOẠCH ===== |
| 17 | # Kế hoạch định hướng cho Agent; không trực tiếp chạy công cụ hoặc cấp quyền. |
| 27 | # Dữ liệu Candidate và mục tiêu được chiếu từ Workflow để Planner lựa chọn. |
| 59 | # Trạng thái mục tiêu, Candidate, Skill và tiến độ mà Agent cung cấp cho Planner. |
| 121 | # ===== TÍN HIỆU VÀ QUY TẮC ĐỐI CHIẾU YÊU CẦU ===== |
| 234 | # ===== CHỌN NHÁNH LẬP KẾ HOẠCH ===== |
| 235 | # Chọn nhánh lập kế hoạch theo yêu cầu và trạng thái; trả DecisionPlan hoặc None. |
| 247 | # Capture chỉ xác định nguồn request; đọc trước khi chọn đầu vào, Candidate, validator hoặc pha Workflow. |
| 266 | # Chưa có kế hoạch theo trạng thái: chuẩn hóa văn bản và bỏ truy vấn chỉ yêu cầu giải thích. |
| 271 | # Lớp chỉ định thể hiện ý định, không cấp quyền; đối chiếu Candidate qua Registry runtime trước khi dùng từ khóa diễn giải. |
| 308 | # Chỉ định Candidate chỉ chọn ngữ cảnh, không cho phép mở lại xác minh đã đóng. |
| 309 | # Dùng cùng định hướng hiện hành như khi tiếp tục từ runtime. |
| 337 | # Chỉ tạo kế hoạch khi có đủ tín hiệu liên quan, mục tiêu hoặc công việc cần điều phối. |
| 383 | # Nêu công việc còn chờ của nguồn đã chọn; không tự đọc nguồn hoặc cấp quyền truy cập. |
| 415 | # ===== KẾ HOẠCH THEO TRẠNG THÁI WORKFLOW ===== |
| 421 | # Ưu tiên tiếp tục attempt đang chạy hoặc phục hồi xác minh trước khám phá mới. |
| 438 | # Xử lý Coverage, Finding và cleanup còn tồn theo thứ tự ưu tiên của Planner. |
| 496 | # Ưu tiên Candidate đủ điều kiện xác minh; các đầu vào độc lập còn chờ vẫn được giữ lại. |
| 516 | # Xem bước khám phá bổ sung của Candidate khi chưa có công việc xác minh được ưu tiên. |
| 552 | # Đầu vào đến muộn không tự mở lại pha đã hoàn thành. |
| 562 | # Thiếu playbook sửa artifact không được che công việc xác minh hoặc phục hồi đang thuộc nhiệm vụ. |
| 563 | # Điều kiện hoàn tất runtime vẫn yêu cầu artifact chuẩn còn thiếu. |
| 617 | # Xem Candidate cần xác minh lại vì bằng chứng thiếu hoặc không còn hợp lệ. |
| 672 | # Phân tích đầu vào còn chờ trước khi chọn các công việc tiếp theo. |
| 788 | # Duyệt mục tiêu theo thứ tự người dùng trong Direct hoặc Whole-target, chỉ xét mục tiêu còn cần xử lý. |
| 799 | # Mục tiêu Whole-target có thể còn mở vì cleanup dù xác minh đã kết thúc. |
| 800 | # Handoff không được tự chuyển nghĩa vụ này thành một lượt xác minh mới. |
| 815 | # Dùng đánh giá hiện hành của controller để phân biệt Candidate đã xong với Candidate còn chờ lưu hoặc cleanup. |
| 922 | # ===== HƯỚNG XÁC MINH VÀ ĐIỀU KIỆN TIẾP TỤC ===== |
| 979 | # Chỉ lấy Skill xác minh khả dụng có metadata khai báo đúng lớp Candidate. |
| 1025 | # ===== CHỌN CANDIDATE VÀ XẾP HẠNG SKILL ===== |
| 1083 | # Nhận diện yêu cầu chỉ giải thích khi không có tín hiệu hành động kiểm thử. |
| 1118 | # Xác định cụm từ mạnh đã khớp để tránh chọn nhầm Skill từ một phần của cụm đặc hiệu hơn. |
| 1153 | # Tên lớp chuẩn và alias không mơ hồ đều là chỉ định rõ ràng. |
| 1154 | # Không cộng điểm lần hai chỉ vì tên lớp chuẩn cũng trùng tên Skill. |
| 1219 | # requires chỉ bổ sung điểm khi đã có tín hiệu liên quan; không tự chạy Skill phụ thuộc. |
| 1283 | # Xếp hạng theo điểm và các tín hiệu; tên Skill chỉ giữ thứ tự ổn định. |
| 1296 | # Nếu các tiêu chí nội dung cùng bằng nhau thì giữ chưa chọn, không lấy tên Skill để phá hòa. |
| 1421 | # ===== CHECKLIST VÀ NỘI DUNG ĐỊNH HƯỚNG ===== |
| 1528 | # ===== TIỆN ÍCH ĐỐI CHIẾU VĂN BẢN ===== |


### src/workflow/state.py

Phân vùng theo dữ liệu/định danh, Candidate/Objective, đầu vào, pha/result, nguồn khám phá, mục tiêu, tiến độ và phục hồi. Rà soát toàn bộ cảnh báo cũ; bổ sung mốc chuyển trạng thái, điều kiện hoàn tất, Finding và hydrate mà không biến dữ liệu lịch sử thành quyền.

- COMMENT: 70 → 91. Viết lại: 55; bỏ/gộp dòng cũ: 12; mốc bổ sung: 30.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: c31ae0757636f0a6efc7bf59fa9aee9a42a8d073eddbfd2caf659103f380ceb4.
- Hash sau sửa: 9fa420a0bd771b023c5ef5a7e1e6bf44f12da823bd74b9db3f6a8307f18734de.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 29 | # ===== TRẠNG THÁI VÀ GIỚI HẠN DỮ LIỆU ===== |
| 42 | # observed là review chưa được chứng thực; chỉ adapter mới chứng thực trạng thái performed. |
| 104 | # ===== CHUẨN HÓA VÀ ĐỊNH DANH BẢN GHI ===== |
| 112 | # Giới hạn độ dài có thể cắt giữa marker che bí mật; chỉ giữ tiền tố ổn định. |
| 113 | # Mỗi lần thử tiếp chỉ rút ngắn tiền tố, không che lại mảnh bị cắt theo cách làm đổi dữ liệu khi khôi phục. |
| 114 | # Không thêm bí mật hoặc trường schema mới. |
| 200 | # Giữ ID của phiên cũ khi chưa ghi nhận test case riêng. |
| 244 | # ===== CANDIDATE VÀ MỤC TIÊU KIỂM THỬ ===== |
| 245 | # Ghi một nghi vấn cùng ngữ cảnh request; trạng thái validated chưa có nghĩa lỗ hổng được xác nhận. |
| 264 | # None cho phép suy định danh cho bản ghi mới; chuỗi rỗng ghim định danh cũ hoặc chưa biết. |
| 265 | # Bổ sung ngữ cảnh tương thích không được đổi ID và các liên kết đã có. |
| 269 | # Phụ thuộc được khai báo khác với Candidate chưa chạy hoặc chưa được hỗ trợ. |
| 270 | # Đây là mô tả trạng thái phiên, không phải quyền thực thi. |
| 272 | # Công việc khám phá request do Agent chọn trước attempt, độc lập với phân loại đầu vào. |
| 273 | # Mô tả công việc này không phải bằng chứng hoặc quyền thực hiện. |
| 275 | # Tham chiếu Tool Call do runtime ghi cho biết kết quả còn cần LLM đối chiếu. |
| 276 | # Nó không chứng thực ngữ cảnh request hoặc việc đã giải quyết thành công. |
| 410 | # Lưu chế độ, mục tiêu đích và các lớp được người dùng yêu cầu kiểm thử. |
| 463 | # Thiếu trường mục tiêu là dữ liệu phiên cũ; nếu đã có thì không được bỏ mất công việc bị hỏng. |
| 498 | # ===== ĐẦU VÀO BỀ MẶT TẤN CÔNG ===== |
| 534 | # Lưu đầu vào được phát hiện cùng tiến độ phân tích và liên kết Candidate. |
| 550 | # None suy định danh cho bản ghi mới; chuỗi rỗng giữ định danh lịch sử hoặc chưa biết. |
| 551 | # Không đổi ID/liên kết khi bổ sung ngữ cảnh request tương thích. |
| 559 | # Khôi phục bản ghi có ID phải giữ biểu diễn lịch sử. |
| 560 | # Bản ghi mới phải qua kiểm tra metadata chính xác trước các bước xử lý tương thích và băm. |
| 689 | # ===== PHA KIỂM THỬ VÀ KẾT QUẢ XÁC MINH ===== |
| 694 | # Chỉ producer native đáng tin cậy ghi nhận nguồn mới; văn bản và ID observation mờ không đủ. |
| 695 | # Giữ sổ nguồn chuẩn có giới hạn và không loại bản ghi cũ để nạp thêm nguồn. |
| 824 | # Chỉ dữ liệu phiên trước v4 mới có trước cơ chế báo cáo Coverage. |
| 843 | # Lưu outcome, bằng chứng và nghĩa vụ sau kiểm thử; không thay báo cáo Finding đã lưu. |
| 919 | # Kiểm tra khai báo cleanup mới không mâu thuẫn với tác động đã ghi nhận. |
| 945 | # Chỉ nói không thực hiện hoặc không cần cleanup chưa phải lý do giải thích hợp lệ. |
| 957 | # Từ chối mâu thuẫn rõ ràng nhưng không bắt lời giải thích cleanup hợp lệ phải có động từ xóa cụ thể. |
| 1150 | # ===== TRẠNG THÁI WORKFLOW VÀ NGUỒN KHÁM PHÁ ===== |
| 1153 | # Danh tính chỉ có hiệu lực runtime; dữ liệu khôi phục giống nhau vẫn là owner khác. |
| 1177 | # Ngân sách sửa lần nộp được giữ riêng với khai báo attempt bất biến. |
| 1179 | # Quyết định trong phiên gắn với phiên bản kết quả, không tạo quyền thực thi. |
| 1184 | # Số liệu checkpoint chỉ dùng runtime, không lưu vào phiên hoặc dùng làm thẩm quyền. |
| 1215 | # Ghi quyết định cân nhắc lại đúng kết quả thiếu bằng chứng; chưa mở attempt hoặc cấp quyền. |
| 1282 | # Kiểm tra và gắn nguồn, endpoint, provenance vào đúng nhiệm vụ trước khi cập nhật cùng nhau. |
| 1332 | # Đã biết inventory thực sự đổi từ phép so sánh trên, không cần serialize toàn đồ thị lần nữa. |
| 1351 | # ===== QUẢN LÝ CANDIDATE VÀ MỤC TIÊU ===== |
| 1352 | # Ghi hoặc hợp nhất Candidate khi ngữ cảnh và các liên kết hiện có còn tương thích. |
| 1354 | # Đăng ký hoặc bổ sung Candidate không được tự xác lập quyền sở hữu thực thi. |
| 1355 | # Chỉ start_validation tạo attempt và chuyển sang validating. |
| 1356 | # Hydrate phục hồi lịch sử trực tiếp, nằm ngoài cổng đăng ký này. |
| 1369 | # Kiểm tra bản hợp nhất dự kiến với mọi liên kết hiện có trước khi đổi ngữ cảnh, tín hiệu, trạng thái hoặc goal. |
| 1444 | # Liên kết Candidate đúng lớp và đúng nhiệm vụ; yêu cầu xem lại goal khi có công việc mới. |
| 1470 | # Đồng thời sửa dữ liệu lưu hỏng còn giữ no_candidate dù liên kết đã được thêm ở đường khác. |
| 1543 | # Chỉ ghi không có Candidate sau review inventory hợp lệ; đây không phải kết quả đã xác minh lớp. |
| 1590 | # ===== ĐẦU VÀO VÀ TIẾN ĐỘ CÁC PHA ===== |
| 1648 | # Ghi mức bao phủ của đúng pha/nhiệm vụ; không thay bản ghi pha đã hoàn tất. |
| 1705 | # Ghi hoặc hợp nhất đầu vào và kiểm tra lại các Candidate liên kết trước khi đổi inventory. |
| 1717 | # Kiểm tra cả producer nội bộ và đề nghị có thể sửa hoặc được khôi phục. |
| 1718 | # Không đổi ID hay biến bản ghi lịch sử sai định dạng thành công việc có thể thực thi. |
| 1728 | # URL tuyệt đối có origin chuẩn vẫn giữ nguyên byte path/query; không chuẩn hóa lại authority. |
| 1729 | # Bỏ URL khác biệt trước bước admission hoặc redaction tương thích. |
| 1738 | # Bản ghi lịch sử sai vẫn được xem lại hoặc loại khỏi công việc. |
| 1744 | # Chỉ review no_candidate đã có mới cần so inventory; admission có thể đang dựng giao dịch tách biệt. |
| 1745 | # Không serialize hàng nghìn endpoint không liên quan cho mỗi bản ghi. |
| 1790 | # Đối chiếu chuẩn vẫn giữ định danh media lịch sử đã ghim. |
| 1793 | # Cập nhật tiến độ đầu vào với lý do rõ ràng và không tự mở lại trạng thái đã kết thúc. |
| 1874 | # Ghi dấu hoàn tất pha của đúng mục tiêu; dấu đã ghi không được thay bằng dữ liệu khác. |
| 1918 | # ===== ĐÁNH GIÁ HOÀN TẤT VÀ GHI KẾT QUẢ ===== |
| 1919 | # Kiểm tra kết quả, bằng chứng, attempt và các nghĩa vụ trước khi coi Candidate đã xử lý xong. |
| 1987 | # Tổng hợp công việc còn làm được, quyết định chờ LLM và trở ngại của Whole-target. |
| 2048 | # Xét pha bắt buộc và artifact trước khi tổng hợp tiến độ từng Candidate. |
| 2063 | # Các pha sau phụ thuộc pha này; chỉ đưa pha đang mở sớm nhất thành công việc có thể xử lý. |
| 2077 | # Một kết quả chưa đóng các nghĩa vụ cleanup, Coverage, Finding hoặc sửa bằng chứng. |
| 2124 | # Runtime cung cấp cùng đánh giá được Direct và các mục tiêu yêu cầu sử dụng. |
| 2125 | # Hàm này chỉ chiếu đánh giá đó thành công việc tiếp theo. |
| 2177 | # Chờ LLM cân nhắc thử lại khác với một phép xác minh đang được thực thi. |
| 2198 | # Ghi kết quả theo phiên bản và cập nhật Candidate: chưa kết luận thì deferred, đã kiểm tra thì validated. |
| 2218 | # Không tạo bản kết quả lặp khi fingerprint khớp; vẫn cập nhật nghĩa vụ và đánh dấu commit. |
| 2268 | # Chỉ nhận kết quả confirmed còn đủ điều kiện nguồn, bằng chứng và đồng bộ Coverage. |
| 2293 | # Gắn report đã lưu với đúng phiên bản kết quả sau khi Store hoàn tất ghi. |
| 2305 | # ===== SNAPSHOT VÀ KHÔI PHỤC WORKFLOW ===== |
| 2307 | # Snapshot request không sở hữu tác vụ đang chờ hoặc khóa commit filesystem đang hoạt động. |
| 2416 | # Khôi phục lịch sử và liên kết hợp lệ; không tạo lại quyền thực thi từ dữ liệu lưu. |
| 2422 | # Metadata producer đã ngừng hỗ trợ chỉ là lịch sử: không mở, đưa vào prompt, tính Coverage hoặc dùng làm quyền. |
| 2437 | # v1 chưa có bằng chứng đăng ký hay các test case độc lập; vẫn đọc Candidate và kết quả cũ. |
| 2438 | # Tham chiếu bằng chứng dạng văn bản cũ không đủ điều kiện tạo Finding nếu chưa có proof mới. |
| 2474 | # Thiếu ID thì không hydrate bằng cách tự tạo danh tính làm mất liên kết gốc. |
| 2478 | # Hydrate giữ các danh tính đã lưu; không dùng đường hợp nhất runtime có thể nhập nhầm media ID. |
| 2479 | # Việc hợp nhất như vậy có thể làm hỏng liên kết lịch sử. |
| 2549 | # Dữ liệu lưu có thể chứa retest chủ động hoặc cách ghi cleanup của phiên cũ; giữ nguyên lịch sử. |
| 2550 | # Kiểm tra nhất quán cho lần nộp mới không được viết lại dữ liệu đã lưu. |
| 2555 | # Phát lại result dựng lịch sử; status Candidate được lưu có thể thuộc lần xếp lại hàng đợi hoặc start sau đó. |


### src/workflow/assessment.py

Tách nhận diện nguồn, vòng đời attempt và kiểm tra assessment/bằng chứng. Giữ các ràng buộc về nguồn chính đầy đủ, request liên quan, effects/cleanup, phiên bản legacy và dữ liệu không được lộ trong lỗi.

- COMMENT: 19 → 34. Viết lại: 18; bỏ/gộp dòng cũ: 1; mốc bổ sung: 14.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: d1c14f780a4aed501699b249f95ee20541b3d3bc0f68ff1af38705136741df62.
- Hash sau sửa: 1efd53b981b11b4a5b508a397967cbb008512e49748f4bda4dcac6cf453a88da.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 22 | # ===== NHẬN DIỆN VÀ ĐỐI CHIẾU NGUỒN ===== |
| 29 | # Các trường theo dõi tiến độ và làm giàu thông tin không đổi danh tính request được sở hữu. |
| 74 | # Gắn mỗi method và URL với một vai trò duy nhất, kể cả khi tiếp tục phiên cũ. |
| 110 | # Thông báo chỉ lấy method và path từ metadata thật của nguồn. |
| 111 | # Không đưa query, fragment, thông tin xác thực, header hoặc body vào chẩn đoán. |
| 169 | # Chỉ dùng hướng dẫn cố định và ID của controller; không đưa bí mật trong capture vào lỗi. |
| 186 | # Kiểm tra các nguồn bắt buộc và độ đầy đủ trước khi nhận kết quả cuối. |
| 206 | # ===== VÒNG ĐỜI ATTEMPT ===== |
| 207 | # Mở hoặc tái dùng attempt theo Candidate, mục tiêu và ngữ cảnh thực thi hiện tại. |
| 212 | # Chuẩn hóa request liên quan và chỉ nhận cùng origin đã khai báo. |
| 247 | # Tác động thuộc attempt, không thuộc một lần nộp bằng chứng bị từ chối. |
| 248 | # Dữ liệu lịch sử không có thông tin tác động phải giữ là chưa biết, không tự suy ra khi khôi phục. |
| 255 | # Chỉ tái dùng attempt khi toàn bộ danh tính và khai báo liên quan còn khớp. |
| 262 | # Lần bắt đầu rõ ràng với danh tính mới đóng attempt cũ. |
| 263 | # Không chuyển nguồn bằng chứng hoặc ngữ cảnh thực thi cũ sang danh tính mới. |
| 284 | # Kết luận chưa ghi dữ liệu chỉ bao quát các hành động đã xét, không bao quát hành động xảy ra sau. |
| 320 | # Chốt kết quả phải đợi các dữ kiện transport ổn định, kể cả khi khôi phục mà không có Policy đang chạy. |
| 321 | # Góc nhìn chỉ đọc không cần điều kiện chốt kết quả này. |
| 329 | # Tổng hợp tác động đã biết và giữ các nghĩa vụ cleanup còn tồn từ lần trước. |
| 347 | # Attempt mới hoặc retest không được xóa dấu đã ghi dữ liệu khi cleanup cũ chưa giải quyết. |
| 348 | # Chỉ mang tiếp nghĩa vụ theo dõi, không mang theo quyền dùng các nguồn cũ. |
| 377 | # HTTP admission chưa phải bàn giao cho transport; lỗi trước dispatch không tạo tác động lên đích. |
| 378 | # Các adapter khác mới chỉ chứng thực việc được nhận thực thi, không chứng thực tác động. |
| 389 | # Chỉ trả danh tính attempt khi nó còn thuộc Candidate, mục tiêu và phiên đang xét. |
| 407 | # ===== KIỂM TRA ASSESSMENT VÀ BẰNG CHỨNG ===== |
| 408 | # Đối chiếu nguồn quan sát với attempt và kiểm tra dữ liệu được trích dẫn. |
| 445 | # Kết quả cuối phải có nguồn chính; không nhận kết luận chỉ từ nội dung Agent tự khai. |
| 453 | # Niêm phong phần kết quả ổn định, tách trạng thái Coverage và cleanup còn có thể cập nhật. |
| 461 | # Kiểm tra kết quả đã ghi còn thỏa hợp đồng nguồn và trạng thái; không tái chạy phép thử. |
| 467 | # v1 chỉ là lịch sử; có thể hiển thị chứng nhận duy nhất còn khớp hiện tại. |
| 468 | # Lần nộp mới của Agent không được dùng đường tương thích này để tạo thẩm quyền. |
| 492 | # Đối chiếu toàn bộ manifest, nguồn quan sát và các artifact với đúng phiên bản kết quả. |
| 528 | # Kiểm tra nguồn cha, khoảng byte và hash của từng trích đoạn bằng chứng. |
| 540 | # Có thể giữ metadata của request tùy chọn, nhưng khi trích body vẫn phải kiểm tra độ đầy đủ. |


### src/tools/workflow/workflow_tool.py

Phân vùng hợp đồng/action, điều phối, Candidate, nguồn/đầu vào, admission/start, bằng chứng/result, Coverage và completion/query. Viết lại toàn bộ cảnh báo cũ, thêm mốc kiểm tra sau await và các ranh giới giữa ghi nhận nghi vấn, mở attempt, chấp nhận assessment và hoàn tất nhiệm vụ.

- COMMENT: 87 → 105. Viết lại: 63; bỏ/gộp dòng cũ: 19; mốc bổ sung: 32.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: e2491198cd957c8e2c49b8f73a619425321edf596c8e6b90cecb52b0228ad294.
- Hash sau sửa: efbf787d91a65a2e89a67cfcaebff8cd7b6435bac6f529c2003cd5934363ec01.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 72 | # ===== HỢP ĐỒNG CÁC THAO TÁC WORKFLOW ===== |
| 127 | # Trường ownership cũ chỉ khẳng định dữ liệu bằng nhau; source là nhãn thông tin, không tạo quyền. |
| 128 | # Giữ nhãn này để tương thích caller validation-feedback hiện có. |
| 406 | # Giữ mô tả phẳng cho đường DeepSeek Chat Completions hiện có. |
| 407 | # Không thêm union/conditional hoặc strict chưa được kiểm chứng. |
| 473 | # ===== ĐIỀU PHỐI VÀ KIỂM TRA ACTION ===== |
| 474 | # Giữ khóa cập nhật Workflow và ghi nhận mọi thay đổi đã commit trong lần gọi. |
| 485 | # Ghi nhận cả thay đổi attempt, evidence và Coverage đã commit trước khi action thoát vì hủy. |
| 486 | # Việc này vẫn cần thực hiện khi đường thoát chưa tạo receipt. |
| 491 | # Kiểm tra action/tham số rồi chuyển tới thao tác tương ứng; runtime quản lý các trường danh tính. |
| 505 | # Từ chối trường không thuộc action để không nhận danh tính hoặc quyền do caller tự gán. |
| 515 | # record_input phải xác định ngữ cảnh mục tiêu hiện có trước; thiếu tham số không được che lỗi Workflow. |
| 676 | # ===== GHI NHẬN CANDIDATE ===== |
| 677 | # Dựng đề nghị Candidate trong đúng mục tiêu, kế thừa ngữ cảnh đầu vào khi liên kết hợp lệ. |
| 699 | # Ghi lại trong danh tính được controller giao; trường request bị bỏ trống giữ ngữ cảnh đã có. |
| 700 | # Thay đổi được chỉ định rõ vẫn phải qua kiểm tra fingerprint và toàn bộ binding. |
| 772 | # Sample đã che bí mật chỉ mô tả ngữ cảnh, không tự trở thành mẫu biến đổi request. |
| 773 | # Chỉ caller cung cấp biểu diễn request_template rõ ràng. |
| 787 | # Constructor vẫn kiểm tra fingerprint cũ; không ép ID sang request hoặc baseline/auth khác. |
| 790 | # Giữ fingerprint khác để cổng kiểm tra Candidate được giao xử lý, không ép khớp danh tính. |
| 793 | # Kiểm tra nguồn, đầu vào và route trước khi ghi nghi vấn; chưa mở phép xác minh. |
| 826 | # Caller cũ có thể cung cấp đầy đủ hình dạng request chính xác; chỉ tái dùng đầu vào tương thích duy nhất. |
| 827 | # Không tự giải template, đoán ID hoặc bỏ liên kết nguồn và baseline. |
| 868 | # Phân biệt expert duy nhất, generic có giới hạn và các trở ngại chưa thể xác minh. |
| 881 | # Chỉ cập nhật kế hoạch rõ ràng mới thay công việc khám phá này. |
| 882 | # Phân tích đầu vào hoặc bổ sung Candidate không tự đóng công việc hay mở lại assessment. |
| 918 | # Công việc chưa bắt đầu là queued; phụ thuộc chủ động và kết quả đã ghi vẫn là deferred. |
| 919 | # Bổ sung ngữ cảnh cũng phải tuân cùng quy tắc. |
| 967 | # ===== NGUỒN KHÁM PHÁ VÀ ĐẦU VÀO ===== |
| 1023 | # Constructor chuẩn hóa redaction và giới hạn sample 4000 ký tự. |
| 1024 | # Lần đọc theo yêu cầu này không khôi phục raw capture vào runtime. |
| 1028 | # Kiểm tra mục tiêu và metadata nguồn trước khi ghi đầu vào vào inventory hiện tại. |
| 1056 | # Parser viết tắt không được xóa dữ liệu danh tính thô chưa an toàn trước cổng admission dùng chung. |
| 1088 | # Dùng danh tính chuẩn của state cho ID cũ; chỉ nhận ra ngữ cảnh lịch sử không đổi. |
| 1089 | # Không đổi ID hoặc giải tham chiếu cũ sang capture khác. |
| 1144 | # Metadata còn hiệu lực có thể được bàn giao dù raw bytes chưa đầy đủ. |
| 1145 | # Các cổng validation-context và replay vẫn yêu cầu dữ liệu đầy đủ, được hỗ trợ trước khi gửi lại. |
| 1148 | # Không đưa URL capture, credentials hoặc nội dung exception ra ngoài cổng lỗi này. |
| 1151 | # Đối chiếu đầu vào với metadata HTTP có nguồn và quyền đọc còn hiệu lực. |
| 1169 | # Tra metadata producer trước; namespace dành riêng chỉ nhận biết observation không còn khả dụng. |
| 1170 | # Tiền tố ID không đủ để xác lập loại hoặc nguồn observation. |
| 1200 | # Chỉ method, origin và path được đối chiếu ở đây; query có thể đã được che bí mật. |
| 1201 | # Không so giá trị query đã che hoặc để chúng cản việc xác minh hình dạng request không chứa bí mật. |
| 1216 | # Capture native mới giữ media type của request riêng với response header. |
| 1217 | # Observation cũ hoặc nhập có thể thiếu thông tin này; không suy từ response hay body đã che. |
| 1245 | # Phải có quyết định phân tích rõ ràng, không suy nhu cầu credentials từ status code, tên trường hoặc lý do tự do. |
| 1246 | # Chỉ chặn cập nhật tool mới; dữ liệu đầu vào lịch sử vẫn đọc được. |
| 1276 | # ===== ĐIỀU KIỆN VÀ BẮT ĐẦU XÁC MINH ===== |
| 1277 | # Kiểm tra pha, artifact và đầu vào liên kết trước khi mở attempt Whole-target mới. |
| 1307 | # Chỉ tiếp tục attempt đang chạy đúng owner, không vượt cổng chỉ nhờ status. |
| 1313 | # Các pha tiên quyết đã được kiểm tra theo thứ tự ở trên; readiness lịch sử có thể false vì đã xong hoặc nguồn tới muộn. |
| 1314 | # Với pha đã hoàn thành, chỉ dùng phần kiểm tra artifact chuẩn của readiness. |
| 1317 | # Phân tích là handoff theo từng đầu vào, không chặn Candidate độc lập đã đủ điều kiện. |
| 1318 | # Hoàn tất toàn pha vẫn yêu cầu đóng mọi đầu vào và giữ các artifact chuẩn. |
| 1319 | # Từ chối marker đã có nhưng không hợp lệ; chưa có marker là bình thường khi bàn giao một phần. |
| 1344 | # Tổng hợp công việc tiếp theo từ attempt, kết quả và ngân sách hiện hành; không cấp quyền thực thi. |
| 1431 | # Mở hoặc tiếp tục attempt khi Candidate, route và ngữ cảnh vẫn đáp ứng điều kiện. |
| 1462 | # Giữ nguyên kết quả từ chối retest hoặc đọc bằng chứng trước khi đi qua cổng mới. |
| 1468 | # Nhánh generic phải ràng buộc proposal cụ thể; expert dùng ánh xạ validator duy nhất. |
| 1504 | # Retest được operator yêu cầu rõ tạo mục tiêu mới; xếp lại cùng result hoặc chọn ID không cấp lượt chạy mới. |
| 1505 | # Vẫn giữ đường xác minh lại khi bằng chứng thiếu hoặc không hợp lệ. |
| 1513 | # Xin quyền đọc bằng chứng có thể phải chờ; không commit trên bản ghi trước await nếu state hoặc owner đã đổi. |
| 1514 | # Chỉ đọc khả năng dùng capture/auth sau khi kiểm tra lại các ràng buộc. |
| 1540 | # Từ các kiểm tra cuối qua ghi nhận trạng thái tới serialize phản hồi không có await. |
| 1541 | # Đây chỉ là ranh giới event loop, không phải khóa cả lượt hoặc bảo đảm cho HTTP invocation phía sau. |
| 1554 | # Kiểm tra lại artifact và liên kết hiện tại sau mọi lần chờ quyền đọc bằng chứng. |
| 1557 | # Tạo attempt và gắn owner runtime sau khi các kiểm tra cuối còn khớp. |
| 1588 | # Giữ tiền tố và phân loại lỗi tương thích; JSON nằm trong tool text để caller chuỗi và LLM đều đọc được. |
| 1628 | # ===== BẰNG CHỨNG VÀ KẾT QUẢ ATTEMPT ===== |
| 1629 | # Chụp proof bất biến và liên kết nguồn quan sát, chưa chấp nhận kết quả cuối. |
| 1663 | # Ràng buộc tệp nguồn trong lúc đọc và kiểm tra lại owner, mục tiêu, route, Policy sau các bước chờ. |
| 1738 | # Ghi tác động và cleanup từ nguồn thuộc attempt; không xóa nghĩa vụ ghi dữ liệu chưa được giải quyết. |
| 1792 | # Chỉ ghim nguồn đã chọn và kiểm tra vào kho bằng chứng có giới hạn. |
| 1793 | # Việc loại dữ liệu khỏi bộ nhớ không được xóa dấu đã ghi nhận một thao tác ghi. |
| 1816 | # Controller đáng tin đã ràng buộc đúng ngữ cảnh chỉ biến đổi đầu vào này. |
| 1817 | # Không suy tác động từ GET, status hoặc lời mô hình tự khai. |
| 1831 | # Trường tương thích cũ là khai báo rõ ràng, không phải tác động suy từ GET/200 hoặc trường bị thiếu. |
| 1847 | # Kiểm tra assessment và bằng chứng trước khi ghi kết quả cho đúng attempt. |
| 1912 | # Xác định kết quả cuối và attempt sở hữu; kết quả cũ không tạo quyền cho attempt mới. |
| 1916 | # Giữ selector đã đóng cho retry cùng phiên bản; nó không sở hữu thực thi của Candidate khác chưa bắt đầu. |
| 1934 | # Retry transport hoặc cập nhật cleanup giữ cùng phiên bản. |
| 1935 | # Lần start mới rõ ràng có attempt khác và không được loại như bản ghi lặp. |
| 1964 | # Cả confirmed và not-confirmed đều cần attempt đã bắt đầu cùng assessment và bằng chứng hợp lệ. |
| 1994 | # Đối chiếu nguồn chính, nguồn cha và trích đoạn; thiếu bằng chứng không phải kết luận âm tính. |
| 2016 | # Kiểm tra nguồn lại sau mọi lần chờ quyền đọc bằng chứng trước khi gắn danh tính và commit result. |
| 2017 | # Chỉ sau kiểm tra mới gắn danh tính runtime, niêm phong assessment và ghi kết quả. |
| 2086 | # ===== ĐỒNG BỘ COVERAGE VÀ KIỂM TRA HOÀN TẤT ===== |
| 2087 | # confirmed tương ứng failed; not-confirmed tương ứng passed trong đúng phạm vi phép thử. |
| 2096 | # Đồng bộ từ result được chấp nhận và đối chiếu lại trạng thái sau mỗi bước lưu. |
| 2137 | # Đọc hoặc ghi Coverage có thể phải chờ; bản ghi lịch sử không được đánh dấu đã đồng bộ cho result/ngữ cảnh đã đổi. |
| 2144 | # Chỉ hoàn tác phần chiếu vừa ghi khi kết quả hoặc ngữ cảnh chuẩn đã thay đổi. |
| 2201 | # Validator tùy chỉnh có thể yêu cầu artifact vận hành; validator đi kèm dùng proof bất biến. |
| 2202 | # Không lấy artifact trình bày làm cổng hoàn tất các validator đi kèm. |
| 2214 | # Suy tiến độ validator từ các Candidate được giao đã xử lý đủ, không chỉ từ dấu Skill lịch sử. |
| 2257 | # Tương thích caller cũ, không cập nhật trạng thái hoặc tạo receipt từ artifact. |
| 2333 | # Ghi kết quả review inventory không có Candidate; không coi đây là xác minh âm tính của lớp. |
| 2383 | # Kiểm tra artifact, pha tiên quyết, nguồn và đầu vào trước khi cho ghi hoàn tất pha. |
| 2553 | # ===== ĐỐI CHIẾU NGỮ CẢNH VÀ TRUY VẤN TRẠNG THÁI ===== |
| 2643 | # Trả góc nhìn Workflow có giới hạn, giữ rõ dữ liệu còn chưa hiển thị và nguồn hiện hành. |
| 2759 | # Chỉ liệt kê observation thuộc đúng Candidate, attempt, phiên và phạm vi đang được kiểm tra. |


### src/tools/common/registry.py

Phân thành ba vùng: giao diện thực thi có kiểm soát, quản lý/schema công cụ và review/dispatch. Viết lại các cảnh báo về bản sao tham số, quyền một lần, tham chiếu không còn khả dụng và đường HTTP riêng; thêm mốc vòng đời review và dispatch.

- COMMENT: 11 → 19. Viết lại: 6; bỏ/gộp dòng cũ: 5; mốc bổ sung: 12.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 7fd9e9acb3e265e8790216d3b73d0cef7f999a1d1ef04f5d9d8506b57d12470d.
- Hash sau sửa: 3d572f782b98dd03bf2bd66d247704a560cdb5d4ae9ba5bf1dabfd00606feed1.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 35 | # ===== GIAO DIỆN THỰC THI CÓ KIỂM SOÁT ===== |
| 63 | # Quyết định này chỉ dùng cho đúng lần gọi hiện tại, không tạo quyền cho cả phiên. |
| 102 | # ===== ĐĂNG KÝ VÀ MÔ TẢ CÔNG CỤ ===== |
| 107 | # Tạo góc nhìn dùng chung công cụ nhưng giữ capability riêng của controller. |
| 143 | # Xuất mô tả và schema để LLM biết công cụ; đây chưa phải quyền thực thi. |
| 187 | # ===== KIỂM TRA VÀ ĐIỀU PHỐI THỰC THI ===== |
| 188 | # Kiểm tra lời gọi, chuẩn bị review và chuyển tới công cụ đã đăng ký. |
| 193 | # Cố định adapter và bản sao tham số trước khi mở bước xét quyền. |
| 206 | # Kiểm tra tham số trước khi Policy tạo receipt, giữ chỗ review hoặc suy ra tài nguyên. |
| 211 | # Tham chiếu do producer cấp nhưng không còn đọc được là lỗi truy hồi; giữ hợp đồng lỗi công khai. |
| 215 | # Chuẩn bị review và luôn kết thúc review, kể cả khi lỗi hoặc lượt bị hủy. |
| 223 | # Thực thi qua cơ chế quyền phù hợp với adapter và theo dõi đến khi thao tác kết thúc. |
| 234 | # Review và dispatch dùng cùng bản sao riêng, kể cả khi caller sửa tham số lồng trong lúc người dùng xét quyền. |
| 238 | # HTTP dùng grant của operator và receipt chính xác, không dùng gợi ý pha hay cache quyền theo origin. |
| 239 | # Lời gọi trực tiếp cũng đi qua cùng cổng này; không có đường dispatch bỏ kiểm tra. |
| 247 | # Xác định nhu cầu xin phép theo thao tác và tham số thực tế của công cụ. |
| 294 | # Gắn quyết định với ngữ cảnh hiện hành để không dùng lại review đã cũ. |
| 305 | # YOLO chỉ tự xử lý phê duyệt theo chính sách; các kiểm tra hủy và hiệu lực vẫn áp dụng. |
| 330 | # Nhận receipt dispatch trước khi chạy và giải phóng trạng thái thực thi trong finally. |


### src/permission/runtime/execution.py

Chia dữ liệu receipt, chính sách tài nguyên, review/dispatch và cầu nối invocation. Bổ sung các mốc kiểm tra nguồn, quyền, hạn mức và hiệu lực; giữ giới hạn trust anchor CWE, quyền một lần và phân biệt admission/transport.

- COMMENT: 15 → 29. Viết lại: 13; bỏ/gộp dòng cũ: 2; mốc bổ sung: 14.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 146afa16a799c4db630e926a9dec215bdd81f0a4f5915a2a0af34d0e5172894e.
- Hash sau sửa: 042c1bb17f080b74b935482f44e2f44bb6878a5003e5f2d8b4c0b702acac274c.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 28 | # ===== PHIẾU REVIEW VÀ RECEIPT THỰC THI ===== |
| 74 | # ===== CHÍNH SÁCH PHẠM VI VÀ QUYỀN ===== |
| 75 | # Kiểm tra thao tác theo tài nguyên và quyền hiện hành; không tạo sandbox hệ điều hành. |
| 84 | # Giữ cách viết đường dẫn cấu hình để kiểm tra catalog còn phát hiện symlink hoặc root chưa chuẩn. |
| 85 | # Không resolve trước rồi làm mất dấu hiệu cần từ chối. |
| 115 | # Chỉ lấy bí mật từ các slot do controller quản lý, không đoán từ payload. |
| 116 | # Closure CLI đọc cấu hình hiện hành sau khi chuyển provider. |
| 155 | # Khôi phục các hạn chế và số liệu đã dùng; không khôi phục receipt cho phép thực thi. |
| 204 | # Kiểm tra root, vùng bảo vệ và loại tệp trước khi cho công cụ dùng tài nguyên. |
| 232 | # Controller dùng hợp đồng catalog đã rà soát và dữ liệu triển khai đã ghim. |
| 233 | # Công cụ file của mô hình không được thay hai nguồn tin cậy này, kể cả được phép một lần hoặc bật YOLO. |
| 234 | # Việc thiết lập hoặc bảo trì bên ngoài vẫn là trách nhiệm của thao tác được khai báo rõ. |
| 240 | # Đường dẫn thứ hai tới cùng inode ngoài root không phải bản nhập đáng tin cậy. |
| 245 | # Kiểm tra phạm vi mạng và trạng thái thu hồi, tách đích nghiên cứu khỏi mục tiêu kiểm thử. |
| 279 | # Kiểm tra ranh giới xác minh, adapter và tài nguyên; phê duyệt không thay các điều kiện này. |
| 298 | # Adapter cần executor đã ngừng hỗ trợ không được chuyển sang chạy trên host. |
| 327 | # ===== REVIEW VÀ VÒNG ĐỜI THỰC THI ===== |
| 328 | # Chuẩn bị review sau khi kiểm tra thao tác, hạn mức và các review còn chờ. |
| 365 | # finally của lời gọi cũ không được xóa digest đang chờ của lời gọi mới sau khi ticket cũ đã hết hiệu lực. |
| 376 | # Đổi review còn hợp lệ thành receipt cho đúng thao tác và tham số đã xét. |
| 393 | # Kiểm tra receipt và hạn mức lần cuối rồi ghi nhận admission của thao tác. |
| 415 | # Admission chỉ gắn thao tác được nhận với owner, chưa phải bàn giao cho transport. |
| 416 | # Giữ liên kết này để cập nhật trạng thái không chạy đua với hành động đã được nhận. |
| 432 | # Tiêu thụ receipt và cập nhật hạn mức trước khi chuyển điều khiển sang công cụ. |
| 452 | # Receipt đã tiêu thụ chỉ cho phép thao tác đang chạy, không cho dispatch lần nữa. |
| 453 | # TTL ngắn của receipt dùng lúc dispatch, không đo thời gian thực thi. |
| 462 | # Kiểm tra lại tài nguyên và tham số trong đúng thao tác đang giữ receipt. |
| 503 | # ===== CẦU NỐI POLICY VỚI INVOCATION ===== |
| 518 | # Chỉ cho native shell chạy khi thao tác hiện tại còn khớp receipt và Policy. |


### src/permission/network/grants.py

Phân biệt dữ liệu quyền, vòng đời grant, review/capture và receipt/reservation. Bổ sung các mốc authorize, quyết định cấp quyền, đặt chỗ atomic và thu dọn hàng đợi; giữ đủ hạn mức, epoch, giới hạn YOLO và consent capture.

- COMMENT: 31 → 45. Viết lại: 28; bỏ/gộp dòng cũ: 3; mốc bổ sung: 15.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: dc505ca470d5fb17ff92138e2c825e24597af5278ac8f351bfb14f7230e8fd55.
- Hash sau sửa: 470498a2b05803b4488b0224c1a56a4432ba8f23827d656d46d866280e72e3f7.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 37 | # Chế độ invocation native được ràng buộc với đúng manager và hành động. |
| 38 | # Nó chỉ chọn thời điểm cấp ticket, không cấp quyền hoặc quyền sở hữu callback. |
| 79 | # ===== GIỚI HẠN VÀ DỮ LIỆU QUYỀN HTTP ===== |
| 181 | # Grant giữ quyền theo origin; receipt gắn request, còn reservation giữ ngân sách khi thực thi. |
| 260 | # ===== VÒNG ĐỜI GRANT VÀ NGÂN SÁCH ===== |
| 278 | # Khóa công bằng trên event loop sở hữu; số tham chiếu gồm cả tác vụ giữ khóa và đang chờ. |
| 279 | # Khi origin không còn công việc, trạng thái hàng đợi cũng được giải phóng. |
| 290 | # Controller chủ động lưu hạn chế; khôi phục hạn chế không khôi phục quyền cho phép. |
| 340 | # Đổi chế độ không biến grant YOLO thành quyền thủ công hoặc trạng thái thu hồi cố định. |
| 341 | # Grant do operator cấp thủ công vẫn giữ nguyên. |
| 353 | # YOLO đang bật không tự nạp lại grant hết hạn/hết lượt hoặc ghi đè giới hạn của operator. |
| 354 | # Vẫn giữ chế độ confirm-each và quyết định thu hồi. |
| 359 | # Reservation cũ đang chạy vẫn giữ ngân sách riêng để giải phóng đúng sau reset. |
| 379 | # Câu hỏi đang chờ giữ origin tới finally; approval cũ không được vượt epoch. |
| 380 | # Reset không được tạo thêm hộp thoại đồng thời cho cùng công việc. |
| 413 | # Chỉ lệnh retry rõ ràng của operator mới làm mới giới hạn cho phép một request chính xác. |
| 414 | # Lệnh này không cấp receipt và không thay thời hạn hoặc quota của grant lab hiện có. |
| 415 | # Sau retry này, YOLO đang bật có thể mở lại origin đã thu hồi theo chính sách. |
| 421 | # Kích hoạt grant cho origin trong scope theo quyết định operator và các giới hạn hiện hành. |
| 432 | # Cấp quyền cho một origin không làm cũ review/receipt đang chờ của origin khác. |
| 433 | # Thay grant vẫn vô hiệu hóa receipt của chính origin đó. |
| 439 | # Quyền đến từ lần operator bật YOLO hiện tại; dữ liệu cũ chỉ giữ giới hạn và số đã dùng. |
| 440 | # Không biến một chiều vốn không giới hạn thành trần cố định ngầm. |
| 564 | # ===== REVIEW VÀ CẤP RECEIPT ===== |
| 565 | # Chuẩn bị receipt cho adapter native đã có phê duyệt thao tác độc lập. |
| 617 | # Giới hạn số receipt tạm thời và loại receipt hết hạn để không thể dùng lại. |
| 636 | # Đổi ticket còn hợp lệ thành receipt dispatch sau các cổng kiểm tra độc lập. |
| 667 | # authorize chỉ review, chưa làm I/O mạng; giữ loại TimeoutError tương thích và chỉ rõ ranh giới lỗi. |
| 693 | # reserve đã tính request này vào ngân sách trước lần kiểm tra cuối. |
| 698 | # Xét riêng quyền dùng credential của capture, giữ đúng nguồn và hiệu lực đã được xem xét. |
| 711 | # Quyền HTTP tự động, ingest và YOLO không tự cho dùng credential chưa được xem xét. |
| 712 | # Một lần review chỉ cho phép đúng nguồn capture có giới hạn này. |
| 742 | # Giới hạn bộ nhớ mà không âm thầm gia hạn hoặc nạp lại quyền đã hết. |
| 790 | # Xếp review theo origin và xét quyền cho request cụ thể; chưa gửi request. |
| 811 | # Quyền chờ trong hàng đợi khác review đang hỏi người dùng; Policy và lượt sở hữu vẫn giới hạn thời gian chờ. |
| 812 | # Sau khi lấy khóa phải đọc lại toàn bộ quyền hiện hành. |
| 841 | # Thu dọn tác vụ lấy khóa kể cả hủy lặp, rồi giải phóng đúng lượt chờ của origin. |
| 881 | # Bộ điều phối dispatch chờ tối đa 30 giây, không hỏi quyền lần nữa. |
| 884 | # Grant tự động còn hiệu lực vẫn phải qua kiểm tra quyền dùng capture nếu có. |
| 915 | # Áp dụng riêng quyết định một lần, quyền phiên hoặc grant lab; chỉ dùng review còn hiệu lực. |
| 949 | # ===== KIỂM TRA RECEIPT VÀ ĐẶT CHỖ THỰC THI ===== |
| 950 | # Đối chiếu receipt với request, owner, epoch, thời hạn và grant trước khi sử dụng. |
| 974 | # Kiểm tra và tiêu thụ receipt, hạn mức cùng chỗ chạy trên một event loop, không có await xen giữa. |
| 992 | # Hoàn tác số đã dùng và chỗ chạy nếu không lưu được trạng thái hạn chế. |
| 1014 | # Chờ capacity cho công việc đã được phép; kiểm tra lại quyền mỗi lần và không giữ chỗ khi đang chờ. |


### src/tools/workflow/finding.py

Bổ sung mốc điều kiện tạo Finding, kiểm tra assessment, dữ liệu báo cáo, lưu và hậu xử lý. Chuyển cảnh báo redaction ra trước khối dựng Finding; giữ rõ confirmed khác đã lưu và lỗi enrichment/export/notifier không xóa commit.

- COMMENT: 17 → 21. Viết lại: 10; bỏ/gộp dòng cũ: 7; mốc bổ sung: 9.
- Kiểm tra: token thực thi nguyên văn, chuỗi/f-string/docstring, AST, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 2de124071f787275355cf6fda11fd456cbf6f2a78d017db3fdfde4b6af82b6e2.
- Hash sau sửa: c37d38ec8e385da5e9b2d5b299c976ef3ea9a2703f1ce7c2e19c7b248243094d.

| Vị trí sau sửa | Chú thích bổ sung / viết lại |
| --- | --- |
| 41 | # ===== ĐIỀU KIỆN VÀ DỮ LIỆU TẠO FINDING ===== |
| 56 | # Ràng buộc report đã lưu với đúng assessment hiện tại trước khi tạo bản xuất phụ. |
| 218 | # ===== KIỂM TRA VÀ LƯU FINDING ===== |
| 219 | # Tạo Finding từ kết quả được chấp nhận và bằng chứng còn khớp; không tái chạy phép thử. |
| 254 | # Chỉ nhận Candidate có kết quả confirmed và bằng chứng đủ điều kiện tạo Finding. |
| 268 | # Điều kiện ở trên bảo đảm đã có kết quả. |
| 297 | # Lấy severity, tác động quan sát và trích đoạn từ assessment; tham số tool không được ghi đè. |
| 308 | # Đọc và kiểm tra bằng chứng rồi đối chiếu lại snapshot sau thao tác chờ. |
| 319 | # Giữ Finding đúng lớp, origin, endpoint, method và tham số của Candidate. |
| 364 | # Report lưu bền chỉ giữ dữ liệu tái hiện tối thiểu đã xử lý thông tin nhạy cảm. |
| 365 | # Không lưu nguyên credentials hoặc dữ liệu phiên được truyền qua tham số tool. |
| 400 | # Lưu report trước; chỉ chốt trạng thái Workflow khi dữ liệu sau bước chờ vẫn còn khớp. |
| 414 | # Store.save có thể chờ trong khi Workflow đổi; report có thể đã được ghi. |
| 415 | # Không chốt hoặc công bố nó là khớp với kết quả đã thay đổi trong lúc chờ. |
| 430 | # Kết quả confirmed và report chuẩn đã lưu là hai trạng thái khác nhau. |
| 431 | # Chỉ đánh dấu sau khi ghi atomic hoặc tra cứu Candidate theo cơ chế chống ghi lặp thành công. |
| 432 | # Lời gọi thiếu hoặc sai không được làm Whole-target báo hoàn thành khi chưa có report. |
| 441 | # Finding đã commit; lỗi làm giàu thông tin không thu hồi bằng chứng, tạo report mới hay chạy lại phép thử. |
| 461 | # Report chuẩn đã lưu; lỗi bản xuất phụ không được hủy commit hoặc khiến Agent kiểm thử lại. |
| 462 | # Khi cần, thử xuất lại cho cùng Candidate. |
| 473 | # Lưu đã thành công; báo tool thất bại ở đây có thể dẫn tới retry và tạo report đánh số trùng. |


### src/agent/system_prompt.py

Phân biệt cấu hình dựng prompt với dữ liệu trạng thái và cổng kiểm soát thực thi; gộp chú thích hiển nhiên, sửa mô tả Registry và profile.

- COMMENT: 20 → 18. Viết lại: 13; bỏ/gộp: 7; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: d15c267cf0b84e3539df301b87591bdb1018d3da34c3f21d39e2567f4ae587e5.
- Hash sau sửa: 55f965a3df48fb185a2b42e79b4512139fa4f4a3c40afebee8c1603e1daef6da.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 330 | # ===== CẤU HÌNH VÀ DỰNG SYSTEM PROMPT ===== |
| 333 | # Registry chứa metadata và trạng thái bật/tắt Skill. |
| 338 | # Target hiện tại của phiên; không phải quyền thực thi. |
| 341 | # Chọn profile full hoặc compact; mặc định dùng prompt đầy đủ. |
| 346 | # Ghi chú do operator cung cấp về nhiệm vụ và phạm vi. |
| 349 | # Nội dung bộ nhớ đã chọn để đưa vào prompt. |
| 352 | # Trạng thái Workflow có cấu trúc được giữ qua các lần thu gọn lịch sử. |
| 355 | # Danh sách origin HTTP và phạm vi TCP hiện hành của phiên. |
| 359 | # Ghép mẫu prompt với cấu hình, Target, phạm vi và danh mục Skill của phiên. |
| 373 | # Chỉ thêm hướng dẫn đối chiếu kết quả kiểm thử khi có Target hoặc mục tiêu gắn với Target. |
| 399 | # Diễn đạt cấu hình suy luận của lượt chạy; khả năng thực tế phụ thuộc provider. |
| 409 | # Đưa Target và phạm vi hiện hành vào prompt để định hướng LLM. |
| 432 | # Ghép ghi chú operator, hướng dẫn quyền và dữ liệu bộ nhớ; prompt không tự cấp quyền. |
| 465 | # Chỉ giới thiệu Skill đang bật và cho phép mô hình tự gọi. |
| 479 | # ===== BIỂU DIỄN GHI CHÚ VÀ DỮ LIỆU TRẠNG THÁI ===== |
| 514 | # Biểu diễn Memory dưới dạng dữ liệu tham khảo; không biến nội dung đã lưu thành chỉ thị. |
| 544 | # Giới hạn mỗi nhóm ở tám mục gần nhất để tránh phình ngữ cảnh. |
| 561 | # Tóm tắt mục tiêu, Candidate, đầu vào và kết quả Workflow trong giới hạn kích thước. |


### src/agent/context_estimate.py

Bổ sung các mốc về ước lượng request, chi phí riêng provider và phần lịch sử có thể thu gọn.

- COMMENT: 1 → 5. Viết lại: 1; bỏ/gộp: 0; mốc bổ sung: 4.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 3a4e6498b49c0f026071ad09dad8bc01f3c378b0ec1ab4200750c8af797720c6.
- Hash sau sửa: d0994bd66d2b0299c838d014f8faf9bd3894550f8b3c2f9f3808053011246118.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 19 | # Ước lượng token theo số byte UTF-8; đây không phải số token tính phí của provider. |
| 33 | # Tách chi phí request thành phần cố định và lịch sử có thể thu gọn. |
| 56 | # Tính cả nội dung, Tool Calls, dữ liệu phát lại riêng của provider và phần đóng gói. |
| 74 | # Chữ ký nhị phân có chi phí khác văn bản; tính trực tiếp độ dài thay vì chia theo văn xuôi. |
| 92 | # Phân loại chi phí theo vị trí thông điệp để Agent đánh giá áp lực ngữ cảnh. |


### src/agent/compaction.py

Tổ chức phần chọn lịch sử và đọc bản tóm tắt; giữ các ràng buộc về dữ liệu phát lại provider và xử lý thông tin nhạy cảm trước khi cắt.

- COMMENT: 12 → 11. Viết lại: 6; bỏ/gộp: 6; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 49f89b3ccd9954cffcc5b42144119d79aad3d8de21c7570fd80f06b3a9007f5a.
- Hash sau sửa: dd8ab02fbed196aef449640ba012d162a175f78f51bf6f95a4e3440d4247b5fa.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 15 | # ===== CHỌN VÀ THU GỌN LỊCH SỬ ===== |
| 29 | # Giữ yêu cầu người dùng gần nhất và phản hồi cuối phù hợp để nối tiếp sau Compaction. |
| 54 | # Bỏ phản hồi bị cắt nếu cần trạng thái phát lại của DeepSeek/Gemini; bản tóm tắt đã giữ ý chính. |
| 157 | # Tạo đầu vào Compaction có giới hạn bằng dãy thông điệp mới nhất và các cửa sổ nội dung. |
| 165 | # Xử lý thông tin nhạy cảm trước khi lấy cửa sổ để không tách bí mật khỏi tên trường nhận diện. |
| 166 | # Nội dung HTTP đã được chấp nhận giữ hợp đồng riêng; dữ liệu nội bộ provider không được diễn giải. |
| 185 | # Chọn dãy thông điệp mới nhất theo biểu diễn tối thiểu, tránh một phản hồi dài chiếm hết chỗ công cụ. |
| 190 | # Dùng một ký tự thay thế để đo phần đóng gói, kể cả Tool Calls mà bộ định dạng sẽ tuần tự hóa. |
| 193 | # Tính thêm ký tự xuống dòng khi ghép các khối. |
| 218 | # ===== HỢP NHẤT VÀ ĐỌC BẢN TÓM TẮT ===== |
| 252 | # Đọc các nhóm Markdown thành dữ liệu Memory; Agent quyết định có áp dụng bản tóm tắt hay không. |


### src/agent/tool_results.py

Phân vùng provenance, lưu kết quả và kiểm tra đọc lại; phân biệt tham chiếu đầu ra với bằng chứng hoặc quyền.

- COMMENT: 27 → 25. Viết lại: 19; bỏ/gộp: 8; mốc bổ sung: 6.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: e19b819b5936822a32c30dfb2500c2c5f2442e27bd9e9d9d4bbd6a2edc1cec6e.
- Hash sau sửa: dd2e082f34df547629d00b28e870153c07f6558f487063b13209109ecf112371.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 27 | # ===== NHẬN DIỆN NGUỒN VÀ BIỂU DIỄN KẾT QUẢ ===== |
| 35 | # Xác định loại nguồn được lưu lại mà không biến dữ liệu trạng thái thành quyền hoặc proof. |
| 50 | # Chỉ nhận dữ liệu discovery từ hook của producer thực, kể cả quan sát hữu ích khi tác vụ lỗi. |
| 51 | # Văn bản tự khai không chứng minh nguồn dữ liệu. |
| 63 | # Loại dữ liệu trạng thái, Finding và nguồn proof khỏi cache tiết kiệm token. |
| 64 | # Việc loại khỏi cache không mở hoặc thay đổi cổng quyền đọc file. |
| 76 | # Kết quả HTTP của Workflow/xác minh giữ tại chỗ; chỉ văn bản recon có giới hạn được lưu kiểu này. |
| 77 | # Nhánh này không thay đổi capture hoặc ObservationStore. |
| 93 | # Ghi giới hạn tài nguyên ổn định; đây không phải phê duyệt hoặc định danh tiến trình. |
| 100 | # Phần bao do controller tạo khác với marker có trong đầu ra không đáng tin cậy. |
| 117 | # ===== LƯU ĐẦU RA VÀ KIỂM TRA ĐỌC LẠI ===== |
| 190 | # Bằng chứng HTTP giữ hợp đồng riêng của ObservationStore. |
| 201 | # Giữ tập discovery đã giới hạn và cập nhật inventory; dùng dữ liệu tại chỗ nếu cache không sẵn sàng. |
| 234 | # Cache lưu quan sát của lần chạy lỗi hoặc chưa đầy đủ; JSON và ToolOutput vẫn giữ trạng thái thực thi. |
| 246 | # Nếu kho tùy chọn lỗi, giữ các hàng đã xử lý thông tin nhạy cảm ngay trong kết quả. |
| 247 | # Thay đổi chủ thể hoặc phạm vi được kiểm tra riêng trước và sau khi lưu. |
| 255 | # Không có tham chiếu thì giữ dữ liệu native đã giới hạn ngay trong kết quả, kể cả khi tác vụ lỗi. |
| 274 | # Metadata đầy đủ đã được lưu; các trường dài cũng phải nằm trong ngân sách phần xem trước. |
| 294 | # Lỗi giới hạn metadata hoặc ghi inventory không được làm mất các quan sát đã giữ. |
| 307 | # Chọn đầu ra cần lưu ngoài ngữ cảnh và công bố tham chiếu khi đáp ứng ngân sách cùng điều kiện an toàn. |
| 333 | # Ước lượng cả phần bao tham chiếu và schema trước khi công bố bằng ID/hash có độ dài cố định. |
| 356 | # Kiểm tra an toàn vẫn có thể từ chối ghi cache; checkpoint giữ thông điệp gốc đã xử lý bí mật. |
| 357 | # Chỉ bản gửi LLM có thể được thu gọn bằng cơ chế giới hạn ngữ cảnh hiện có. |
| 401 | # Kiểm tra quyền hiện hành của controller trên công cụ nguồn; không kiểm tra đệ quy công cụ đọc dẫn xuất. |
| 405 | # Kiểm tra nguồn, thế hệ dữ liệu, mục tiêu và giới hạn Skill hiện hành trước khi đọc lại. |


### src/skills/registry.py

Đặt mốc cho metadata, khám phá Skill và kiểm tra hợp đồng; giữ nguyên chỉ thị type ignore.

- COMMENT: 1 → 8. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 887ea4d33af2054e7841e82d49a972588d1547a422fbc4b6132ce577e690ef8b.
- Hash sau sửa: 89bc1cfc8a56ede76d2cc96b2b72f587b46bd7463a6972ba588052d0607ac6b9.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 48 | # ===== METADATA VÀ DANH MỤC SKILL ===== |
| 55 | # Lưu metadata và nội dung playbook; Skill không tự cấp quyền thực thi công cụ. |
| 102 | # Tìm Skill xác minh đang khả dụng cho một lớp Candidate. |
| 156 | # Khám phá SKILL.md theo thư mục, nạp metadata và giữ lỗi nạp để tránh dùng Skill không hợp lệ. |
| 208 | # ===== ĐỌC VÀ KIỂM TRA HỢP ĐỒNG SKILL ===== |
| 209 | # Tách front matter khỏi playbook, chuẩn hóa metadata rồi kiểm tra các trường bắt buộc. |
| 383 | # Kiểm tra stage, triggers, lớp Candidate và hợp đồng công cụ trước khi đăng ký Skill. |


### src/skills/load_skill.py

Làm rõ công cụ chỉ nạp playbook và kiểm tra điều kiện gọi từ mô hình.

- COMMENT: 2 → 2. Viết lại: 1; bỏ/gộp: 1; mốc bổ sung: 1.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 6485bcc7bf8b2998b5879ed1cb925befade2b44c08ffd7b8b350963143a968d3.
- Hash sau sửa: 24856cdaea73f9ae34718f035442491064cd64f1e4448d2bcbfa9151f6235613.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 54 | # Kết quả chứa toàn bộ playbook; phần hội thoại có thể chỉ hiển thị thông báo ngắn. |
| 57 | # Kiểm tra Skill tồn tại, đang bật và cho phép mô hình gọi rồi trả playbook; không chạy các bước kiểm thử. |


### src/session/store.py

Phân vùng dữ liệu phiên, khôi phục, ghi snapshot và liệt kê; bảo toàn giao dịch ghi khi hủy và ngoại lệ HTTP trong lab được phê duyệt.

- COMMENT: 10 → 16. Viết lại: 8; bỏ/gộp: 2; mốc bổ sung: 8.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: f5252055092fb8def2a5b522dd91218506158067d7264d3bf385ed8e1027e1e3.
- Hash sau sửa: 9ade46bf413d08333b190b61b85481f1a86e361da856446bf092e2c2709debc1.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 38 | # ===== CẤU TRÚC PHIÊN VÀ ĐỌC DỮ LIỆU ĐÃ LƯU ===== |
| 55 | # Cờ hạn chế lịch sử do controller quản lý; không lấy từ bản tóm tắt của mô hình. |
| 59 | # Gom hội thoại, Target, Memory, Workflow và phạm vi để lưu hoặc khôi phục phiên. |
| 99 | # Các store cùng event loop dùng chung khóa để tuần tự hóa lưu, xóa và ghi snapshot. |
| 361 | # ===== VÒNG ĐỜI KHO PHIÊN ===== |
| 384 | # Đọc và kiểm tra dữ liệu phiên; dữ liệu khôi phục không tự khôi phục quyền thực thi. |
| 455 | # Cố định snapshot, tuần tự hóa việc ghi và kiểm tra ownership trước khi cam kết file. |
| 467 | # Chụp dữ liệu trước await đầu tiên để mỗi checkpoint giữ đúng đầu vào của nó. |
| 468 | # Chiếu Workflow/phạm vi trên event loop; worker chỉ ghi payload đã cố định. |
| 469 | # Kiểm tra hàng rào ownership riêng tại thời điểm cam kết thay file nguyên tử. |
| 481 | # Chẩn đoán thuộc controller; worker ghi file không cập nhật trạng thái này. |
| 515 | # ===== GHI FILE AN TOÀN VÀ LIỆT KÊ PHIÊN ===== |
| 516 | # Chờ worker kết thúc dù coroutine bị hủy để tránh tác vụ ghi còn chạy sau khi trả quyền điều khiển. |
| 609 | # Chính sách lab đã được operator phê duyệt cho phép giữ phản hồi Target nguyên dạng trong giới hạn ở phiên riêng. |
| 610 | # Nội dung khác, tham số và trạng thái provider vẫn qua bộ bảo vệ; không quét lại HTTP đã được chấp nhận. |
| 619 | # Ghi file tạm với quyền hạn chế rồi thay thế nguyên tử khi snapshot vẫn còn hiệu lực. |


### src/workflow/evidence/artifacts.py

Tách kiểm tra tham chiếu, chụp bằng chứng bất biến và xác minh khi đọc/khôi phục; bảo toàn quyền đọc, giới hạn byte và phát hiện xung đột.

- COMMENT: 20 → 19. Viết lại: 12; bỏ/gộp: 8; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 50283886c47401d27335139646919cd31198e8580c2797088a66b5d2cdc406f5.
- Hash sau sửa: 1df4a36b8c267382c9e77cac30fae3e572c0c7a062b189e97252dd61150769a2.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 25 | # Cache checksum chỉ dùng khi chữ ký stat không đổi; không lưu bền và không thay thế kiểm tra quyền. |
| 29 | # ===== KIỂM TRA THAM CHIẾU PROOF ===== |
| 30 | # Đối chiếu handle được viện dẫn với phần proof thuộc đúng Candidate. |
| 53 | # Đoạn Markdown trích dẫn có thể tiếp dòng mà không lặp dấu >. |
| 80 | # Bản tổng hợp chia theo tiêu đề Candidate; proof riêng có candidate_id dưới tiêu đề chung hoặc không có tiêu đề. |
| 87 | # Không xác định chắc mục được chọn thì giữ hợp đồng trích đoạn có cấu trúc. |
| 99 | # Không gán phần Candidate không nhãn cho marker gốc của tài liệu riêng; trường hợp mơ hồ phải có cấu trúc. |
| 108 | # Chỉ trường toàn handle, dấu phân cách danh sách hoặc placeholder mới được nhận diện chắc chắn. |
| 145 | # Đọc không đệm để tránh nạp trước dữ liệu vượt ngân sách byte. |
| 185 | # Giữ kiểm tra đường dẫn khi chụp và đọc độc lập với metadata; kiểm tra này chưa giữ quyền sở hữu namespace. |
| 201 | # ===== CHỤP VÀ XÁC MINH BẰNG CHỨNG ===== |
| 231 | # Tạo bản chụp bất biến từ nội dung đã kiểm tra, xử lý bí mật và công bố theo hash. |
| 266 | # Giữ hỗ trợ proof nhị phân; tài liệu văn bản qua bộ che bí mật trước khi lưu bền. |
| 306 | # File đích rỗng, đã đổi hoặc quá lớn là xung đột; không tái sử dụng hay ghi đè. |
| 320 | # Đối chiếu với giá trị đã chụp; không nhận nội dung khác dưới cùng tên theo hash. |
| 332 | # Đọc trong giới hạn và đối chiếu nội dung với hash đã chụp. |
| 376 | # Một phê duyệt chỉ bao phủ giới hạn nguồn và các lần đọc checksum của bản dẫn xuất trong thao tác hiện tại. |
| 394 | # Kiểm tra bằng chứng còn dùng được khi khôi phục; kiểm tra trạng thái không tự cấp quyền đọc. |
| 460 | # Xác minh lại các lần đọc bằng chứng trước khi chấp nhận kết quả liên quan. |


### src/permission/runtime/observations.py

Làm rõ quan sát runtime, bản dẫn xuất lưu bền và xác minh kết quả; giữ nguồn, hash, giới hạn và lỗi ghi quan trọng.

- COMMENT: 16 → 17. Viết lại: 11; bỏ/gộp: 5; mốc bổ sung: 6.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: bc1daae0ad9d05f27254fddd52063db521609b7865c0232c50969f2a67380422.
- Hash sau sửa: 31105e478a1fb2fc857f53477ec858c4f5848e71b33339a69b952e15f08d6044.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 43 | # ===== DỮ LIỆU QUAN SÁT VÀ KẾT QUẢ ĐÃ XÁC MINH ===== |
| 44 | # Giữ nguồn, nội dung có giới hạn và hash để liên kết quan sát với lần thực thi. |
| 58 | # Metadata do controller gắn cho quan sát generic; không mượn quan sát legacy/expert thiếu liên kết này. |
| 87 | # ===== THU THẬP, LƯU VÀ XÁC MINH QUAN SÁT ===== |
| 127 | # Lưu proof tối thiểu đã xử lý bí mật; không lưu header thông tin đăng nhập. |
| 128 | # Hash phản hồi gốc tách riêng với bản dẫn xuất đã che bí mật. |
| 133 | # Giữ nguyên phần bao đã xử lý và băm khi capture; che lại không được đổi định danh khi resume. |
| 141 | # Lỗi tuần tự hóa hoặc che bí mật là lỗi biểu diễn/lập trình; không giấu như lỗi lưu trữ dự kiến. |
| 144 | # Proof lab dạng thô cần quyền file riêng ngay lúc ghi tạm; không đi theo symlink của file tạm đã có. |
| 157 | # Giữ nguyên epoch, ID và hash để đối chiếu khi resume. |
| 175 | # O_NOFOLLOW là cổng bảo vệ tính toàn vẹn; không coi lỗi của cổng này là kho tạm mất kết nối. |
| 185 | # File tạm còn sót không phải quan sát hoặc receipt đã công bố. |
| 209 | # Ghi nhận phản hồi cùng chủ thể và trạng thái thực thi; quan sát chưa phải kết luận lỗ hổng. |
| 217 | # Chụp chủ thể xử lý trước khi thực thi; không lấy từ văn bản proof. |
| 233 | # Xử lý bí mật trên toàn phần bao trước khi giới hạn byte, không cắt giữa ký tự UTF-8. |
| 271 | # Nhập dữ liệu capture qua hợp đồng quan sát; dữ liệu nhập không cấp quyền kiểm thử. |
| 310 | # Gọi bộ xác minh đã đăng ký và gắn kết quả với quan sát cùng trạng thái hiện hành. |


### src/workflow/validation/route.py

Chú thích ngắn các lựa chọn expert/generic và điều kiện sẵn sàng, không đánh đồng route với quyền chạy.

- COMMENT: 0 → 3. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 3.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: fecd5c881fbc0e3dedb7a474a469691606bb390de163fa968b87ac8991ef6c67.
- Hash sau sửa: f4d014681cea5d69e8e9950008eed45b77e9d1d06b3b636b7672d9fe6b2e66e8.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 16 | # Mô tả hướng xác minh: Skill chuyên biệt, generic, mơ hồ hoặc không khả dụng. |
| 24 | # Ưu tiên ánh xạ Skill duy nhất; chỉ dùng generic khi không có ánh xạ và không có lỗi nạp. |
| 43 | # Kiểm tra điều kiện nền của Candidate và mục tiêu; từng hành động vẫn phải qua cổng thực thi. |


### src/permission/runtime/generic_validation.py

Tổ chức ranh giới xác minh generic: dữ kiện controller, phép thử đã gắn ngữ cảnh và vòng đời HTTP; giữ các hạn chế khi trạng thái thay đổi.

- COMMENT: 21 → 19. Viết lại: 12; bỏ/gộp: 9; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 816a007c3929fc50061bab2f11928ad8819463ae104a668a047ebc3224a0cb23.
- Hash sau sửa: b963cc0c034343db38932f330933e29eb3aa7e4871a6de2c58c2c92604da5250.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 49 | # ===== GIỚI HẠN XÁC MINH DỰ PHÒNG ===== |
| 58 | # Dữ kiện hành động do controller xác minh; không lưu phiên, nhận từ mô hình hoặc suy từ capture/phương thức. |
| 62 | # Trạng thái sổ sách không chọn executor; chỉ start_validation chuyên biệt thành công mới chọn công việc expert tạm thời. |
| 88 | # Giới hạn của request đang chạy vẫn còn dù controller đổi mục tiêu. |
| 98 | # Bắt đầu expert có cấu trúc có thể chọn việc Whole-target khác; allowed-tools của Skill không gỡ giới hạn generic. |
| 134 | # Gắn phép thử với ngữ cảnh hành động đã được xác minh; không dùng trạng thái đã lưu làm bằng chứng. |
| 157 | # Kiểm tra định danh, kiểu đầu vào và giới hạn thay đổi rồi dựng các request so sánh cụ thể. |
| 171 | # Dù ngữ cảnh đã xác minh, phép so sánh generic không được thay đổi trường định danh hoặc truyền tải. |
| 183 | # URL trong dữ liệu không cấp quyền đến đích; chỉ marker trơ được hỗ trợ, callback/SSRF cần ngữ cảnh expert. |
| 219 | # Chỉ chấp nhận phép thử còn khớp với proposal, baseline và ngữ cảnh đã xác minh. |
| 259 | # Dựng phần đường dẫn Target từ origin, không nhận đường dẫn do operator hoặc mô hình truyền vào. |
| 269 | # ===== KIỂM TRA CÔNG CỤ VÀ VÒNG ĐỜI HTTP ===== |
| 270 | # Chặn công cụ hoặc thao tác nằm ngoài giới hạn của lần xác minh generic. |
| 293 | # Cập nhật inventory không tạo proof hay quyền thực thi; vẫn giữ cổng mục tiêu, origin, xung đột và artifact của Workflow. |
| 298 | # Các cổng hoàn tất expert và pha kiểm thử vẫn có hiệu lực. |
| 309 | # Thu thập đầu vào không được tạo đường phê duyệt thực thi thứ hai. |
| 376 | # Giữ phép thử đang chạy để kiểm tra lại trước gửi và giải phóng đúng sau khi kết thúc. |
| 395 | # Kết nối đã ghim IP; so hành động logic gốc với baseline/định danh hiện tại thay vì URL số. |
| 427 | # Phạm vi hoặc trạng thái đã đổi thuộc controller hiện tại, không để lời gọi cũ cập nhật. |


### src/tools/http/http_tool.py

Phân vùng chuẩn bị request, capture, gửi có quyền và ghi nhận phản hồi; viết lại các ràng buộc về request thực tế, redirect, EOF và nguồn bằng chứng.

- COMMENT: 49 → 33. Viết lại: 25; bỏ/gộp: 24; mốc bổ sung: 8.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 0237e711f3084bc2bd5e0a6780ea54c83847d22b056efffaf543b674b4899536.
- Hash sau sửa: 346b6212f7e765b7d78dbf585756bca3a458bca747b5ce7aa0ca41c06244ea12.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 56 | # ===== CHUẨN BỊ VÀ KIỂM TRA REQUEST HTTP ===== |
| 134 | # Caller adapter cũ có thể thiếu pha Workflow; Registry vẫn bắt buộc trường trong schema công bố. |
| 184 | # Dựng hành động HTTP và request chính xác sẽ gửi, gồm thay đổi capture và thông tin định danh. |
| 232 | # Dựng HTTPX Request thực tế gồm Host/Content-Length trước phê duyệt; send không ghép thêm mặc định hoặc cookie. |
| 236 | # Cố định BasicAuth trước phê duyệt và bỏ thông tin đăng nhập khỏi URL hiển thị. |
| 246 | # ===== BASELINE VÀ TÍNH HỢP LỆ CỦA CAPTURE ===== |
| 313 | # Kiểm tra lại capture còn khớp trước khi thực thi request đã chuẩn bị. |
| 335 | # Caller chỉ hiển thị có thể nhận header lỗi; báo proposal không hợp lệ mà không dựng request hay đổi trạng thái. |
| 336 | # Registry đã kiểm tra trước phê duyệt nên không đi vào nhánh tương thích này. |
| 347 | # ===== THỰC THI CÓ QUYỀN VÀ GHI NHẬN PHẢN HỒI ===== |
| 371 | # Trạng thái generic khôi phục không được dùng đường HTTP tương thích thiếu policy runtime. |
| 392 | # Capture cần xem lại chỉ làm pending request này; UserControlledRefusal sẽ dừng cả nhóm của Agent. |
| 395 | # Chờ bộ điều phối chưa gửi request, không phải từ chối cuối cùng hoặc kết luận lỗ hổng. |
| 406 | # Kiểm tra từng hop, xin receipt HTTP và chỉ theo redirect còn phù hợp với phạm vi hiện hành. |
| 442 | # Lỗi ở redirect sau không chứng minh thao tác đầu chưa có tác động; không gắn xác nhận không tác động cho lỗi nhiều hop. |
| 512 | # Kiểm tra quyền và giới hạn ngay trước gửi; đọc phản hồi có giới hạn rồi công bố quan sát hợp lệ. |
| 514 | # Cổng HTTP độc lập; phê duyệt chung tại Registry không được gộp hoặc thay thế cổng này. |
| 529 | # Quyền gửi không bao phủ công bố dữ liệu nếu sau await đã đổi phạm vi hoặc chủ thể xử lý. |
| 534 | # Caller độc lập cũ chỉ nhận traffic lịch sử đã che bí mật; trích cookie/ngữ cảnh kiểm tra riêng thế hệ capture. |
| 565 | # Giới hạn generic có thể kích hoạt khi request expert chờ DNS/quyền/lịch chạy; phải kiểm tra lại trước gửi. |
| 568 | # Không có await giữa nhận suất thực thi và bắt đầu gửi. |
| 572 | # Đây là điểm bàn giao transport; mỗi retry/redirect quay lại đây và lần gửi lỗi vẫn tính ngân sách. |
| 581 | # Receipt gắn với request thực đã duyệt, gồm auth/cookie runtime, capture và chủ thể hiện tại. |
| 607 | # HTTPX bỏ qua Content-Encoding không hỗ trợ; chỉ ghi đã giải mã khi bộ decoder thực tế hỗ trợ. |
| 608 | # Việc giải mã vẫn do aiter_bytes() của HTTPX thực hiện. |
| 618 | # Request đã được cấp quyền có cả thay đổi replay/ngữ cảnh; tham số của mô hình không phải bản chụp request thực. |
| 634 | # Mã hóa byte đã giữ trước khi đưa qua JSON để dòng header thoát ký tự không bị hiểu thành Cookie/Authorization thật. |
| 674 | # Công bố đồng bộ để không có tác vụ sống quá rollback/hủy; lời gọi đã thu hồi hoặc lỗi thời không công bố. |
| 689 | # Tên header cung cấp ngữ cảnh nhận diện bí mật; body không đi qua bộ bảo vệ xuất header/request này. |
| 713 | # Đặt định danh và cờ capture trước body để bản thu gọn giữ liên kết; dùng cờ producer vì bản che bí mật có thể bị cắt riêng. |
| 746 | # ID quan sát và metadata producer không phải traffic để quét che lại. |
| 781 | # Ghi nhận dữ kiện bao phủ pha từ request và phản hồi đã quan sát, không lấy từ lời khẳng định của LLM. |
| 826 | # Chỉ hình dạng request ổn định và nội dung phản hồi tạo dấu mốc; ID, giá trị query, thời gian và lý do mới không tạo dữ kiện mới. |


### src/tools/http/private_host.py

Bổ sung các mốc nhận diện địa chỉ nội bộ và phê duyệt theo origin chính xác.

- COMMENT: 0 → 4. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 4.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: acdd96a78d42a48abaa6ff151e1817be5ff6f95db75f767ebc0323dc5774777b.
- Hash sau sửa: 9f72fad03eeca98d732eaa1e031a6cc8783366f1e7d61d7ea841ff470e4b353a.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 40 | # Chỉ coi là Target đã khai báo khi trùng scheme, host và cổng hiệu lực. |
| 66 | # Xin quyền truy cập host nội bộ; chỉ origin Target chính xác được dùng cache phiên và tự duyệt theo YOLO. |
| 148 | # Kiểm tra hostname, IP và kết quả DNS để nhận diện loopback, mạng riêng, link-local hoặc metadata. |
| 350 | # Nhận diện IPv4 nhúng trong IPv6 để áp dụng cùng quy tắc địa chỉ nội bộ. |


### src/permission/network/transport.py

Làm rõ ghim DNS, receipt/reservation và thời điểm ghi nhận phản hồi đầy đủ; phạm vi TCP tách khỏi quyền HTTP.

- COMMENT: 8 → 8. Viết lại: 5; bỏ/gộp: 3; mốc bổ sung: 3.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: a321bcc0fb028c92f02f9cd01bf7f13ca0cb442c46aa52392b53b0f502a0234d.
- Hash sau sửa: c06b8b19f940fa5e95dfffe744edd5b9d720a2433779b2b11b8aaac10c427ce5.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 35 | # Kiểm tra đích theo policy và ghim một IP đã kiểm tra để giảm thay đổi DNS giữa xét quyền và kết nối. |
| 54 | # Kết nối tới IP đã kiểm tra nhưng giữ Host và danh tính chứng chỉ/SNI của hostname gốc. |
| 61 | # Khi có policy, kiểm tra receipt, giữ suất thực thi và thu quan sát trước khi giải phóng kết nối. |
| 171 | # HTTPX đóng aiter_raw trước khi decoder/chunker kết thúc; chỉ chụp đầy đủ khi iterator giải mã đã báo EOF. |
| 172 | # Đóng sớm từ bên ngoài vẫn chụp ngay với complete=False. |
| 220 | # Giữ ngân sách và kiểm tra phạm vi TCP trước khi mở kết nối socket. |
| 228 | # Adapter ghim host hiện tại; cổng thêm cần phạm vi TCP cho đúng IP, độc lập với phê duyệt thực thi. |
| 241 | # Dùng ngân sách origin đang hoạt động; không tạo quyền HTTP cho cổng bổ sung. |


### src/coverage/store.py

Tổ chức dữ liệu Coverage, đồng bộ kết quả xác minh và ghi kho; làm rõ đơn vị đếm, khử trùng lặp và bất biến dữ liệu đã quản lý.

- COMMENT: 17 → 16. Viết lại: 8; bỏ/gộp: 9; mốc bổ sung: 8.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 2c218582bf6855c87b6ef3bbd59d6e7436322b8c2cf999bf74b4d8371025c2b9.
- Hash sau sửa: 8d665f03dd3035aa4ea5e0e49edce88c13516873f1a4aa5a766c217846f3abf0.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 34 | # ===== DỮ LIỆU BAO PHỦ VÀ KHÔI PHỤC KHO ===== |
| 35 | # Ghi endpoint, tham số, lớp kiểm thử và ngữ cảnh dùng để phân biệt các phép kiểm tra. |
| 48 | # Fingerprint chỉ là bí danh khử trùng lặp, không phải request hoặc dữ liệu nguồn. |
| 202 | # ===== GHI NHẬN VÀ ĐỒNG BỘ KẾT QUẢ ===== |
| 243 | # Tổ hợp do ValidationResult quản lý chỉ được cập nhật bằng lần xác minh có định danh ổn định mới. |
| 272 | # Đồng bộ Coverage từ kết quả xác minh có cấu trúc, giữ định danh và tránh đếm trùng. |
| 282 | # Bản resume thiếu dữ liệu không được hạ cấp ngữ cảnh chuẩn đã liên kết; xung đột tạo biến thể riêng. |
| 307 | # Gộp các fingerprint kết quả cũ đã biết của cùng Candidate thành một phép kiểm tra logic. |
| 321 | # Nhận quan sát legacy/thủ công khớp làm kết quả có cấu trúc để không đếm hai đường lưu hai lần. |
| 354 | # Hoàn lại phần chiếu Coverage khi giao dịch kết quả xác minh không được cam kết. |
| 380 | # ===== TRA CỨU VÀ TỔNG HỢP BAO PHỦ ===== |
| 433 | # So các tổ hợp caller cung cấp với kho hiện có; không tự khám phá toàn bộ bề mặt Target. |
| 474 | # Giữ hàng legacy trên đĩa và trong danh sách, nhưng chỉ đếm một lần quan sát đã biết trùng hàng có ngữ cảnh. |
| 499 | # ===== LƯU BỀN VÀ GIỚI HẠN KÍCH THƯỚC KHO ===== |
| 513 | # Tác vụ lưu lỗi hoặc bị hủy có thể còn tham chiếu; không lặp đồng bộ trên tác vụ đã kết thúc. |
| 546 | # eager_task_factory có thể chạy xong coroutine ngay trong create_task(); không giữ tác vụ đã xong làm flush() lặp vô hạn. |


### src/tools/workflow/coverage.py

Làm rõ API tra cứu Coverage, hạn chế mark khi có policy và tín hiệu phân trang đầy đủ.

- COMMENT: 2 → 6. Viết lại: 1; bỏ/gộp: 1; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 0cdb2216c36987c216237f0713c69a52d14eda4405fc82c72ef1569561a43f9c.
- Hash sau sửa: ffa002bfc2f0b2d97b70c856b85d05a9a5871a80e3643be2de118e35a034ca94.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 158 | # ===== ĐIỀU PHỐI CÁC THAO TÁC COVERAGE ===== |
| 159 | # Chọn thao tác; khi có policy runtime, mô hình không được tự mark đã kiểm thử mà phải qua Workflow xác minh. |
| 323 | # Trả những tổ hợp trong danh sách yêu cầu chưa có Coverage phù hợp. |
| 428 | # ===== NGỮ CẢNH TRA CỨU VÀ PHÂN TRANG ===== |
| 459 | # Giới hạn trang kết quả nhưng giữ tổng số, cursor và thông tin đầy đủ hay bị lược. |
| 548 | # Lặp tín hiệu đầy đủ ở cuối để bản thu gọn theo cửa sổ vẫn biết dữ liệu đã bị lược. |


### src/findings/store.py

Tổ chức dữ liệu Finding, giao dịch lưu báo cáo và định dạng/đọc lại; bảo toàn báo cáo chuẩn, tác động quan sát/tiềm năng và cam kết khi hủy.

- COMMENT: 20 → 19. Viết lại: 12; bỏ/gộp: 8; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 51e2e5d050f8a4c6528022daa2b406fef8885a0682890c8243a719724e680ec1.
- Hash sau sửa: fb7eebd05779863aeeac3165ab7fff2af027b57f1f9e8ca6643f677ae360f384.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 32 | # Hỗ trợ báo cáo cũ trước khi tách tác động quan sát được và tác động tiềm năng. |
| 41 | # Các Store cùng tiến trình/event loop dùng chung khóa cho toàn giao dịch thay đổi; không phải CAS giữa các tiến trình. |
| 50 | # ===== DỮ LIỆU FINDING VÀ KHO BÁO CÁO ===== |
| 51 | # Giữ kết luận, tác động quan sát/tiềm năng, tham chiếu bằng chứng và nguồn phân loại. |
| 108 | # Caller nhúng có thể chọn thư mục; runtime truyền project_dir riêng để giải quyết bằng chứng không phụ thuộc nơi lưu báo cáo. |
| 135 | # Xuất tổng hợp từ báo cáo đã lưu; không lấy đề xuất chưa cam kết làm nguồn. |
| 253 | # Đã cam kết: nội dung file mới đang hiển thị là dữ liệu có thẩm quyền. |
| 265 | # Thông báo sau cam kết là bước cố gắng thực hiện; lỗi không rollback file, khôi phục luôn đọc dữ liệu đã lưu. |
| 276 | # ===== LƯU BÁO CÁO KHÔNG GHI ĐÈ VÀ ĐỌC BẢN CHUẨN ===== |
| 277 | # Yêu cầu Candidate và bằng chứng, ghi báo cáo an toàn rồi đồng bộ caller từ dữ liệu đã lưu. |
| 313 | # Giữ khóa đến khi worker ghi xong; caller bị hủy không công bố snapshot đề nghị thử lại. |
| 328 | # Một worker ghi hoặc dùng lại báo cáo rồi đọc bản chuẩn; chỉ snapshot tách biệt trả về controller. |
| 329 | # Không đưa Finding của caller hoặc bước hoàn tất Workflow vào worker này. |
| 338 | # Ưu tiên báo cáo chuẩn; báo cáo legacy chỉ hỗ trợ resume không trùng lặp, không ghi mới tại đó. |
| 383 | # Đối tượng file đã nhận quyền quản lý descriptor. |
| 387 | # Đã giữ riêng tên file trước khi ghi; lỗi ghi hoặc đóng phải dọn báo cáo chưa hoàn chỉnh. |
| 429 | # ===== BIỂU DIỄN VÀ ĐỌC LẠI BÁO CÁO ===== |
| 430 | # Dựng Markdown, trình bày riêng tác động đã quan sát và tác động tiềm năng. |
| 661 | # Nguồn phân loại lịch sử chưa rõ thì giữ chưa rõ; không suy đoán taxonomy. |


### src/intelligence/store.py

Phân vùng schema/nguồn tri thức, giao dịch lưu, truy hồi và trích xuất theo rule; làm rõ giới hạn học và dữ liệu tham khảo không cấp quyền.

- COMMENT: 35 → 37. Viết lại: 26; bỏ/gộp: 9; mốc bổ sung: 11.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 8fd076c290a2c5b1dd80cca5ca66bf1711bd2caae5c53e35d41ff0e3253b2ba6.
- Hash sau sửa: 89ac5057ad0b7139fde30ac3ea5c7aeee4f9883e1472b81e41e02c39d5a73b24.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 74 | # ===== CẤU TRÚC VÀ NGUỒN TRI THỨC ===== |
| 75 | # Lưu kinh nghiệm cùng nguồn, điều kiện áp dụng và độ tin cậy; confidence không chứng minh tính đúng. |
| 92 | # Metadata thiếu giữ trạng thái chưa rõ, kể cả dữ liệu legacy có confidence cao. |
| 261 | # Các mục này được viết trực tiếp trong mã nguồn, không suy ra từ văn bản phiên. |
| 300 | # Quyết định bản ghi có đủ điều kiện đưa tự động vào ngữ cảnh hay chỉ dùng tra cứu lịch sử. |
| 310 | # Văn bản mô hình không có liên kết bằng chứng gốc; cùng origin hoặc confidence cao không biến nó thành hướng dẫn tái sử dụng. |
| 311 | # Vẫn giữ bản ghi để tra cứu lịch sử rõ ràng, không viết lại nội dung đã lưu. |
| 378 | # Đọc ngược đến đầu đối tượng cuối để xác định ranh giới bản ghi. |
| 387 | # File chỉ chứa khoảng trắng. |
| 422 | # ===== LƯU, TRUY HỒI VÀ TÍCH LŨY TRI THỨC ===== |
| 499 | # Lọc theo điều kiện sử dụng, chấm điểm và xếp hạng scenario liên quan; caller có thể lọc tiếp. |
| 565 | # Mọi writer hợp tác phải tuần tự hóa toàn chuỗi đọc, suy ra dữ liệu mới, ghi và vô hiệu cache. |
| 582 | # Snapshot đã được nhận thì cam kết phải kết thúc dù bị hủy hoặc đổi Target; run_sync chờ worker trước khi trả. |
| 587 | # Vô hiệu cache cả khi ghi dở hoặc fsync/đọc lại thất bại. |
| 594 | # Không viết lại đuôi chưa hoàn chỉnh với danh nghĩa sửa dữ liệu. |
| 605 | # Cắt giảm là chính sách giữ dữ liệu, không sửa bản ghi hỏng ở giữa. |
| 622 | # Thay thế nguyên tử trên POSIX. |
| 691 | # Chỉ tạo coroutine khi caller lên lịch xử lý snapshot đã chụp. |
| 697 | # Trích xuất từ từng nguồn trong snapshot, khử trùng lặp rồi lưu tập kinh nghiệm có giới hạn. |
| 719 | # ===== BIỂU DIỄN TRI THỨC VÀ TRÍCH XUẤT THEO QUY TẮC ===== |
| 721 | # Bỏ wrapper cũ trên bản xem; không đổi byte của bản ghi đã lưu. |
| 742 | # Định dạng tối đa năm kết quả đủ điều kiện thành dữ liệu tham khảo, không phải chỉ thị hay proof. |
| 770 | # Không đưa danh sách hành động legacy vào ngữ cảnh tự động. |
| 814 | # Dùng nhóm Markdown, rule và regex để nhận diện kinh nghiệm; không gọi LLM để trích xuất. |
| 820 | # Tiêu đề chỉ nhóm nội dung, không xác lập sự thật hoặc vai người phát biểu. |
| 843 | # Yêu cầu operator xác lập ý định của phiên, không phải kinh nghiệm kỹ thuật bền vững. |
| 873 | # Lấy luân phiên giữa nhóm, ưu tiên nội dung có giá trị thông tin hơn trong từng nhóm. |
| 942 | # Trích dẫn và khối code không phải lời nói trực tiếp xác lập sở thích của người viết. |
| 1019 | # Lỗi parser/DB có thể là bằng chứng dương tính; chỉ ngôn ngữ thất bại rõ ràng mới ưu tiên xếp thất bại. |
| 1133 | # JSONL phân bản ghi bằng LF vật lý; ký tự phân tách Unicode trong chuỗi JSON không chia bản ghi. |
| 1226 | # ===== CHẤM ĐIỂM VÀ KHỬ TRÙNG LẶP ===== |
| 1227 | # Tính mức khớp của truy vấn với metadata/nội dung scenario; điểm không thay thế kiểm tra nguồn. |
| 1240 | # Dùng tập đoạn từ cho quy tắc biên tương đương regex, tránh quét lại từng cặp token/trường làm nghẽn event loop. |
| 1335 | # Cache định danh trên bản xem trong bộ nhớ; chụp collection theo giá trị để nhận ra chỉnh sửa qua API. |
| 1347 | # Bản sao đã sửa nội dung hoặc metadata phải nhận định danh mới. |
| 1374 | # Khác điều kiện hoặc phạm vi áp dụng phải giữ thành mục riêng, không loại để đa dạng hóa. |
| 1385 | # Chỉ gộp khác biệt trình bày/từ mạo từ; thay điều kiện, method, status, path hoặc thuật ngữ kỹ thuật giữ riêng. |


### src/memory/store.py

Đặt mốc cho bộ nhớ curated, ghi an toàn và truy hồi; không lưu ủy quyền riêng của phiên thành sở thích bền vững.

- COMMENT: 0 → 7. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: ea883fdef51595aa36eec7251af7a91acbbef20648af081409aa3b5451605fd3.
- Hash sau sửa: 0a923b244fe6035d9a2c8f09574d48cc2072345da2787517505d53188f96745f.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 46 | # ===== DỮ LIỆU VÀ KHO BỘ NHỚ LÂU DÀI ===== |
| 47 | # Giữ nội dung ghi nhớ, loại, phạm vi project/user và file nguồn. |
| 93 | # Xử lý bí mật, loại phát biểu cấp quyền riêng của phiên rồi ghi mục nhớ và cập nhật chỉ mục. |
| 244 | # ===== TRUY HỒI VÀ QUẢN LÝ MỤC NHỚ ===== |
| 245 | # Xếp hạng mục nhớ theo từ khóa và độ mới; nội dung nhớ không cấp quyền cho Target hay hành động. |
| 371 | # Ghi qua file tạm rồi thay thế để tránh để lại mục nhớ ghi dở. |
| 476 | # Dựng nội dung gọi nhớ có giới hạn để Agent đưa vào ngữ cảnh dưới dạng dữ liệu tham khảo. |


### src/target/target.py

Giữ file ngắn với mốc Target và revision, không diễn giải accessor đơn giản.

- COMMENT: 0 → 2. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 2.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 2532373b4ff81efa46185916b2d0276cdcc57022e2f9365614c163950ecfe6c3.
- Hash sau sửa: 9952a49f0ae6f36cd11536b2713600f9550eeaf992b949e5acea70b89048676a.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 13 | # Lưu URL gốc và tên Target của phiên; phạm vi và quyền do các thành phần khác quản lý. |
| 38 | # Tăng revision khi URL đổi để các ngữ cảnh đã chụp nhận biết Target không còn như trước. |


### src/engagement/state.py

Phân biệt tập origin HTTP với phạm vi TCP và quyền thực thi; chú thích cập nhật revision cùng cổng phạm vi.

- COMMENT: 0 → 4. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 4.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: bf313643f5a6f22573b5ded4fcf79f97cd5ff62018a885923eed301f6576a46c.
- Hash sau sửa: d7687ba223155d1e63ca16a36a0d05d454dab8c759d56b38b07356f9e724b7df.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 57 | # Ghi địa chỉ IP và các cổng TCP được khai báo, độc lập với origin HTTP. |
| 64 | # Quản lý phạm vi phiên và phiên bản thay đổi; nằm trong phạm vi chưa đồng nghĩa được phép thực thi. |
| 94 | # Đặt lại phạm vi theo origin mới và loại phạm vi TCP cũ khi trạng thái thay đổi. |
| 157 | # Chuẩn hóa URL thành origin rồi từ chối nếu origin không thuộc phạm vi HTTP hiện tại. |


### src/browser/selection.py

Làm rõ snapshot capture một lượt và kiểm tra mất hiệu lực, giữ định danh chính xác mà không lộ bí mật.

- COMMENT: 4 → 6. Viết lại: 2; bỏ/gộp: 2; mốc bổ sung: 4.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 7a6b392533c636479995c69265d404999c1ed3cd99320b983d7658eebe5e27da.
- Hash sau sửa: 0f4a1f5ad7a94f4560d80fe6d80c645857fbd7e26d87d81fbb92abe6a8d0ab6d.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 63 | # Giữ metadata và chữ ký request đã chọn, tách ID truy hồi khỏi nội dung hiển thị. |
| 74 | # Giữ đúng ID để công cụ truy hồi; không đưa ID chứa bí mật hoặc quá dài vào ngữ cảnh. |
| 75 | # ID hash là tham chiếu hợp lệ; bộ che hex cho bằng chứng không được làm hỏng ID truy hồi. |
| 89 | # Chỉ lấy capture Burp còn đọc được của origin Target theo phạm vi và policy hiện hành. |
| 112 | # Snapshot lựa chọn cho một lượt; việc chọn capture không phê duyệt gửi lại request. |
| 132 | # Từ chối lựa chọn nếu Target, phạm vi, quyền, request hoặc baseline đã thay đổi. |


### src/browser/store.py

Tổ chức cấu trúc capture, nhập/tra cứu và dữ liệu Burp; bảo toàn tính đầy đủ baseline và giới hạn bộ nhớ.

- COMMENT: 7 → 11. Viết lại: 4; bỏ/gộp: 3; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: a3642f3651237dabb24816c0cad07c7a6c10c37f018ec525c15e5a6c656b3ea5.
- Hash sau sửa: 1c8d762bd4417ab9c4b1067ca842fcdb0b5e58a4d07e0005db307b1c55ad1973.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 23 | # ===== DỮ LIỆU CAPTURE VÀ METADATA BURP ===== |
| 177 | # ===== NHẬP VÀ TRA CỨU CAPTURE CÓ GIỚI HẠN ===== |
| 196 | # Chuẩn hóa dữ liệu nhập, giới hạn body và cập nhật đúng biến thể request; không tự coi capture là proof. |
| 268 | # Sự kiện phản hồi trình duyệt có thể thiếu trường request; chỉ bổ sung trường phù hợp từ bản ghi cũ. |
| 272 | # Cập nhật không có byte thô không thể biến baseline từng quá lớn thành request đầy đủ để replay. |
| 278 | # ID bên ngoài chỉ chọn biến thể; liên kết baseline thuộc bản ghi đích và được giữ khi cập nhật. |
| 302 | # Thế hệ runtime và nonce mỗi lần nhập ngăn hồi sinh tham chiếu sau restart/xóa/loại khỏi kho; hash phát hiện nội dung đổi. |
| 313 | # Chỉ giải quyết baseline_ref còn khớp với thế hệ và chữ ký của request đang giữ. |
| 432 | # ===== TASK, ISSUE VÀ CHỈ MỤC ENDPOINT ===== |
| 468 | # Nhập issue Burp cùng nguồn; issue ngoài chưa phải Finding KAgent đã xác minh. |
| 672 | # Loại request cũ nhất khi vượt giới hạn số bản ghi trong bộ nhớ. |


### src/tools/common/browser_capture.py

Bố trí mốc nhóm công cụ đọc capture, nhập quan sát và thao tác xóa có quyền; không chú thích các schema chuỗi.

- COMMENT: 0 → 6. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 6.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 8c5405f99dbe1cb6fae58c22218ba7ac093313963b5fa7234fb213a6a4eba017.
- Hash sau sửa: d0b1eb1a127a1b0008d7c8ee09ee94affdd80d07d468f4a6c3ba1b02d23d06c4.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 41 | # ===== KẾT NỐI KHO CAPTURE VỚI POLICY ===== |
| 46 | # Tạo bản công cụ gắn kho theo policy để giới hạn truy cập trong lần thực thi. |
| 74 | # ===== TRA CỨU CAPTURE VÀ SNAPSHOT ===== |
| 230 | # Kiểm tra baseline được yêu cầu, trả trích đoạn; chỉ bridge runtime tin cậy mới nhập thành Observation. |
| 297 | # ===== XÓA CÓ QUYỀN VÀ TRA CỨU BURP ===== |
| 390 | # Đăng ký các công cụ capture; việc kiểm tra quyền thực thi vẫn đi qua Registry và policy. |


### src/cli/runtime.py

Phân vùng điểm lắp ghép runtime theo thứ tự hiện có: flags, provider, Skill, store, Registry, Agent và vòng đời ứng dụng; giữ ràng buộc config và reload.

- COMMENT: 15 → 23. Viết lại: 8; bỏ/gộp: 7; mốc bổ sung: 15.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 2b67e27543bbe80379f569ea56ed1e4b78c7f14b79d0bb4a3501b7e52178be53.
- Hash sau sửa: 771bea38a435ab3f8601baab124558e0875c645c9ae4ffedcf2503d1a52b7fe3.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 240 | # ===== TÙY CHỌN KHỞI ĐỘNG VÀ VÒNG ĐỜI TÀI NGUYÊN ===== |
| 289 | # Đọc và kiểm tra tham số CLI trước khi lắp ghép runtime. |
| 434 | # Áp dụng grant HTTP do operator khai báo ở lần khởi động; không suy từ Target hoặc dữ liệu nhớ. |
| 520 | # ===== LẮP GHÉP VÀ CHẠY RUNTIME ===== |
| 578 | # Nạp cấu hình rồi chọn provider thực; tách trạng thái Official, Custom và Manual. |
| 679 | # Nạp và kiểm tra danh mục Skill dùng chung cho Planner, công cụ và Agent. |
| 716 | # Tạo các kho của phiên và kết nối policy; dữ liệu khôi phục không tự tạo quyền. |
| 778 | # Đăng ký công cụ và nối cùng Target, phạm vi, Workflow cùng các store. |
| 898 | # Nếu bind server thay thế thất bại, xóa tham chiếu server đã đóng để lần kết nối sau còn hoạt động. |
| 993 | # Truyền các thành phần đã lắp ghép vào Agent Core. |
| 1039 | # Khôi phục phiên trước, sau đó áp dụng Target và grant được khai báo cho lần chạy này. |
| 1068 | # Chọn đường chạy headless hoặc giao diện tương tác theo tùy chọn khởi động. |
| 1072 | # Giới hạn do controller đặt dùng policy hiện tại; công cụ không thể khôi phục quyền qua tham số hoặc prompt. |
| 1097 | # Giữ định danh Registry mà các thành phần đang dùng; công bố toàn bộ map và dựng prompt trong bước không await. |
| 1185 | # Giữ khóa toàn giao dịch cấu hình; chỉ cập nhật bản đang dùng sau khi ghi thành công. |
| 1252 | # Chuyển provider qua giao dịch dùng chung rồi công bố trạng thái runtime khi đã cam kết. |
| 1268 | # Adapter giữ config_mutation_lock từ snapshot đến callback; application đồng bộ toàn bộ trạng thái runtime. |
| 1308 | # Truyền callback và trạng thái runtime cho giao diện; vòng lặp Agent vẫn ở Agent Core. |
| 1482 | # Bỏ sự kiện mở/đọc do chính thao tác nạp Skill để mỗi reload không tự tạo thêm reload. |
| 1507 | # ===== CẤU HÌNH NGƯỠNG VÀ HIỂN THỊ CLI ===== |
| 1518 | # Giữ sentinel giá trị mặc định và ghi đè thủ công; lấy dung lượng từ backend/client thực, không từ tên hiển thị. |
| 1526 | # Lấy 75% dung lượng đầu vào sau dự phòng đầu ra và an toàn; ngưỡng chủ động mặc định tối đa 32K. |
| 1547 | # Dữ liệu chẩn đoán controller chuyển qua nơi nhận có cấu trúc, không in trực tiếp. |


### src/llm/core/client.py

Thay tiêu đề trang trí bằng mốc giao diện client, streaming và kiểm tra kết nối; giữ hợp đồng provider.

- COMMENT: 3 → 4. Viết lại: 1; bỏ/gộp: 2; mốc bổ sung: 3.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 4edd63ef0e902183aff076683fc666520337aabf70e5add60a59effe5b6a09d6.
- Hash sau sửa: a70b2ebaa9b15d763b8e7a0620b4cbab8eabcb4fe760317a9ee88b98a2610e08.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 11 | # Giao diện chung của client LLM; từng provider đảm nhận mã hóa và truyền request. |
| 14 | # Trả khả năng suy luận nếu đã biết; None giữ trạng thái chưa xác định thay vì suy đoán hỗ trợ. |
| 38 | # Giao diện tùy chọn nhận phản hồi từng phần; Agent vẫn xử lý kết quả cuối theo cùng hợp đồng. |
| 51 | # ===== GIAO DIỆN KIỂM TRA KẾT NỐI ===== |


### src/llm/core/types.py

Gộp tiêu đề trang trí, diễn đạt rõ thông điệp và metadata nội bộ; giữ ranh giới trạng thái phát lại provider, dữ liệu lưu phiên và quyền.

- COMMENT: 34 → 17. Viết lại: 14; bỏ/gộp: 20; mốc bổ sung: 3.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: e2112b6d100e128078aced16b4f0d1f9ad2f51a5b0897689dff185a7a0b0e8c1.
- Hash sau sửa: 50615e16cf81c74383f8c7c314116e4e87e1bf92153f57bfcbf0b1c47c758472.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 23 | # ===== DỮ LIỆU PROVIDER VÀ THÔNG ĐIỆP ===== |
| 42 | # Thông điệp hội thoại gồm nội dung hiển thị và metadata runtime/provider có quy tắc lưu riêng. |
| 47 | # Trạng thái provider tách khỏi câu trả lời hiển thị; DeepSeek cần phát lại khi tiếp tục lượt có công cụ. |
| 52 | # Trạng thái công cụ nội bộ; adapter chỉ tuần tự hóa các trường đã quy định. |
| 58 | # Tham chiếu tiết kiệm token do controller quản lý; không phải bằng chứng hoặc phê duyệt. |
| 61 | # Nguồn kích hoạt chỉ để lưu lịch sử; không khôi phục hợp đồng Skill hiện hành từ trường này. |
| 63 | # Giới hạn đã lưu vẫn tồn tại qua Compaction; trường này không cấp thêm quyền. |
| 65 | # Nguồn nội dung HTTP để lưu lịch sử; không cấp quyền thực thi hoặc chấp nhận bằng chứng. |
| 66 | # Chỉ Agent gán khi nhận dữ liệu hợp lệ; dữ liệu phiên riêng bảo toàn trường này. |
| 68 | # Liên kết kiểm tra độ mới chỉ dùng runtime, không lưu vào phiên. |
| 70 | # Nguồn provider/model ngăn dùng nhầm trạng thái nội bộ giữa các adapter. |
| 73 | # Giữ thứ tự Gemini parts để phát lại chính xác; phần suy luận có chữ ký không được đưa vào artifact hiển thị. |
| 76 | # ===== SCHEMA CÔNG CỤ VÀ YÊU CẦU, PHẢN HỒI LLM ===== |
| 96 | # None giữ mặc định provider; giá trị khác là lựa chọn bật/tắt suy luận khi provider hỗ trợ. |
| 98 | # Mức suy luận dùng chung cho request hoặc cả lượt; adapter kiểm tra lại hỗ trợ model trước khi mã hóa. |
| 102 | # Từ chối cấu hình mâu thuẫn giữa mức suy luận và lựa chọn bật/tắt. |
| 124 | # Đọc arguments JSON của Tool Call và chỉ chấp nhận đối tượng có cặp khóa, giá trị. |


### src/redaction/redact.py

Phân vùng xử lý cấu trúc, mẫu nhận diện bí mật và API che dữ liệu; gộp nhãn hiển nhiên, giữ điều kiện biên tránh che nhầm.

- COMMENT: 29 → 19. Viết lại: 14; bỏ/gộp: 15; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: c113a8c385906debec44d5701397a2510022405f05a30e184bf6022dce73cdd1.
- Hash sau sửa: 55fb32185e32e68c7693d90e2978111fc6809de4d2eb3ad9fad612f1aee469bb.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 150 | # ===== XỬ LÝ BÍ MẬT THEO CẤU TRÚC REQUEST ===== |
| 156 | # Dòng request/query không phải body; bỏ media type phản hồi bị truyền nhầm nhưng vẫn nhận diện JSON và trường bí mật. |
| 182 | # Xử lý payload có cấu trúc trước rồi mới áp dụng mẫu văn bản để hạn chế che nhầm. |
| 186 | # Đọc cấu trúc phần bao trước khi quét; regex header không được nuốt dấu JSON hoặc xuống dòng đã escape. |
| 241 | # ===== MẪU NHẬN DIỆN BÍ MẬT ===== |
| 246 | # Neo Authorization vào đầu dòng header để không che nhầm câu mô tả quyền truy cập. |
| 250 | # Hash mật khẩu vẫn là thông tin đăng nhập dù không có tên trường. |
| 254 | # Chỉ coi hex là hash mật khẩu khi ngữ cảnh gần đó xác định ý nghĩa này. |
| 261 | # Nhóm khóa truy cập dịch vụ đám mây và token API. |
| 279 | # Che mật khẩu trong thông tin đăng nhập của URL. |
| 289 | # Nhận diện giá trị mật khẩu JSON ngắn khi có tên trường. |
| 300 | # Nhận diện mật khẩu trong query string. |
| 307 | # Nhận diện response của HTTP Digest. |
| 312 | # Dùng mẫu entropy tổng quát cho các giá trị còn lại. |
| 325 | # Nhận diện cookie và header khóa API. |
| 395 | # Giá trị bí mật bị cắt hoặc sai cú pháp không có vị trí kết thúc đáng tin để giữ phần còn lại. |
| 409 | # ===== CHE DỮ LIỆU VÀ BẢO VỆ NỘI DUNG XUẤT ===== |
| 412 | # Che các bí mật nhận diện được, giữ marker kiểm thử và giá trị đã che theo quy tắc hiện có. |
| 468 | # Lấy bí mật từ header có ngữ cảnh rồi che các lần xuất hiện của chúng trong nội dung xuất. |


### src/agent/ownership.py

Chú thích quyền sở hữu vòng đời lượt chạy, kiểm tra sau await và chờ hủy; không nhầm ownership với quyền công cụ.

- COMMENT: 1 → 6. Viết lại: 1; bỏ/gộp: 0; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: b47f257bee2c5151251f03d6a169eece2ea99ae226321a6d6b6c7cba76502bb7.
- Hash sau sửa: 720dcbd313796e7c8ad43b852daf6369bdad825ee6abd3fbad08b052c6b00c97.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 14 | # Giữ liên kết lượt chạy với Agent, Workflow và thế hệ trạng thái; đây không phải quyền thực thi. |
| 59 | # Chờ tác vụ con kết thúc dù có hủy lặp lại, rồi bảo toàn tín hiệu hủy mới của caller. |
| 77 | # Vô hiệu lượt cũ dưới khóa vòng đời và yêu cầu dừng tác vụ còn chạy. |
| 85 | # Callback đang sở hữu lượt không được chờ chính tác vụ cha của nó khi reset. |
| 94 | # Chỉ cho lượt còn hiệu lực cam kết checkpoint của kho phiên đang sở hữu. |
| 126 | # Kiểm tra lượt trước/sau await và chờ dọn tác vụ khi lượt bị thay thế hoặc hủy. |


### src/workflow/ownership.py

Đặt mốc snapshot chủ thể Workflow và hàng rào cập nhật khi trạng thái đã đổi.

- COMMENT: 0 → 3. Viết lại: 0; bỏ/gộp: 0; mốc bổ sung: 3.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: f552a67199ddb7e6f238a1b9c8cdab7ec40cf89687ed9ebfd2f0ebece038883e.
- Hash sau sửa: 78f41604adaa7afdc19234db7e3ed3d18f2ef4e2b27b546a3fb30038fe88015e.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 16 | # Chụp liên kết công cụ, Workflow, mục tiêu, Target, phạm vi, policy và phiên của một lời gọi. |
| 47 | # Chỉ cho lời gọi cập nhật khi các liên kết và phiên bản vẫn còn khớp; kiểm tra này không cấp quyền. |
| 67 | # Gắn snapshot chủ thể vào ngữ cảnh lời gọi rồi phục hồi ngữ cảnh cũ khi kết thúc. |


### src/workflow/planning/goals.py

Chuyển mô tả cũ về đúng trước hàm, làm rõ trích xuất mục tiêu bằng nhãn/taxonomy và thứ tự yêu cầu.

- COMMENT: 7 → 5. Viết lại: 2; bỏ/gộp: 4; mốc bổ sung: 2.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 9e5f09b4fbb69789bf954b91f2c78661ae30a1a1f320aa1a41a5c43b22f2b935.
- Hash sau sửa: 4fa19f9b0acfdc12b4daf5e7a8e57b9143ea529b7e6e913f4aad1f82d57120d3.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 71 | # Lưu lớp kiểm thử người dùng yêu cầu, tiến độ, Candidate liên kết và dữ liệu rà soát không có Candidate. |
| 149 | # Trích lớp lỗ hổng được yêu cầu kiểm thử từ taxonomy/nhãn đã đăng ký, xét ngữ cảnh hành động và phủ định. |
| 195 | # Nhãn có cấu trúc vẫn dùng được khi thiếu động từ hành động; gộp với nhắc đến trong văn bản theo vị trí gốc. |
| 200 | # Khớp dài nhất từ trái sang phải để alias ngắn không tạo thêm lớp nằm trong nhãn dài. |


### src/workflow/evidence/recovery.py

Giữ file gọn, phân biệt ngân sách sửa bằng chứng với số bước Agent và bảo toàn giới hạn qua resume.

- COMMENT: 6 → 7. Viết lại: 5; bỏ/gộp: 1; mốc bổ sung: 2.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: b8f7a3040334439136d7df713569db2b4f22408cb317c1cf40a1dc1fb2487083.
- Hash sau sửa: f5e52a50f31f04cd9cdb308c271d5549ec7294bea9e0215c74439af0632569d1.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 11 | # Mỗi lần sửa có thể cần các bước ghi proof, đăng ký và nộp kết quả riêng. |
| 12 | # Chỉ giới hạn sửa bằng chứng cuối lượt; không đổi xác minh thông thường hoặc max_steps. |
| 16 | # Khôi phục bộ đếm sửa bằng chứng với kiểm tra chặt để không làm mới hạn mức từ dữ liệu hỏng. |
| 32 | # Metadata phụ hỏng không được tạo lượt thử nộp kết quả mới. |
| 37 | # Chỉ dùng bộ đếm còn khớp với Candidate và attempt hiện hành. |
| 52 | # Resume cần quyền và quan sát mới, nhưng gián đoạn không cấp lại ngân sách nộp kết quả. |
| 53 | # Yêu cầu retest rõ ràng có mục tiêu hoặc liên kết Candidate khác. |


### src/workflow/evidence/publication.py

Đặt mốc công bố proof bất biến, không ghi đè; bảo toàn kiểm tra namespace và chỉ dọn inode của chính thao tác.

- COMMENT: 4 → 4. Viết lại: 2; bỏ/gộp: 2; mốc bổ sung: 2.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: e0d4fbc1c4067b020bb47e8a6a4f11861ce9e75b1dc8adbc32dacc31a85a940f.
- Hash sau sửa: 5d21b0f48ef06a5ecda7f6e6a3f8241a64dc8eade53c07908dafb09052ed8c14.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 19 | # Công bố nguyên tử mà không ghi đè; không có primitive hỗ trợ thì từ chối thao tác. |
| 39 | # Chỉ thư mục đích riêng cần descriptor đọc để fsync; thư mục cha chỉ cần quyền đi qua, không cần liệt kê. |
| 57 | # Ghi đủ snapshot, đặt quyền chỉ đọc và fsync trước khi công bố; kiểm tra lại namespace và quyền cam kết. |
| 88 | # Chỉ xóa inode do lần gọi này tạo, kể cả khi lỗi/hủy; tên đã công bố hoặc bị thay thế không cấp quyền unlink. |


### src/workflow/evidence/review.py

Làm rõ chữ ký snapshot phục vụ phê duyệt và liên kết kết quả tương thích phiên bản.

- COMMENT: 1 → 3. Viết lại: 1; bỏ/gộp: 0; mốc bổ sung: 2.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: d943ee23b4443e1e755acb885bc64006770b54c86aea0e5298a73ab1b732dd7d.
- Hash sau sửa: bd77d1c9ea99388e987bfe9838ef1ded8b95ba3d107fb6b9f8461a73a8bc7369.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 15 | # Chụp dữ kiện cần giữ ổn định trong khi người kiểm thử xem và xác nhận kết quả. |
| 25 | # Bỏ status vì record_result của Workflow tự đổi trường này; vị trí kết quả vẫn phân biệt các lần retest. |
| 38 | # Dùng binding assessment v2 nếu có; nhánh tương thích cũ không tự tạo quyền xác nhận. |


### src/workflow/discovery/inventory.py

Đặt mốc đồ thị nguồn-endpoint-provenance, khôi phục và phân trang; bảo toàn trạng thái thiếu dữ liệu cùng giới hạn thông tin công bố.

- COMMENT: 5 → 10. Viết lại: 3; bỏ/gộp: 2; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 929a91a3330d1ee1eefc96dd540f9dc279ce4ffa35f2c31ea66706acf88ab29b.
- Hash sau sửa: 8bf3d560a2ec387e8c447e0ac700958461e2b7f3ed09478f29c7bf294e23ae9a.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 61 | # ===== ĐỒ THỊ NGUỒN KHÁM PHÁ VÀ ENDPOINT ===== |
| 91 | # Giữ nguồn, tiến độ chọn/xử lý và hạn chế còn tồn để Planner biết công việc chưa hoàn tất. |
| 102 | # Giữ định danh extractor lịch sử; gán nguồn thủ công không tạo định danh này. |
| 205 | # ===== KHÔI PHỤC VÀ TIẾP NHẬN DỮ LIỆU RUNTIME ===== |
| 259 | # Bản ghi mới hỏng không được để lại đồ thị hợp lệ một phần hoặc rà soát không có Candidate bỏ qua công việc liên quan. |
| 267 | # Nhận hàng native đã xác minh vào inventory của Whole-target, giữ trạng thái partial và nguồn dữ liệu dự phòng. |
| 308 | # Liên kết quan sát HTTP/capture thuộc mục tiêu với nguồn và endpoint trong inventory. |
| 327 | # ===== TÓM TẮT NGUỒN VÀ PHÂN TRANG ===== |
| 354 | # Chỉ lấy media type để chọn nguồn; không công bố tham số header, Location, cookie, preview request hoặc tiêu đề suy từ body. |
| 365 | # Trả metadata có giới hạn; cursor gắn với thế hệ và nội dung hiện tại, không cấp quyền đọc nguồn. |


### src/tools/http/request_builder.py

Đánh dấu ranh giới dựng request capture và điều kiện thay dữ liệu; không diễn giải chi tiết parser.

- COMMENT: 1 → 6. Viết lại: 1; bỏ/gộp: 0; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 4d71447c2594243d33d3928a238d604ca858dcf4adf13f09519b97767a766792.
- Hash sau sửa: 72bdfcd1ef57690c107bfdd0a3bf7ecf4eb76a7eaebd9428a58fa7a0b479ae15.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 50 | # ===== THAY ĐỔI ĐẦU VÀO TRÊN REQUEST CAPTURE ===== |
| 288 | # Chuỗi giống tiền tố boundary nằm trong file không phải dòng phân cách multipart. |
| 310 | # ===== KIỂM TRA LIÊN KẾT VÀ DỰNG REQUEST ===== |
| 311 | # Đối chiếu method, origin và đường dẫn với Candidate; từ chối URL capture có thông tin đăng nhập. |
| 340 | # Thay đúng đầu vào đã xác định theo kiểu dữ liệu, giữ origin và trả mô tả thay đổi để bước quyền xét duyệt. |
| 354 | # Replay capture chưa hỗ trợ thay header/cookie; body có mã hóa cũng bị từ chối. |


### src/tools/execution/shell.py

Phân vùng công cụ shell, quản lý tiến trình và bộ đệm; giữ các ràng buộc khi spawn, hủy, timeout và thu đầu ra.

- COMMENT: 11 → 13. Viết lại: 6; bỏ/gộp: 5; mốc bổ sung: 7.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: cc71784c0e0437a226036616f04e3bd34dc8d92abcb3aaedc0e0a22bffe04d87.
- Hash sau sửa: f93ca177158f1044c06347283e1a92bfd26100fcca99f77e2e90b2ae799ca0fb.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 59 | # ===== CÔNG CỤ SHELL VÀ GIỚI HẠN THỰC THI ===== |
| 135 | # Chạy lệnh qua cơ chế thực thi hiện có; công cụ này không tạo sandbox hệ điều hành. |
| 185 | # ===== VÒNG ĐỜI TIẾN TRÌNH VÀ THU ĐẦU RA ===== |
| 186 | # Quản lý spawn, timeout/hủy, dọn nhóm tiến trình và thu stdout/stderr có giới hạn. |
| 197 | # Gắn trạng thái tiến trình, độ đầy đủ đầu ra và tình trạng lưu quan sát vào ToolOutput. |
| 247 | # Tiến trình con có thể chạy trước khi await trả handle; hủy spawn ngay có thể làm mất nhóm tiến trình. |
| 248 | # Chờ lấy handle rồi dọn theo cùng cơ chế ownership, không chỉ để thư viện dừng tiến trình đầu nhóm. |
| 265 | # Giữ nguyên kiểu OSError gốc; trạng thái chưa khởi động lấy từ biên spawn, không suy từ chuỗi lỗi. |
| 290 | # Chỉ hoàn tất khi tiến trình và cả hai pipe kết thúc; tiến trình con có thể giữ pipe sau khi đầu nhóm đã thoát. |
| 301 | # Đầu nhóm có thể đã thoát nhưng tiến trình con vẫn bỏ qua TERM; tiếp tục gửi KILL cho nhóm. |
| 314 | # Hủy lặp lại không được giải phóng receipt khi nhóm tiến trình và tác vụ đọc pipe chưa dọn xong. |
| 417 | # ===== BỘ ĐỆM ĐẦU, CUỐI VÀ SỐ BYTE ĐẦU RA ===== |
| 418 | # Giữ phần đầu/cuối trong giới hạn nhưng vẫn đếm tổng byte và theo dõi EOF của stream. |


### src/llm/runtime/context_budget.py

Làm rõ ngân sách đầu vào theo client/provider thực và dự phòng đầu ra, không nhầm với token usage.

- COMMENT: 6 → 7. Viết lại: 4; bỏ/gộp: 2; mốc bổ sung: 3.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 3a045c8186399a1048c2e82dd7ec535ee38907184d3ab0dcbc5c691659679ab4.
- Hash sau sửa: 0242cc0ced318425002318baf4b2d7c094f8501b957416d4b9896b000cd0b30f.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 13 | # Ngân sách đầu vào sau dự phòng đầu ra/an toàn; None nghĩa là chưa biết giới hạn. |
| 23 | # Ghi đè runtime đã là giới hạn đầu vào, gắn với client cụ thể; không suy từ tên Custom hiển thị. |
| 31 | # Dùng provider, model và endpoint thực để chọn dung lượng; giữ chưa biết nếu không có dữ liệu. |
| 41 | # Giữ mức dự phòng đầu ra mặc định hiện có cho Kimi. |
| 54 | # DeepSeek bỏ max_tokens khi chưa đặt; dự phòng trần đầu ra đã biết cho mọi chế độ suy luận, không đổi request adapter. |
| 56 | # Dự phòng bất định theo heuristic 5% cửa sổ, tối thiểu 128 token. |
| 60 | # Lỗi chặn tại phía ứng dụng trước khi gửi request vượt ngân sách đã biết; không phải lỗi provider để retry. |


### src/session/tool_results.py

Tổ chức tham chiếu và kho đầu ra phiên, công bố nguyên tử và đọc có kiểm tra nguồn; giữ bảo vệ namespace/inode.

- COMMENT: 13 → 13. Viết lại: 8; bỏ/gộp: 5; mốc bổ sung: 5.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: 61532273b65f85ee2813a998e2345627ced3146f7f86edcd4cb08e83c8cfcace.
- Hash sau sửa: d773a2761eed7a27dfcac797fa603c1410ebe7f66138c362efa0786ad63617bf.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 24 | # Giới hạn cả chỉ mục tiếp nối có cấu trúc, độc lập với kích thước payload. |
| 47 | # ===== THAM CHIẾU ĐẦU RA VÀ KHO CỦA PHIÊN ===== |
| 48 | # Lưu hash, độ dài, nguồn và phạm vi đầu ra; tham chiếu không phải bằng chứng hoặc quyền đọc. |
| 124 | # Mở từng thành phần đường dẫn mà không theo symlink. |
| 150 | # Miền tuần tự hóa là inode thư mục phiên đang giữ, không phải tên .lock có thể bị thay. |
| 151 | # Mọi instance/tiến trình dùng thư mục đó vẫn chung khóa dù tên lock bị thay thế. |
| 158 | # Kiểm tra mọi cạnh đường dẫn chuẩn từ / qua project đến kho; descriptor rời không đủ chứng minh liên kết. |
| 193 | # Ghi đầu ra riêng của phiên, kiểm tra quota/ownership rồi công bố tham chiếu khi giao dịch hoàn tất. |
| 229 | # Chỉ dọn inode của giao dịch này qua descriptor thư mục đang giữ; không xóa artifact bị thay của tham chiếu khác. |
| 253 | # Công bố nguyên tử không ghi đè; bỏ liên kết tạm trước khi tham chiếu thoát khỏi giao dịch. |
| 274 | # ===== KIỂM TRA NGUỒN VÀ ĐỌC LẠI ĐẦU RA ===== |
| 286 | # Đọc header không đệm đến đúng dấu phân cách để không nạp payload trước cổng kiểm tra nguồn nhạy cảm. |
| 311 | # Đối chiếu tham chiếu, phiên/thế hệ và hash trước/sau đọc; quyền đọc còn do controller kiểm tra. |


### src/agent/output_bounds.py

Đặt mốc thu gọn theo cửa sổ và phân bổ mức giảm; giữ cảnh báo marker không chứng minh nguồn đã giới hạn.

- COMMENT: 5 → 7. Viết lại: 3; bỏ/gộp: 2; mốc bổ sung: 4.
- Kiểm tra: token, AST/docstring, chuỗi, chỉ thị, cú pháp và diff đều đạt.
- Hash baseline: f10554ccc34f648c86fe8ca2800033b576c8426936c2674487c27e45b8e91160.
- Hash sau sửa: 3b9046399c2381c00fa65ce6888eb2c291dcc615ddbd53e8f445d6e3b3377af6.

| Dòng sau sửa | Chú thích bổ sung hoặc viết lại |
| --- | --- |
| 15 | # ===== CHỌN VÀ BIỂU DIỄN CỬA SỔ NỘI DUNG ===== |
| 131 | # ===== THU GỌN ĐẦU RA TRONG GIỚI HẠN ===== |
| 132 | # Giới hạn kết quả gần nhất bằng các vùng phân bố, giữ đủ nội dung tối thiểu khi còn ngân sách. |
| 147 | # Marker chỉ để hiển thị, không chứng minh nội dung không đáng tin đã được giới hạn. |
| 164 | # Khi cửa sổ chồng lấn, tìm thêm theo bốn khoảng trống để tránh giảm đột ngột lượng dữ liệu giữ lại. |
| 165 | # Cách này vẫn giữ năm vùng phân bố trên nguồn thay vì chỉ lấy đầu và cuối. |
| 202 | # Phân bổ mức giảm theo dung lượng có thể cắt của từng kết quả. |


## Ranh giới logic cần bảo toàn

- Planner chỉ định hướng; Skill không cấp quyền; Registry/Policy giữ cổng thực thi.
- Candidate, attempt, result và Finding đã lưu khác nhau; validated không đồng nghĩa confirmed.
- Target, Scope, Grant, Receipt và Reservation khác nhau; khôi phục dữ liệu không tạo quyền.
- Giữ ownership, kiểm tra sau await, nguồn bằng chứng, commit và xử lý hủy.

## Kiểm tra cuối chiến dịch

- Hoàn thành **49/49 file: 9 nhóm A, 40 nhóm B**. Bản thiết kế gốc giữ nguyên hash.
- Tổng token COMMENT: **957 → 1087**; bao gồm 11 chỉ thị đặc biệt được giữ nguyên. Không còn chú thích giải thích hoàn toàn bằng tiếng Anh trong 49 file; tên API/thuật ngữ kỹ thuật vẫn giữ khi cần.
- Từng file đã qua kiểm tra token ngoài COMMENT, AST có docstring/type comments (bỏ vị trí dòng), chỉ thị và vị trí gắn với token, nội dung source vật lý sau bỏ COMMENT thường, cú pháp trong bộ nhớ và diff hai chiều. Chỉ thay COMMENT thường; không thay câu lệnh, chuỗi, f-string, prompt, schema, log hoặc docstring.
- 8 file hoàn tất trước lần tiếp tục đã được xác thực lại bằng hash sau sửa đã ghi trong báo cáo. 41 file còn lại đối chiếu với snapshot working tree chụp trước khi chỉnh sửa; hai file được điều chỉnh chú thích inline lần cuối cũng được kiểm tra lại đầy đủ.
- ast.parse() và compile() trong bộ nhớ đạt **232/232 file Python ngoài tests: 224 trong src, 8 ngoài src**. Không tạo pyc, không import/chạy KAgent.
- Đối chiếu SHA-256 xác nhận **611 file Python ngoài danh sách 49 không đổi byte**, gồm 428 file tests và 183 file khác. Giữ nguyên các thay đổi sẵn có của người dùng; không triển khai nhóm C hoặc UI.
- Đã xem diff giữa snapshot trước/sau bằng Git --no-index. Kiểm tra --check với cr-at-eol phù hợp các file CRLF không còn chẩn đoán khoảng trắng; mã trả về 1 chỉ phản ánh có khác biệt. Không đổi kiểu xuống dòng hoặc khoảng trắng của mã thực thi.
- **Giới hạn Git:** git status --short, git diff --check -- src và git diff --numstat -- src trên repository UNC đều hết hạn 15 giây; gọi Git qua wsl.exe bị Wsl/E_ACCESSDENIED. Vì vậy không xác nhận được toàn bộ diff/status so với HEAD trong lượt cuối. Đối chiếu snapshot độc lập và hash được dùng để xác minh phạm vi thay đổi; không coi working tree là sạch.
- Không chạy test suite, Agent, LLM hoặc kiểm thử mục tiêu; không formatter, cài gói, stage, commit hay push. Kiểm tra cú pháp không chứng minh hệ thống không có lỗi runtime.

## Phần còn lại

Không còn file được duyệt chưa hoàn thành.

Không chạy test suite/runtime; kiểm tra cú pháp không bảo đảm chương trình không có lỗi khi chạy.
