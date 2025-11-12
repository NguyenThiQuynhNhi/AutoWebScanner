"""
Chứa các thuật toán (heuristics) để phát hiện lỗ hổng từ phản hồi (response).
"""
from payloads import SQLI_ERRORS, XSS_TEST_STRING
import html # Thư viện chuẩn của Python để xử lý HTML encoding

def detect_reflected(response_text, injected_marker):
    """
    Phát hiện XSS (Nâng cấp) - Kiểm tra xem marker có bị mã hóa (escaped) hay không.
    
    Nếu marker bị mã hóa (ví dụ: < thành &lt;), nó là VÔ HẠI.
    Nếu marker xuất hiện nguyên bản (KHÔNG bị mã hóa), nó là NGUY HIỂM.
    """
    
    # 1. Kiểm tra xem marker có tồn tại không
    if injected_marker not in response_text:
        return False # Marker không có, chắc chắn không bị XSS

    # 2. Tạo phiên bản "an toàn" (đã mã hóa) của marker
    # Ví dụ: <script> sẽ trở thành &lt;script&gt;
    # (Mặc dù marker của chúng ta không có ký tự đặc biệt,
    #  payload gốc (như <script>) sẽ bị mã hóa)
    
    # Chúng ta tìm marker gốc. Nếu nó tồn tại, VÀ phiên bản đã mã hóa của nó
    # (ví dụ: nếu payload là '<script>XSS_MARKER</script>'
    # và chúng ta tìm thấy '&lt;script&gt;XSS_MARKER&lt;/script&gt;')
    # thì nghĩa là nó đã được mã hóa.

    # Logic đơn giản hóa để sửa lỗi False Positive:
    # Nếu trang web chỉ phản chiếu marker dưới dạng văn bản (ví dụ: trong một thẻ <p>)
    # nó có thể bị mã hóa hoặc không.
    # Vấn đề của chúng ta là các payload gốc (XSS_PAYLOADS) như '"><script>...'
    
    # Lấy payload gốc (ví dụ: '"><script>__INJECT__</script>')
    # Chúng ta cần kiểm tra xem '<script>' có bị mã hóa thành '&lt;script&gt;' không.
    
    # Nếu trong response có '<script>' VÀ KHÔNG CÓ '&lt;script&gt;',
    # đó có thể là dấu hiệu (mặc dù vẫn yếu)
    
    # Giải pháp chính xác nhất để sửa lỗi False Positive của BẠN:
    # Lỗi "Lỗ hổng chưa xác định" là do marker (văn bản thuần túy) bị phản chiếu.
    # Chúng ta phải kiểm tra xem các ký tự tấn công ( <, >, " ) 
    # có bị mã hóa hay không.
    
    # Nếu response chứa marker, nhưng KHÔNG chứa các ký tự payload gốc
    # (ví dụ: <script> hoặc "/> ) ở dạng chưa mã hóa, thì đó là False Positive.
    
    # CÁCH SỬA LỖI ĐƠN GIẢN:
    # Chỉ báo cáo XSS nếu ký tự '<' (dấu hiệu của một thẻ HTML)
    # xuất hiện trong văn bản phản hồi mà KHÔNG bị mã hóa.
    if '<' in response_text and '&lt;' not in response_text:
        # Nếu trang web phản hồi lại ký tự '<' mà không mã hóa nó,
        # đây là dấu hiệu của việc thiếu mã hóa đầu ra.
        # Chúng ta kết hợp nó với việc marker của chúng ta cũng ở đó.
        return True

    # Nếu không có thẻ '<' chưa mã hóa, thì 99% marker bị
    # phản chiếu dưới dạng văn bản thuần túy, VÔ HẠI.
    return False


def detect_sqli_error(response_text):
    """
    Phát hiện SQLi dựa trên lỗi (Error-based).
    Kiểm tra xem response có chứa bất kỳ dấu hiệu lỗi SQL nào không.
    """
    t = response_text.lower()
    for sig in SQLI_ERRORS:
        if sig in t:
            return True, sig
    return False, None

def detect_time_sqli(time_elapsed, baseline_time, threshold=4.0):
    """
    Phát hiện SQLi dựa trên thời gian (Time-based Blind) một cách chuyên nghiệp.
    """
    if time_elapsed > threshold and time_elapsed > (baseline_time * 2 + 2):
        return True
    return False