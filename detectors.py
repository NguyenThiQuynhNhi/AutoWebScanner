"""
Chứa các thuật toán (heuristics) để phát hiện lỗ hổng từ phản hồi (response).
"""
from payloads import SQLI_ERRORS, XSS_TEST_STRING

def detect_reflected(response_text, injected_marker):
    """
    Phát hiện XSS cơ bản:
    Kiểm tra xem chuỗi marker có bị phản chiếu lại trong HTML không.
    (Chuyên nghiệp hơn: nên dùng BeautifulSoup để kiểm tra xem nó có bị
    mã hóa HTML (HTML-encoded) hay không, nhưng cách đơn giản này cũng hiệu quả)
    """
    return injected_marker in response_text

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
    
    So sánh thời gian phản hồi (time_elapsed) với thời gian gốc (baseline_time)
    và một ngưỡng (threshold) để giảm False Positive.
    """
    # Yêu cầu 1: Thời gian phải lớn hơn ngưỡng (ví dụ 4 giây, vì payload là SLEEP(5))
    # Yêu cầu 2: Thời gian phải lớn hơn đáng kể so với thời gian gốc (ví dụ: gấp 2 lần)
    #            để loại trừ trường hợp mạng chậm ngẫu nhiên.
    if time_elapsed > threshold and time_elapsed > (baseline_time * 2 + 2):
        return True
    return False