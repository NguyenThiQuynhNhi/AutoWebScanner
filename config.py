"""
Unified Configuration Module for AutoWebScanner
Contains all settings, constants, and configuration options
"""

# ==================== SCANNER CONFIGURATION ====================
SCANNER_VERSION = "2.0.1"
USER_AGENT = f"AutoWebScanner/{SCANNER_VERSION} (Security Testing Tool)"

# Request timeouts and limits
DEFAULT_TIMEOUT = 30
MAX_REDIRECTS = 5
MAX_RETRIES = 2

# Crawling settings
DEFAULT_MAX_DEPTH = 2
DEFAULT_CONCURRENCY = 10
MAX_URLS_PER_DOMAIN = 1000

# ==================== LOGGING CONFIGURATION ====================
LOG_LEVEL = "INFO"
LOG_FORMAT = "[%(levelname)s] %(message)s"
LOG_FILE = "scanner.log"
ENABLE_FILE_LOGGING = False

# ==================== VULNERABILITY TESTING ====================
# Enable/disable specific tests
ENABLE_XSS_TESTS = True
ENABLE_SQLI_TESTS = True
ENABLE_HEADER_TESTS = True
ENABLE_FILE_UPLOAD_TESTS = True
ENABLE_COMMAND_INJECTION_TESTS = True

# Time-based testing
ENABLE_TIME_BASED_SQLI = False  # Slower, enable with --time-sqli flag
TIME_BASED_THRESHOLD = 4.0  # seconds
TIME_BASED_DELAY = 5  # seconds in payload

# ==================== DETECTION THRESHOLDS ====================
# XSS Detection
XSS_MIN_MARKER_LENGTH = 10
XSS_ENCODING_CHECK = True

# SQLi Detection
SQLI_ERROR_CONFIDENCE_THRESHOLD = 0.8
SQLI_TIME_MULTIPLIER = 2.0  # Response time must be > baseline * multiplier

# ==================== SECURITY HEADERS ====================
REQUIRED_SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Content-Security-Policy",
    "X-XSS-Protection"
]

HEADER_SEVERITY_MAP = {
    "Content-Security-Policy": "HIGH",
    "Strict-Transport-Security": "MEDIUM",
    "X-Frame-Options": "MEDIUM",
    "X-Content-Type-Options": "LOW",
    "X-XSS-Protection": "LOW"
}

# ==================== REPORTING ====================
REPORT_JSON_FILENAME = "report.json"
REPORT_HTML_FILENAME = "report.html"
REPORT_INCLUDE_TIMESTAMP = True
REPORT_INCLUDE_METADATA = True

# Severity levels
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"
SEVERITY_INFO = "INFO"

# ==================== WORDLIST & FUZZING ====================
DEFAULT_WORDLIST = "wordlist.txt"
DIRECTORY_FUZZING_EXTENSIONS = ["", ".php", ".html", ".asp", ".aspx", ".jsp"]
COMMON_PATHS = [
    "admin", "login", "uploads", "api", "dashboard", "config",
    "backup", "test", "dev", "staging", "wp-admin", "administrator"
]

# ==================== HTTP STATUS CODES ====================
STATUS_OK = 200
STATUS_CREATED = 201
STATUS_ACCEPTED = 202
STATUS_REDIRECT = [301, 302, 303, 307, 308]
STATUS_CLIENT_ERROR = [400, 401, 403, 404]
STATUS_SERVER_ERROR = [500, 502, 503, 504]

# Interesting status codes for directory scanning
INTERESTING_STATUS_CODES = [200, 201, 202, 204, 301, 302, 303, 307, 401, 403]

# ==================== PAYLOAD CONFIGURATION ====================
# Maximum number of payloads to test per parameter
MAX_PAYLOADS_PER_PARAM = 10

# Delay between requests (rate limiting)
REQUEST_DELAY = 0.0  # seconds, set to 0 for no delay

# ==================== COLOR OUTPUT ====================
class Colors:
    """ANSI color codes for terminal output"""
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    PURPLE = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    RESET = "\033[0m"
    BOLD = "\033[1m"
    
    @staticmethod
    def red(text):
        return f"{Colors.RED}{text}{Colors.RESET}"
    
    @staticmethod
    def green(text):
        return f"{Colors.GREEN}{text}{Colors.RESET}"
    
    @staticmethod
    def yellow(text):
        return f"{Colors.YELLOW}{text}{Colors.RESET}"
    
    @staticmethod
    def blue(text):
        return f"{Colors.BLUE}{text}{Colors.RESET}"
    
    @staticmethod
    def purple(text):
        return f"{Colors.PURPLE}{text}{Colors.RESET}"
    
    @staticmethod
    def cyan(text):
        return f"{Colors.CYAN}{text}{Colors.RESET}"
    
    @staticmethod
    def bold(text):
        return f"{Colors.BOLD}{text}{Colors.RESET}"

# ==================== URL VALIDATION ====================
URL_REGEX = r"^https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?::[0-9]{1,5})?(?:/[-a-zA-Z0-9@:%.\#~=+_]*)*$"

# File extensions to exclude from crawling
EXCLUDED_EXTENSIONS = [
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".ico",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".rar",
    ".mp3", ".mp4", ".avi", ".mov", ".css", ".js", ".woff", ".ttf"
]

# ==================== VULNERABILITY TYPE MAPPING ====================
VULN_TYPES = {
    "xss": "Cross-Site Scripting (XSS)",
    "sqli": "SQL Injection",
    "file_upload": "Insecure File Upload",
    "header_missing": "Missing Security Header",
    "header_weak": "Weak Security Header Configuration",
    "cookie_flag_missing": "Missing Cookie Security Flags",
    "command_injection": "Command Injection",
    "path_traversal": "Path Traversal"
}
