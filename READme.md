# 1. Tạo môi trường ảo mới

python -m venv venv --clear

# 2. Kích hoạt môi trường ảo mới

.\venv\Scripts\Activate.ps1

# 3. Cài đặt lại thư viện

pip install -r requirements.txt

# 4. Chạy lại công cụ

python main.py --target http://testphp.vulnweb.com --depth 2 --time-sqli
