# test_request.py
import requests

resp = requests.post("http://127.0.0.1:5000/predict", json={"url":"http://example.com"})
print("Status:", resp.status_code)
print("Response:", resp.text)

