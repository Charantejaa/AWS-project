import requests

files = {'file': ('test.txt', b'This is a test file')}
r = requests.post('http://localhost:5000/admin/upload', files=files)
print(r.status_code)
print(r.text)
