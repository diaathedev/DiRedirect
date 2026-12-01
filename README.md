# DiRedirect-
⚠️ EDUCATIONAL PURPOSES ONLY - Python tool for testing open redirect bugs 
Features
- Single and multiple URL scanning.
- Built-in redirect payloads.
- Custom payload support.
- Parameter discovery using Arjun.
- Interactive menu and CLI modes.
- Configurable threads and timeout.
- Save scan results to a file.
Installation
git clone <repository-url>
cd DiRedirect
python3 -m pip install arjun


Arjun is optional and only required for parameter discovery.
Usage
Method 1 – Interactive menu
python3 DiRedirect.py
<img width="1366" height="768" alt="screenshot_20261201_145748" src="https://github.com/user-attachments/assets/2e8fdd4b-2ee7-481f-86e9-ccfa9cb4ee5f" />

Method 2 – Command line

Scan one URL:
python3 DiRedirect.py -u "https://example.com/?next=/"


Scan multiple URLs:
python3 DiRedirect.py -l urls.txt


Discover parameters:
python3 DiRedirect.py -u "https://example.com" --discover


View all options:
python3 DiRedirect.py --help


Disclaimer
For authorized security testing only. Always obtain permission before scanning any website.
