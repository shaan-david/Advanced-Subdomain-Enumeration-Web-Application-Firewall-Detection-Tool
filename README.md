# Advanced-Subdomain-Enumeration-Web-Application-Firewall-Detection-Tool
WAFRecon is an advanced cybersecurity reconnaissance tool for automated subdomain enumeration, DNS reconnaissance, live host discovery, open port scanning, and Web Application Firewall (WAF) detection. Designed for bug bounty hunters, penetration testers, and security researchers to identify and analyze external attack surfaces efficiently.


# 🛡️ WAFRecon
### Advanced Subdomain Enumeration & WAF Detection Tool

WAFRecon is an advanced cybersecurity reconnaissance tool designed to automate subdomain enumeration, DNS reconnaissance, live host discovery, open port scanning, and Web Application Firewall (WAF) detection.

It helps bug bounty hunters, penetration testers, and security researchers identify and analyze an organization's external attack surface.

## 🚀 Features

- Subdomain Enumeration
- DNS Record Enumeration
- Live Subdomain Detection
- WAF Detection
- Open Port Scanning
- HTTP/HTTPS Probing
- Web Technology Detection
- Attack Surface Discovery
- Automated Reconnaissance
- Structured Report Generation

## 📋 Requirements

- Linux (Ubuntu/Kali recommended)
- Python 3.10+
- Git
- Required Python dependencies
- External reconnaissance tools (if enabled)

## 📥 Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/WAFRecon.git
```

Navigate to the directory:

```bash
cd WAFRecon
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate the virtual environment:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## ⚡ Usage

### Basic Scan

```bash
python3 wafrecon.py -d example.com
```

### Authorized Scan

```bash
python3 wafrecon.py -d example.com --authorized
```

### Scan with Custom Workers

```bash
python3 wafrecon.py -d example.com --authorized --workers 30
```

### Specify Output Directory

```bash
python3 wafrecon.py -d example.com --authorized -o results
```

*Note: These commands represent a suggested CLI interface. Adjust the script filename and options to match the actual implementation.*

## 📊 Output

WAFRecon organizes reconnaissance results, including:

- Discovered subdomains
- Resolved IP addresses
- Live HTTP/HTTPS hosts
- Detected WAF technologies
- Open ports and services
- DNS records
- Scan reports

## 🎯 Use Cases

- Bug bounty reconnaissance
- External attack surface discovery
- WAF identification
- Security assessments
- Penetration testing
- Authorized infrastructure auditing

## ⚠️ Disclaimer

WAFRecon is intended strictly for authorized security testing, educational purposes, and legitimate cybersecurity research.

Only scan domains and infrastructure for which you have explicit permission. The developer is not responsible for misuse or unauthorized activity.

## 👨‍💻 Author

**WAFRecon – Cybersecurity Reconnaissance Project**

⭐ If you find this project useful, consider giving it a star!
