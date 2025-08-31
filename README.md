# 🔎 recon-x by jon-snow

A lightweight **Python-based Port Scanning Tool** that helps in network reconnaissance by identifying open ports on a target system.  
This tool is created for **educational and penetration testing purposes only**.

---

## ⚡ Features
- Scan single or multiple ports
- Customizable timeout
- Fast & efficient scanning
- Simple command-line interface
- Easy to extend for future enhancements

---

## 📥 Installation
Clone the repository and navigate into it:

```bash
git clone https://github.com/jon-snow01/recon-x.git
cd recon-x
Python -m venv venv
Source venv/bin/activate
pip install colorama
pip install scapy


## run
-to run this recon-x
python recon-x.py -t example.com -p 1-100 -s tcp
sudo python recon-x.py -t 192.168.1.1 -p 1-500 -s syn
python recon-x.py -t example.com -p 80,443,22 -s tcp
python recon-x.py -t localhost -p 1-100 -s tcp -o report.txt
python recon-x.py -t 10.0.0.1 -p 1-500 -s tcp --threads 200 --timeout 2
