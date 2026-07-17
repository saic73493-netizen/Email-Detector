import os
import email
from email import policy
from bs4 import BeautifulSoup
import re
import requests
import subprocess
import time

from config import Config

OLLAMA_API_URL = Config.OLLAMA_API_URL
# Model is loaded from Config / .env (default: gemma3:4b)
OLLAMA_MODEL = Config.OLLAMA_MODEL

TRUSTED_DOMAINS = [
    # US Banks
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com", "usbank.com", "capitalone.com", "tdbank.com", "pnc.com",
    # Indian Banks
    "hdfcbank.com", "icicibank.com", "sbi.co.in", "rbl.bank.in", "axisbank.com", "kotak.com", "pnbindia.in", "bankofbaroda.co.in",
    # UK / Europe Banks
    "hsbc.com", "barclays.co.uk", "lloydsbank.com", "santander.co.uk", "natwest.com", "db.com", "bnpparibas.com", "societegenerale.com",
    # Australia / Canada
    "commbank.com.au", "anz.com", "nab.com.au", "westpac.com.au", "rbc.com", "td.com", "scotiabank.com", "bmo.com", "cibc.com",
    # Payment Processors
    "paypal.com", "stripe.com", "square.com", "visa.com", "mastercard.com", "americanexpress.com",
    # Specific User Trusted
    "bank.in", "atm.com"
]

def ensure_ollama_running():
    try:
        response = requests.get("http://localhost:11434/", timeout=2)
        if response.status_code == 200:
            return True
    except requests.exceptions.ConnectionError:
        pass
    
    # Try starting ollama serve in the background
    try:
        env = os.environ.copy()
        env["OLLAMA_HOST"] = "127.0.0.1:11434"
        subprocess.Popen(["ollama", "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Wait up to 10 seconds for it to become responsive
        for _ in range(10):
            time.sleep(1)
            try:
                res = requests.get("http://localhost:11434/", timeout=1)
                if res.status_code == 200:
                    return True
            except requests.exceptions.ConnectionError:
                pass
    except Exception:
        return False
    return False

def restart_ollama():
    try:
        # Kill any existing ollama service
        subprocess.run(["pkill", "-f", "ollama"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)  # Wait for process to fully terminate
        
        # Start new ollama service
        env = os.environ.copy()
        env["OLLAMA_HOST"] = "127.0.0.1:11434"
        subprocess.Popen(["ollama", "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # Wait up to 10 seconds for it to become responsive
        for _ in range(10):
            time.sleep(1)
            try:
                res = requests.get("http://localhost:11434/", timeout=1)
                if res.status_code == 200:
                    return True
            except requests.exceptions.ConnectionError:
                pass
    except Exception:
        return False
    return False

def ask_ollama_is_bank(domain):
    prompt = f"Is the domain '{domain}' a well-known, legitimate bank or financial institution? Reply with exactly 'YES' or 'NO'."
    ensure_ollama_running()

    try:
        response = requests.post(OLLAMA_API_URL, json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False
        }, timeout=10)
        if response.status_code == 200:
            ans = response.json().get('response', '').strip().upper()
            return 'YES' in ans
    except:
        pass
    return False

EXECUTABLE_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".msi", ".vbs", ".scr", ".js", ".ps1"
}

def parse_email(filepath):
    with open(filepath, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    sender = msg.get('From', '')
    subject = msg.get('Subject', '')
    
    # Extract email address between < >
    sender_email_match = re.search(r'<(.+?)>', sender)
    sender_email = sender_email_match.group(1) if sender_email_match else sender

    auth_results = msg.get('Authentication-Results', '')
    if not auth_results:
        auth_results = msg.get('Received-SPF', '')

    body = ""
    urls = []
    attachments = []

    for part in msg.walk():
        content_type = part.get_content_type()
        content_disposition = str(part.get("Content-Disposition"))

        if content_type == "text/plain" and "attachment" not in content_disposition:
            body += part.get_payload(decode=True).decode(errors="ignore") + "\n"
        elif content_type == "text/html" and "attachment" not in content_disposition:
            html = part.get_payload(decode=True).decode(errors="ignore")
            soup = BeautifulSoup(html, "html.parser")
            body += soup.get_text() + "\n"
            for link in soup.find_all('a', href=True):
                urls.append(link['href'])
        
        # Attachments
        if part.get_filename():
            attachments.append(part.get_filename())

    # Ensure uniqueness of URLs
    urls = list(set(urls))
    
    return {
        "sender": sender,
        "sender_email": sender_email,
        "auth_results": str(auth_results),
        "subject": subject,
        "body": body.strip(),
        "urls": urls,
        "attachments": attachments
    }

def check_source(sender_email, auth_results):
    auth_lower = auth_results.lower()
    spf_fail = 'spf=fail' in auth_lower or 'spf=softfail' in auth_lower
    dkim_fail = 'dkim=fail' in auth_lower

    domain = sender_email.split('@')[-1].lower().strip()
    is_trusted = domain in TRUSTED_DOMAINS
    
    # AI Re-verification if suspicious but not explicitly spoofed (no SPF fail)
    if not is_trusted and not spf_fail and not dkim_fail:
        is_trusted = ask_ollama_is_bank(domain)
        
    if spf_fail or dkim_fail:
        is_trusted = False

    return {
        "is_trusted": is_trusted,
        "domain": domain,
        "auth_fail": spf_fail or dkim_fail
    }

def check_attachments(attachments):
    suspicious = []
    for att in attachments:
        ext = os.path.splitext(att)[1].lower()
        if ext in EXECUTABLE_EXTENSIONS:
            suspicious.append(att)
    return suspicious

def ask_ollama_check_url(url):
    prompt = f"Is the following URL potentially malicious, suspicious, or a phishing link? '{url}'. Reply with exactly 'YES' or 'NO'."
    ensure_ollama_running()

    try:
        response = requests.post(OLLAMA_API_URL, json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False
        }, timeout=10)
        if response.status_code == 200:
            ans = response.json().get('response', '').strip().upper()
            return 'YES' in ans
    except:
        pass
    return False

def check_urls(urls):
    # Basic heuristic checks
    suspicious = []
    for url in urls:
        # Check if URL uses ip address directly instead of domain name
        if re.search(r'//\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            suspicious.append(url)
        elif ask_ollama_check_url(url):
            suspicious.append(url)
    return suspicious

def mask_sensitive_info(text):
    if not text:
        return text
    
    # Mask "ending with 1234" or "ending in 1234"
    text = re.sub(
        r'(?i)(\b(?:card|account|acct|number)?\s*(?:ending\s+(?:in|with)|ends\s*(?:in|with))\s*[:#-]*\s*)(\d{4,})\b',
        r'\g<1>xxxx',
        text
    )
    
    # Mask card numbers as xxxx (typically 13-19 digits, allowing spaces/dashes)
    text = re.sub(r'\b\d(?:[ -]*\d){12,18}\b', 'xxxx', text)
    
    # Mask based on keywords (OTP, password, PIN, code) followed by the secret value
    text = re.sub(
        r'(?i)(\b(?:otp|password|passcode|pin|pwd|secret|code|txn)\b(?:\s+(?:is|code|number))?[\s=:]+)([a-zA-Z0-9@#\$%\^&\*\!\?_]{4,})',
        r'\g<1>xxxxxx',
        text
    )
    
    # Also blindly mask standalone 6 to 8 digit numbers as they are often OTPs/Tokens.
    text = re.sub(r'\b\d{6,8}\b', 'xxxxxx', text)
    
    return text

def ollama_clarification(email_data, threat_reason):
    safe_sender = mask_sensitive_info(email_data['sender'])
    safe_subject = mask_sensitive_info(email_data['subject'])
    safe_body = mask_sensitive_info(email_data['body'][:1000])

    prompt = f"""You are a cybersecurity expert analyzing a potential phishing or malicious email.
The email was flagged because: {threat_reason}

Email Details:
Sender: {safe_sender}
Subject: {safe_subject}
Body: 
{safe_body} # Truncated for length

Please explain clearly in 2-3 short paragraphs why this email is dangerous and what the user should look out for. Do not output anything else.
"""
    ensure_ollama_running()
    try:
        response = requests.post(OLLAMA_API_URL, json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False
        }, timeout=30)
        
        if response.status_code == 200:
            return response.json().get('response', "Error generating clarification.")
        else:
            return f"Ollama Error (Status {response.status_code}): Could not generate clarification."
    except requests.exceptions.RequestException as e:
        return f"Could not connect to local Ollama instance at {OLLAMA_API_URL}. Ensure Ollama is running."

def analyze(filepath):
    email_data = parse_email(filepath)
    return _run_analysis(email_data)


def analyze_raw(raw_bytes: bytes) -> dict:
    """
    Analyze an email from raw bytes (no file I/O).
    Used by the IMAP monitor — emails never touch the filesystem.
    """
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    sender = msg.get('From', '')
    subject = msg.get('Subject', '')

    sender_email_match = re.search(r'<(.+?)>', sender)
    sender_email = sender_email_match.group(1) if sender_email_match else sender

    auth_results = msg.get('Authentication-Results', '')
    if not auth_results:
        auth_results = msg.get('Received-SPF', '')

    body = ""
    urls = []
    attachments = []

    for part in msg.walk():
        content_type = part.get_content_type()
        content_disposition = str(part.get("Content-Disposition"))

        if content_type == "text/plain" and "attachment" not in content_disposition:
            body += part.get_payload(decode=True).decode(errors="ignore") + "\n"
        elif content_type == "text/html" and "attachment" not in content_disposition:
            html = part.get_payload(decode=True).decode(errors="ignore")
            soup = BeautifulSoup(html, "html.parser")
            body += soup.get_text() + "\n"
            for link in soup.find_all('a', href=True):
                urls.append(link['href'])

        if part.get_filename():
            attachments.append(part.get_filename())

    urls = list(set(urls))

    email_data = {
        "sender": sender,
        "sender_email": sender_email,
        "auth_results": str(auth_results),
        "subject": subject,
        "body": body.strip(),
        "urls": urls,
        "attachments": attachments
    }
    return _run_analysis(email_data)


def _run_analysis(email_data: dict) -> dict:
    """Core analysis pipeline shared by analyze() and analyze_raw()."""
    source_check = check_source(email_data['sender_email'], email_data.get('auth_results', ''))
    bad_attachments = check_attachments(email_data['attachments'])
    bad_urls = check_urls(email_data['urls'])

    status = "Secure"
    threat_reasons = []
    clarification = None

    is_otp_or_txn = bool(re.search(
        r'\b(otp|one-time password|one time password|transaction|verification code)\b',
        email_data['subject'] + " " + email_data['body'], re.IGNORECASE
    ))

    if is_otp_or_txn and not source_check['is_trusted']:
        status = "Critical Threat"
        threat_reasons.append(
            f"Unauthorized OTP or Transaction request from untrusted domain '{source_check['domain']}'.")

    if source_check.get('auth_fail'):
        status = "Critical Threat"
        threat_reasons.append("Sender SPF/DKIM validation failed! This email is strongly suspected to be spoofed.")

    if bad_attachments:
        status = "Critical Threat"
        threat_reasons.append(f"Executable attachments found: {', '.join(bad_attachments)}")

    if bad_urls:
        if status != "Critical Threat":
            status = "Phishing"
        threat_reasons.append(f"Suspicious or malicious URLs found: {', '.join(bad_urls)}")

    if not source_check['is_trusted'] and not bad_attachments and not source_check.get('auth_fail') and not is_otp_or_txn and not bad_urls:
        if status != "Critical Threat" and status != "Phishing":
            status = "Suspicious"
        threat_reasons.append(
            f"Email domain '{source_check['domain']}' is not a recognized or trusted financial institution.")

    if status in ["Critical Threat", "Phishing", "Suspicious"]:
        reason_str = " | ".join(threat_reasons)
        clarification = ollama_clarification(email_data, reason_str)

    return {
        "status": status,
        "sender": email_data['sender_email'],
        "subject": email_data['subject'],
        "domain_trusted": source_check['is_trusted'],
        "threat_reasons": threat_reasons,
        "clarification": clarification
    }
