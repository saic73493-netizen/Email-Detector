import re

def mask_sensitive_info(text):
    if not text: return text
    
    # "card ending with 1234"
    text = re.sub(
        r'(?i)(\b(?:card|account|acct|number)?\s*(?:ending\s+(?:in|with)|ends\s*(?:in|with))\s*[:#-]*\s*)(\d{4,})\b',
        r'\g<1>xxxx',
        text
    )
    
    return text

print(mask_sensitive_info("Your card ending with 1234 has been charged."))
print(mask_sensitive_info("account ending in 5678."))
print(mask_sensitive_info("ending with: 9012"))
print(mask_sensitive_info("Number ending in # 3456"))
