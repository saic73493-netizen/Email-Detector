import re

def mask_sensitive_info(text):
    if not text: return text
    
    # Mask card numbers as xxxx
    # A card number is typically 13 to 19 digits. It can have spaces or dashes.
    # regex: \b(?:\d[ -]*?){13,19}\b - wait, (?:\d[ -]*?){13,19} might not work well
    # Let's use: \b(?:\d[ -]*){13,19}\b but ensure it starts and ends with digit
    # better: \b\d(?:[ -]*\d){12,18}\b
    text = re.sub(r'\b\d(?:[ -]*\d){12,18}\b', 'xxxx', text)
    
    # Mask based on keywords (OTP, password, PIN, code) followed by the secret value
    text = re.sub(
        r'(?i)(\b(?:otp|password|passcode|pin|pwd|secret|code|txn)\b(?:\s+(?:is|code|number))?[\s=:]+)([a-zA-Z0-9@#\$%\^&\*\!\?_]{4,})',
        r'\g<1>xxxxxx',
        text
    )
    
    # Also blindly mask standalone 6 to 8 digit numbers as they are often OTPs/Tokens.
    # Do we need this if we mask card numbers? Yes, because card number is 13+ digits.
    text = re.sub(r'\b\d{6,8}\b', 'xxxxxx', text)
    
    return text

print(mask_sensitive_info("My card is 1234-5678-9012-3456 and my otp is 123456."))
print(mask_sensitive_info("Card 1234 5678 9012 3456."))
print(mask_sensitive_info("Card 1234567890123456."))
