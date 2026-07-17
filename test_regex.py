import re

def mask_sensitive_info(text):
    if not text: return text
    
    text = re.sub(
        r'(?i)(\b(?:otp|password|passcode|pin|pwd|secret|code|txn)\b(?:\s+(?:is|code|number))?[\s=:]+)([a-zA-Z0-9@#\$%\^&\*\!\?_]{4,})',
        r'\g<1>xxxxxx',
        text
    )
    
    text = re.sub(r'\b\d{6,8}\b', 'xxxxxx', text)
    
    return text

print(mask_sensitive_info("Here is your OTP: 123456."))
print(mask_sensitive_info("Password is Password123!"))
print(mask_sensitive_info("Your pin code: 4567"))
print(mask_sensitive_info("Use this otp 987654 to login and password: my_secure_password"))
print(mask_sensitive_info("otp is: 1234"))
