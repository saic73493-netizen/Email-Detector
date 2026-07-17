import analyzer
import json

files = [
    "test_clean_bank.eml",
    "test_executable.eml",
    "test_phishing.eml",
    "test_otp_phishing.eml"
]

print("Starting Secure FinShield AI Tests...\n" + "="*50)

for f in files:
    print(f"\\nAnalyzing {f} ...")
    try:
        report = analyzer.analyze(f)
        print(f"Status: {report['status']}")
        print(f"Domain Trusted: {report['domain_trusted']}")
        if report['threat_reasons']:
            print(f"Threats Detected: {', '.join(report['threat_reasons'])}")
        if report['clarification']:
            print(f"\\nOllama Clarification:\\n{report['clarification']}")
    except Exception as e:
        print(f"Error analyzing {f}: {e}")
    print("-" * 50)
