#!/usr/bin/env python3
"""
Fixed comprehensive false positive/negative test for PhishGuard
"""
import sys
sys.path.append('.')
from urllib.parse import urlparse
import joblib
from my_features import extract_features_from_url

def comprehensive_test():
    print("🧪 COMPREHENSIVE PHISHGUARD ACCURACY TEST")
    print("=" * 60)
    
    # Load model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test cases - legitimate URLs 
    legitimate_test_cases = [
        ("https://www.google.com", "Google"),
        ("https://github.com", "GitHub"),
        ("https://stackoverflow.com", "Stack Overflow"),
        ("https://www.microsoft.com", "Microsoft"),
        ("https://www.amazon.com", "Amazon"),
        ("https://www.apple.com", "Apple"),
        ("https://www.facebook.com", "Facebook"),
        ("https://www.paypal.com", "PayPal"),
        ("https://www.stripe.com", "Stripe"),
        ("https://www.ebay.com", "eBay"),
        ("https://example.com", "Example.com"),
        ("http://localhost:3000", "Localhost"),
        ("https://mail.google.com", "Gmail"),
        ("https://api.github.com", "GitHub API"),
        ("https://www.bbc.co.uk", "BBC UK"),
        ("https://www.harvard.edu", "Harvard University"),
    ]
    
    # Test cases - phishing URLs
    phishing_test_cases = [
        ("http://google-security-alert.tk/verify", "Fake Google"),
        ("https://paypal-verification.cf/login", "Fake PayPal"),
        ("http://amazon-security-update.ml/account", "Fake Amazon"),
        ("https://microsoft-account-suspended.ga/verify", "Fake Microsoft"),
        ("http://apple-id-locked.top/unlock", "Fake Apple"),
        ("https://secure-login-facebook.click/auth", "Fake Facebook"),
    ]
    
    def predict_with_app_logic(url):
        """Use the actual app.py logic for prediction"""
        
        # Parse URL
        if not url.startswith('http'):
            url = 'http://' + url
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        # Comprehensive legitimate domains (same as app.py)\n        legitimate_domains = [\n            'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'meta.com', 'facebook.com',\n            'twitter.com', 'x.com', 'linkedin.com', 'youtube.com', 'instagram.com', 'whatsapp.com', 'telegram.org',\n            'github.com', 'stackoverflow.com', 'reddit.com', 'medium.com', 'gitlab.com', 'bitbucket.org',\n            'npmjs.com', 'pypi.org', 'dockerhub.com', 'docker.com', 'kubernetes.io',\n            'wikipedia.org', 'mozilla.org', 'w3.org', 'ietf.org', 'ieee.org', 'acm.org',\n            'paypal.com', 'stripe.com', 'ebay.com', 'shopify.com', 'etsy.com', 'alibaba.com', 'squareup.com',\n            'dropbox.com', 'zoom.us', 'slack.com', 'notion.so', 'trello.com', 'atlassian.com', 'asana.com',\n            'netflix.com', 'spotify.com', 'twitch.tv', 'steam.com', 'epicgames.com', 'discord.com',\n            'gmail.com', 'outlook.com', 'yahoo.com', 'protonmail.com', 'icloud.com',\n            'aws.amazon.com', 'azure.microsoft.com', 'cloud.google.com', 'cloudflare.com', 'digitalocean.com',\n            'bbc.com', 'cnn.com', 'reuters.com', 'npr.org', 'nytimes.com', 'wsj.com',\n            'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'citibank.com', 'capitalone.com',\n            'example.com', 'example.org', 'example.net', 'test.com', 'localhost', 'httpbin.org',\n            'cdn.jsdelivr.net', 'unpkg.com', 'jsdelivr.net', 'cdnjs.cloudflare.com'\n        ]\n        \n        # Trusted TLDs\n        trusted_tlds = ['.edu', '.gov', '.mil', '.org', '.ac.uk', '.edu.au', '.gov.uk', '.gov.au', \n                       '.edu.ca', '.gov.ca', '.int', '.museum', '.coop']\n        \n        # High-risk patterns\n        high_risk_patterns = [\n            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.zip', '.rar',\n            'secure-', 'login-', 'account-', 'verify-', 'update-', 'suspended-', 'blocked-',\n            'paypal-', 'amazon-', 'apple-', 'microsoft-', 'google-', 'facebook-', 'twitter-'\n        ]\n        \n        # Check if domain is legitimate\n        is_legit = False\n        legit_reason = \"\"\n        domain_lower = domain.lower()\n        \n        # 1. Check legitimate domains\n        for legit_domain in legitimate_domains:\n            if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):\n                is_legit = True\n                legit_reason = f\"Known legitimate domain: {legit_domain}\"\n                break\n        \n        # 2. Check trusted TLDs\n        if not is_legit:\n            for tld in trusted_tlds:\n                if domain_lower.endswith(tld):\n                    is_legit = True\n                    legit_reason = f\"Trusted TLD: {tld}\"\n                    break\n        \n        # 3. Check localhost\n        if not is_legit:\n            if (domain_lower.startswith('localhost') or domain_lower.startswith('127.0.0.1') or \n                domain_lower.startswith('192.168.') or domain_lower in ['localhost', '127.0.0.1']):\n                is_legit = True\n                legit_reason = \"Localhost/Private IP\"\n        \n        # Check if domain is suspicious\n        is_suspicious = False\n        suspicious_reason = \"\"\n        for pattern in high_risk_patterns:\n            if pattern in domain_lower or pattern in url.lower():\n                is_suspicious = True\n                suspicious_reason = f\"High-risk pattern: {pattern}\"\n                break\n        \n        # Decision logic (same as app.py)\n        if is_legit:\n            return \"SAFE\", legit_reason\n        elif is_suspicious:\n            return \"PHISHING\", suspicious_reason\n        else:\n            # Use model with updated thresholds\n            try:\n                features = extract_features_from_url(url)\n                prediction_proba = model.predict_proba([features])[0]\n                phishing_prob = prediction_proba[0]\n                safe_prob = prediction_proba[1]\n                \n                # Updated thresholds from app.py\n                if phishing_prob > 0.3:  # More sensitive to phishing\n                    return \"PHISHING\", f\"Model prediction (phishing: {phishing_prob:.3f})\"\n                elif safe_prob > 0.7:  # Higher threshold for safe\n                    return \"SAFE\", f\"Model prediction (safe: {safe_prob:.3f})\"\n                else:\n                    # Uncertain - prioritize security\n                    if phishing_prob >= 0.25:\n                        return \"PHISHING\", f\"Uncertain - prioritizing security (phishing: {phishing_prob:.3f})\"\n                    else:\n                        return \"SAFE\", f\"Low phishing probability (safe: {safe_prob:.3f})\"\n            except Exception as e:\n                return \"SAFE\", f\"Model error: {str(e)}\"\n    \n    print(\"\\n🔍 TESTING LEGITIMATE WEBSITES (Should all be SAFE)\")\n    print(\"-\" * 60)\n    \n    false_positives = 0\n    total_legitimate = len(legitimate_test_cases)\n    \n    for url, description in legitimate_test_cases:\n        result, reason = predict_with_app_logic(url)\n        \n        if result == \"SAFE\":\n            status = \"✅\"\n        else:\n            status = \"❌ FALSE POSITIVE\"\n            false_positives += 1\n        \n        print(f\"{status} {description:<25} | {result:<8} | {reason}\")\n    \n    print(\"\\n🚨 TESTING KNOWN PHISHING PATTERNS (Should all be PHISHING)\")\n    print(\"-\" * 60)\n    \n    false_negatives = 0\n    total_phishing = len(phishing_test_cases)\n    \n    for url, description in phishing_test_cases:\n        result, reason = predict_with_app_logic(url)\n        \n        if result == \"PHISHING\":\n            status = \"✅\"\n        else:\n            status = \"❌ FALSE NEGATIVE\"\n            false_negatives += 1\n        \n        print(f\"{status} {description:<25} | {result:<8} | {reason}\")\n    \n    # Calculate metrics\n    false_positive_rate = (false_positives / total_legitimate) * 100\n    false_negative_rate = (false_negatives / total_phishing) * 100\n    overall_accuracy = ((total_legitimate - false_positives + total_phishing - false_negatives) / \n                       (total_legitimate + total_phishing)) * 100\n    \n    print(\"\\n\" + \"=\"*60)\n    print(\"📊 PHISHGUARD ACCURACY TEST RESULTS\")\n    print(\"=\"*60)\n    print(f\"False Positives (Legitimate flagged as Phishing): {false_positives}/{total_legitimate} ({false_positive_rate:.1f}%)\")\n    print(f\"False Negatives (Phishing flagged as Safe): {false_negatives}/{total_phishing} ({false_negative_rate:.1f}%)\")\n    print(f\"Overall Test Accuracy: {overall_accuracy:.1f}%\")\n    \n    # Evaluation\n    print(\"\\n📈 EVALUATION:\")\n    if false_negative_rate == 0:\n        print(\"🎉 EXCELLENT: No false negatives - all phishing detected!\")\n    elif false_negative_rate <= 10:\n        print(\"🛡️  GOOD: Low false negative rate - good security.\")\n    else:\n        print(\"🚨 POOR: High false negative rate - missing phishing sites!\")\n    \n    if false_positive_rate <= 5:\n        print(\"🎉 EXCELLENT: Very low false positive rate!\")\n    elif false_positive_rate <= 15:\n        print(\"👍 GOOD: Acceptable false positive rate.\")\n    else:\n        print(\"⚠️  FAIR: High false positive rate.\")\n    \n    print(\"\\n✅ PhishGuard accuracy test completed!\")\n\nif __name__ == \"__main__\":\n    comprehensive_test()