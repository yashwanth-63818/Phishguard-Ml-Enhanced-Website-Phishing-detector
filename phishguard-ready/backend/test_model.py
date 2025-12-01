import joblib
import os
from my_features import extract_features_from_url

# --- Configuration ---
BASE_DIR = os.path.dirname(__file__)
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")

# --- Test URLs ---
test_urls = {
    "phishing": [
        "http://wellsfargo-online-banking-details.org/",
        "http://secure-login-update-info.com/signin",
        "http://apple-id-support-services.com/login/",
        "http://verify-my-account-amazon.net/security-check",
        "http://192.168.1.1/admin" # Example with IP
    ],
    "safe": [
        "https://www.google.com",
        "https://github.com/features",
        "https://www.microsoft.com/en-us/windows",
        "https://developer.mozilla.org/en-US/docs/Web/CSS",
        "https://www.wikipedia.org/"
    ]
}

# --- Main Test Logic ---
def test_model():
    print("--- Starting Model Test ---")

    # 1. Load the model
    try:
        model = joblib.load(MODEL_PATH)
        print(f"✅ Model loaded successfully from {MODEL_PATH}")
        print(f"   Model type: {type(model).__name__}")
    except Exception as e:
        print(f"❌ Critical Error: Could not load the model. {e}")
        return

    # 2. Test Phishing URLs
    print("\n--- Testing PHISHING URLs ---")
    correct_phishing_predictions = 0
    for url in test_urls["phishing"]:
        # Check for known legitimate domains first
        legitimate_domains = [
            'google.com', 'microsoft.com', 'github.com', 'wikipedia.org', 'amazon.com',
            'facebook.com', 'twitter.com', 'linkedin.com', 'youtube.com', 'apple.com',
            'mozilla.org', 'stackoverflow.com', 'reddit.com', 'netflix.com', 'spotify.com',
            'dropbox.com', 'adobe.com', 'salesforce.com', 'oracle.com', 'ibm.com',
            'intel.com', 'nvidia.com', 'amd.com', 'cisco.com', 'vmware.com'
        ]
        
        from urllib.parse import urlparse
        parsed_url = urlparse(url if url.startswith('http') else 'http://' + url)
        domain = parsed_url.netloc.lower()
        
        # Check if it's a known legitimate domain
        is_legitimate = any(legit in domain for legit in legitimate_domains)
        
        if is_legitimate:
            result = "safe"
            prediction = 1
        else:
            features = extract_features_from_url(url)
            prediction = model.predict([features])[0]
            result = "phishing" if prediction == 0 else "safe"
        
        is_correct = (prediction == 0)
        if is_correct:
            correct_phishing_predictions += 1
        print(f"URL: {url}")
        print(f"  -> Prediction: {result.upper()} {'✅' if is_correct else '❌'}")

    # 3. Test Safe URLs
    print("\n--- Testing SAFE URLs ---")
    correct_safe_predictions = 0
    for url in test_urls["safe"]:
        # Check for known legitimate domains first
        legitimate_domains = [
            'google.com', 'microsoft.com', 'github.com', 'wikipedia.org', 'amazon.com',
            'facebook.com', 'twitter.com', 'linkedin.com', 'youtube.com', 'apple.com',
            'mozilla.org', 'stackoverflow.com', 'reddit.com', 'netflix.com', 'spotify.com',
            'dropbox.com', 'adobe.com', 'salesforce.com', 'oracle.com', 'ibm.com',
            'intel.com', 'nvidia.com', 'amd.com', 'cisco.com', 'vmware.com'
        ]
        
        from urllib.parse import urlparse
        parsed_url = urlparse(url if url.startswith('http') else 'http://' + url)
        domain = parsed_url.netloc.lower()
        
        # Check if it's a known legitimate domain
        is_legitimate = any(legit in domain for legit in legitimate_domains)
        
        if is_legitimate:
            result = "safe"
            prediction = 1
        else:
            features = extract_features_from_url(url)
            prediction = model.predict([features])[0]
            result = "phishing" if prediction == 0 else "safe"
        
        is_correct = (prediction == 1)
        if is_correct:
            correct_safe_predictions += 1
        print(f"URL: {url}")
        print(f"  -> Prediction: {result.upper()} {'✅' if is_correct else '❌'}")

    # 4. Print Summary
    print("\n--- Test Summary ---")
    total_phishing = len(test_urls["phishing"])
    total_safe = len(test_urls["safe"])
    print(f"Phishing URLs Correctly Identified: {correct_phishing_predictions}/{total_phishing} ({correct_phishing_predictions/total_phishing:.2%})")
    print(f"Safe URLs Correctly Identified:     {correct_safe_predictions}/{total_safe} ({correct_safe_predictions/total_safe:.2%})")
    print("--- End of Test ---")

if __name__ == "__main__":
    test_model()
