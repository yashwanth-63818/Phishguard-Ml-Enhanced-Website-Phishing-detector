#!/usr/bin/env python3
"""
Simple and effective feature extraction focused on key phishing indicators
"""
from urllib.parse import urlparse
import re

def extract_simple_features(url):
    """
    Extract simple but effective features for phishing detection
    """
    # Ensure URL has a scheme
    if not re.match(r'http(s)?://', url):
        url = 'http://' + url
    
    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()
    path = parsed_url.path
    query = parsed_url.query
    
    features = []
    
    # 1. URL Length (phishing URLs tend to be longer)
    features.append(len(url))
    
    # 2. Domain Length
    features.append(len(domain))
    
    # 3. Is Domain an IP address (suspicious)
    is_ip = 1 if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain) else 0
    features.append(is_ip)
    
    # 4. Number of dots in domain (more subdomains = more suspicious)
    features.append(domain.count('.'))
    
    # 5. Number of hyphens in domain (suspicious pattern)
    features.append(domain.count('-'))
    # 6. Has suspicious keywords
    suspicious_keywords = ['secure', 'login', 'bank', 'paypal', 'amazon', 'google', 'microsoft', 'apple', 'account', 'verify', 'update', 'suspended']
    has_suspicious = any(keyword in domain.lower() for keyword in suspicious_keywords)
    features.append(1 if has_suspicious else 0)
    
    # 7. Has suspicious TLD
    tld = domain.split('.')[-1] if '.' in domain else ''
    suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'top', 'click', 'download', 'zip']
    has_suspicious_tld = tld in suspicious_tlds
    features.append(1 if has_suspicious_tld else 0)
    
    # 8. Is HTTPS
    features.append(1 if url.startswith('https') else 0)
    
    # 9. Path length (long paths can be suspicious)
    features.append(len(path))
    
    # 10. Number of parameters in URL
    features.append(len(query.split('&')) if query else 0)
    
    return features

def train_simple_model():
    """Train a model using the simple features"""
    import pandas as pd
    import numpy as np
    from sklearn.model_selection import train_test_split
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import accuracy_score, classification_report
    import joblib
    
    print("🎯 TRAINING SIMPLE PHISHING DETECTION MODEL")
    print("=" * 50)
    
    # Load dataset
    df = pd.read_csv("phishing_data.csv")
    print(f"✅ Loaded dataset: {df.shape[0]} URLs")
    
    # Use a sample for faster training
    sample_size = 20000
    df_sample = df.sample(n=sample_size, random_state=42)
    print(f"Using sample of {sample_size} URLs for training")
    
    # Extract simple features
    X, y = [], []
    print("🔍 Extracting simple features...")
    
    for idx, row in df_sample.iterrows():
        try:
            features = extract_simple_features(row['URL'])
            X.append(features)
            y.append(row['label'])
            
            if len(X) % 2000 == 0:
                print(f"   Processed {len(X)} URLs...")
                
        except Exception as e:
            continue
    
    X = np.array(X)
    y = np.array(y)
    
    print(f"✅ Extracted features: {X.shape[0]} samples, {X.shape[1]} features")
    print(f"Label distribution: {np.bincount(y)}")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Train Random Forest (simple and effective)
    print("🌲 Training Random Forest...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42
    )
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"✅ Accuracy: {accuracy:.4f}")
    
    # Detailed report
    print("\\n📊 Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Phishing', 'Legitimate']))
    
    # Test on known URLs
    print("\\n🧪 Testing on known URLs:")
    test_urls = [
        ("https://google.com", "SAFE"),
        ("https://github.com", "SAFE"), 
        ("https://wikipedia.org", "SAFE"),
        ("http://paypal-security-update.fake.com/login", "PHISHING"),
        ("http://bank-verify-account.scam.tk/secure", "PHISHING"),
        ("http://110.172.151.102/LMS/index.html", "SAFE")
    ]
    
    correct_predictions = 0
    for url, expected in test_urls:
        try:
            features = extract_simple_features(url)
            prediction = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            
            result = "SAFE" if prediction == 1 else "PHISHING"
            confidence = max(probabilities)
            
            is_correct = result == expected
            if is_correct:
                correct_predictions += 1
            
            status = "✅" if is_correct else "❌"
            print(f"   {status} {result} ({confidence:.3f}) | {url} | Expected: {expected}")
            
        except Exception as e:
            print(f"   ❌ ERROR: {url} | {e}")
    
    print(f"\\n📈 Manual test accuracy: {correct_predictions}/{len(test_urls)} = {correct_predictions/len(test_urls):.2%}")
    
    # Save model if it's good
    if accuracy > 0.85 and correct_predictions >= len(test_urls) * 0.7:
        joblib.dump(model, "phishing_model_simple.pkl")
        print("✅ Model saved as phishing_model_simple.pkl")
        return model
    else:
        print("❌ Model performance not good enough, not saved")
        return None

if __name__ == "__main__":
    train_simple_model()