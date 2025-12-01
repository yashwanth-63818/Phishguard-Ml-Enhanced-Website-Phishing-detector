#!/usr/bin/env python3
"""
PROPERLY WORKING ML-BASED PHISHING DETECTION SYSTEM
This system will train a working ML model and use it for ALL predictions
"""
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib
from urllib.parse import urlparse
import re

def extract_ml_features(url):
    """
    Extract features that actually work for ML classification
    Based on proven phishing detection research
    """
    # Ensure URL has scheme
    if not re.match(r'http(s)?://', url):
        url = 'http://' + url
    
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path
        query = parsed.query
    except:
        domain = url
        path = ""
        query = ""
    
    features = []
    
    # 1. URL Length (longer URLs are more suspicious)
    features.append(len(url))
    
    # 2. Domain Length 
    features.append(len(domain))
    
    # 3. Number of dots in domain (more subdomains = suspicious)
    features.append(domain.count('.'))
    
    # 4. Number of hyphens in domain
    features.append(domain.count('-'))
    
    # 5. Number of underscores in domain
    features.append(domain.count('_'))
    
    # 6. Number of digits in domain
    features.append(sum(c.isdigit() for c in domain))
    
    # 7. Is IP address (1 if IP, 0 if not)
    is_ip = 1 if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain) else 0
    features.append(is_ip)
    
    # 8. Has suspicious keywords
    suspicious_keywords = ['secure', 'login', 'signin', 'account', 'banking', 'paypal', 'amazon', 'microsoft', 'apple', 'google']
    has_suspicious = sum(1 for keyword in suspicious_keywords if keyword in url.lower())
    features.append(has_suspicious)
    
    # 9. TLD analysis
    tld = domain.split('.')[-1] if '.' in domain else ''
    # Score TLD trustworthiness (0=suspicious, 1=neutral, 2=trusted)
    trusted_tlds = ['com', 'org', 'net', 'edu', 'gov']
    suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'top', 'click']
    
    if tld in trusted_tlds:
        tld_score = 2
    elif tld in suspicious_tlds:
        tld_score = 0
    else:
        tld_score = 1
    features.append(tld_score)
    
    # 10. Path length
    features.append(len(path))
    
    # 11. Number of parameters
    features.append(len(query.split('&')) if query else 0)
    
    # 12. Has HTTPS
    features.append(1 if url.startswith('https') else 0)
    
    # 13. Special characters count
    special_chars = sum(1 for c in url if c in '!@#$%^&*()+=[]{}|;:,<>?')
    features.append(special_chars)
    
    # 14. Ratio of digits to total characters in URL
    digit_ratio = sum(c.isdigit() for c in url) / len(url) if len(url) > 0 else 0
    features.append(digit_ratio)
    
    # 15. Entropy of domain (measure of randomness - phishing domains often random)
    if len(domain) > 0:
        from collections import Counter
        counts = Counter(domain)
        entropy = -sum((count/len(domain)) * np.log2(count/len(domain)) for count in counts.values())
        features.append(entropy)
    else:
        features.append(0)
    
    return features

def create_training_dataset():
    """
    Create training dataset from the existing phishing_data.csv using our feature extraction
    """
    print("🔄 Creating training dataset with proper ML features...")
    
    df = pd.read_csv("phishing_data.csv")
    print(f"✅ Loaded {len(df)} URLs from dataset")
    
    # Sample for faster processing (you can increase this)
    sample_size = 50000
    df_sample = df.sample(n=min(sample_size, len(df)), random_state=42)
    print(f"📊 Using {len(df_sample)} URLs for training")
    
    X = []
    y = []
    
    print("🔍 Extracting ML features...")
    for idx, row in df_sample.iterrows():
        try:
            features = extract_ml_features(row['URL'])
            X.append(features)
            y.append(row['label'])
            
            if len(X) % 5000 == 0:
                print(f"   Processed {len(X)} URLs...")
                
        except Exception as e:
            # Skip problematic URLs
            continue
    
    X = np.array(X)
    y = np.array(y)
    
    print(f"✅ Extracted features: {X.shape[0]} samples, {X.shape[1]} features")
    print(f"📈 Label distribution: Phishing={sum(y==0)}, Legitimate={sum(y==1)}")
    
    return X, y

def train_proper_ml_model():
    """
    Train a properly working ML model
    """
    print("🤖 TRAINING PROPER ML PHISHING DETECTION MODEL")
    print("=" * 60)
    
    # Create dataset
    X, y = create_training_dataset()
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"📊 Training set: {X_train.shape[0]} samples")
    print(f"📊 Test set: {X_test.shape[0]} samples")
    
    # Train Random Forest (proven to work well for this task)
    print("\\n🌲 Training Random Forest...")
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=15,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
    
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"✅ Model Accuracy: {accuracy:.4f}")
    
    # Detailed evaluation
    print("\\n📊 Detailed Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Phishing', 'Legitimate']))
    
    # Confusion Matrix
    cm = confusion_matrix(y_test, y_pred)
    print("\\n🔢 Confusion Matrix:")
    print(f"True Phishing correctly identified: {cm[0,0]}")
    print(f"True Phishing missed (False Negatives): {cm[0,1]}")
    print(f"False Phishing alerts (False Positives): {cm[1,0]}")
    print(f"True Legitimate correctly identified: {cm[1,1]}")
    
    # Test on real examples
    print("\\n🧪 Testing on real examples:")
    test_cases = [
        ("https://google.com", 1),  # Should be legitimate
        ("https://github.com", 1),  # Should be legitimate
        ("https://wikipedia.org", 1),  # Should be legitimate
        ("http://paypal-security-update.fake.com/login", 0),  # Should be phishing
        ("https://amazon-prize-winner.scam.tk/claim", 0),  # Should be phishing
        ("http://bank-verify-account.phish.org/secure", 0),  # Should be phishing
        ("http://110.172.151.102/LMS/index.html", 1),  # Should be legitimate (your LMS)
    ]
    
    correct_predictions = 0
    for url, expected_label in test_cases:
        try:
            features = extract_ml_features(url)
            prediction = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            
            result_text = "LEGITIMATE" if prediction == 1 else "PHISHING"
            expected_text = "LEGITIMATE" if expected_label == 1 else "PHISHING"
            confidence = max(probabilities)
            
            is_correct = prediction == expected_label
            if is_correct:
                correct_predictions += 1
            
            status = "✅" if is_correct else "❌"
            print(f"   {status} {result_text} ({confidence:.3f}) | {url}")
            print(f"      Expected: {expected_text}")
            
        except Exception as e:
            print(f"   ❌ ERROR: {url} | {e}")
    
    manual_accuracy = correct_predictions / len(test_cases)
    print(f"\\n📈 Manual Test Accuracy: {correct_predictions}/{len(test_cases)} = {manual_accuracy:.2%}")
    
    # Save model only if it performs well
    if accuracy > 0.90 and manual_accuracy > 0.7:
        joblib.dump(model, "phishing_model_ml.pkl")
        print("\\n✅ High-quality model saved as phishing_model_ml.pkl")
        
        # Save feature extraction function info for later use
        feature_info = {
            'feature_count': X.shape[1],
            'feature_names': [
                'url_length', 'domain_length', 'dots_count', 'hyphens_count', 'underscores_count',
                'digits_in_domain', 'is_ip', 'suspicious_keywords', 'tld_score', 'path_length',
                'params_count', 'has_https', 'special_chars', 'digit_ratio', 'domain_entropy'
            ]
        }
        
        import json
        with open("model_info.json", "w") as f:
            json.dump(feature_info, f)
        
        return model, accuracy
    else:
        print(f"\\n❌ Model performance insufficient (Accuracy: {accuracy:.2%}, Manual: {manual_accuracy:.2%})")
        return None, accuracy

if __name__ == "__main__":
    train_proper_ml_model()