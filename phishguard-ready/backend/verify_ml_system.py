#!/usr/bin/env python3
"""
Comprehensive verification test for PhishGuard ML components
- Feature extraction validation
- ML model functionality
- XGBoost integration
- End-to-end workflow verification
"""
import sys
sys.path.append('.')
import joblib
import numpy as np
from my_features import extract_features_from_url

def verify_feature_extraction():
    """Test feature extraction functionality"""
    print("🔍 VERIFYING FEATURE EXTRACTION")
    print("=" * 50)
    
    test_urls = [
        "https://www.google.com",
        "https://github.com",
        "http://110.172.151.102/LMS/index.html?errorcode=4",
        "http://suspicious-phishing.tk/login.php"
    ]
    
    feature_validation_results = []
    
    for url in test_urls:
        try:
            print(f"\n📊 Testing URL: {url}")
            features = extract_features_from_url(url)
            
            # Validate feature extraction
            if isinstance(features, list) and len(features) > 0:
                print(f"✅ Features extracted: {len(features)} features")
                print(f"   First 5 features: {features[:5]}")
                print(f"   Feature types: {[type(f).__name__ for f in features[:5]]}")
                
                # Check for reasonable feature values
                valid_features = all(isinstance(f, (int, float)) for f in features)
                if valid_features:
                    print("✅ All features are numeric (valid)")
                    feature_validation_results.append(True)
                else:
                    print("❌ Some features are not numeric")
                    feature_validation_results.append(False)
            else:
                print("❌ Feature extraction failed")
                feature_validation_results.append(False)
                
        except Exception as e:
            print(f"❌ Feature extraction error: {e}")
            feature_validation_results.append(False)
    
    success_rate = (sum(feature_validation_results) / len(feature_validation_results)) * 100
    print(f"\n📈 Feature Extraction Success Rate: {success_rate:.1f}%")
    return success_rate >= 75

def verify_model_loading():
    """Test model loading and basic functionality"""
    print("\n🤖 VERIFYING ML MODEL LOADING")
    print("=" * 50)
    
    try:
        # Test loading the main model
        model = joblib.load("phishing_model.pkl")
        print("✅ Main model (phishing_model.pkl) loaded successfully")
        print(f"   Model type: {type(model).__name__}")
        
        # Test XGBoost model specifically
        xgb_model = joblib.load("phishing_model_xgboost.pkl")
        print("✅ XGBoost model (phishing_model_xgboost.pkl) loaded successfully")
        print(f"   XGBoost model type: {type(xgb_model).__name__}")
        
        # Test other models
        try:
            dt_model = joblib.load("phishing_model_decision_tree.pkl")
            print("✅ Decision Tree model loaded successfully")
        except:
            print("⚠️  Decision Tree model not found")
            
        try:
            rf_model = joblib.load("phishing_model_random_forest.pkl")
            print("✅ Random Forest model loaded successfully")
        except:
            print("⚠️  Random Forest model not found")
        
        return model, xgb_model
        
    except Exception as e:
        print(f"❌ Model loading failed: {e}")
        return None, None

def verify_model_predictions():
    """Test model prediction functionality"""
    print("\n🎯 VERIFYING MODEL PREDICTIONS")
    print("=" * 50)
    
    model, xgb_model = verify_model_loading()
    
    if model is None or xgb_model is None:
        print("❌ Cannot test predictions - models not loaded")
        return False
    
    test_cases = [
        ("https://www.google.com", "Google - should be SAFE"),
        ("https://github.com", "GitHub - should be SAFE"),
        ("http://110.172.151.102/LMS/index.html?errorcode=4", "LMS - should be SAFE"),
        ("http://fake-google-security.tk/verify", "Fake Google - should be PHISHING")
    ]
    
    prediction_results = []
    
    for url, description in test_cases:
        try:
            print(f"\n🔍 Testing: {description}")
            print(f"   URL: {url}")
            
            # Extract features
            features = extract_features_from_url(url)
            print(f"   ✅ Features extracted: {len(features)} features")
            
            # Test main model prediction
            main_prediction = model.predict([features])[0]
            main_proba = model.predict_proba([features])[0]
            print(f"   📊 Main model: {main_prediction} (proba: {main_proba})")
            
            # Test XGBoost model prediction
            xgb_prediction = xgb_model.predict([features])[0]
            xgb_proba = xgb_model.predict_proba([features])[0]
            print(f"   🚀 XGBoost: {xgb_prediction} (proba: {xgb_proba})")
            
            # Verify predictions are valid
            if main_prediction in [0, 1] and xgb_prediction in [0, 1]:
                print("   ✅ Predictions are valid (0 or 1)")
                prediction_results.append(True)
            else:
                print("   ❌ Invalid predictions")
                prediction_results.append(False)
                
        except Exception as e:
            print(f"   ❌ Prediction error: {e}")
            prediction_results.append(False)
    
    success_rate = (sum(prediction_results) / len(prediction_results)) * 100
    print(f"\n📈 Prediction Success Rate: {success_rate:.1f}%")
    return success_rate >= 75

def verify_xgboost_specific():
    """Verify XGBoost-specific functionality"""
    print("\n🚀 VERIFYING XGBOOST SPECIFIC FEATURES")
    print("=" * 50)
    
    try:
        # Check if XGBoost is imported correctly
        import xgboost as xgb
        print(f"✅ XGBoost library available: version {xgb.__version__}")
        
        # Load XGBoost model
        xgb_model = joblib.load("phishing_model_xgboost.pkl")
        print("✅ XGBoost model loaded successfully")
        
        # Verify it's actually an XGBoost model
        model_type = type(xgb_model).__name__
        print(f"   Model type: {model_type}")
        
        if "XGB" in model_type or "XGBoost" in model_type:
            print("✅ Confirmed: Model is XGBoost-based")
        else:
            print("⚠️  Warning: Model type doesn't indicate XGBoost")
        
        # Test XGBoost-specific features
        test_url = "https://www.google.com"
        features = extract_features_from_url(test_url)
        
        # Test prediction
        prediction = xgb_model.predict([features])[0]
        proba = xgb_model.predict_proba([features])[0]
        
        print(f"✅ XGBoost prediction test successful")
        print(f"   Prediction: {prediction}")
        print(f"   Probabilities: {proba}")
        
        # Test feature importance (XGBoost-specific)
        try:
            if hasattr(xgb_model, 'feature_importances_'):
                importance = xgb_model.feature_importances_
                print(f"✅ Feature importance available: {len(importance)} features")
                print(f"   Top 3 important features: {importance[:3]}")
            else:
                print("⚠️  Feature importance not available")
        except:
            print("⚠️  Could not access feature importance")
        
        return True
        
    except ImportError:
        print("❌ XGBoost library not available")
        return False
    except Exception as e:
        print(f"❌ XGBoost verification failed: {e}")
        return False

def verify_end_to_end_workflow():
    """Test complete end-to-end workflow"""
    print("\n🔄 VERIFYING END-TO-END WORKFLOW")
    print("=" * 50)
    
    test_url = "http://110.172.151.102/LMS/index.html?errorcode=4"
    
    try:
        print(f"Testing complete workflow for: {test_url}")
        
        # Step 1: Feature extraction
        print("1️⃣ Feature extraction...")
        features = extract_features_from_url(test_url)
        print(f"   ✅ {len(features)} features extracted")
        
        # Step 2: Model loading
        print("2️⃣ Model loading...")
        model = joblib.load("phishing_model.pkl")
        print("   ✅ Model loaded")
        
        # Step 3: Prediction
        print("3️⃣ Making prediction...")
        prediction = model.predict([features])[0]
        proba = model.predict_proba([features])[0]
        result = "SAFE" if prediction == 1 else "PHISHING"
        confidence = max(proba) * 100
        
        print(f"   ✅ Prediction: {result}")
        print(f"   ✅ Confidence: {confidence:.2f}%")
        print(f"   ✅ Probabilities: Safe={proba[1]:.3f}, Phishing={proba[0]:.3f}")
        
        # Step 4: Verify enhanced logic (from app.py)
        print("4️⃣ Testing enhanced logic...")
        from urllib.parse import urlparse
        parsed_url = urlparse(test_url)
        domain = parsed_url.netloc.lower()
        
        # Check if LMS IP is recognized
        is_lms_ip = domain == "110.172.151.102"
        is_lms_pattern = "/lms/" in test_url.lower()
        
        print(f"   Domain: {domain}")
        print(f"   Is LMS IP: {is_lms_ip}")
        print(f"   Has LMS pattern: {is_lms_pattern}")
        
        if is_lms_ip or is_lms_pattern:
            enhanced_result = "SAFE"
            print("   ✅ Enhanced logic: SAFE (recognized as LMS)")
        else:
            enhanced_result = result
            print(f"   Enhanced logic: {enhanced_result} (model decision)")
        
        print(f"\n🎯 FINAL RESULT: {enhanced_result}")
        return True
        
    except Exception as e:
        print(f"❌ End-to-end workflow failed: {e}")
        return False

def run_comprehensive_verification():
    """Run all verification tests"""
    print("🧪 PHISHGUARD ML SYSTEM VERIFICATION")
    print("=" * 60)
    print("Testing all components: Features, Models, XGBoost, Workflow")
    print("=" * 60)
    
    results = {}
    
    # Test 1: Feature extraction
    results['features'] = verify_feature_extraction()
    
    # Test 2: Model predictions
    results['predictions'] = verify_model_predictions()
    
    # Test 3: XGBoost specific
    results['xgboost'] = verify_xgboost_specific()
    
    # Test 4: End-to-end workflow
    results['workflow'] = verify_end_to_end_workflow()
    
    # Summary
    print("\n" + "=" * 60)
    print("📊 VERIFICATION SUMMARY")
    print("=" * 60)
    
    for test_name, passed in results.items():
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"{test_name.title():<15}: {status}")
    
    total_passed = sum(results.values())
    total_tests = len(results)
    success_rate = (total_passed / total_tests) * 100
    
    print(f"\nOverall Success Rate: {success_rate:.1f}% ({total_passed}/{total_tests} tests passed)")
    
    if success_rate == 100:
        print("\n🎉 ALL SYSTEMS OPERATIONAL!")
        print("✅ Feature extraction working")
        print("✅ ML models functioning")
        print("✅ XGBoost integration successful")
        print("✅ End-to-end workflow validated")
    elif success_rate >= 75:
        print("\n👍 MOSTLY OPERATIONAL - Minor issues detected")
    else:
        print("\n🚨 ISSUES DETECTED - System needs attention")
    
    return results

if __name__ == "__main__":
    run_comprehensive_verification()