#!/usr/bin/env python3
import joblib, os
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'phishing_model.pkl')
model = joblib.load(MODEL_PATH)
print('Model type:', type(model).__name__)
if hasattr(model, 'classes_'):
    print('classes_:', model.classes_)
if hasattr(model, 'feature_importances_'):
    print('feature_importances_ (top 5):')
    imp = model.feature_importances_
    for i, v in sorted(enumerate(imp), key=lambda x: -x[1])[:5]:
        print('  f{}: {:.6f}'.format(i, v))
