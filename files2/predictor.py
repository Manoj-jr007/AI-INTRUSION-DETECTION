import joblib
import numpy as np
import pandas as pd
 
model         = joblib.load("lightgbmmmm.pkl")
label_encoder = joblib.load("label_encodermmm.pkl")
 
# Get feature names directly from the model
try:
    feature_columns = model.feature_name()
except Exception:
    try:
        feature_columns = list(model.booster_.feature_name())
    except Exception:
        feature_columns = [f"feature_{i}" for i in range(model.num_feature())]
 
print(f"✅ Model expects {len(feature_columns)} features")
 
 
def predict(row):
    row = row.copy()
 
    # Drop non-feature columns
    drop_cols = [c for c in row.columns if c.lower() in ["label", "attack", "prediction", "class"]]
    row = row.drop(columns=drop_cols, errors="ignore")
 
    # Convert to numeric
    row = row.apply(pd.to_numeric, errors="coerce").fillna(0)
 
    # Add missing columns as 0 and reorder to match training
    for col in feature_columns:
        if col not in row.columns:
            row[col] = 0
    row = row[feature_columns]
 
    print(f"✅ After alignment: {row.shape[1]} features")
 
    # Predict
    prob_array = model.predict_proba(row)
    prob_array = np.array(prob_array)
 
    print(f"🔍 Probabilities shape: {prob_array.shape}")
    print(f"🔍 Classes: {label_encoder.classes_}")
 
    pred_id  = int(np.argmax(prob_array[0]))
    max_prob = float(np.max(prob_array[0]))
    attack   = label_encoder.inverse_transform([pred_id])[0]
 
    print(f"🔍 Predicted: {attack} | Confidence: {max_prob:.4f}")
 
    # Return attack name, confidence probability, and class index
    return attack, max_prob, pred_id