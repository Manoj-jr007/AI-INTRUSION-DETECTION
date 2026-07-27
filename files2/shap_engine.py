import shap
import numpy as np
import pandas as pd
import joblib
 
model = joblib.load("lightgbmmmm.pkl")
 
try:
    feature_columns = model.feature_name()
except Exception:
    try:
        feature_columns = list(model.booster_.feature_name())
    except Exception:
        feature_columns = [f"feature_{i}" for i in range(model.num_feature())]
 
explainer = shap.TreeExplainer(model)
 
 
def get_top_features(row, pred_class_idx=0):
    row = row.copy()
 
    drop_cols = [c for c in row.columns if c.lower() in ["label", "attack", "prediction", "class"]]
    row = row.drop(columns=drop_cols, errors="ignore")
    row = row.apply(pd.to_numeric, errors="coerce").fillna(0)
 
    # Add missing columns as 0 and reorder
    for col in feature_columns:
        if col not in row.columns:
            row[col] = 0
    row = row[feature_columns]
 
    shap_values = explainer.shap_values(row)
    shap_values = np.array(shap_values)
 
    print(f"🔍 SHAP values shape: {shap_values.shape}")
 
    # Multi-class: shape is (n_classes, n_samples, n_features)
    # Use the predicted class index so explanation matches prediction
    if len(shap_values.shape) == 3:
        values = shap_values[pred_class_idx][0]
    elif len(shap_values.shape) == 2:
        values = shap_values[0]
    else:
        values = shap_values
 
    values  = np.abs(values)
    min_len = min(len(feature_columns), len(values))
 
    df = pd.DataFrame({
        "Feature":    feature_columns[:min_len],
        "Importance": values[:min_len],
    })
    df = df.sort_values("Importance", ascending=False).head(5).reset_index(drop=True)
    return df