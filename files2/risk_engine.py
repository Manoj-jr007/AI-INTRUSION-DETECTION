import numpy as np
 
# Base risk score per attack type (0-100)
ATTACK_RISK = {
    "normal":     0,
    "scanning":   25,
    "password":   40,
    "xss":        50,
    "injection":  60,
    "mitm":       65,
    "backdoor":   70,
    "dos":        75,
    "ddos":       80,
    "ransomware": 95,
}
 
def get_risk(prob, attack="Unknown"):
    try:
        prob = float(prob)
    except (TypeError, ValueError):
        print(f"❌ ERROR: Invalid probability value: {prob}")
        return 0.0
 
    # Clamp probability to [0, 1]
    prob = max(0.0, min(1.0, prob))
 
    # Normalize attack name for lookup
    attack_key = attack.strip().lower()
 
    # Get base risk from attack type; unknown attacks default to 55 (medium-high)
    base = ATTACK_RISK.get(attack_key, 55)
 
    # Confidence weight: high confidence = full base risk, low = reduced
    # ranges from 0.5 (no confidence) to 1.0 (full confidence)
    confidence_weight = 0.5 + (prob * 0.5)
 
    final_risk = round(min(base * confidence_weight, 100), 2)
 
    print(f"📊 Attack: {attack} | Conf: {prob:.4f} | Base: {base} | Risk: {final_risk}")
    return final_risk
 