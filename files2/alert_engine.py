def get_alert(risk):
    try:
        risk = float(risk)
    except (TypeError, ValueError):
        return "🟢 SAFE"
 
    if   risk >= 80: alert = "🔴 CRITICAL"
    elif risk >= 60: alert = "🟠 HIGH"
    elif risk >= 35: alert = "🟡 MEDIUM"
    elif risk >= 10: alert = "🔵 LOW"
    else:            alert = "🟢 SAFE"
 
    print(f"🚨 Risk {risk} → Alert: {alert}")
    return alert
 