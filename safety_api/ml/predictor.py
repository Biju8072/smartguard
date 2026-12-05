"""
SmartGuard AI - Inference Predictor Engine
Loads trained models and provides real-time classification & risk evaluation.
"""

import logging
import os
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / 'models'

_CATEGORY_MODEL = None
_SEVERITY_MODEL = None
_HOTSPOT_MODEL = None


def _safe_load_model(path: Path):
    """Load a serialized scikit-learn pipeline safely, returning None if deps are missing or on error."""
    if not path.exists():
        return None
    try:
        import joblib
        return joblib.load(path)
    except Exception as exc:
        logger.warning('Failed to load ML model %s; using safe heuristic fallback: %s', path.name, exc)
        return None


def get_models():
    global _CATEGORY_MODEL, _SEVERITY_MODEL, _HOTSPOT_MODEL
    if _CATEGORY_MODEL is None:
        _CATEGORY_MODEL = _safe_load_model(MODELS_DIR / 'incident_category_model.joblib')
    if _SEVERITY_MODEL is None:
        _SEVERITY_MODEL = _safe_load_model(MODELS_DIR / 'incident_severity_model.joblib')
    if _HOTSPOT_MODEL is None:
        _HOTSPOT_MODEL = _safe_load_model(MODELS_DIR / 'hotspot_risk_model.joblib')

    return _CATEGORY_MODEL, _SEVERITY_MODEL, _HOTSPOT_MODEL


def get_recommended_action(category: str, severity: str) -> str:
    """Return a concise recommended response action for security staff (advisory only)."""
    actions = {
        ('MEDICAL', 'CRITICAL'): "Immediately notify campus medical assistance and security.",
        ('MEDICAL', 'HIGH'): "Dispatch campus clinic responder and nearest security unit.",
        ('FIRE', 'CRITICAL'): "Evacuate the immediate area, sound alarm, and dispatch Fire Safety & Security.",
        ('FIRE', 'HIGH'): "Dispatch Fire Warden and security patrol to inspect and contain hazard.",
        ('HARASSMENT', 'CRITICAL'): "Dispatch security immediately, protect reporter privacy, and alert Women's Safety Cell.",
        ('HARASSMENT', 'HIGH'): "Send nearby patrol officer immediately and coordinate with Anti-Harassment Cell.",
        ('SUSPICIOUS', 'CRITICAL'): "Lock down affected access point and dispatch armed/lead security patrol.",
        ('SUSPICIOUS', 'HIGH'): "Dispatch security officer to verify identity and secure the perimeter.",
        ('ACCIDENT', 'CRITICAL'): "Notify campus medical team and security immediately; secure accident scene.",
        ('ACCIDENT', 'HIGH'): "Send first-aid responder and security officer to assist and document scene.",
        ('INFRASTRUCTURE', 'CRITICAL'): "Cordon off hazardous area immediately and summon campus engineering/electrical team.",
        ('INFRASTRUCTURE', 'HIGH'): "Restrict access if unsafe and assign maintenance & security check.",
        ('THEFT', 'HIGH'): "Dispatch security to preserve CCTV footage and secure affected room.",
    }
    if (category, severity) in actions:
        return actions[(category, severity)]

    if severity == 'CRITICAL':
        return "Immediately dispatch campus security and emergency medical/safety responders."
    if severity == 'HIGH':
        return "Prioritize security patrol dispatch and monitor live status."
    if severity == 'MEDIUM':
        return "Assign campus security check and log follow-up notes."
    return "Log for routine campus patrol inspection."


def classify_incident_text(text: str) -> dict:
    """
    Analyzes incident description using NLP.
    Returns predicted category, severity, confidence score, and recommended action.
    """
    if not text or not text.strip():
        return {
            'predicted_category': 'OTHER',
            'predicted_severity': 'MEDIUM',
            'confidence': 50.0,
            'severity_confidence': 50.0,
            'recommended_action': get_recommended_action('OTHER', 'MEDIUM'),
            'disclaimer': 'AI suggestions assist security staff and do not make final emergency decisions.',
            'status': 'fallback'
        }

    cat_model, sev_model, _ = get_models()

    if cat_model is not None and sev_model is not None:
        try:
            # Predict category
            predicted_cat = cat_model.predict([text])[0]
            cat_probs = cat_model.predict_proba([text])[0]
            cat_classes = list(cat_model.classes_)
            cat_conf = float(cat_probs[cat_classes.index(predicted_cat)] * 100.0)

            # Predict severity
            predicted_sev = sev_model.predict([text])[0]
            sev_probs = sev_model.predict_proba([text])[0]
            sev_classes = list(sev_model.classes_)
            sev_conf = float(sev_probs[sev_classes.index(predicted_sev)] * 100.0)

            # High severity boost for critical keywords
            text_lower = text.lower()
            critical_triggers = ['unconscious', 'chest pain', 'heart attack', 'fire', 'explosion', 'bleeding heavily', 'live wire']
            if any(trigger in text_lower for trigger in critical_triggers):
                predicted_sev = 'CRITICAL'

            return {
                'predicted_category': predicted_cat,
                'predicted_severity': predicted_sev,
                'confidence': round(cat_conf, 1),
                'severity_confidence': round(sev_conf, 1),
                'recommended_action': get_recommended_action(predicted_cat, predicted_sev),
                'disclaimer': 'AI suggestions assist security staff and do not make final emergency decisions.'
            }
        except Exception as exc:
            logger.warning('ML incident classification failed; falling back to heuristic: %s', exc)

    # Graceful fallback heuristic if models are unavailable or incompatible
    low_text = text.lower()
    if any(w in low_text for w in ['fire', 'smoke', 'burn', 'flame']):
        cat, sev, conf = 'FIRE', 'CRITICAL', 88.0
    elif any(w in low_text for w in ['unconscious', 'chest pain', 'collapse', 'bleed', 'asthma', 'faint']):
        cat, sev, conf = 'MEDICAL', 'CRITICAL', 89.0
    elif any(w in low_text for w in ['stalk', 'harass', 'follow', 'touch']):
        cat, sev, conf = 'HARASSMENT', 'HIGH', 85.0
    else:
        cat, sev, conf = 'OTHER', 'MEDIUM', 60.0
    return {
        'predicted_category': cat,
        'predicted_severity': sev,
        'confidence': conf,
        'severity_confidence': conf,
        'recommended_action': get_recommended_action(cat, sev),
        'disclaimer': 'AI suggestions assist security staff and do not make final emergency decisions.',
        'status': 'fallback'
    }


def predict_zone_risk(
    zone_code: str,
    hour: int = None,
    is_weekend: bool = None,
    lighting_rating: int = 3,
    crowd_rating: int = 3,
    open_incident_count: int = 0,
    active_sos_count: int = 0
) -> dict:
    """
    Evaluates campus zone safety risk for a given time window and live incident load.
    Returns risk level (LOW, MEDIUM, HIGH), risk score (0-100%), advisory, and reasons.
    """
    now = datetime.now()
    if hour is None:
        hour = now.hour
    if is_weekend is None:
        is_weekend = 1 if now.weekday() >= 5 else 0

    is_night = (hour >= 19 or hour <= 5)
    _, _, hot_model = get_models()

    if hot_model is not None:
        try:
            import pandas as pd
            input_df = pd.DataFrame([{
                'zone_code': zone_code,
                'hour_of_day': hour,
                'is_weekend': int(is_weekend),
                'lighting_rating': lighting_rating,
                'crowd_rating': crowd_rating
            }])

            probs = hot_model.predict_proba(input_df)[0]
            classes = list(hot_model.classes_)

            prob_high = float(probs[classes.index('HIGH')]) if 'HIGH' in classes else 0.0
            prob_med = float(probs[classes.index('MEDIUM')]) if 'MEDIUM' in classes else 0.0
            prob_low = float(probs[classes.index('LOW')]) if 'LOW' in classes else 0.0
            base_score = (prob_high * 90.0 + prob_med * 50.0 + prob_low * 15.0)
        except Exception as exc:
            logger.warning('ML hotspot prediction failed; falling back to heuristic: %s', exc)
            hot_model = None

    if hot_model is None:
        base = 75.0 if 'BACK_GATE' in zone_code or 'PARK' in zone_code else 30.0
        base_score = base + (20.0 if is_night else -10.0)
        prob_high = 0.7 if base_score >= 65 else 0.1
        prob_med = 0.5 if 35 <= base_score < 65 else 0.2
        prob_low = 1.0 - max(prob_high, prob_med)

    # Factor in live open incidents & active SOS alerts so map updates immediately
    incident_boost = min(25.0, float(open_incident_count) * 8.0)
    sos_boost = min(35.0, float(active_sos_count) * 25.0)
    risk_score = round(max(5.0, min(99.0, base_score + incident_boost + sos_boost)), 1)

    if risk_score >= 65.0:
        pred_level = 'HIGH'
    elif risk_score >= 35.0:
        pred_level = 'MEDIUM'
    else:
        pred_level = 'LOW'

    # Human-readable reasons behind the risk score
    reasons = []
    if lighting_rating <= 2:
        reasons.append(f"Low lighting rating ({lighting_rating}/5)")
    elif lighting_rating == 3:
        reasons.append(f"Moderate lighting rating ({lighting_rating}/5)")
    else:
        reasons.append(f"Well-lit area ({lighting_rating}/5)")

    if is_night:
        reasons.append(f"Nighttime / low-visibility window ({hour:02d}:00)")
    else:
        reasons.append(f"Daytime active campus hours ({hour:02d}:00)")

    if is_weekend:
        reasons.append("Weekend reduced foot traffic")

    if prob_high >= 0.45:
        reasons.append("Historically elevated risk zone in ML hotspot model")
    elif prob_low >= 0.65 and open_incident_count == 0:
        reasons.append("Low historical incident density")

    if open_incident_count > 0:
        reasons.append(f"{open_incident_count} active/open incident(s) in this zone (+{int(incident_boost)} pts)")
    if active_sos_count > 0:
        reasons.append(f"{active_sos_count} active SOS emergency alert(s) in this zone (+{int(sos_boost)} pts)")

    # Recommendations
    if pred_level == 'HIGH':
        advisory = "Increased security patrols advised. Recommend walking in groups after dark."
    elif pred_level == 'MEDIUM':
        advisory = "Standard monitoring recommended. Ensure adequate lighting."
    else:
        advisory = "Zone status normal. Low historical incident density."

    return {
        'zone_code': zone_code,
        'hour_of_day': hour,
        'risk_level': pred_level,
        'risk_score': risk_score,
        'advisory': advisory,
        'reasons': reasons,
        'breakdown': {
            'high_prob': round(prob_high * 100, 1),
            'medium_prob': round(prob_med * 100, 1),
            'low_prob': round(prob_low * 100, 1)
        }
    }
