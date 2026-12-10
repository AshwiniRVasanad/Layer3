def is_elevated(context):
    policy = context.get("policy")
    threshold = getattr(policy, "elevated_risk", 60)

    try:
        risk_score = int(context.get("risk_score", 0))
    except (TypeError, ValueError):
        risk_score = 0

    slm_flagged = bool(context.get("slm_flagged", False))

    return slm_flagged or risk_score >= threshold


def risk_level(context):
    if is_elevated(context):
        return "elevated"

    return "normal"
